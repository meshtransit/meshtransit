-- meshpass 0001: email-and-password sign-in for the identity broker (design
-- §11, §15 v2). Tables are reached only through the SECURITY DEFINER
-- functions below; the broker's runtime role gets EXECUTE on each listed
-- signature (Go grant step), never table privileges. Every function takes
-- "now" from Go, uses a fixed search_path and no dynamic SQL.

-- PUBLIC's EXECUTE default on functions cannot be revoked per schema; the
-- runner revokes it after every file and checks no PUBLIC grant is left.

CREATE TABLE meshpass.account (
    id UUID PRIMARY KEY,
    email TEXT NOT NULL CHECK (pg_catalog.char_length(email) BETWEEN 3 AND 320),
    email_normalized TEXT NOT NULL UNIQUE CHECK (pg_catalog.char_length(email_normalized) BETWEEN 3 AND 320),
    display_name TEXT NOT NULL CHECK (pg_catalog.char_length(display_name) BETWEEN 1 AND 80),
    password_hash TEXT NOT NULL CHECK (pg_catalog.char_length(password_hash) BETWEEN 20 AND 512),
    pepper_key_id TEXT NOT NULL CHECK (pg_catalog.char_length(pepper_key_id) BETWEEN 1 AND 64),
    state TEXT NOT NULL CHECK (state IN ('active', 'disabled')),
    email_verified_at TIMESTAMPTZ NOT NULL,
    credentials_changed_at TIMESTAMPTZ NOT NULL,
    totp_secret_enc BYTEA,
    totp_key_id TEXT,
    totp_enabled_at TIMESTAMPTZ,
    totp_last_step BIGINT,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CHECK ((totp_secret_enc IS NULL) = (totp_key_id IS NULL))
);

CREATE TABLE meshpass.email_token (
    token_hash BYTEA PRIMARY KEY CHECK (pg_catalog.octet_length(token_hash) = 32),
    purpose TEXT NOT NULL CHECK (purpose IN ('register', 'reset')),
    email TEXT NOT NULL CHECK (pg_catalog.char_length(email) BETWEEN 3 AND 320),
    email_normalized TEXT NOT NULL,
    account_id UUID REFERENCES meshpass.account (id) ON DELETE CASCADE,
    invitation_digest BYTEA CHECK (invitation_digest IS NULL OR pg_catalog.octet_length(invitation_digest) = 32),
    -- The keyed digest of the recipient, so the notice a reset queues can be
    -- dropped with the account's other mail.
    recipient_digest BYTEA NOT NULL CHECK (pg_catalog.octet_length(recipient_digest) = 32),
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    CHECK ((purpose = 'reset') = (account_id IS NOT NULL))
);
CREATE INDEX email_token_email_idx ON meshpass.email_token (email_normalized);
CREATE INDEX email_token_expiry_idx ON meshpass.email_token (expires_at);
CREATE INDEX email_token_account_idx ON meshpass.email_token (account_id);

CREATE TABLE meshpass.login_code (
    code_hash BYTEA PRIMARY KEY CHECK (pg_catalog.octet_length(code_hash) = 32),
    auth_request TEXT NOT NULL CHECK (pg_catalog.char_length(auth_request) BETWEEN 1 AND 128),
    connector_id TEXT NOT NULL CHECK (pg_catalog.char_length(connector_id) BETWEEN 1 AND 63),
    binding_digest BYTEA NOT NULL CHECK (pg_catalog.octet_length(binding_digest) = 32),
    account_id UUID NOT NULL REFERENCES meshpass.account (id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ
);
CREATE INDEX login_code_expiry_idx ON meshpass.login_code (expires_at);
CREATE INDEX login_code_account_idx ON meshpass.login_code (account_id);

CREATE TABLE meshpass.throttle (
    key_digest BYTEA NOT NULL CHECK (pg_catalog.octet_length(key_digest) = 32),
    window_start TIMESTAMPTZ NOT NULL,
    n INTEGER NOT NULL CHECK (n >= 0),
    PRIMARY KEY (key_digest, window_start)
);
CREATE INDEX throttle_window_idx ON meshpass.throttle (window_start);

CREATE TABLE meshpass.mail_outbox (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    recipient TEXT CHECK (recipient IS NULL OR pg_catalog.char_length(recipient) BETWEEN 3 AND 320),
    recipient_digest BYTEA NOT NULL CHECK (pg_catalog.octet_length(recipient_digest) = 32),
    template TEXT NOT NULL CHECK (template IN ('register', 'already_registered', 'reset', 'password_changed')),
    payload_enc BYTEA CHECK (payload_enc IS NULL OR pg_catalog.octet_length(payload_enc) BETWEEN 1 AND 4096),
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    next_attempt_at TIMESTAMPTZ NOT NULL,
    claimed_at TIMESTAMPTZ,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    sent_at TIMESTAMPTZ,
    failed_at TIMESTAMPTZ
);
CREATE INDEX mail_outbox_pending_idx ON meshpass.mail_outbox (next_attempt_at)
    WHERE sent_at IS NULL AND failed_at IS NULL;
CREATE INDEX mail_outbox_created_idx ON meshpass.mail_outbox (created_at);
CREATE INDEX mail_outbox_expiry_idx ON meshpass.mail_outbox (expires_at) WHERE sent_at IS NULL AND failed_at IS NULL;
CREATE INDEX mail_outbox_recipient_idx ON meshpass.mail_outbox (recipient_digest);

CREATE TABLE meshpass.credential_event (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- Core dedupes on this, never on id: a rebuilt identity database counts
    -- ids from 1 again.
    event_id UUID NOT NULL UNIQUE DEFAULT pg_catalog.gen_random_uuid(),
    account_id UUID NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('password_reset', 'password_changed', 'totp_disabled', 'recovery_used')),
    credentials_changed_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    next_attempt_at TIMESTAMPTZ NOT NULL,
    claimed_at TIMESTAMPTZ,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    delivered_at TIMESTAMPTZ,
    failed_at TIMESTAMPTZ
);
CREATE INDEX credential_event_pending_idx ON meshpass.credential_event (next_attempt_at)
    WHERE delivered_at IS NULL AND failed_at IS NULL;
CREATE INDEX credential_event_created_idx ON meshpass.credential_event (created_at);


-- mail_cap_v1 counts one mail against a recipient's hour and day caps;
-- false means the mail must not be sent. The counter rows, not the outbox,
-- hold the cap, so cleaning the outbox never resets it and parallel calls
-- cannot all pass.
CREATE FUNCTION meshpass.mail_cap_v1(p_hour_key BYTEA, p_hour_start TIMESTAMPTZ, p_hour_cap INTEGER,
    p_day_key BYTEA, p_day_start TIMESTAMPTZ, p_day_cap INTEGER)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, meshpass, pg_temp
AS $function$
DECLARE
    v_n INTEGER;
BEGIN
    -- The hour first: a mail the hour refuses must not use the day's quota.
    INSERT INTO meshpass.throttle AS t (key_digest, window_start, n) VALUES (p_hour_key, p_hour_start, 1)
    ON CONFLICT (key_digest, window_start) DO UPDATE SET n = t.n + 1 WHERE t.n < p_hour_cap
    RETURNING t.n INTO v_n;
    IF v_n IS NULL THEN
        RETURN FALSE;
    END IF;
    v_n := NULL;
    INSERT INTO meshpass.throttle AS t (key_digest, window_start, n) VALUES (p_day_key, p_day_start, 1)
    ON CONFLICT (key_digest, window_start) DO UPDATE SET n = t.n + 1 WHERE t.n < p_day_cap
    RETURNING t.n INTO v_n;
    RETURN v_n IS NOT NULL;
END;
$function$;

-- request_registration_v1 does the same work for a new and a known email:
-- one token and one queued mail (a register link, or for a known email a
-- reset link in an "already registered" mail), unless the recipient's cap
-- is reached. A reset link lives 30 minutes, as one from "forgot" does,
-- whatever lifetime the register link has. It returns nothing either way.
CREATE FUNCTION meshpass.request_registration_v1(p_email TEXT, p_email_normalized TEXT, p_token_hash BYTEA,
    p_invitation_digest BYTEA, p_expires_at TIMESTAMPTZ, p_now TIMESTAMPTZ, p_recipient_digest BYTEA,
    p_payload_enc BYTEA, p_hour_key BYTEA, p_hour_start TIMESTAMPTZ, p_hour_cap INTEGER, p_day_key BYTEA,
    p_day_start TIMESTAMPTZ, p_day_cap INTEGER)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, meshpass, pg_temp
AS $function$
DECLARE
    v_account UUID;
    v_recipient TEXT;
    v_expires_at TIMESTAMPTZ;
BEGIN
    IF NOT meshpass.mail_cap_v1(p_hour_key, p_hour_start, p_hour_cap, p_day_key, p_day_start, p_day_cap) THEN
        RETURN;
    END IF;
    -- A known email is written to as the account stores it.
    SELECT id, email INTO v_account, v_recipient FROM meshpass.account WHERE email_normalized = p_email_normalized;
    v_expires_at := CASE WHEN v_account IS NULL THEN p_expires_at
        ELSE LEAST(p_expires_at, p_now + INTERVAL '30 minutes') END;
    INSERT INTO meshpass.email_token (token_hash, purpose, email, email_normalized, account_id, invitation_digest,
        recipient_digest, expires_at, created_at)
    VALUES (p_token_hash, CASE WHEN v_account IS NULL THEN 'register' ELSE 'reset' END, p_email,
        p_email_normalized, v_account, p_invitation_digest, p_recipient_digest, v_expires_at, p_now);
    INSERT INTO meshpass.mail_outbox (recipient, recipient_digest, template, payload_enc, created_at, expires_at,
        next_attempt_at)
    VALUES (COALESCE(v_recipient, p_email), p_recipient_digest,
        CASE WHEN v_account IS NULL THEN 'register' ELSE 'already_registered' END,
        p_payload_enc, p_now, v_expires_at, p_now);
END;
$function$;

-- complete_registration_v1 spends a register token once and creates the
-- account (MTP01: no usable token; MTP02: the email has an account). It
-- returns the account and the invitation the link carried, if any. The
-- email's other register links are retired without waiting on any (SKIP
-- LOCKED): a concurrent completion holding one never deadlocks this one.
CREATE FUNCTION meshpass.complete_registration_v1(p_token_hash BYTEA, p_now TIMESTAMPTZ, p_account_id UUID,
    p_display_name TEXT, p_password_hash TEXT, p_pepper_key_id TEXT)
RETURNS TABLE (id UUID, email TEXT, invitation_digest BYTEA)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, meshpass, pg_temp
AS $function$
DECLARE
    v_email TEXT;
    v_normalized TEXT;
    v_invitation BYTEA;
    v_id UUID;
    v_derived BYTEA;
BEGIN
    -- The account ID comes from the register link's digest (UUID version 4
    -- layout of SHA-256 over a domain and the digest), never from the
    -- caller: an ID once deleted can never be taken again, as that would
    -- need a preimage of a digest only the pages can make.
    v_derived := pg_catalog.sha256(pg_catalog.convert_to('meshpass/account-id', 'UTF8') || pg_catalog.decode('00', 'hex')
        || p_token_hash);
    v_derived := pg_catalog.set_byte(v_derived, 6, (pg_catalog.get_byte(v_derived, 6) & 15) | 64);
    v_derived := pg_catalog.set_byte(v_derived, 8, (pg_catalog.get_byte(v_derived, 8) & 63) | 128);
    IF p_account_id IS DISTINCT FROM pg_catalog.encode(pg_catalog.substr(v_derived, 1, 16), 'hex')::UUID
    THEN
        RAISE EXCEPTION USING ERRCODE = 'MTP01', MESSAGE = 'the link is not valid';
    END IF;
    UPDATE meshpass.email_token AS t SET used_at = p_now
    WHERE t.token_hash = p_token_hash AND t.purpose = 'register' AND t.used_at IS NULL AND t.expires_at > p_now
    RETURNING t.email, t.email_normalized, t.invitation_digest INTO v_email, v_normalized, v_invitation;
    IF v_email IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'MTP01', MESSAGE = 'the link is not valid';
    END IF;
    INSERT INTO meshpass.account AS a (id, email, email_normalized, display_name, password_hash, pepper_key_id,
        state, email_verified_at, credentials_changed_at, created_at, updated_at)
    VALUES (p_account_id, v_email, v_normalized, p_display_name, p_password_hash, p_pepper_key_id, 'active', p_now,
        p_now, p_now, p_now)
    ON CONFLICT (email_normalized) DO NOTHING
    RETURNING a.id INTO v_id;
    IF v_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'MTP02', MESSAGE = 'the email already has an account';
    END IF;
    UPDATE meshpass.email_token AS t SET used_at = p_now
    WHERE t.token_hash IN (
        SELECT o.token_hash FROM meshpass.email_token AS o
        WHERE o.email_normalized = v_normalized AND o.purpose = 'register' AND o.used_at IS NULL
        FOR UPDATE SKIP LOCKED);
    RETURN QUERY SELECT v_id, v_email, v_invitation;
END;
$function$;

-- read_email_token_v1 returns the address of a link that can still be used
-- (a reset link only while its account is active), or no row. The pages
-- check a link this way before any password hash runs.
CREATE FUNCTION meshpass.read_email_token_v1(p_token_hash BYTEA, p_purpose TEXT, p_now TIMESTAMPTZ)
RETURNS TABLE (email TEXT, email_normalized TEXT, account_id UUID)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, meshpass, pg_temp
AS $function$
    SELECT t.email, t.email_normalized, t.account_id
    FROM meshpass.email_token AS t LEFT JOIN meshpass.account AS a ON a.id = t.account_id
    WHERE t.token_hash = p_token_hash AND t.purpose = p_purpose AND t.used_at IS NULL AND t.expires_at > p_now
      AND (t.purpose = 'register' OR a.state = 'active');
$function$;

-- read_password_login_v1 returns what a password check needs, or no row.
CREATE FUNCTION meshpass.read_password_login_v1(p_email_normalized TEXT)
RETURNS TABLE (id UUID, password_hash TEXT, pepper_key_id TEXT, state TEXT, totp_enabled BOOLEAN)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, meshpass, pg_temp
AS $function$
    SELECT a.id, a.password_hash, a.pepper_key_id, a.state, a.totp_enabled_at IS NOT NULL
    FROM meshpass.account AS a WHERE a.email_normalized = p_email_normalized;
$function$;

-- throttle_hit_v1 counts one attempt and returns the count in the window.
CREATE FUNCTION meshpass.throttle_hit_v1(p_key BYTEA, p_window_start TIMESTAMPTZ)
RETURNS INTEGER LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, meshpass, pg_temp
AS $function$
    INSERT INTO meshpass.throttle AS t (key_digest, window_start, n) VALUES (p_key, p_window_start, 1)
    ON CONFLICT (key_digest, window_start) DO UPDATE SET n = t.n + 1
    RETURNING t.n;
$function$;

-- throttle_clear_v1 drops every window of one key (a password reset proves
-- the mailbox, so it lifts the sign-in limit of that email).
CREATE FUNCTION meshpass.throttle_clear_v1(p_key BYTEA)
RETURNS VOID LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, meshpass, pg_temp
AS $function$
    DELETE FROM meshpass.throttle WHERE key_digest = p_key;
$function$;

-- throttle_forgive_v1 takes back one counted attempt (a sign-in that
-- succeeded), never below zero.
CREATE FUNCTION meshpass.throttle_forgive_v1(p_key BYTEA, p_window_start TIMESTAMPTZ)
RETURNS VOID LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, meshpass, pg_temp
AS $function$
    UPDATE meshpass.throttle SET n = n - 1 WHERE key_digest = p_key AND window_start = p_window_start AND n > 0;
$function$;

-- issue_login_code_v1 stores the one-time code handed to the Dex callback.
CREATE FUNCTION meshpass.issue_login_code_v1(p_code_hash BYTEA, p_auth_request TEXT, p_connector_id TEXT,
    p_binding_digest BYTEA, p_account_id UUID, p_expires_at TIMESTAMPTZ)
RETURNS VOID LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, meshpass, pg_temp
AS $function$
    INSERT INTO meshpass.login_code (code_hash, auth_request, connector_id, binding_digest, account_id, expires_at)
    VALUES (p_code_hash, p_auth_request, p_connector_id, p_binding_digest, p_account_id, p_expires_at);
$function$;

-- consume_login_code_v1 spends a code once, for its exact sign-in, request,
-- connector and browser, of an active account; no row otherwise.
CREATE FUNCTION meshpass.consume_login_code_v1(p_code_hash BYTEA, p_auth_request TEXT, p_connector_id TEXT,
    p_binding_digest BYTEA, p_now TIMESTAMPTZ)
RETURNS TABLE (id UUID, email TEXT, display_name TEXT)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, meshpass, pg_temp
AS $function$
    WITH spent AS (
        UPDATE meshpass.login_code AS c SET used_at = p_now
        WHERE c.code_hash = p_code_hash AND c.auth_request = p_auth_request AND c.connector_id = p_connector_id
          AND c.binding_digest = p_binding_digest AND c.used_at IS NULL AND c.expires_at > p_now
        RETURNING c.account_id
    )
    SELECT a.id, a.email, a.display_name FROM spent JOIN meshpass.account AS a ON a.id = spent.account_id
    WHERE a.state = 'active';
$function$;

-- update_password_hash_v1 replaces a hash only if it is still the one read
-- (a rehash after sign-in never undoes a reset made meanwhile).
CREATE FUNCTION meshpass.update_password_hash_v1(p_account_id UUID, p_expected_hash TEXT, p_new_hash TEXT,
    p_pepper_key_id TEXT, p_now TIMESTAMPTZ)
RETURNS BOOLEAN LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, meshpass, pg_temp
AS $function$
    WITH changed AS (
        UPDATE meshpass.account SET password_hash = p_new_hash, pepper_key_id = p_pepper_key_id, updated_at = p_now
        WHERE id = p_account_id AND password_hash = p_expected_hash
        RETURNING 1
    )
    SELECT EXISTS (SELECT 1 FROM changed);
$function$;

-- request_reset_v1 queues a reset link for an account that exists and is
-- within its cap; it does nothing otherwise and returns nothing either way.
-- The cap is counted first, for every address: both answers then write and
-- commit, so their timing does not tell whether the email has an account.
CREATE FUNCTION meshpass.request_reset_v1(p_email_normalized TEXT, p_token_hash BYTEA, p_expires_at TIMESTAMPTZ,
    p_now TIMESTAMPTZ, p_recipient_digest BYTEA, p_payload_enc BYTEA, p_hour_key BYTEA,
    p_hour_start TIMESTAMPTZ, p_hour_cap INTEGER, p_day_key BYTEA, p_day_start TIMESTAMPTZ, p_day_cap INTEGER)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, meshpass, pg_temp
AS $function$
DECLARE
    v_account UUID;
    v_email TEXT;
BEGIN
    IF NOT meshpass.mail_cap_v1(p_hour_key, p_hour_start, p_hour_cap, p_day_key, p_day_start, p_day_cap) THEN
        RETURN;
    END IF;
    SELECT id, email INTO v_account, v_email FROM meshpass.account
    WHERE email_normalized = p_email_normalized AND state = 'active';
    IF v_account IS NULL THEN
        RETURN;
    END IF;
    INSERT INTO meshpass.email_token (token_hash, purpose, email, email_normalized, account_id,
        recipient_digest, expires_at, created_at)
    VALUES (p_token_hash, 'reset', v_email, p_email_normalized, v_account, p_recipient_digest, p_expires_at, p_now);
    INSERT INTO meshpass.mail_outbox (recipient, recipient_digest, template, payload_enc, created_at, expires_at,
        next_attempt_at)
    VALUES (v_email, p_recipient_digest, 'reset', p_payload_enc, p_now, p_expires_at, p_now);
END;
$function$;

-- complete_reset_v1 spends a reset token of an active account once, sets
-- the new password, retires the account's other reset links, records the
-- credential change for Core and queues a notice to the account's address,
-- keyed by the link's recipient digest (MTP01: no usable token). The hash
-- was made for p_account_id, which must be the link's account.
CREATE FUNCTION meshpass.complete_reset_v1(p_token_hash BYTEA, p_account_id UUID, p_now TIMESTAMPTZ,
    p_password_hash TEXT, p_pepper_key_id TEXT, p_notice_expires_at TIMESTAMPTZ)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, meshpass, pg_temp
AS $function$
DECLARE
    v_account UUID;
    v_email TEXT;
    v_spent BYTEA;
    v_recipient_digest BYTEA;
BEGIN
    -- The account first, then its tokens: one order for every reset of an
    -- account, so two links used at once queue instead of deadlocking, and a
    -- deletion cannot slip in between.
    SELECT a.id, a.email INTO v_account, v_email
    FROM meshpass.email_token AS t JOIN meshpass.account AS a ON a.id = t.account_id
    WHERE t.token_hash = p_token_hash AND t.purpose = 'reset' AND a.state = 'active' AND a.id = p_account_id
    FOR UPDATE OF a;
    IF v_account IS NOT NULL THEN
        UPDATE meshpass.email_token AS t SET used_at = p_now
        WHERE t.token_hash = p_token_hash AND t.account_id = v_account AND t.used_at IS NULL AND t.expires_at > p_now
        RETURNING t.token_hash, t.recipient_digest INTO v_spent, v_recipient_digest;
    END IF;
    IF v_spent IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'MTP01', MESSAGE = 'the link is not valid';
    END IF;
    UPDATE meshpass.account SET password_hash = p_password_hash, pepper_key_id = p_pepper_key_id,
        credentials_changed_at = p_now, updated_at = p_now
    WHERE id = v_account;
    UPDATE meshpass.email_token SET used_at = p_now
    WHERE account_id = v_account AND purpose = 'reset' AND used_at IS NULL;
    -- A code earned with the old password is spent with it.
    UPDATE meshpass.login_code SET used_at = p_now WHERE account_id = v_account AND used_at IS NULL;
    INSERT INTO meshpass.credential_event (account_id, kind, credentials_changed_at, created_at, next_attempt_at)
    VALUES (v_account, 'password_reset', p_now, p_now, p_now);
    INSERT INTO meshpass.mail_outbox (recipient, recipient_digest, template, created_at, expires_at, next_attempt_at)
    VALUES (v_email, v_recipient_digest, 'password_changed', p_now, p_notice_expires_at, p_now);
    RETURN v_account;
END;
$function$;

-- claim_mail_v1 leases up to p_limit due mails; it commits before any mail
-- is sent, so no row lock is held across the network.
CREATE FUNCTION meshpass.claim_mail_v1(p_now TIMESTAMPTZ, p_lease INTERVAL, p_limit INTEGER)
RETURNS TABLE (id BIGINT, recipient TEXT, recipient_digest BYTEA, template TEXT, payload_enc BYTEA, attempts INTEGER)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, meshpass, pg_temp
AS $function$
    WITH due AS MATERIALIZED (
        SELECT o.id FROM meshpass.mail_outbox AS o
        WHERE o.sent_at IS NULL AND o.failed_at IS NULL AND o.next_attempt_at <= p_now AND o.expires_at > p_now
          AND (o.claimed_at IS NULL OR o.claimed_at < p_now - p_lease)
        ORDER BY o.next_attempt_at, o.id
        LIMIT LEAST(GREATEST(p_limit, 1), 100)
        FOR UPDATE SKIP LOCKED)
    UPDATE meshpass.mail_outbox AS m SET claimed_at = p_now, attempts = m.attempts + 1
    FROM due WHERE m.id = due.id
    RETURNING m.id, m.recipient, m.recipient_digest, m.template, m.payload_enc, m.attempts;
$function$;

-- mark_mail_sent_v1 records a sent mail and drops its recipient and payload.
CREATE FUNCTION meshpass.mark_mail_sent_v1(p_id BIGINT, p_now TIMESTAMPTZ)
RETURNS VOID LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, meshpass, pg_temp
AS $function$
    UPDATE meshpass.mail_outbox SET sent_at = COALESCE(sent_at, p_now), recipient = NULL, payload_enc = NULL
    WHERE id = p_id;
$function$;

-- mark_mail_failed_v1 schedules a retry, or gives the mail up (and drops its
-- recipient and payload), only for the claim that holds it (p_attempts is
-- the claim's count: a worker whose lease expired cannot undo a newer one).
CREATE FUNCTION meshpass.mark_mail_failed_v1(p_id BIGINT, p_attempts INTEGER, p_next_attempt_at TIMESTAMPTZ,
    p_give_up BOOLEAN, p_now TIMESTAMPTZ)
RETURNS VOID LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, meshpass, pg_temp
AS $function$
    UPDATE meshpass.mail_outbox SET claimed_at = NULL, next_attempt_at = p_next_attempt_at,
        failed_at = CASE WHEN p_give_up THEN p_now ELSE failed_at END,
        recipient = CASE WHEN p_give_up THEN NULL ELSE recipient END,
        payload_enc = CASE WHEN p_give_up THEN NULL ELSE payload_enc END
    WHERE id = p_id AND attempts = p_attempts AND sent_at IS NULL;
$function$;

-- claim_credential_events_v1 leases due events for delivery to Core (at
-- least once: Core dedupes on the event ID).
CREATE FUNCTION meshpass.claim_credential_events_v1(p_now TIMESTAMPTZ, p_lease INTERVAL, p_limit INTEGER)
RETURNS TABLE (id BIGINT, event_id UUID, account_id UUID, kind TEXT, credentials_changed_at TIMESTAMPTZ,
    attempts INTEGER)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, meshpass, pg_temp
AS $function$
    WITH due AS MATERIALIZED (
        SELECT c.id FROM meshpass.credential_event AS c
        WHERE c.delivered_at IS NULL AND c.failed_at IS NULL AND c.next_attempt_at <= p_now
          AND (c.claimed_at IS NULL OR c.claimed_at < p_now - p_lease)
        ORDER BY c.next_attempt_at, c.id
        LIMIT LEAST(GREATEST(p_limit, 1), 100)
        FOR UPDATE SKIP LOCKED)
    UPDATE meshpass.credential_event AS e SET claimed_at = p_now, attempts = e.attempts + 1
    FROM due WHERE e.id = due.id
    RETURNING e.id, e.event_id, e.account_id, e.kind, e.credentials_changed_at, e.attempts;
$function$;

-- mark_credential_event_delivered_v1 records a delivery (idempotent).
CREATE FUNCTION meshpass.mark_credential_event_delivered_v1(p_id BIGINT, p_now TIMESTAMPTZ)
RETURNS VOID LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, meshpass, pg_temp
AS $function$
    UPDATE meshpass.credential_event SET delivered_at = COALESCE(delivered_at, p_now) WHERE id = p_id;
$function$;

-- mark_credential_event_failed_v1 schedules a retry or gives the event up.
CREATE FUNCTION meshpass.mark_credential_event_failed_v1(p_id BIGINT, p_attempts INTEGER,
    p_next_attempt_at TIMESTAMPTZ, p_give_up BOOLEAN, p_now TIMESTAMPTZ)
RETURNS VOID LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, meshpass, pg_temp
AS $function$
    UPDATE meshpass.credential_event SET claimed_at = NULL, next_attempt_at = p_next_attempt_at,
        failed_at = CASE WHEN p_give_up THEN p_now ELSE failed_at END
    WHERE id = p_id AND attempts = p_attempts AND delivered_at IS NULL;
$function$;

-- delete_account_v1 removes an account, its tokens and codes (cascade) and
-- the mail still queued for it.
CREATE FUNCTION meshpass.delete_account_v1(p_account_id UUID, p_recipient_digest BYTEA)
RETURNS BOOLEAN LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, meshpass, pg_temp
AS $function$
    WITH removed AS (DELETE FROM meshpass.account WHERE id = p_account_id RETURNING email_normalized),
    unsent AS (DELETE FROM meshpass.mail_outbox WHERE recipient_digest = p_recipient_digest RETURNING 1),
    links AS (DELETE FROM meshpass.email_token WHERE email_normalized IN (SELECT email_normalized FROM removed)
        RETURNING 1)
    SELECT EXISTS (SELECT 1 FROM removed);
$function$;

-- purge_v1 deletes up to p_limit rows of each kind that nothing needs any
-- more: spent or expired tokens and codes, counters past a day, sent or
-- dead mail after a week (unsent once its link expired), delivered or
-- abandoned events after 30 days. Run under one advisory lock.
CREATE FUNCTION meshpass.purge_v1(p_now TIMESTAMPTZ, p_limit INTEGER)
RETURNS INTEGER LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, meshpass, pg_temp
AS $function$
DECLARE
    v_limit INTEGER := LEAST(GREATEST(p_limit, 1), 10000);
    v_total INTEGER := 0;
    v_n INTEGER;
BEGIN
    -- One purger at a time; another replica skips its turn.
    IF NOT pg_catalog.pg_try_advisory_xact_lock(7238975620447531009) THEN
        RETURN 0;
    END IF;
    DELETE FROM meshpass.email_token WHERE token_hash IN (
        SELECT token_hash FROM meshpass.email_token WHERE expires_at < p_now LIMIT v_limit);
    GET DIAGNOSTICS v_n = ROW_COUNT; v_total := v_total + v_n;
    DELETE FROM meshpass.login_code WHERE code_hash IN (
        SELECT code_hash FROM meshpass.login_code WHERE expires_at < p_now LIMIT v_limit);
    GET DIAGNOSTICS v_n = ROW_COUNT; v_total := v_total + v_n;
    DELETE FROM meshpass.throttle WHERE (key_digest, window_start) IN (
        SELECT key_digest, window_start FROM meshpass.throttle
        WHERE window_start < p_now - INTERVAL '25 hours' LIMIT v_limit);
    GET DIAGNOSTICS v_n = ROW_COUNT; v_total := v_total + v_n;
    DELETE FROM meshpass.mail_outbox WHERE id IN (
        SELECT id FROM meshpass.mail_outbox WHERE created_at < p_now - INTERVAL '7 days' LIMIT v_limit);
    GET DIAGNOSTICS v_n = ROW_COUNT; v_total := v_total + v_n;
    DELETE FROM meshpass.mail_outbox WHERE id IN (
        SELECT id FROM meshpass.mail_outbox
        WHERE sent_at IS NULL AND failed_at IS NULL AND expires_at < p_now LIMIT v_limit);
    GET DIAGNOSTICS v_n = ROW_COUNT; v_total := v_total + v_n;
    DELETE FROM meshpass.credential_event WHERE id IN (
        SELECT id FROM meshpass.credential_event
        WHERE created_at < p_now - INTERVAL '30 days' AND (delivered_at IS NOT NULL OR failed_at IS NOT NULL)
        LIMIT v_limit);
    GET DIAGNOSTICS v_n = ROW_COUNT; v_total := v_total + v_n;
    RETURN v_total;
END;
$function$;
