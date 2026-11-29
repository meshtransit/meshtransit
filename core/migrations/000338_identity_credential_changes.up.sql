-- Schema 338 (password sign-in P2, multi-idp design §17 v2): a password
-- change in the identity broker ends the person's sign-in Sessions in Core
-- and refuses any later Session whose upstream sign-in is older.
--
-- * mesh.identity_credential_marker keeps, per subject digest of a provider
--   (active and previous digest key), the second the credentials last
--   changed. It is written before any Session or Account row is locked and
--   never touches mesh.identity_subject, so the lock order stays the one
--   every Session path uses (Sessions in id order, then the Account), and
--   Session issuance's SHARE barrier on identity_subject never waits on it.
-- * mesh.identity_credential_event_receipt dedupes broker events on their
--   UUID (the broker retries until Core answers). Rows are small and few;
--   their purge comes with a worker later.
-- * apply_identity_credential_change_v1 records the event, advances the
--   markers, and, only when a marker advanced, ends every 'active' Session
--   of the person. API keys stay (owner decision 2026-11-29), so the
--   Account's session generation, which every API key is checked against,
--   does not move; a sign-in in flight is refused by the trigger instead. It
--   does not check the Account's recovery state: a quarantined Account
--   still loses its Sessions.
-- * A trigger refuses to insert an 'active' Session whose authentication
--   time is older than its subject's marker (SQLSTATE MTC10).
-- * account_session.end_reason gains 'credentials_changed'. The runner
--   applies every pending schema in one transaction under its own lock
--   timeout, so the CHECK is replaced and validated here, at once.

CREATE TABLE mesh.identity_credential_marker (
    deployment_id BIGINT NOT NULL,
    identity_provider_id BIGINT NOT NULL,
    subject_digest_algorithm TEXT NOT NULL
        CONSTRAINT identity_credential_marker_algorithm_check CHECK (subject_digest_algorithm = 'hmac-sha256-v1'),
    subject_digest_key_id TEXT NOT NULL
        CONSTRAINT identity_credential_marker_key_id_check CHECK (
            pg_catalog.char_length(subject_digest_key_id) BETWEEN 1 AND 128
            AND subject_digest_key_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]*$'),
    subject_digest BYTEA NOT NULL
        CONSTRAINT identity_credential_marker_digest_check CHECK (pg_catalog.octet_length(subject_digest) = 32),
    changed_at TIMESTAMPTZ NOT NULL
        CONSTRAINT identity_credential_marker_changed_at_check CHECK (
            pg_catalog.isfinite(changed_at) AND pg_catalog.date_trunc('second', changed_at) = changed_at),
    last_kind TEXT NOT NULL
        CONSTRAINT identity_credential_marker_kind_check CHECK (
            last_kind IN ('password_reset', 'password_changed', 'totp_disabled')),
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (deployment_id, identity_provider_id, subject_digest_algorithm, subject_digest_key_id,
        subject_digest),
    CONSTRAINT identity_credential_marker_provider_fk FOREIGN KEY (deployment_id, identity_provider_id)
        REFERENCES mesh.identity_provider (deployment_id, id) ON DELETE RESTRICT
);

CREATE TABLE mesh.identity_credential_event_receipt (
    deployment_id BIGINT NOT NULL,
    identity_provider_id BIGINT NOT NULL,
    event_id UUID NOT NULL,
    kind TEXT NOT NULL
        CONSTRAINT identity_credential_event_receipt_kind_check CHECK (
            kind IN ('password_reset', 'password_changed', 'totp_disabled', 'recovery_used')),
    changed_at TIMESTAMPTZ NOT NULL,
    outcome TEXT NOT NULL
        CONSTRAINT identity_credential_event_receipt_outcome_check CHECK (
            outcome IN ('pending', 'applied', 'stale', 'no_subject', 'recorded')),
    received_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (identity_provider_id, event_id),
    CONSTRAINT identity_credential_event_receipt_provider_fk FOREIGN KEY (deployment_id, identity_provider_id)
        REFERENCES mesh.identity_provider (deployment_id, id) ON DELETE RESTRICT
);
CREATE INDEX identity_credential_event_receipt_received_idx
    ON mesh.identity_credential_event_receipt (received_at);

ALTER TABLE mesh.identity_credential_marker ENABLE ROW LEVEL SECURITY;
ALTER TABLE mesh.identity_credential_marker FORCE ROW LEVEL SECURITY;
CREATE POLICY identity_credential_marker_migrator_policy ON mesh.identity_credential_marker
    FOR ALL TO mesh_migrator USING (TRUE) WITH CHECK (TRUE);
ALTER TABLE mesh.identity_credential_event_receipt ENABLE ROW LEVEL SECURITY;
ALTER TABLE mesh.identity_credential_event_receipt FORCE ROW LEVEL SECURITY;
CREATE POLICY identity_credential_event_receipt_migrator_policy ON mesh.identity_credential_event_receipt
    FOR ALL TO mesh_migrator USING (TRUE) WITH CHECK (TRUE);
REVOKE ALL ON TABLE mesh.identity_credential_marker, mesh.identity_credential_event_receipt
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer,
         mesh_share_writer, mesh_api_rights, mesh_control_rights;

-- The new end reason (validated at once: one transaction either way).
ALTER TABLE mesh.account_session
    DROP CONSTRAINT account_session_end_check,
    ADD CONSTRAINT account_session_end_check CHECK (
        (state IN ('active', 'api_key') AND ended_at IS NULL AND end_reason IS NULL)
        OR (state = 'revoked' AND ended_at IS NOT NULL AND end_reason IS NOT NULL
            AND end_reason IN ('local_logout', 'logout_all', 'account_suspended', 'membership_removed',
                'identity_unlinked', 'privilege_changed', 'provider_logout', 'provider_recovery',
                'deployment_recovery', 'administrative', 'api_key_revoked', 'credentials_changed'))
        OR (state = 'expired' AND ended_at IS NOT NULL AND end_reason IS NOT NULL
            AND end_reason IN ('idle_expired', 'absolute_expired'))
    );

-- refuse_stale_credentials_session_v1 guards every 'active' Session insert:
-- a sign-in that authenticated upstream before the subject's credentials
-- last changed never becomes a Session.
CREATE FUNCTION mesh_ops.refuse_stale_credentials_session_v1()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
BEGIN
    IF EXISTS (
        SELECT 1 FROM mesh.identity_subject AS subject
        JOIN mesh.identity_credential_marker AS marker
          ON marker.deployment_id = subject.deployment_id
         AND marker.identity_provider_id = subject.identity_provider_id
         AND marker.subject_digest_algorithm = subject.subject_digest_algorithm
         AND marker.subject_digest_key_id = subject.subject_digest_key_id
         AND marker.subject_digest = subject.subject_digest
        WHERE subject.id = NEW.identity_subject_id AND marker.changed_at > NEW.authentication_time
    ) THEN
        RAISE EXCEPTION USING ERRCODE = 'MTC10', MESSAGE = 'credentials changed after this sign-in';
    END IF;
    RETURN NEW;
END;
$function$;
REVOKE ALL ON FUNCTION mesh_ops.refuse_stale_credentials_session_v1() FROM PUBLIC;

CREATE TRIGGER account_session_credentials_guard
BEFORE INSERT ON mesh.account_session
FOR EACH ROW WHEN (NEW.state = 'active')
EXECUTE FUNCTION mesh_ops.refuse_stale_credentials_session_v1();

-- apply_identity_credential_change_v1 applies one broker event (outcomes:
-- applied, duplicate, stale, no_subject, recorded). The provider is the
-- route's (its public ID, checked against the broker issuer and the
-- password connector Core is configured with); the digests are the subject's under the active and the previous
-- subject digest key. MTC01: no such provider; MTC02: bad input; MTC03: the
-- digests name more than one person.
CREATE FUNCTION mesh_ops.apply_identity_credential_change_v1(
    p_deployment_public_id UUID, p_provider_public_id UUID, p_issuer TEXT, p_connector_id TEXT, p_event_id UUID,
    p_kind TEXT,
    p_changed_at TIMESTAMPTZ, p_digest_key_ids TEXT[], p_digests BYTEA[], p_change_public_id UUID)
RETURNS TABLE (outcome TEXT, provider_public_id UUID, account_public_id UUID, account_version BIGINT,
    session_generation BIGINT, sessions_ended INTEGER, applied_at TIMESTAMPTZ)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
SET join_collapse_limit = 1
SET from_collapse_limit = 1
SET plan_cache_mode = force_generic_plan
AS $function$
#variable_conflict use_column
DECLARE
    v_now TIMESTAMPTZ := pg_catalog.clock_timestamp();
    v_changed TIMESTAMPTZ;
    v_deployment BIGINT;
    v_provider BIGINT;
    v_provider_public UUID;
    v_advanced BOOLEAN := FALSE;
    v_principals BIGINT[];
    v_account mesh.account%ROWTYPE;
    v_count INTEGER;
    v_index INTEGER;
BEGIN
    IF p_event_id IS NULL OR p_kind IS NULL
        OR p_kind NOT IN ('password_reset', 'password_changed', 'totp_disabled', 'recovery_used')
        OR p_changed_at IS NULL OR NOT pg_catalog.isfinite(p_changed_at)
        OR p_changed_at > v_now + INTERVAL '5 minutes'
        OR p_digest_key_ids IS NULL OR p_digests IS NULL
        OR pg_catalog.cardinality(p_digest_key_ids) NOT BETWEEN 1 AND 2
        OR pg_catalog.cardinality(p_digests) <> pg_catalog.cardinality(p_digest_key_ids)
        OR p_change_public_id IS NULL
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_change_public_id), 6) >> 4 <> 7 THEN
        RAISE EXCEPTION USING ERRCODE = 'MTC02', MESSAGE = 'invalid credential change';
    END IF;
    FOR v_index IN 1 .. pg_catalog.cardinality(p_digests) LOOP
        IF p_digests[v_index] IS NULL OR pg_catalog.octet_length(p_digests[v_index]) <> 32
            OR p_digest_key_ids[v_index] IS NULL
            OR p_digest_key_ids[v_index] !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN
            RAISE EXCEPTION USING ERRCODE = 'MTC02', MESSAGE = 'invalid credential change';
        END IF;
    END LOOP;
    -- The marker is kept to the second: authentication times are whole seconds.
    v_changed := pg_catalog.date_trunc('second', p_changed_at);
    SELECT provider.deployment_id, provider.id, provider.public_id
    INTO v_deployment, v_provider, v_provider_public
    FROM mesh.identity_provider AS provider
    JOIN mesh.deployment AS deployment ON deployment.id = provider.deployment_id
    WHERE deployment.installation_public_id = p_deployment_public_id
      AND provider.public_id = p_provider_public_id AND provider.issuer = p_issuer
      AND provider.connector_id = p_connector_id AND provider.connector_kind = 'password';
    IF v_provider IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'MTC01', MESSAGE = 'unknown password connector';
    END IF;

    INSERT INTO mesh.identity_credential_event_receipt AS receipt (deployment_id, identity_provider_id, event_id,
        kind, changed_at, outcome, received_at)
    VALUES (v_deployment, v_provider, p_event_id, p_kind, v_changed, 'pending', v_now)
    ON CONFLICT (identity_provider_id, event_id) DO NOTHING;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'duplicate'::TEXT, v_provider_public, NULL::UUID, NULL::BIGINT, NULL::BIGINT,
            NULL::INTEGER, v_now;
        RETURN;
    END IF;
    -- A recovery code is itself a sign-in: recorded, nothing ended.
    IF p_kind = 'recovery_used' THEN
        UPDATE mesh.identity_credential_event_receipt SET outcome = 'recorded'
        WHERE identity_provider_id = v_provider AND event_id = p_event_id;
        RETURN QUERY SELECT 'recorded'::TEXT, v_provider_public, NULL::UUID, NULL::BIGINT, NULL::BIGINT,
            NULL::INTEGER, v_now;
        RETURN;
    END IF;

    FOR v_index IN 1 .. pg_catalog.cardinality(p_digests) LOOP
        INSERT INTO mesh.identity_credential_marker AS marker (deployment_id, identity_provider_id,
            subject_digest_algorithm, subject_digest_key_id, subject_digest, changed_at, last_kind, updated_at)
        VALUES (v_deployment, v_provider, 'hmac-sha256-v1', p_digest_key_ids[v_index], p_digests[v_index],
            v_changed, p_kind, v_now)
        ON CONFLICT (deployment_id, identity_provider_id, subject_digest_algorithm, subject_digest_key_id,
            subject_digest)
        DO UPDATE SET changed_at = EXCLUDED.changed_at, last_kind = EXCLUDED.last_kind, updated_at = v_now
        WHERE marker.changed_at < EXCLUDED.changed_at;
        IF FOUND THEN
            v_advanced := TRUE;
        END IF;
    END LOOP;
    -- An older event arriving late never ends Sessions made since.
    IF NOT v_advanced THEN
        UPDATE mesh.identity_credential_event_receipt SET outcome = 'stale'
        WHERE identity_provider_id = v_provider AND event_id = p_event_id;
        RETURN QUERY SELECT 'stale'::TEXT, v_provider_public, NULL::UUID, NULL::BIGINT, NULL::BIGINT,
            NULL::INTEGER, v_now;
        RETURN;
    END IF;

    SELECT pg_catalog.array_agg(DISTINCT subject.principal_id ORDER BY subject.principal_id) INTO v_principals
    FROM mesh.identity_subject AS subject
    JOIN pg_catalog.generate_subscripts(p_digests, 1) AS digest(position)
      ON subject.subject_digest_key_id = p_digest_key_ids[digest.position]
     AND subject.subject_digest = p_digests[digest.position]
    WHERE subject.deployment_id = v_deployment AND subject.identity_provider_id = v_provider
      AND subject.subject_digest_algorithm = 'hmac-sha256-v1' AND subject.state <> 'deleted';
    IF v_principals IS NULL THEN
        UPDATE mesh.identity_credential_event_receipt SET outcome = 'no_subject'
        WHERE identity_provider_id = v_provider AND event_id = p_event_id;
        RETURN QUERY SELECT 'no_subject'::TEXT, v_provider_public, NULL::UUID, NULL::BIGINT, NULL::BIGINT,
            NULL::INTEGER, v_now;
        RETURN;
    END IF;
    IF pg_catalog.cardinality(v_principals) > 1 THEN
        RAISE EXCEPTION USING ERRCODE = 'MTC03', MESSAGE = 'credential change names more than one person';
    END IF;

    -- The order every Session path uses: Sessions in id order, then the Account.
    PERFORM 1 FROM mesh.account_session AS session
    WHERE session.deployment_id = v_deployment AND session.principal_id = v_principals[1]
      AND session.state = 'active'
    ORDER BY session.id
    FOR UPDATE;
    SELECT * INTO v_account FROM mesh.account AS account
    WHERE account.deployment_id = v_deployment AND account.principal_id = v_principals[1]
    FOR UPDATE;
    IF v_account.id IS NULL THEN
        UPDATE mesh.identity_credential_event_receipt SET outcome = 'no_subject'
        WHERE identity_provider_id = v_provider AND event_id = p_event_id;
        RETURN QUERY SELECT 'no_subject'::TEXT, v_provider_public, NULL::UUID, NULL::BIGINT, NULL::BIGINT,
            NULL::INTEGER, v_now;
        RETURN;
    END IF;
    PERFORM pg_catalog.set_config('mesh.change_public_id', p_change_public_id::TEXT, TRUE);
    -- The version moves (the change is evidence about the Account); the
    -- session generation does not, as API keys are checked against it.
    UPDATE mesh.account AS account
    SET version = account.version + 1, updated_at = GREATEST(v_now, account.updated_at)
    WHERE account.id = v_account.id
    RETURNING * INTO v_account;
    UPDATE mesh.account_session AS session
    SET state = 'revoked', ended_at = GREATEST(v_now, session.issued_at), end_reason = 'credentials_changed',
        version = session.version + 1, updated_at = GREATEST(v_now, session.updated_at)
    WHERE session.deployment_id = v_deployment AND session.principal_id = v_principals[1]
      AND session.state = 'active';
    GET DIAGNOSTICS v_count = ROW_COUNT;
    UPDATE mesh.identity_credential_event_receipt SET outcome = 'applied'
    WHERE identity_provider_id = v_provider AND event_id = p_event_id;
    RETURN QUERY SELECT 'applied'::TEXT, v_provider_public, v_account.public_id, v_account.version,
        v_account.session_generation, v_count, v_now;
END;
$function$;
-- The three runtime groups, as the shared composition reaches it from every
-- role (core/migrations/role_grants.json); only api replicas serve the
-- signed endpoint. The function can only end Sessions, never grant.
REVOKE ALL ON FUNCTION mesh_ops.apply_identity_credential_change_v1(
    UUID, UUID, TEXT, TEXT, UUID, TEXT, TIMESTAMPTZ, TEXT[], BYTEA[], UUID
) FROM PUBLIC, mesh_runtime, mesh_observer, mesh_audit_writer, mesh_share_writer;
GRANT EXECUTE ON FUNCTION mesh_ops.apply_identity_credential_change_v1(
    UUID, UUID, TEXT, TEXT, UUID, TEXT, TIMESTAMPTZ, TEXT[], BYTEA[], UUID
) TO mesh_api_rights, mesh_control_rights, mesh_worker;
