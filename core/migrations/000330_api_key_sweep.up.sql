-- Schema 330: the worker ends API keys for good (TD-SEC-108, TD-CORE-165).
--
-- A key past its expiry becomes 'expired' (absolute_expired), so the live
-- partial index, the gauge and the limits stop counting it. A key whose
-- standing ended for good is revoked, so it never works again when that
-- standing returns:
--   * the Deployment was recovered            -> deployment_recovery;
--   * its person is revoked or deleted, or its sign-in identity unlinked or
--     deleted                                 -> identity_unlinked;
--   * the person's authority or sessions moved on (every live key already
--     fails the resolver's generation check)  -> privilege_changed;
--   * the identity provider was recovered     -> provider_recovery;
--   * no active membership any more (revoked, suspended, expired)
--                                             -> membership_removed.
-- A suspended person, a disabled route, provider or client, a minimum
-- assurance change, or a Workspace that is not active only stops the key
-- while it lasts: the
-- resolver refuses it, and it works again when that is undone.
--
-- One key a step, as schema 284 does for Devices: the step locks the key's
-- Session row (SKIP LOCKED), re-checks why it ends under the lock, ends
-- it, and returns the evidence; the worker hashes it and finalize appends
-- api_key.expired or api_key.ended on the key's Workspace stream under the
-- system actor. Lock order: account_session, then the audit stream.

-- Live keys by expiry, so the sweep finds expired keys with a range scan
-- and stops at its limit.
CREATE INDEX account_session_live_api_key_expiry_idx
    ON mesh.account_session (deployment_id, absolute_expires_at, id)
    WHERE state = 'api_key';

-- A key whose step failed waits before it is tried again, as schema 284.
CREATE TABLE mesh_ops.api_key_sweep_backoff (
    account_session_id BIGINT PRIMARY KEY,
    not_before TIMESTAMPTZ NOT NULL,
    failures INTEGER NOT NULL CHECK (failures > 0),
    last_sqlstate TEXT NOT NULL
);
ALTER TABLE mesh_ops.api_key_sweep_backoff ENABLE ROW LEVEL SECURITY;
ALTER TABLE mesh_ops.api_key_sweep_backoff FORCE ROW LEVEL SECURITY;
CREATE POLICY api_key_sweep_backoff_migrator_policy ON mesh_ops.api_key_sweep_backoff
    TO mesh_migrator USING (TRUE) WITH CHECK (TRUE);
REVOKE ALL ON mesh_ops.api_key_sweep_backoff
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer;

-- The evidence a step described, for finalize in the same transaction.
CREATE TABLE mesh_ops.api_key_sweep_proof (
    transaction_id BIGINT PRIMARY KEY,
    change_public_id UUID NOT NULL,
    proof JSONB NOT NULL
);
ALTER TABLE mesh_ops.api_key_sweep_proof ENABLE ROW LEVEL SECURITY;
ALTER TABLE mesh_ops.api_key_sweep_proof FORCE ROW LEVEL SECURITY;
CREATE POLICY api_key_sweep_proof_migrator_policy ON mesh_ops.api_key_sweep_proof
    TO mesh_migrator USING (TRUE) WITH CHECK (TRUE);
REVOKE ALL ON mesh_ops.api_key_sweep_proof
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer;

-- Why a live key ends for good at p_now, or NULL while it may still work.
-- A suspended person only pauses a key; a revoked or deleted person, or an
-- unlinked or deleted sign-in identity, ends it. Readable by the function
-- owner across Workspaces (each table's migrator policy).
CREATE FUNCTION mesh_ops.api_key_end_reason_internal_v1(p_session BIGINT, p_now TIMESTAMPTZ)
RETURNS TEXT
LANGUAGE sql
STABLE
SET search_path = pg_catalog
AS $function$
    SELECT CASE
        WHEN session.absolute_expires_at <= p_now THEN 'absolute_expired'
        WHEN deployment.recovery_epoch <> session.deployment_recovery_epoch THEN 'deployment_recovery'
        WHEN principal.id IS NULL OR principal.state IN ('revoked', 'deleted') OR principal.deleted_at IS NOT NULL
            OR subject.id IS NULL OR subject.state IN ('unlinked', 'deleted') OR subject.deleted_at IS NOT NULL
            THEN 'identity_unlinked'
        WHEN principal.authority_generation <> session.principal_authority_generation
            OR account.id IS NULL OR account.session_generation <> session.account_session_generation
            THEN 'privilege_changed'
        WHEN provider.id IS NULL OR provider.current_generation <> session.provider_generation
            THEN 'provider_recovery'
        WHEN NOT EXISTS (
            SELECT 1 FROM mesh.workspace_membership AS membership
            WHERE membership.deployment_id = session.deployment_id
              AND membership.workspace_id = session.login_workspace_id
              AND membership.principal_id = session.principal_id
              AND membership.state = 'active'
              AND (membership.expires_at IS NULL OR membership.expires_at > p_now))
            THEN 'membership_removed'
    END
    FROM mesh.account_session AS session
    JOIN mesh.deployment AS deployment ON deployment.id = session.deployment_id
    LEFT JOIN mesh.principal AS principal
      ON principal.deployment_id = session.deployment_id AND principal.id = session.principal_id
    LEFT JOIN mesh.account AS account
      ON account.deployment_id = session.deployment_id AND account.principal_id = session.principal_id
    LEFT JOIN mesh.identity_subject AS subject
      ON subject.deployment_id = session.deployment_id AND subject.id = session.identity_subject_id
     AND subject.principal_id = session.principal_id
    LEFT JOIN mesh.identity_provider AS provider
      ON provider.deployment_id = session.deployment_id AND provider.id = session.identity_provider_id
    WHERE session.id = p_session AND session.kind = 'api_key' AND session.state = 'api_key';
$function$;

-- Ends one key that is due, under its Session row lock. MTL05 when another
-- writer holds the row or the key no longer qualifies: the caller rolls
-- back to its savepoint.
CREATE FUNCTION mesh_ops.api_key_sweep_step_internal_v1(p_session BIGINT, p_change UUID)
RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
PARALLEL UNSAFE
SET search_path = pg_catalog
SET join_collapse_limit = 1
SET from_collapse_limit = 1
SET plan_cache_mode = force_generic_plan
AS $function$
DECLARE
    v_now TIMESTAMPTZ := pg_catalog.transaction_timestamp();
    v_session mesh.account_session%ROWTYPE;
    v_key mesh.api_key%ROWTYPE;
    v_reason TEXT;
    v_expired BOOLEAN;
    v_workspace UUID;
    v_deployment UUID;
    v_principal UUID;
    v_head RECORD;
    v_audit JSONB;
    v_outbox JSONB;
BEGIN
    SELECT session.* INTO v_session FROM mesh.account_session AS session
    WHERE session.id = p_session AND session.kind = 'api_key' AND session.state = 'api_key'
    FOR UPDATE SKIP LOCKED;
    IF v_session.id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'MTL05', MESSAGE = 'the API key is busy or already ended';
    END IF;
    PERFORM pg_catalog.set_config('mesh.workspace_id', v_session.login_workspace_id::TEXT, TRUE);
    PERFORM pg_catalog.set_config('mesh.change_public_id', p_change::TEXT, TRUE);
    v_reason := mesh_ops.api_key_end_reason_internal_v1(v_session.id, v_now);
    IF v_reason IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'MTL05', MESSAGE = 'the API key is no longer due';
    END IF;
    v_expired := v_reason = 'absolute_expired';
    UPDATE mesh.account_session AS session
    SET state = CASE WHEN v_expired THEN 'expired' ELSE 'revoked' END,
        ended_at = CASE WHEN v_expired THEN session.absolute_expires_at
                        ELSE GREATEST(v_now, session.issued_at) END,
        end_reason = v_reason,
        version = session.version + 1,
        updated_at = GREATEST(v_now, session.updated_at)
    WHERE session.id = v_session.id
    RETURNING * INTO v_session;
    SELECT key_row.* INTO STRICT v_key FROM mesh.api_key AS key_row
    WHERE key_row.account_session_id = v_session.id;
    SELECT workspace.public_id INTO STRICT v_workspace FROM mesh.workspace AS workspace
    WHERE workspace.id = v_key.workspace_id;
    SELECT deployment.installation_public_id INTO STRICT v_deployment FROM mesh.deployment AS deployment
    WHERE deployment.id = v_key.deployment_id;
    SELECT principal.public_id INTO STRICT v_principal FROM mesh.principal AS principal
    WHERE principal.id = v_key.principal_id;
    SELECT * INTO STRICT v_head FROM mesh_audit.lock_workspace_stream_head(v_deployment, v_workspace);
    v_audit := pg_catalog.jsonb_build_object(
        'workspace_id', v_workspace,
        'key_id', v_key.public_id,
        'name', v_key.name,
        'reason', v_reason,
        'initiator', 'system');
    v_outbox := pg_catalog.jsonb_build_object(
        'workspace_id', v_workspace, 'key_id', v_key.public_id, 'principal_id', v_principal);
    RETURN pg_catalog.jsonb_build_object(
        'changed', TRUE,
        'change_id', p_change,
        'key_id', v_key.public_id,
        'aggregate_version', v_session.version,
        'action', CASE WHEN v_expired THEN 'api_key.expired' ELSE 'api_key.ended' END,
        'stream_id', v_head.stream_internal_id,
        'sequence', v_head.next_sequence,
        'previous_hash', pg_catalog.encode(v_head.latest_event_hash, 'hex'),
        'audit_payload', v_audit::TEXT,
        'outbox_payload', v_outbox::TEXT);
END;
$function$;

-- One step: tries this Deployment's due keys, the longest expired first,
-- and returns the evidence of the first it ends. A busy one (MTL05) is
-- skipped; a failed one is backed off as schema 284 does.
CREATE FUNCTION mesh_ops.prepare_api_key_sweep_step_v1(p_deployment UUID, p_change UUID)
RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
PARALLEL UNSAFE
SECURITY DEFINER
SET search_path = pg_catalog
SET join_collapse_limit = 1
SET from_collapse_limit = 1
SET plan_cache_mode = force_generic_plan
AS $function$
DECLARE
    v_deployment BIGINT;
    v_now TIMESTAMPTZ := pg_catalog.transaction_timestamp();
    v_candidate BIGINT;
    v_due BIGINT[];
    v_sqlstate TEXT;
    v_proof JSONB;
    v_failed INTEGER := 0;
    v_writable BOOLEAN;
BEGIN
    IF NOT pg_catalog.pg_has_role(SESSION_USER, 'mesh_worker', 'MEMBER')
        OR p_deployment IS NULL OR p_change IS NULL
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_change), 6) >> 4 <> 7 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'API key sweep step is invalid';
    END IF;
    SELECT deployment.id, deployment.state = 'active' AND deployment.recovery_state = 'verified'
    INTO v_deployment, v_writable
    FROM mesh.deployment AS deployment
    WHERE deployment.installation_public_id = p_deployment;
    IF v_deployment IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'API key sweep step is invalid';
    END IF;
    -- The audit head of a Deployment under recovery is closed: wait.
    IF NOT v_writable THEN
        RETURN pg_catalog.jsonb_build_object('changed', FALSE, 'failed', 0);
    END IF;
    -- Expired keys first: a range scan of the expiry index.
    SELECT COALESCE(pg_catalog.array_agg(due.id ORDER BY due.absolute_expires_at, due.id), '{}')
    INTO v_due
    FROM (
        SELECT session.id, session.absolute_expires_at
        FROM mesh.account_session AS session
        WHERE session.deployment_id = v_deployment
          AND session.state = 'api_key' AND session.absolute_expires_at <= v_now
          AND NOT EXISTS (SELECT 1 FROM mesh_ops.api_key_sweep_backoff AS backoff
                          WHERE backoff.account_session_id = session.id AND backoff.not_before > v_now)
        ORDER BY session.absolute_expires_at, session.id
        LIMIT 16
    ) AS due;
    -- Then keys whose standing ended for good: each live key is checked,
    -- bounded by 500 a Workspace and 20 a person (TD-CORE-170).
    IF pg_catalog.cardinality(v_due) = 0 THEN
        SELECT COALESCE(pg_catalog.array_agg(due.id ORDER BY due.id), '{}')
        INTO v_due
        FROM (
            SELECT session.id
            FROM mesh.account_session AS session
            WHERE session.deployment_id = v_deployment
              AND session.state = 'api_key' AND session.absolute_expires_at > v_now
              AND NOT EXISTS (SELECT 1 FROM mesh_ops.api_key_sweep_backoff AS backoff
                              WHERE backoff.account_session_id = session.id AND backoff.not_before > v_now)
              AND mesh_ops.api_key_end_reason_internal_v1(session.id, v_now) IS NOT NULL
            ORDER BY session.id
            LIMIT 16
        ) AS due;
    END IF;
    FOREACH v_candidate IN ARRAY v_due LOOP
        v_proof := NULL;
        BEGIN
            v_proof := mesh_ops.api_key_sweep_step_internal_v1(v_candidate, p_change);
        EXCEPTION
            WHEN SQLSTATE 'MTL05' THEN
                NULL;
            WHEN OTHERS THEN
                v_failed := v_failed + 1;
                v_sqlstate := SQLSTATE;
                INSERT INTO mesh_ops.api_key_sweep_backoff AS backoff
                    (account_session_id, not_before, failures, last_sqlstate)
                VALUES (v_candidate, v_now + INTERVAL '10 minutes', 1, v_sqlstate)
                ON CONFLICT (account_session_id) DO UPDATE
                SET not_before = v_now + LEAST(
                        INTERVAL '10 minutes' * pg_catalog.power(2, LEAST(backoff.failures, 6)),
                        INTERVAL '6 hours'),
                    failures = backoff.failures + 1, last_sqlstate = EXCLUDED.last_sqlstate;
        END;
        IF v_proof IS NOT NULL THEN
            v_proof := v_proof || pg_catalog.jsonb_build_object('failed', v_failed);
            INSERT INTO mesh_ops.api_key_sweep_proof (transaction_id, change_public_id, proof)
            VALUES ((pg_catalog.pg_current_xact_id()::TEXT)::BIGINT, p_change, v_proof);
            DELETE FROM mesh_ops.api_key_sweep_backoff AS backoff
            WHERE backoff.account_session_id = v_candidate;
            RETURN v_proof;
        END IF;
    END LOOP;
    RETURN pg_catalog.jsonb_build_object('changed', FALSE, 'failed', v_failed);
END;
$function$;

-- Appends the one event prepare_api_key_sweep_step_v1 kept for this
-- transaction, with the hash the worker computed, as the system actor.
CREATE FUNCTION mesh_ops.finalize_api_key_sweep_step_v1(p_change UUID, p_event JSONB)
RETURNS BIGINT
LANGUAGE plpgsql
VOLATILE
PARALLEL UNSAFE
SECURITY DEFINER
SET search_path = pg_catalog
SET join_collapse_limit = 1
SET from_collapse_limit = 1
SET plan_cache_mode = force_generic_plan
AS $function$
DECLARE
    v_proof JSONB;
    v_sequence BIGINT;
BEGIN
    DELETE FROM mesh_ops.api_key_sweep_proof AS kept
    WHERE kept.transaction_id = (pg_catalog.pg_current_xact_id()::TEXT)::BIGINT
      AND kept.change_public_id = p_change
    RETURNING kept.proof INTO v_proof;
    IF NOT pg_catalog.pg_has_role(SESSION_USER, 'mesh_worker', 'MEMBER')
        OR v_proof IS NULL OR p_change IS NULL OR p_event IS NULL
        OR pg_catalog.jsonb_typeof(p_event) <> 'object'
        OR v_proof ->> 'change_id' IS DISTINCT FROM p_change::TEXT
        OR p_event ->> 'stream_id' IS DISTINCT FROM v_proof ->> 'stream_id'
        OR p_event ->> 'sequence' IS DISTINCT FROM v_proof ->> 'sequence'
        OR p_event ->> 'previous_hash' IS DISTINCT FROM v_proof ->> 'previous_hash'
        OR p_event ->> 'audit_payload' IS DISTINCT FROM v_proof ->> 'audit_payload'
        OR p_event ->> 'outbox_payload' IS DISTINCT FROM v_proof ->> 'outbox_payload'
        OR p_event ->> 'event_id' IS NULL OR p_event ->> 'outbox_id' IS NULL
        OR p_event ->> 'event_hash' !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'API key sweep evidence mismatch';
    END IF;
    v_sequence := mesh_audit.append_authority_evidence(
        (v_proof ->> 'stream_id')::BIGINT,
        (p_event ->> 'event_id')::UUID,
        (p_event ->> 'outbox_id')::UUID,
        (v_proof ->> 'sequence')::BIGINT,
        pg_catalog.decode(v_proof ->> 'previous_hash', 'hex'),
        pg_catalog.decode(p_event ->> 'event_hash', 'hex'),
        'api_key',
        (v_proof ->> 'key_id')::UUID,
        (v_proof ->> 'aggregate_version')::BIGINT,
        NULL::BIGINT,
        NULL::UUID,
        v_proof ->> 'action',
        'system.reconcile',
        NULL::UUID,
        NULL::BYTEA,
        NULL::BYTEA,
        (v_proof ->> 'audit_payload')::JSONB,
        v_proof ->> 'action',
        (v_proof ->> 'outbox_payload')::JSONB
    );
    IF v_sequence <> (v_proof ->> 'sequence')::BIGINT THEN
        RAISE EXCEPTION USING ERRCODE = '40001', MESSAGE = 'API key sweep evidence changed';
    END IF;
    RETURN v_sequence;
END;
$function$;

-- How many keys are past their expiry, and the oldest expiry among them,
-- for the metrics: a range scan of the expiry index. Lapsed keys are not
-- counted here (each would cost a full check of every live key).
CREATE FUNCTION mesh_ops.api_key_sweep_lag_v1(p_deployment UUID)
RETURNS TABLE (pending BIGINT, oldest_due_at TIMESTAMPTZ)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
SET join_collapse_limit = 1
SET from_collapse_limit = 1
SET plan_cache_mode = force_generic_plan
AS $function$
DECLARE
    v_now TIMESTAMPTZ := pg_catalog.transaction_timestamp();
BEGIN
    IF NOT pg_catalog.pg_has_role(SESSION_USER, 'mesh_worker', 'MEMBER') THEN
        RETURN QUERY SELECT 0::BIGINT, NULL::TIMESTAMPTZ;
        RETURN;
    END IF;
    RETURN QUERY
    SELECT pg_catalog.count(*), pg_catalog.min(session.absolute_expires_at)
    FROM mesh.deployment AS deployment
    JOIN mesh.account_session AS session ON session.deployment_id = deployment.id
    WHERE deployment.installation_public_id = p_deployment
      AND session.state = 'api_key' AND session.absolute_expires_at <= v_now;
END;
$function$;

REVOKE ALL ON FUNCTION
    mesh_ops.api_key_end_reason_internal_v1(BIGINT, TIMESTAMPTZ),
    mesh_ops.api_key_sweep_step_internal_v1(BIGINT, UUID),
    mesh_ops.prepare_api_key_sweep_step_v1(UUID, UUID),
    mesh_ops.finalize_api_key_sweep_step_v1(UUID, JSONB),
    mesh_ops.api_key_sweep_lag_v1(UUID)
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer,
         mesh_api_rights, mesh_control_rights;
GRANT EXECUTE ON FUNCTION
    mesh_ops.prepare_api_key_sweep_step_v1(UUID, UUID),
    mesh_ops.finalize_api_key_sweep_step_v1(UUID, JSONB),
    mesh_ops.api_key_sweep_lag_v1(UUID)
TO mesh_worker;
