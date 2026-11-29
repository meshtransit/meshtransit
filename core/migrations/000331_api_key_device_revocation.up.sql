-- Schema 331: Devices enrolled through a revoked API key are removed
-- (TD-SEC-107, owner decision 2026-11-29).
--
-- When a key is revoked on purpose (its owner, a manager, or the key
-- itself: end_reason api_key_revoked), the worker revokes each Device that
-- registered with an Enrollment key the key issued, as an administrator
-- would: addresses into quarantine, name released, device.revoked with
-- reason api_key_revoked under the system actor on the Device's Network
-- stream. A key that ends any other way (sign out everywhere, a Session
-- cut, suspension, expiry) keeps its Devices: signing out keeps the
-- machine.
--
-- Only Devices the key's person still owns as a member Device: one an
-- administrator moved to the Workspace, or handed to someone else, is
-- theirs to keep. Devices past the key's original expiry are skipped:
-- schema 327 already ended them with the key's lifetime.
--
-- The worker step follows schema 284 one Device at a time: the Network's
-- revision, then the Device, locked SKIP LOCKED in the Device's exact
-- scope; MTL05 rolls back to a savepoint; a failing Device backs off.
-- revoke_api_key_v1 does not revoke the Devices itself: it locks the key's
-- Session first, and Network revisions after it would invert the order
-- member removal takes.
--
-- revoke_api_key_v3 is revoke_api_key_v2 with devices_to_revoke, the live
-- Devices the worker will remove, for the Console to say so.

CREATE INDEX enrollment_credential_api_key_idx
    ON mesh.enrollment_credential (created_by_api_key_id)
    WHERE created_by_api_key_id IS NOT NULL;

-- Keys revoked on purpose, by original expiry: the step reads only those
-- still within it (at most a year of revocations).
CREATE INDEX account_session_revoked_api_key_idx
    ON mesh.account_session (deployment_id, absolute_expires_at, id)
    WHERE state = 'revoked' AND end_reason = 'api_key_revoked';

CREATE TABLE mesh_ops.api_key_device_revocation_backoff (
    device_id BIGINT PRIMARY KEY,
    not_before TIMESTAMPTZ NOT NULL,
    failures INTEGER NOT NULL CHECK (failures > 0),
    last_sqlstate TEXT NOT NULL
);
ALTER TABLE mesh_ops.api_key_device_revocation_backoff ENABLE ROW LEVEL SECURITY;
ALTER TABLE mesh_ops.api_key_device_revocation_backoff FORCE ROW LEVEL SECURITY;
CREATE POLICY api_key_device_revocation_backoff_migrator_policy ON mesh_ops.api_key_device_revocation_backoff
    TO mesh_migrator USING (TRUE) WITH CHECK (TRUE);
REVOKE ALL ON mesh_ops.api_key_device_revocation_backoff
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer;

CREATE TABLE mesh_ops.api_key_device_revocation_proof (
    transaction_id BIGINT PRIMARY KEY,
    change_public_id UUID NOT NULL,
    proof JSONB NOT NULL
);
ALTER TABLE mesh_ops.api_key_device_revocation_proof ENABLE ROW LEVEL SECURITY;
ALTER TABLE mesh_ops.api_key_device_revocation_proof FORCE ROW LEVEL SECURITY;
CREATE POLICY api_key_device_revocation_proof_migrator_policy ON mesh_ops.api_key_device_revocation_proof
    TO mesh_migrator USING (TRUE) WITH CHECK (TRUE);
REVOKE ALL ON mesh_ops.api_key_device_revocation_proof
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer;

-- The live member Devices enrolled through p_api_key's Enrollment keys that
-- its person still owns. The caller is the function owner (no scope GUC).
CREATE FUNCTION mesh_ops.api_key_enrolled_devices_internal_v1(p_api_key BIGINT)
RETURNS TABLE (workspace_id BIGINT, network_id BIGINT, device_id BIGINT)
LANGUAGE sql
STABLE
SET search_path = pg_catalog
AS $function$
    SELECT DISTINCT device.workspace_id, device.network_id, device.id
    FROM mesh.api_key AS key_row
    JOIN mesh.enrollment_credential AS credential
      ON credential.created_by_api_key_id = key_row.id
    JOIN mesh.enrollment_credential_use AS used
      ON used.workspace_id = credential.workspace_id AND used.network_id = credential.network_id
     AND used.enrollment_credential_id = credential.id
    JOIN mesh.device AS device
      ON device.workspace_id = used.workspace_id AND device.network_id = used.network_id
     AND device.id = used.device_id
    WHERE key_row.id = p_api_key
      AND device.state IN ('active', 'suspended', 'expired') AND device.deleted_at IS NULL
      AND device.ownership = 'member' AND device.owner_principal_id = key_row.principal_id;
$function$;

-- Revokes one Device of a revoked key, its Network's revision then its row
-- locked as every writer of the Network does. MTL05 when either is held by
-- another writer, the Device no longer qualifies, or its Network is being
-- deleted.
CREATE FUNCTION mesh_ops.api_key_device_revocation_step_internal_v1(
    p_workspace BIGINT, p_network BIGINT, p_device BIGINT, p_api_key BIGINT, p_change UUID
)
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
    v_device mesh.device%ROWTYPE;
    v_key UUID;
    v_principal BIGINT;
    v_network UUID;
    v_advanced JSONB;
    v_head RECORD;
    v_audit JSONB;
    v_outbox JSONB;
BEGIN
    PERFORM pg_catalog.set_config('mesh.workspace_id', p_workspace::TEXT, TRUE);
    PERFORM pg_catalog.set_config('mesh.network_id', p_network::TEXT, TRUE);
    PERFORM pg_catalog.set_config('mesh.change_public_id', p_change::TEXT, TRUE);
    PERFORM 1 FROM mesh_ops.network_revision AS revision
    WHERE revision.workspace_id = p_workspace AND revision.network_id = p_network
    FOR UPDATE SKIP LOCKED;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'MTL05', MESSAGE = 'the Network is busy';
    END IF;
    IF EXISTS (SELECT 1 FROM mesh.network AS network
               WHERE network.workspace_id = p_workspace AND network.id = p_network
                 AND network.state = 'deleted') THEN
        RAISE EXCEPTION USING ERRCODE = 'MTL05', MESSAGE = 'the Network is being deleted';
    END IF;
    SELECT key_row.public_id, key_row.principal_id INTO v_key, v_principal
    FROM mesh.api_key AS key_row
    JOIN mesh.account_session AS session ON session.id = key_row.account_session_id
    WHERE key_row.id = p_api_key
      AND session.state = 'revoked' AND session.end_reason = 'api_key_revoked'
      AND session.absolute_expires_at > v_now;
    IF v_key IS NULL OR NOT EXISTS (
        SELECT 1 FROM mesh_ops.api_key_enrolled_devices_internal_v1(p_api_key) AS enrolled
        WHERE enrolled.workspace_id = p_workspace AND enrolled.network_id = p_network
          AND enrolled.device_id = p_device) THEN
        RAISE EXCEPTION USING ERRCODE = 'MTL05', MESSAGE = 'the Device no longer qualifies';
    END IF;
    SELECT device.* INTO v_device FROM mesh.device AS device
    WHERE device.workspace_id = p_workspace AND device.network_id = p_network AND device.id = p_device
      AND device.state IN ('active', 'suspended', 'expired') AND device.deleted_at IS NULL
      AND device.ownership = 'member' AND device.owner_principal_id = v_principal
    FOR UPDATE SKIP LOCKED;
    IF v_device.id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'MTL05', MESSAGE = 'the Device is busy or no longer live';
    END IF;
    PERFORM mesh_ops.revoke_member_device_internal_v1(v_device.id, 'api key revoked', v_now);
    SELECT * INTO STRICT v_device FROM mesh.device AS device WHERE device.id = v_device.id;
    SELECT network.public_id INTO STRICT v_network FROM mesh.network AS network
    WHERE network.workspace_id = p_workspace AND network.id = p_network;
    v_advanced := mesh_ops.advance_member_networks_internal_v1(p_workspace, ARRAY[p_network]);
    SELECT * INTO STRICT v_head FROM mesh_audit.lock_network_stream_head();
    v_audit := pg_catalog.jsonb_build_object(
        'network_id', v_network,
        'device_id', v_device.public_id,
        'display_name', v_device.hostname,
        'reason', 'api_key_revoked',
        'api_key_id', v_key,
        'initiator', 'system');
    v_outbox := pg_catalog.jsonb_build_object(
        'network_id', v_network, 'aggregate_kind', 'device', 'aggregate_id', v_device.public_id,
        'network_revision', (v_advanced -> 0 ->> 'network_revision')::BIGINT,
        'group_revision', (v_advanced -> 0 ->> 'group_revision')::BIGINT);
    RETURN pg_catalog.jsonb_build_object(
        'changed', TRUE,
        'change_id', p_change,
        'device_id', v_device.public_id,
        'aggregate_version', v_device.version,
        'action', 'device.revoked',
        'stream_id', v_head.stream_internal_id,
        'sequence', v_head.next_sequence,
        'previous_hash', pg_catalog.encode(v_head.latest_event_hash, 'hex'),
        'network_revision', (v_advanced -> 0 ->> 'network_revision')::BIGINT,
        'audit_payload', v_audit::TEXT,
        'outbox_payload', v_outbox::TEXT);
END;
$function$;

-- One step: the Devices of this Deployment's revoked keys, the earliest
-- revoked first; returns the evidence of the first it revokes.
CREATE FUNCTION mesh_ops.prepare_api_key_device_revocation_step_v1(p_deployment UUID, p_change UUID)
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
    v_candidate RECORD;
    v_sqlstate TEXT;
    v_proof JSONB;
    v_failed INTEGER := 0;
    v_writable BOOLEAN;
BEGIN
    IF NOT pg_catalog.pg_has_role(SESSION_USER, 'mesh_worker', 'MEMBER')
        OR p_deployment IS NULL OR p_change IS NULL
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_change), 6) >> 4 <> 7 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'API key Device revocation step is invalid';
    END IF;
    SELECT deployment.id, deployment.state = 'active' AND deployment.recovery_state = 'verified'
    INTO v_deployment, v_writable
    FROM mesh.deployment AS deployment
    WHERE deployment.installation_public_id = p_deployment;
    IF v_deployment IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'API key Device revocation step is invalid';
    END IF;
    -- A Deployment under recovery takes no evidence: wait.
    IF NOT v_writable THEN
        RETURN pg_catalog.jsonb_build_object('changed', FALSE, 'failed', 0);
    END IF;
    FOR v_candidate IN
        SELECT due.workspace_id, due.network_id, due.device_id, due.api_key_id
        FROM (
            SELECT DISTINCT ON (enrolled.device_id)
                   enrolled.workspace_id, enrolled.network_id, enrolled.device_id,
                   key_row.id AS api_key_id, session.ended_at
            FROM mesh.account_session AS session
            JOIN mesh.api_key AS key_row ON key_row.account_session_id = session.id
            CROSS JOIN LATERAL mesh_ops.api_key_enrolled_devices_internal_v1(key_row.id) AS enrolled
            WHERE session.deployment_id = v_deployment
              AND session.state = 'revoked' AND session.end_reason = 'api_key_revoked'
              AND session.absolute_expires_at > v_now
              AND EXISTS (SELECT 1 FROM mesh.enrollment_credential AS credential
                          WHERE credential.created_by_api_key_id = key_row.id)
              AND NOT EXISTS (SELECT 1 FROM mesh_ops.api_key_device_revocation_backoff AS backoff
                              WHERE backoff.device_id = enrolled.device_id AND backoff.not_before > v_now)
            ORDER BY enrolled.device_id, session.ended_at
        ) AS due
        ORDER BY due.ended_at, due.device_id
        LIMIT 16
    LOOP
        v_proof := NULL;
        BEGIN
            v_proof := mesh_ops.api_key_device_revocation_step_internal_v1(v_candidate.workspace_id,
                v_candidate.network_id, v_candidate.device_id, v_candidate.api_key_id, p_change);
        EXCEPTION
            WHEN SQLSTATE 'MTL05' THEN
                NULL;
            WHEN OTHERS THEN
                v_failed := v_failed + 1;
                v_sqlstate := SQLSTATE;
                INSERT INTO mesh_ops.api_key_device_revocation_backoff AS backoff
                    (device_id, not_before, failures, last_sqlstate)
                VALUES (v_candidate.device_id, v_now + INTERVAL '10 minutes', 1, v_sqlstate)
                ON CONFLICT (device_id) DO UPDATE
                SET not_before = v_now + LEAST(
                        INTERVAL '10 minutes' * pg_catalog.power(2, LEAST(backoff.failures, 6)),
                        INTERVAL '6 hours'),
                    failures = backoff.failures + 1, last_sqlstate = EXCLUDED.last_sqlstate;
        END;
        IF v_proof IS NOT NULL THEN
            v_proof := v_proof || pg_catalog.jsonb_build_object('failed', v_failed);
            INSERT INTO mesh_ops.api_key_device_revocation_proof (transaction_id, change_public_id, proof)
            VALUES ((pg_catalog.pg_current_xact_id()::TEXT)::BIGINT, p_change, v_proof);
            DELETE FROM mesh_ops.api_key_device_revocation_backoff AS backoff
            WHERE backoff.device_id = v_candidate.device_id;
            RETURN v_proof;
        END IF;
    END LOOP;
    RETURN pg_catalog.jsonb_build_object('changed', FALSE, 'failed', v_failed);
END;
$function$;

-- Appends the one event the step kept for this transaction, as schema 284.
CREATE FUNCTION mesh_ops.finalize_api_key_device_revocation_step_v1(p_change UUID, p_event JSONB)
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
    DELETE FROM mesh_ops.api_key_device_revocation_proof AS kept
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
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'API key Device revocation evidence mismatch';
    END IF;
    v_sequence := mesh_audit.append_authority_evidence(
        (v_proof ->> 'stream_id')::BIGINT,
        (p_event ->> 'event_id')::UUID,
        (p_event ->> 'outbox_id')::UUID,
        (v_proof ->> 'sequence')::BIGINT,
        pg_catalog.decode(v_proof ->> 'previous_hash', 'hex'),
        pg_catalog.decode(p_event ->> 'event_hash', 'hex'),
        'device',
        (v_proof ->> 'device_id')::UUID,
        (v_proof ->> 'aggregate_version')::BIGINT,
        (v_proof ->> 'network_revision')::BIGINT,
        NULL::UUID,
        v_proof ->> 'action',
        'system.reconcile',
        NULL::UUID,
        NULL::BYTEA,
        NULL::BYTEA,
        (v_proof ->> 'audit_payload')::JSONB,
        'network.revision.advanced',
        (v_proof ->> 'outbox_payload')::JSONB
    );
    IF v_sequence <> (v_proof ->> 'sequence')::BIGINT THEN
        RAISE EXCEPTION USING ERRCODE = '40001', MESSAGE = 'API key Device revocation evidence changed';
    END IF;
    RETURN v_sequence;
END;
$function$;

-- How many Devices of revoked keys wait, and since when, for the metrics.
CREATE FUNCTION mesh_ops.api_key_device_revocation_lag_v1(p_deployment UUID)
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
    SELECT pg_catalog.count(DISTINCT enrolled.device_id), pg_catalog.min(session.ended_at)
    FROM mesh.deployment AS deployment
    JOIN mesh.account_session AS session ON session.deployment_id = deployment.id
    JOIN mesh.api_key AS key_row ON key_row.account_session_id = session.id
    CROSS JOIN LATERAL mesh_ops.api_key_enrolled_devices_internal_v1(key_row.id) AS enrolled
    WHERE deployment.installation_public_id = p_deployment
      AND session.state = 'revoked' AND session.end_reason = 'api_key_revoked'
      AND session.absolute_expires_at > v_now
      AND EXISTS (SELECT 1 FROM mesh.enrollment_credential AS credential
                  WHERE credential.created_by_api_key_id = key_row.id);
END;
$function$;

-- revoke_api_key_v2 with the live Devices the worker will now remove.
CREATE FUNCTION mesh_ops.revoke_api_key_v3(p_session_public_id uuid, p_deployment_public_id uuid, p_principal_public_id uuid, p_identity_subject_public_id uuid, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id uuid, p_member_public_id uuid, p_key_public_id uuid, p_change_public_id uuid)
RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
SET join_collapse_limit = 1
SET from_collapse_limit = 1
SET plan_cache_mode = force_generic_plan
AS $function$
DECLARE
    v_result JSONB;
    v_devices BIGINT;
BEGIN
    v_result := mesh_ops.revoke_api_key_v2(p_session_public_id, p_deployment_public_id, p_principal_public_id,
        p_identity_subject_public_id, p_session_version, p_principal_authority_generation,
        p_account_session_generation, p_provider_generation, p_deployment_recovery_epoch,
        p_workspace_public_id, p_member_public_id, p_key_public_id, p_change_public_id);
    SELECT pg_catalog.count(*) INTO v_devices
    FROM mesh.api_key AS key_row
    CROSS JOIN LATERAL mesh_ops.api_key_enrolled_devices_internal_v1(key_row.id) AS enrolled
    WHERE key_row.public_id = p_key_public_id;
    RETURN v_result || pg_catalog.jsonb_build_object('devices_to_revoke', v_devices);
END;
$function$;

REVOKE ALL ON FUNCTION
    mesh_ops.api_key_enrolled_devices_internal_v1(BIGINT),
    mesh_ops.api_key_device_revocation_step_internal_v1(BIGINT, BIGINT, BIGINT, BIGINT, UUID),
    mesh_ops.prepare_api_key_device_revocation_step_v1(UUID, UUID),
    mesh_ops.finalize_api_key_device_revocation_step_v1(UUID, JSONB),
    mesh_ops.api_key_device_revocation_lag_v1(UUID),
    mesh_ops.revoke_api_key_v3(UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, BIGINT, BIGINT, UUID, UUID, UUID, UUID)
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer,
         mesh_api_rights, mesh_control_rights;
GRANT EXECUTE ON FUNCTION
    mesh_ops.prepare_api_key_device_revocation_step_v1(UUID, UUID),
    mesh_ops.finalize_api_key_device_revocation_step_v1(UUID, JSONB),
    mesh_ops.api_key_device_revocation_lag_v1(UUID)
TO mesh_worker;
GRANT EXECUTE ON FUNCTION
    mesh_ops.revoke_api_key_v3(UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, BIGINT, BIGINT, UUID, UUID, UUID, UUID)
TO mesh_api_rights;
