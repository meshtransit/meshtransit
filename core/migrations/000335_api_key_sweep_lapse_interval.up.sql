-- Schema 335: the API key sweep (schema 330) checks every live key for a
-- lapse only every five minutes once a full pass found none (TD-CORE-170).
-- Expired keys are still found at every poll through the expiry index; a
-- lapsed key keeps being refused by the resolver meanwhile, the sweep only
-- records its end. While lapsed keys are found, steps follow one another.
CREATE TABLE mesh_ops.api_key_sweep_scan (
    deployment_id BIGINT PRIMARY KEY,
    next_lapse_scan_at TIMESTAMPTZ NOT NULL
);
ALTER TABLE mesh_ops.api_key_sweep_scan ENABLE ROW LEVEL SECURITY;
ALTER TABLE mesh_ops.api_key_sweep_scan FORCE ROW LEVEL SECURITY;
CREATE POLICY api_key_sweep_scan_migrator_policy ON mesh_ops.api_key_sweep_scan
    TO mesh_migrator USING (TRUE) WITH CHECK (TRUE);
REVOKE ALL ON mesh_ops.api_key_sweep_scan
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer;

CREATE OR REPLACE FUNCTION mesh_ops.prepare_api_key_sweep_step_v1(p_deployment UUID, p_change UUID)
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
    -- in ID order until 16 are found. A full pass that finds none waits five
    -- minutes before the next (TD-CORE-170): the resolver already refuses
    -- such keys, the sweep only makes that final.
    IF pg_catalog.cardinality(v_due) = 0 AND NOT EXISTS (
        SELECT 1 FROM mesh_ops.api_key_sweep_scan AS scan
        WHERE scan.deployment_id = v_deployment AND scan.next_lapse_scan_at > v_now) THEN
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
        IF pg_catalog.cardinality(v_due) = 0 THEN
            INSERT INTO mesh_ops.api_key_sweep_scan AS scan (deployment_id, next_lapse_scan_at)
            VALUES (v_deployment, v_now + INTERVAL '5 minutes')
            ON CONFLICT (deployment_id) DO UPDATE SET next_lapse_scan_at = EXCLUDED.next_lapse_scan_at;
        END IF;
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
