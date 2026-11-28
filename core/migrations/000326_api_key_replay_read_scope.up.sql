-- Schema 326 (V1-80 A5b): the creation replay read enters its Workspace
-- scope.
--
-- read_api_key_by_step_up_v1 (schema 325) read mesh.workspace without the
-- Workspace scope. mesh.workspace has forced row security keyed on the
-- requested Workspace, so in a transaction of its own (the replay runs after
-- the failed creation rolled back) the lookup found no row and the read
-- answered 42501. The function now enters the scope first, as every other
-- key management function does. Same signature, so the grant stays.

CREATE OR REPLACE FUNCTION mesh_ops.read_api_key_by_step_up_v1(
    p_session_public_id UUID,
    p_deployment_public_id UUID,
    p_principal_public_id UUID,
    p_identity_subject_public_id UUID,
    p_session_version BIGINT,
    p_principal_authority_generation BIGINT,
    p_account_session_generation BIGINT,
    p_provider_generation BIGINT,
    p_deployment_recovery_epoch BIGINT,
    p_workspace_public_id UUID,
    p_step_up_transaction_public_id UUID
)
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
    v_actor RECORD;
    v_workspace BIGINT;
    v_key_public_id UUID;
BEGIN
    IF p_session_public_id IS NULL OR p_workspace_public_id IS NULL
        OR p_step_up_transaction_public_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid API key read input';
    END IF;
    -- Authenticate first (an interactive, active Session only; keys never
    -- pass), so nothing about grants is learned without a valid Session
    -- bound to this Workspace.
    SELECT * INTO v_actor FROM mesh_ops.resolve_account_session_v1(
        p_session_public_id, p_deployment_public_id, p_principal_public_id, p_identity_subject_public_id,
        p_session_version, p_principal_authority_generation, p_account_session_generation,
        p_provider_generation, p_deployment_recovery_epoch, pg_catalog.transaction_timestamp());
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key read is not authorized';
    END IF;
    -- Enter the Workspace scope (mesh.workspace has forced row security)
    -- before comparing it with the Session's sign-in Workspace.
    v_workspace := mesh_ops.enter_workspace_management_scope_v1(p_workspace_public_id);
    IF v_workspace IS NULL OR v_workspace <> v_actor.login_workspace_id THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key read is not authorized';
    END IF;
    -- Only a grant this very Session consumed in this Workspace, whose key
    -- this Session created. Nothing is locked here; read_api_key_v1 then
    -- checks the membership and that the key is the Session's person's.
    SELECT grant_row.consumed_target_public_id INTO v_key_public_id
    FROM mesh.step_up_grant AS grant_row
    JOIN mesh.auth_transaction AS auth ON auth.id = grant_row.auth_transaction_id
    JOIN mesh.account_session AS session
      ON session.deployment_id = grant_row.deployment_id
     AND session.id = grant_row.account_session_id
    WHERE auth.public_id = p_step_up_transaction_public_id
      AND session.public_id = p_session_public_id
      AND grant_row.deployment_id = v_actor.deployment_id
      AND grant_row.workspace_id = v_workspace
      AND grant_row.principal_id = v_actor.principal_id
      AND grant_row.operation_kind = 'create_api_key'
      AND grant_row.version = 2
      AND grant_row.account_session_generation = p_account_session_generation
      AND EXISTS (
          SELECT 1 FROM mesh.api_key AS key_row
          WHERE key_row.deployment_id = grant_row.deployment_id
            AND key_row.workspace_id = grant_row.workspace_id
            AND key_row.public_id = grant_row.consumed_target_public_id
            AND key_row.created_by_session_id = grant_row.account_session_id);
    IF v_key_public_id IS NULL THEN
        RETURN NULL;
    END IF;
    RETURN mesh_ops.read_api_key_v1(
        p_session_public_id, p_deployment_public_id, p_principal_public_id, p_identity_subject_public_id,
        p_session_version, p_principal_authority_generation, p_account_session_generation,
        p_provider_generation, p_deployment_recovery_epoch, p_workspace_public_id, v_key_public_id);
END;
$function$;
