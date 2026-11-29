-- Schema 329 (V1-80 debt, T1a): API key access levels, the database clock,
-- a person's key limit across Workspaces, the audit credential bound in SQL,
-- and Devices of API keys that never outlive them.
--
-- * mesh.api_key_permission.key_access: each permission open to keys is
--   either 'read' or 'write', set row by row (TD-SEC-111). The two
--   Enrollment key permissions are 'write'.
-- * mesh.api_key.access: 'read' or 'read_write', fixed when the key is made.
--   Keys made before this schema keep 'read_write', as they were made. No
--   default: every insert names it.
-- * Resolvers (same signatures, so the running image is covered at once): a
--   key uses a permission only when it is 'read' or the key may write; every
--   time comparison uses the later of the caller's time and the database's
--   (TD-CORE-167).
-- * create_api_key_v3: the key's access, at most 20 live keys a person
--   across every Workspace (TD-CORE-167), and no step-up grant: a signed-in
--   person makes a key at once (owner decision 2026-11-29; the Console's
--   cookie and CSRF proof still guard it). create_api_key_v2 stays for the
--   running image, and v1 for tests that seed keys as the migrator; both make
--   'read_write' keys, as before.
-- * list/read/revoke _v2: the v1 answers with each key's
--   access; the v1 functions keep their answers for the running image.
-- * issue_enrollment_key_v1, revoke_enrollment_key_v1, revoke_api_key_v1
--   (same signatures): the audit credential comes from the calling Session,
--   not only from the Go caller (TD-SEC-109).
-- * extend_device_v1 (same signature): a Device enrolled through an API
--   key's Enrollment key is extended at most to the key's end, and not once
--   the key has ended (TD-CORE-167).
-- * list_api_keys_v1 (same signature): one query per cursor case (TD-CORE-162).

ALTER TABLE mesh.api_key_permission
    ADD COLUMN key_access TEXT NOT NULL DEFAULT 'read'
        CONSTRAINT api_key_permission_key_access_check CHECK (key_access IN ('read', 'write'));
UPDATE mesh.api_key_permission AS key_permission
SET key_access = 'write'
FROM mesh.permission AS permission
WHERE permission.id = key_permission.permission_id
  AND permission.permission_key IN ('enrollment_credential.issue', 'enrollment_credential.revoke');
ALTER TABLE mesh.api_key_permission ALTER COLUMN key_access DROP DEFAULT;

ALTER TABLE mesh.api_key
    ADD COLUMN access TEXT NOT NULL DEFAULT 'read_write'
        CONSTRAINT api_key_access_check CHECK (access IN ('read', 'read_write'));
ALTER TABLE mesh.api_key ALTER COLUMN access DROP DEFAULT;

-- The access of the API key behind a Session; NULL for a person's Session.
CREATE FUNCTION mesh_ops.api_key_access_internal_v1(p_session_public_id UUID)
RETURNS TEXT
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
    SELECT key_row.access
    FROM mesh.account_session AS session
    JOIN mesh.api_key AS key_row
      ON key_row.deployment_id = session.deployment_id
     AND key_row.account_session_id = session.id
    WHERE session.public_id = p_session_public_id
      AND session.kind = 'api_key';
$function$;

-- The public ID of the API key behind a Session; NULL for a person's Session.
CREATE FUNCTION mesh_ops.api_key_public_id_of_session_internal_v1(p_session_public_id UUID)
RETURNS UUID
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
    SELECT key_row.public_id
    FROM mesh.account_session AS session
    JOIN mesh.api_key AS key_row
      ON key_row.deployment_id = session.deployment_id
     AND key_row.account_session_id = session.id
    WHERE session.public_id = p_session_public_id
      AND session.kind = 'api_key';
$function$;

-- Live keys of one person in every Workspace of the Deployment (the sweep
-- lags, so expiry is checked here too); reads the principal/state index.
CREATE FUNCTION mesh_ops.count_principal_live_api_keys_internal_v1(
    p_deployment_id BIGINT, p_principal_id BIGINT, p_at TIMESTAMPTZ)
RETURNS BIGINT
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
    SELECT pg_catalog.count(*)
    FROM mesh.account_session AS session
    WHERE session.deployment_id = p_deployment_id
      AND session.principal_id = p_principal_id
      AND session.kind = 'api_key'
      AND session.state = 'api_key'
      AND session.absolute_expires_at > p_at;
$function$;

-- The latest end a Device enrolled through an API key's Enrollment key may
-- have: the key's end, '-infinity' once the key has ended, NULL for any
-- other Device. Runs in the caller's Workspace and Network scope.
CREATE FUNCTION mesh_ops.api_key_device_limit_internal_v1(p_device_id BIGINT)
RETURNS TIMESTAMPTZ
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
    SELECT pg_catalog.min(CASE WHEN session.state = 'api_key' THEN session.absolute_expires_at
                               ELSE '-infinity'::TIMESTAMPTZ END)
    FROM mesh.enrollment_credential_use AS use_row
    JOIN mesh.enrollment_credential AS credential
      ON credential.workspace_id = use_row.workspace_id
     AND credential.network_id = use_row.network_id
     AND credential.id = use_row.enrollment_credential_id
    JOIN mesh.api_key AS key_row ON key_row.id = credential.created_by_api_key_id
    JOIN mesh.account_session AS session ON session.id = key_row.account_session_id
    WHERE use_row.device_id = p_device_id;
$function$;

-- A key document with the key's access.
CREATE FUNCTION mesh_ops.api_key_with_access_internal_v1(p_document JSONB)
RETURNS JSONB
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
    SELECT CASE WHEN p_document IS NULL THEN NULL
           ELSE p_document OPERATOR(pg_catalog.||) pg_catalog.jsonb_build_object('access',
               (SELECT key_row.access FROM mesh.api_key AS key_row
                WHERE key_row.public_id = (p_document OPERATOR(pg_catalog.->>) 'id')::UUID))
           END;
$function$;

-- An answer of the key management functions with every key's access.
CREATE FUNCTION mesh_ops.api_key_result_with_access_internal_v1(p_result JSONB)
RETURNS JSONB
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
    SELECT CASE
        WHEN p_result IS NULL THEN NULL
        WHEN p_result OPERATOR(pg_catalog.?) 'keys' THEN pg_catalog.jsonb_set(p_result, '{keys}', COALESCE(
            (SELECT pg_catalog.jsonb_agg(mesh_ops.api_key_with_access_internal_v1(item.value) ORDER BY item.ordinality)
             FROM pg_catalog.jsonb_array_elements(p_result OPERATOR(pg_catalog.->) 'keys')
                  WITH ORDINALITY AS item(value, ordinality)),
            '[]'::JSONB))
        WHEN p_result OPERATOR(pg_catalog.?) 'key' THEN pg_catalog.jsonb_set(p_result, '{key}',
            mesh_ops.api_key_with_access_internal_v1(p_result OPERATOR(pg_catalog.->) 'key'))
        ELSE p_result
    END;
$function$;

-- Binds the audit credential to the calling Session for the rest of this
-- call's work: an API key's Session records its key, a person's records
-- none. A credential the Go caller set (no source mark) must be this same
-- key (MTA23 otherwise); one this function set earlier in the transaction is
-- replaced, so calls of different Sessions in one transaction each get theirs.
CREATE FUNCTION mesh_ops.bind_actor_credential_internal_v1(p_session_public_id UUID)
RETURNS VOID
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
    v_key UUID := mesh_ops.api_key_public_id_of_session_internal_v1(p_session_public_id);
    v_kind TEXT := NULLIF(pg_catalog.current_setting('mesh.actor_credential_kind', TRUE), '');
    v_id_text TEXT := NULLIF(pg_catalog.current_setting('mesh.actor_credential_public_id', TRUE), '');
    v_source TEXT := NULLIF(pg_catalog.current_setting('mesh.actor_credential_source', TRUE), '');
    v_id UUID;
BEGIN
    IF (v_kind IS NOT NULL OR v_id_text IS NOT NULL) AND v_source IS DISTINCT FROM 'sql' THEN
        BEGIN
            v_id := v_id_text::UUID;
        EXCEPTION
            WHEN invalid_text_representation THEN
                RAISE EXCEPTION USING ERRCODE = 'MTA23', MESSAGE = 'actor credential does not match the Session';
        END;
        IF v_kind IS DISTINCT FROM 'api_key' OR v_key IS NULL OR v_id IS DISTINCT FROM v_key THEN
            RAISE EXCEPTION USING ERRCODE = 'MTA23', MESSAGE = 'actor credential does not match the Session';
        END IF;
        RETURN;
    END IF;
    PERFORM pg_catalog.set_config('mesh.actor_credential_kind',
        CASE WHEN v_key IS NULL THEN '' ELSE 'api_key' END, TRUE);
    PERFORM pg_catalog.set_config('mesh.actor_credential_public_id', COALESCE(v_key::TEXT, ''), TRUE);
    PERFORM pg_catalog.set_config('mesh.actor_credential_source', 'sql', TRUE);
END;
$function$;

REVOKE ALL ON FUNCTION mesh_ops.api_key_access_internal_v1(UUID),
    mesh_ops.api_key_public_id_of_session_internal_v1(UUID),
    mesh_ops.count_principal_live_api_keys_internal_v1(BIGINT, BIGINT, TIMESTAMPTZ),
    mesh_ops.api_key_device_limit_internal_v1(BIGINT),
    mesh_ops.api_key_with_access_internal_v1(JSONB),
    mesh_ops.api_key_result_with_access_internal_v1(JSONB),
    mesh_ops.bind_actor_credential_internal_v1(UUID)
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer,
         mesh_share_writer, mesh_control_rights, mesh_api_rights;

CREATE OR REPLACE FUNCTION mesh_ops.resolve_network_permission_v1(p_session_public_id uuid, p_deployment_public_id uuid, p_principal_public_id uuid, p_identity_subject_public_id uuid, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id uuid, p_network_public_id uuid, p_permission_key text, p_evaluated_at timestamp with time zone)
 RETURNS TABLE(role_binding_public_id uuid, role_definition_public_id uuid, scope_authority_generation bigint, membership_authority_generation bigint, binding_authority_generation bigint, role_authority_generation bigint, binding_expires_at timestamp with time zone)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'mesh', 'mesh_ops'
 SET join_collapse_limit TO '1'
 SET from_collapse_limit TO '1'
 SET plan_cache_mode TO 'force_generic_plan'
AS $function$
BEGIN
    IF p_session_public_id IS NULL
        OR p_deployment_public_id IS NULL
        OR p_principal_public_id IS NULL
        OR p_identity_subject_public_id IS NULL
        OR p_workspace_public_id IS NULL
        OR p_network_public_id IS NULL
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_session_public_id), 6) >> 4 <> 7
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_deployment_public_id), 6) >> 4 <> 7
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_principal_public_id), 6) >> 4 <> 7
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_identity_subject_public_id), 6) >> 4 <> 7
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_workspace_public_id), 6) >> 4 <> 7
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_network_public_id), 6) >> 4 <> 7
        OR p_session_version IS NULL OR p_session_version <= 0
        OR p_principal_authority_generation IS NULL
        OR p_principal_authority_generation <= 0
        OR p_account_session_generation IS NULL OR p_account_session_generation <= 0
        OR p_provider_generation IS NULL OR p_provider_generation <= 0
        OR p_deployment_recovery_epoch IS NULL OR p_deployment_recovery_epoch <= 0
        OR p_permission_key IS NULL
        OR pg_catalog.char_length(p_permission_key) NOT BETWEEN 3 AND 128
        OR p_permission_key <> pg_catalog.btrim(p_permission_key)
        OR p_permission_key !~ '^[a-z][a-z0-9_]*[.][a-z][a-z0-9_.]*$'
        OR p_evaluated_at IS NULL THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'invalid Network permission resolution input';
    END IF;

    -- The Workspace row first. A member change holds it and then writes this
    -- session and membership, so locking those before waiting for the
    -- Workspace would deadlock with it.
    PERFORM 1 FROM mesh.workspace AS workspace
    WHERE workspace.public_id = p_workspace_public_id
    FOR SHARE;

    RETURN QUERY
    SELECT
        binding.public_id,
        role_definition.public_id,
        network.authority_generation,
        membership.authority_generation,
        binding.authority_generation,
        role_definition.authority_generation,
        binding.expires_at
    FROM mesh.account_session AS session
    JOIN mesh.deployment AS deployment
      ON deployment.id = session.deployment_id
    JOIN mesh.principal AS principal
      ON principal.deployment_id = session.deployment_id
     AND principal.id = session.principal_id
    JOIN mesh.account AS account
      ON account.deployment_id = session.deployment_id
     AND account.principal_id = session.principal_id
    JOIN mesh.identity_subject AS subject
      ON subject.deployment_id = session.deployment_id
     AND subject.identity_provider_id = session.identity_provider_id
     AND subject.principal_id = session.principal_id
     AND subject.id = session.identity_subject_id
    JOIN mesh.identity_provider AS provider
      ON provider.deployment_id = session.deployment_id
     AND provider.id = session.identity_provider_id
    JOIN mesh.identity_provider_client AS client
      ON client.deployment_id = session.deployment_id
     AND client.identity_provider_id = session.identity_provider_id
     AND client.id = session.identity_provider_client_id
    JOIN mesh.workspace AS workspace
      ON workspace.deployment_id = session.deployment_id
     AND workspace.public_id = p_workspace_public_id
    JOIN mesh.workspace_identity_provider AS route
      ON route.deployment_id = session.deployment_id
     AND route.workspace_id = workspace.id
     AND route.identity_provider_id = session.identity_provider_id
     AND route.identity_provider_client_id = session.identity_provider_client_id
     AND route.state = 'active' AND route.deleted_at IS NULL
     AND route.organization_digest_algorithm IS NULL
     AND route.organization_digest_key_id IS NULL AND route.organization_digest IS NULL
     AND (route.minimum_assurance IS NULL OR route.minimum_assurance = session.acr)
    JOIN mesh.network AS network
      ON network.workspace_id = workspace.id
     AND network.public_id = p_network_public_id
    JOIN mesh.workspace_membership AS membership
      ON membership.deployment_id = session.deployment_id
     AND membership.workspace_id = workspace.id
     AND membership.principal_id = session.principal_id
    JOIN mesh.role_binding AS binding
      ON binding.deployment_id = session.deployment_id
     AND binding.workspace_id = workspace.id
     AND binding.network_id = network.id
     AND binding.principal_id = session.principal_id
     AND binding.workspace_membership_id = membership.id
    JOIN mesh.role_definition AS role_definition
      ON role_definition.deployment_id = session.deployment_id
     AND role_definition.workspace_id = workspace.id
     AND role_definition.id = binding.role_definition_id
    JOIN mesh.role_permission AS role_permission
      ON role_permission.deployment_id = session.deployment_id
     AND role_permission.workspace_id = workspace.id
     AND role_permission.role_definition_id = role_definition.id
    JOIN mesh.permission AS permission
      ON permission.id = role_permission.permission_id
     AND permission.permission_key = p_permission_key
     AND 'network' = ANY(permission.allowed_scope_kinds)
    WHERE session.public_id = p_session_public_id
      AND deployment.installation_public_id = p_deployment_public_id
      AND principal.public_id = p_principal_public_id
      AND subject.public_id = p_identity_subject_public_id
      AND session.version = p_session_version
      AND session.principal_authority_generation = p_principal_authority_generation
      AND session.account_session_generation = p_account_session_generation
      AND session.provider_generation = p_provider_generation
      AND session.deployment_recovery_epoch = p_deployment_recovery_epoch
      AND (session.state = 'active' OR (session.state = 'api_key'
          AND session.login_workspace_id = workspace.id
          AND EXISTS (SELECT 1 FROM mesh.api_key_permission AS key_permission
                      WHERE key_permission.permission_id = permission.id
                           AND (key_permission.key_access = 'read'
                                OR mesh_ops.api_key_access_internal_v1(p_session_public_id) = 'read_write'))))
      AND session.authentication_time <= GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp())
      AND session.idle_expires_at > GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp())
      AND session.absolute_expires_at > GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp())
      AND deployment.state = 'active'
      AND deployment.recovery_state = 'verified'
      AND deployment.recovery_epoch = p_deployment_recovery_epoch
      AND principal.state = 'active'
      AND principal.authority_generation = p_principal_authority_generation
      AND account.recovery_state = 'verified'
      AND account.session_generation = p_account_session_generation
      AND subject.state = 'active'
      AND provider.state = 'active'
      AND provider.recovery_state = 'verified'
      AND provider.current_generation = p_provider_generation
      AND client.state = 'active'
      AND workspace.state = 'active'
      AND network.state = 'active'
      AND membership.state = 'active'
      AND membership.valid_from <= GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp())
      AND (membership.expires_at IS NULL OR membership.expires_at > GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp()))
      AND binding.state = 'active'
      AND binding.valid_from <= GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp())
      AND (binding.expires_at IS NULL OR binding.expires_at > GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp()))
      AND role_definition.state = 'active'
      AND role_permission.state = 'active'
    ORDER BY binding.id
    LIMIT 256
    FOR SHARE OF session, deployment, principal, account, subject, provider, client,
        workspace, network, membership, binding, role_definition, role_permission, permission;
END;
$function$;

CREATE OR REPLACE FUNCTION mesh_ops.resolve_network_permission_v2(p_session_public_id uuid, p_deployment_public_id uuid, p_principal_public_id uuid, p_identity_subject_public_id uuid, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id uuid, p_network_public_id uuid, p_permission_key text, p_evaluated_at timestamp with time zone)
 RETURNS TABLE(role_binding_public_id uuid, role_definition_public_id uuid, scope_authority_generation bigint, membership_authority_generation bigint, binding_authority_generation bigint, role_authority_generation bigint, binding_expires_at timestamp with time zone, workspace_owner_authority_generation bigint)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'mesh', 'mesh_ops'
 SET join_collapse_limit TO '1'
 SET from_collapse_limit TO '1'
 SET plan_cache_mode TO 'force_generic_plan'
AS $function$
BEGIN
    IF p_session_public_id IS NULL
        OR p_deployment_public_id IS NULL
        OR p_principal_public_id IS NULL
        OR p_identity_subject_public_id IS NULL
        OR p_workspace_public_id IS NULL
        OR p_network_public_id IS NULL
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_session_public_id), 6) >> 4 <> 7
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_deployment_public_id), 6) >> 4 <> 7
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_principal_public_id), 6) >> 4 <> 7
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_identity_subject_public_id), 6) >> 4 <> 7
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_workspace_public_id), 6) >> 4 <> 7
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_network_public_id), 6) >> 4 <> 7
        OR p_session_version IS NULL OR p_session_version <= 0
        OR p_principal_authority_generation IS NULL
        OR p_principal_authority_generation <= 0
        OR p_account_session_generation IS NULL OR p_account_session_generation <= 0
        OR p_provider_generation IS NULL OR p_provider_generation <= 0
        OR p_deployment_recovery_epoch IS NULL OR p_deployment_recovery_epoch <= 0
        OR p_permission_key IS NULL
        OR pg_catalog.char_length(p_permission_key) NOT BETWEEN 3 AND 128
        OR p_permission_key <> pg_catalog.btrim(p_permission_key)
        OR p_permission_key !~ '^[a-z][a-z0-9_]*[.][a-z][a-z0-9_.]*$'
        OR p_evaluated_at IS NULL THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'invalid Network permission resolution input';
    END IF;

    -- The Workspace row first. A member change holds it and then writes this
    -- session and membership, so locking those before waiting for the
    -- Workspace would deadlock with it.
    PERFORM 1 FROM mesh.workspace AS workspace
    WHERE workspace.public_id = p_workspace_public_id
    FOR SHARE;

    RETURN QUERY
    SELECT
        NULL::UUID,
        NULL::UUID,
        network.authority_generation,
        membership.authority_generation,
        0::BIGINT,
        0::BIGINT,
        NULL::TIMESTAMPTZ,
        workspace.authority_generation
    FROM mesh.account_session AS session
    JOIN mesh.deployment AS deployment
      ON deployment.id = session.deployment_id
    JOIN mesh.principal AS principal
      ON principal.deployment_id = session.deployment_id
     AND principal.id = session.principal_id
    JOIN mesh.account AS account
      ON account.deployment_id = session.deployment_id
     AND account.principal_id = session.principal_id
    JOIN mesh.identity_subject AS subject
      ON subject.deployment_id = session.deployment_id
     AND subject.identity_provider_id = session.identity_provider_id
     AND subject.principal_id = session.principal_id
     AND subject.id = session.identity_subject_id
    JOIN mesh.identity_provider AS provider
      ON provider.deployment_id = session.deployment_id
     AND provider.id = session.identity_provider_id
    JOIN mesh.identity_provider_client AS client
      ON client.deployment_id = session.deployment_id
     AND client.identity_provider_id = session.identity_provider_id
     AND client.id = session.identity_provider_client_id
    JOIN mesh.workspace AS workspace
      ON workspace.deployment_id = session.deployment_id
     AND workspace.public_id = p_workspace_public_id
    JOIN mesh.workspace_identity_provider AS route
      ON route.deployment_id = session.deployment_id
     AND route.workspace_id = workspace.id
     AND route.identity_provider_id = session.identity_provider_id
     AND route.identity_provider_client_id = session.identity_provider_client_id
     AND route.state = 'active' AND route.deleted_at IS NULL
     AND route.organization_digest_algorithm IS NULL
     AND route.organization_digest_key_id IS NULL AND route.organization_digest IS NULL
     AND (route.minimum_assurance IS NULL OR route.minimum_assurance = session.acr)
    JOIN mesh.network AS network
      ON network.workspace_id = workspace.id
     AND network.public_id = p_network_public_id
    JOIN mesh.workspace_membership AS membership
      ON membership.deployment_id = session.deployment_id
     AND membership.workspace_id = workspace.id
     AND membership.principal_id = session.principal_id
    JOIN mesh.permission AS permission
      ON permission.permission_key = p_permission_key
     AND 'network' = ANY(permission.allowed_scope_kinds)
    WHERE session.public_id = p_session_public_id
      AND deployment.installation_public_id = p_deployment_public_id
      AND principal.public_id = p_principal_public_id
      AND subject.public_id = p_identity_subject_public_id
      AND session.version = p_session_version
      AND session.principal_authority_generation = p_principal_authority_generation
      AND session.account_session_generation = p_account_session_generation
      AND session.provider_generation = p_provider_generation
      AND session.deployment_recovery_epoch = p_deployment_recovery_epoch
      AND (session.state = 'active' OR (session.state = 'api_key'
          AND session.login_workspace_id = workspace.id
          AND EXISTS (SELECT 1 FROM mesh.api_key_permission AS key_permission
                      WHERE key_permission.permission_id = permission.id
                           AND (key_permission.key_access = 'read'
                                OR mesh_ops.api_key_access_internal_v1(p_session_public_id) = 'read_write'))))
      AND session.authentication_time <= GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp())
      AND session.idle_expires_at > GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp())
      AND session.absolute_expires_at > GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp())
      AND deployment.state = 'active'
      AND deployment.recovery_state = 'verified'
      AND deployment.recovery_epoch = p_deployment_recovery_epoch
      AND principal.state = 'active'
      AND principal.kind = 'account'
      AND workspace.owner_principal_id = principal.id
      AND principal.authority_generation = p_principal_authority_generation
      AND account.recovery_state = 'verified'
      AND account.session_generation = p_account_session_generation
      AND subject.state = 'active'
      AND provider.state = 'active'
      AND provider.recovery_state = 'verified'
      AND provider.current_generation = p_provider_generation
      AND client.state = 'active'
      AND workspace.state = 'active'
      AND network.state = 'active'
      AND membership.state = 'active'
      AND membership.valid_from <= GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp())
      AND (membership.expires_at IS NULL OR membership.expires_at > GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp()))
    LIMIT 1
    FOR SHARE OF session, deployment, principal, account, subject, provider, client,
        workspace, network, membership, permission;
    IF FOUND THEN RETURN; END IF;

    -- Built-in roles: a Workspace-scope assignment covers every Network of the
    -- Workspace; a Network-scope one only its Network. The exact Network
    -- assignment is preferred so evidence names the narrowest grant.
    RETURN QUERY
    SELECT
        assignment.public_id,
        role.public_id,
        network.authority_generation,
        membership.authority_generation,
        assignment.authority_generation,
        role.catalog_version::BIGINT,
        assignment.expires_at,
        0::BIGINT
    FROM mesh.account_session AS session
    JOIN mesh.deployment AS deployment
      ON deployment.id = session.deployment_id
    JOIN mesh.principal AS principal
      ON principal.deployment_id = session.deployment_id
     AND principal.id = session.principal_id
    JOIN mesh.account AS account
      ON account.deployment_id = session.deployment_id
     AND account.principal_id = session.principal_id
    JOIN mesh.identity_subject AS subject
      ON subject.deployment_id = session.deployment_id
     AND subject.identity_provider_id = session.identity_provider_id
     AND subject.principal_id = session.principal_id
     AND subject.id = session.identity_subject_id
    JOIN mesh.identity_provider AS provider
      ON provider.deployment_id = session.deployment_id
     AND provider.id = session.identity_provider_id
    JOIN mesh.identity_provider_client AS client
      ON client.deployment_id = session.deployment_id
     AND client.identity_provider_id = session.identity_provider_id
     AND client.id = session.identity_provider_client_id
    JOIN mesh.workspace AS workspace
      ON workspace.deployment_id = session.deployment_id
     AND workspace.public_id = p_workspace_public_id
    JOIN mesh.workspace_identity_provider AS route
      ON route.deployment_id = session.deployment_id
     AND route.workspace_id = workspace.id
     AND route.identity_provider_id = session.identity_provider_id
     AND route.identity_provider_client_id = session.identity_provider_client_id
     AND route.state = 'active' AND route.deleted_at IS NULL
     AND route.organization_digest_algorithm IS NULL
     AND route.organization_digest_key_id IS NULL AND route.organization_digest IS NULL
     AND (route.minimum_assurance IS NULL OR route.minimum_assurance = session.acr)
    JOIN mesh.network AS network
      ON network.workspace_id = workspace.id
     AND network.public_id = p_network_public_id
    JOIN mesh.workspace_membership AS membership
      ON membership.deployment_id = session.deployment_id
     AND membership.workspace_id = workspace.id
     AND membership.principal_id = session.principal_id
    JOIN mesh.permission AS permission
      ON permission.permission_key = p_permission_key
     AND 'network' = ANY(permission.allowed_scope_kinds)
    JOIN mesh.workspace_role_assignment AS assignment
      ON assignment.deployment_id = session.deployment_id
     AND assignment.workspace_id = workspace.id
     AND assignment.principal_id = principal.id
     AND assignment.workspace_membership_id = membership.id
     AND (assignment.network_id IS NULL OR assignment.network_id = network.id)
    JOIN mesh.builtin_role AS role
      ON role.role_key = assignment.role_key
    JOIN mesh.builtin_role_permission AS role_permission
      ON role_permission.role_key = role.role_key
     AND role_permission.permission_id = permission.id
    WHERE session.public_id = p_session_public_id
      AND deployment.installation_public_id = p_deployment_public_id
      AND principal.public_id = p_principal_public_id
      AND subject.public_id = p_identity_subject_public_id
      AND session.version = p_session_version
      AND session.principal_authority_generation = p_principal_authority_generation
      AND session.account_session_generation = p_account_session_generation
      AND session.provider_generation = p_provider_generation
      AND session.deployment_recovery_epoch = p_deployment_recovery_epoch
      AND (session.state = 'active' OR (session.state = 'api_key'
          AND session.login_workspace_id = workspace.id
          AND EXISTS (SELECT 1 FROM mesh.api_key_permission AS key_permission
                      WHERE key_permission.permission_id = permission.id
                           AND (key_permission.key_access = 'read'
                                OR mesh_ops.api_key_access_internal_v1(p_session_public_id) = 'read_write'))))
      AND session.authentication_time <= GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp())
      AND session.idle_expires_at > GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp())
      AND session.absolute_expires_at > GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp())
      AND deployment.state = 'active'
      AND deployment.recovery_state = 'verified'
      AND deployment.recovery_epoch = p_deployment_recovery_epoch
      AND principal.state = 'active'
      AND principal.kind = 'account'
      AND principal.authority_generation = p_principal_authority_generation
      AND account.recovery_state = 'verified'
      AND account.session_generation = p_account_session_generation
      AND subject.state = 'active'
      AND provider.state = 'active'
      AND provider.recovery_state = 'verified'
      AND provider.current_generation = p_provider_generation
      AND client.state = 'active'
      AND workspace.state = 'active'
      AND network.state = 'active'
      AND membership.state = 'active'
      AND membership.valid_from <= GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp())
      AND (membership.expires_at IS NULL OR membership.expires_at > GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp()))
      AND assignment.state = 'active'
      AND assignment.valid_from <= GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp())
      AND (assignment.expires_at IS NULL OR assignment.expires_at > GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp()))
    ORDER BY assignment.network_id IS NULL, assignment.id
    LIMIT 1
    FOR SHARE OF session, deployment, principal, account, subject, provider, client,
        workspace, network, membership, permission, assignment;
    IF FOUND THEN RETURN; END IF;

    -- Members retain the existing exact-Network role resolver and its locks.
    RETURN QUERY
    SELECT resolved.role_binding_public_id, resolved.role_definition_public_id,
        resolved.scope_authority_generation, resolved.membership_authority_generation,
        resolved.binding_authority_generation, resolved.role_authority_generation,
        resolved.binding_expires_at, 0::BIGINT
    FROM mesh_ops.resolve_network_permission_v1(
        p_session_public_id, p_deployment_public_id, p_principal_public_id,
        p_identity_subject_public_id, p_session_version,
        p_principal_authority_generation, p_account_session_generation,
        p_provider_generation, p_deployment_recovery_epoch,
        p_workspace_public_id, p_network_public_id, p_permission_key, p_evaluated_at
    ) AS resolved;

END;
$function$;

CREATE OR REPLACE FUNCTION mesh_ops.resolve_workspace_permission_v1(p_session_public_id uuid, p_deployment_public_id uuid, p_principal_public_id uuid, p_identity_subject_public_id uuid, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id uuid, p_permission_key text, p_evaluated_at timestamp with time zone)
 RETURNS TABLE(role_binding_public_id uuid, role_definition_public_id uuid, scope_authority_generation bigint, membership_authority_generation bigint, binding_authority_generation bigint, role_authority_generation bigint, binding_expires_at timestamp with time zone, workspace_owner_authority_generation bigint)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'mesh', 'mesh_ops'
 SET join_collapse_limit TO '1'
 SET from_collapse_limit TO '1'
 SET plan_cache_mode TO 'force_generic_plan'
AS $function$
DECLARE
    resolved RECORD;
BEGIN
    IF p_session_public_id IS NULL
        OR p_deployment_public_id IS NULL
        OR p_principal_public_id IS NULL
        OR p_identity_subject_public_id IS NULL
        OR p_workspace_public_id IS NULL
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_session_public_id), 6) >> 4 <> 7
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_deployment_public_id), 6) >> 4 <> 7
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_principal_public_id), 6) >> 4 <> 7
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_identity_subject_public_id), 6) >> 4 <> 7
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_workspace_public_id), 6) >> 4 <> 7
        OR p_session_version IS NULL OR p_session_version <= 0
        OR p_principal_authority_generation IS NULL
        OR p_principal_authority_generation <= 0
        OR p_account_session_generation IS NULL OR p_account_session_generation <= 0
        OR p_provider_generation IS NULL OR p_provider_generation <= 0
        OR p_deployment_recovery_epoch IS NULL OR p_deployment_recovery_epoch <= 0
        OR p_permission_key IS NULL
        OR pg_catalog.char_length(p_permission_key) NOT BETWEEN 3 AND 128
        OR p_permission_key <> pg_catalog.btrim(p_permission_key)
        OR p_permission_key !~ '^[a-z][a-z0-9_]*[.][a-z][a-z0-9_.]*$'
        OR p_evaluated_at IS NULL THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'invalid Workspace permission resolution input';
    END IF;

    -- The Workspace row first. A member change holds it and then writes this
    -- session and membership, so locking those before waiting for the
    -- Workspace would deadlock with it.
    PERFORM 1 FROM mesh.workspace AS workspace
    WHERE workspace.public_id = p_workspace_public_id
    FOR SHARE;

    SELECT
        workspace.owner_principal_id = principal.id AS is_owner,
        assignment.id AS assignment_id,
        assignment.public_id AS assignment_public_id,
        role.public_id AS role_public_id,
        role.catalog_version AS role_generation,
        assignment.authority_generation AS assignment_generation,
        assignment.expires_at AS assignment_expires_at,
        workspace.authority_generation AS workspace_generation,
        membership.authority_generation AS membership_generation
    INTO resolved
    FROM mesh.account_session AS session
    JOIN mesh.deployment AS deployment
      ON deployment.id = session.deployment_id
    JOIN mesh.principal AS principal
      ON principal.deployment_id = session.deployment_id
     AND principal.id = session.principal_id
    JOIN mesh.account AS account
      ON account.deployment_id = session.deployment_id
     AND account.principal_id = session.principal_id
    JOIN mesh.identity_subject AS subject
      ON subject.deployment_id = session.deployment_id
     AND subject.identity_provider_id = session.identity_provider_id
     AND subject.principal_id = session.principal_id
     AND subject.id = session.identity_subject_id
    JOIN mesh.identity_provider AS provider
      ON provider.deployment_id = session.deployment_id
     AND provider.id = session.identity_provider_id
    JOIN mesh.identity_provider_client AS client
      ON client.deployment_id = session.deployment_id
     AND client.identity_provider_id = session.identity_provider_id
     AND client.id = session.identity_provider_client_id
    JOIN mesh.workspace AS workspace
      ON workspace.deployment_id = session.deployment_id
     AND workspace.public_id = p_workspace_public_id
    JOIN mesh.workspace_identity_provider AS route
      ON route.deployment_id = session.deployment_id
     AND route.workspace_id = workspace.id
     AND route.identity_provider_id = session.identity_provider_id
     AND route.identity_provider_client_id = session.identity_provider_client_id
     AND route.state = 'active' AND route.deleted_at IS NULL
     AND route.organization_digest_algorithm IS NULL
     AND route.organization_digest_key_id IS NULL AND route.organization_digest IS NULL
     AND (route.minimum_assurance IS NULL OR route.minimum_assurance = session.acr)
    JOIN mesh.workspace_membership AS membership
      ON membership.deployment_id = session.deployment_id
     AND membership.workspace_id = workspace.id
     AND membership.principal_id = session.principal_id
    JOIN mesh.permission AS permission
      ON permission.permission_key = p_permission_key
     AND 'workspace' = ANY(permission.allowed_scope_kinds)
    LEFT JOIN mesh.workspace_role_assignment AS assignment
      ON assignment.deployment_id = session.deployment_id
     AND assignment.workspace_id = workspace.id
     AND assignment.principal_id = principal.id
     AND assignment.workspace_membership_id = membership.id
     AND assignment.network_id IS NULL
     AND assignment.state = 'active'
     AND assignment.valid_from <= GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp())
     AND (assignment.expires_at IS NULL OR assignment.expires_at > GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp()))
     AND EXISTS (
        SELECT 1 FROM mesh.builtin_role_permission AS role_permission
        WHERE role_permission.role_key = assignment.role_key
          AND role_permission.permission_id = permission.id
     )
    LEFT JOIN mesh.builtin_role AS role
      ON role.role_key = assignment.role_key
    WHERE session.public_id = p_session_public_id
      AND deployment.installation_public_id = p_deployment_public_id
      AND principal.public_id = p_principal_public_id
      AND subject.public_id = p_identity_subject_public_id
      AND session.version = p_session_version
      AND session.principal_authority_generation = p_principal_authority_generation
      AND session.account_session_generation = p_account_session_generation
      AND session.provider_generation = p_provider_generation
      AND session.deployment_recovery_epoch = p_deployment_recovery_epoch
      AND (session.state = 'active' OR (session.state = 'api_key'
          AND session.login_workspace_id = workspace.id
          AND EXISTS (SELECT 1 FROM mesh.api_key_permission AS key_permission
                      WHERE key_permission.permission_id = permission.id
                           AND (key_permission.key_access = 'read'
                                OR mesh_ops.api_key_access_internal_v1(p_session_public_id) = 'read_write'))))
      AND session.authentication_time <= GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp())
      AND session.idle_expires_at > GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp())
      AND session.absolute_expires_at > GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp())
      AND deployment.state = 'active'
      AND deployment.recovery_state = 'verified'
      AND deployment.recovery_epoch = p_deployment_recovery_epoch
      AND principal.state = 'active'
      AND principal.kind = 'account'
      AND principal.authority_generation = p_principal_authority_generation
      AND account.recovery_state = 'verified'
      AND account.session_generation = p_account_session_generation
      AND subject.state = 'active'
      AND provider.state = 'active'
      AND provider.recovery_state = 'verified'
      AND provider.current_generation = p_provider_generation
      AND client.state = 'active'
      AND workspace.state = 'active'
      AND membership.state = 'active'
      AND membership.valid_from <= GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp())
      AND (membership.expires_at IS NULL OR membership.expires_at > GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp()))
      AND (workspace.owner_principal_id = principal.id OR assignment.id IS NOT NULL)
    ORDER BY workspace.owner_principal_id = principal.id DESC, assignment.id
    LIMIT 1
    FOR SHARE OF session, deployment, principal, account, subject, provider, client,
        workspace, membership, permission;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    scope_authority_generation := resolved.workspace_generation;
    membership_authority_generation := resolved.membership_generation;
    IF resolved.is_owner THEN
        role_binding_public_id := NULL;
        role_definition_public_id := NULL;
        binding_authority_generation := 0;
        role_authority_generation := 0;
        binding_expires_at := NULL;
        workspace_owner_authority_generation := resolved.workspace_generation;
        RETURN NEXT;
        RETURN;
    END IF;
    -- The outer join cannot lock the assignment, so lock it now and recheck it:
    -- a concurrent revocation that committed first denies this operation.
    PERFORM 1 FROM mesh.workspace_role_assignment AS assignment
    WHERE assignment.id = resolved.assignment_id
      AND assignment.state = 'active'
      AND assignment.authority_generation = resolved.assignment_generation
    FOR SHARE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    role_binding_public_id := resolved.assignment_public_id;
    role_definition_public_id := resolved.role_public_id;
    binding_authority_generation := resolved.assignment_generation;
    role_authority_generation := resolved.role_generation;
    binding_expires_at := resolved.assignment_expires_at;
    workspace_owner_authority_generation := 0;
    RETURN NEXT;
END;
$function$;

CREATE OR REPLACE FUNCTION mesh_ops.console_summary_authority_internal_v2(p_session_public_id uuid, p_deployment_public_id uuid, p_principal_public_id uuid, p_identity_subject_public_id uuid, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id uuid, p_evaluated_at timestamp with time zone, p_after_network_public_id uuid, p_network_public_id uuid, p_limit integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog'
 SET join_collapse_limit TO '1'
 SET from_collapse_limit TO '1'
 SET plan_cache_mode TO 'force_generic_plan'
AS $function$
DECLARE
    result JSONB;
    previous_requested_workspace_public_id TEXT;
    previous_projection_workspace_public_id TEXT;
BEGIN
    previous_requested_workspace_public_id := pg_catalog.current_setting(
        'mesh.requested_workspace_public_id',
        TRUE
    );
    previous_projection_workspace_public_id := pg_catalog.current_setting(
        'mesh.console_management_scope_workspace_public_id',
        TRUE
    );
    IF p_session_public_id IS NULL
        OR p_deployment_public_id IS NULL
        OR p_principal_public_id IS NULL
        OR p_identity_subject_public_id IS NULL
        OR p_workspace_public_id IS NULL
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_session_public_id), 6) >> 4 <> 7
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_deployment_public_id), 6) >> 4 <> 7
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_principal_public_id), 6) >> 4 <> 7
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_identity_subject_public_id), 6) >> 4 <> 7
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_workspace_public_id), 6) >> 4 <> 7
        OR (
            p_after_network_public_id IS NOT NULL
            AND pg_catalog.get_byte(pg_catalog.uuid_send(p_after_network_public_id), 6) >> 4 <> 7
        )
        OR (
            p_network_public_id IS NOT NULL
            AND pg_catalog.get_byte(pg_catalog.uuid_send(p_network_public_id), 6) >> 4 <> 7
        )
        OR p_session_version IS NULL OR p_session_version <= 0
        OR p_principal_authority_generation IS NULL OR p_principal_authority_generation <= 0
        OR p_account_session_generation IS NULL OR p_account_session_generation <= 0
        OR p_provider_generation IS NULL OR p_provider_generation <= 0
        OR p_deployment_recovery_epoch IS NULL OR p_deployment_recovery_epoch <= 0
        OR p_evaluated_at IS NULL
        OR p_limit IS NULL OR p_limit < 1 OR p_limit > 5001 THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'invalid Console management scope input';
    END IF;

    PERFORM pg_catalog.set_config(
        'mesh.requested_workspace_public_id',
        p_workspace_public_id::TEXT,
        TRUE
    );
    PERFORM pg_catalog.set_config(
        'mesh.console_management_scope_workspace_public_id',
        p_workspace_public_id::TEXT,
        TRUE
    );

    WITH authority AS MATERIALIZED (
        SELECT
            workspace.id AS workspace_id,
            workspace.public_id AS workspace_public_id,
            workspace.display_name AS workspace_display_name,
            session.deployment_id,
            session.principal_id,
            membership.id AS membership_id,
            workspace.owner_principal_id = session.principal_id AS is_workspace_owner,
            session.kind AS session_kind
        FROM mesh.account_session AS session
        JOIN mesh.deployment AS deployment
          ON deployment.id = session.deployment_id
        JOIN mesh.principal AS principal
          ON principal.deployment_id = session.deployment_id
         AND principal.id = session.principal_id
        JOIN mesh.account AS account
          ON account.deployment_id = session.deployment_id
         AND account.principal_id = session.principal_id
        JOIN mesh.identity_subject AS subject
          ON subject.deployment_id = session.deployment_id
         AND subject.identity_provider_id = session.identity_provider_id
         AND subject.principal_id = session.principal_id
         AND subject.id = session.identity_subject_id
        JOIN mesh.identity_provider AS provider
          ON provider.deployment_id = session.deployment_id
         AND provider.id = session.identity_provider_id
        JOIN mesh.identity_provider_client AS client
          ON client.deployment_id = session.deployment_id
         AND client.identity_provider_id = session.identity_provider_id
         AND client.id = session.identity_provider_client_id
        JOIN mesh.workspace AS workspace
          ON workspace.deployment_id = session.deployment_id
         AND workspace.id = session.login_workspace_id
         AND workspace.public_id = p_workspace_public_id
        JOIN mesh.workspace_membership AS membership
          ON membership.deployment_id = session.deployment_id
         AND membership.workspace_id = workspace.id
         AND membership.principal_id = session.principal_id
        WHERE session.public_id = p_session_public_id
          AND deployment.installation_public_id = p_deployment_public_id
          AND principal.public_id = p_principal_public_id
          AND subject.public_id = p_identity_subject_public_id
          AND session.version = p_session_version
          AND session.principal_authority_generation = p_principal_authority_generation
          AND session.account_session_generation = p_account_session_generation
          AND session.provider_generation = p_provider_generation
          AND session.deployment_recovery_epoch = p_deployment_recovery_epoch
          -- Schema 325: an API key reads as its person, in its own Workspace
          -- only (the join above binds login_workspace_id).
          AND ((session.kind = 'interactive' AND session.state = 'active')
               OR (session.kind = 'api_key' AND session.state = 'api_key'))
          -- A key also needs its Workspace's sign-in route, as every key
          -- resolver does; a person's Session is unchanged.
          AND (session.kind = 'interactive' OR EXISTS (
              SELECT 1 FROM mesh.workspace_identity_provider AS route
              WHERE route.deployment_id = session.deployment_id
                AND route.workspace_id = workspace.id
                AND route.identity_provider_id = session.identity_provider_id
                AND route.identity_provider_client_id = session.identity_provider_client_id
                AND route.state = 'active' AND route.deleted_at IS NULL
                AND route.organization_digest_algorithm IS NULL
                AND route.organization_digest_key_id IS NULL
                AND route.organization_digest IS NULL
                AND (route.minimum_assurance IS NULL OR route.minimum_assurance = session.acr)))
          AND session.authentication_time <= GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp())
          AND session.idle_expires_at > GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp())
          AND session.absolute_expires_at > GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp())
          AND deployment.state = 'active'
          AND deployment.recovery_state = 'verified'
          AND deployment.recovery_epoch = p_deployment_recovery_epoch
          AND principal.state = 'active'
          AND principal.authority_generation = p_principal_authority_generation
          AND account.recovery_state = 'verified'
          AND account.session_generation = p_account_session_generation
          AND subject.state = 'active'
          AND provider.state = 'active'
          AND provider.recovery_state = 'verified'
          AND provider.current_generation = p_provider_generation
          AND client.state = 'active'
          AND workspace.state = 'active'
          AND membership.state = 'active'
          AND membership.valid_from <= GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp())
          AND (membership.expires_at IS NULL OR membership.expires_at > GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp()))
        LIMIT 1
    ), scope_permissions AS (
        SELECT
            network.public_id,
            network.display_name,
            network.workspace_id AS workspace_key,
            network.id AS network_key,
            authority.session_kind,
            CASE WHEN authority.is_workspace_owner THEN ARRAY(
                SELECT permission.permission_key FROM mesh.permission AS permission
                WHERE permission.permission_key = ANY(ARRAY[
                     'device.read', 'network.read', 'policy.approve', 'policy.read', 'policy.publish', 'policy.validate',
                     'route.read', 'share.accept', 'share.offer', 'share.read', 'share.revoke'
                ]::TEXT[])
                  AND 'network' = ANY(permission.allowed_scope_kinds)
                ORDER BY permission.permission_key
            ) ELSE ARRAY(
                SELECT granted.permission_key FROM (
                SELECT permission.permission_key
                FROM mesh.workspace_role_assignment AS assignment
                JOIN mesh.builtin_role_permission AS role_permission
                  ON role_permission.role_key = assignment.role_key
                JOIN mesh.permission AS permission
                  ON permission.id = role_permission.permission_id
                 AND permission.permission_key = ANY(ARRAY[
                     'device.read', 'network.read', 'policy.approve', 'policy.read', 'policy.publish', 'policy.validate',
                     'route.read', 'share.accept', 'share.offer', 'share.read', 'share.revoke'
                 ]::TEXT[])
                 AND 'network' = ANY(permission.allowed_scope_kinds)
                WHERE assignment.deployment_id = authority.deployment_id
                  AND assignment.workspace_id = authority.workspace_id
                  AND (assignment.network_id IS NULL OR assignment.network_id = network.id)
                  AND assignment.principal_id = authority.principal_id
                  AND assignment.workspace_membership_id = authority.membership_id
                  AND assignment.state = 'active'
                  AND assignment.valid_from <= GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp())
                  AND (assignment.expires_at IS NULL OR assignment.expires_at > GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp()))
                UNION
                SELECT permission.permission_key
                FROM mesh.role_binding AS binding
                JOIN mesh.role_definition AS role_definition
                  ON role_definition.deployment_id = binding.deployment_id
                 AND role_definition.workspace_id = binding.workspace_id
                 AND role_definition.id = binding.role_definition_id
                JOIN mesh.role_permission AS role_permission
                  ON role_permission.deployment_id = role_definition.deployment_id
                 AND role_permission.workspace_id = role_definition.workspace_id
                 AND role_permission.role_definition_id = role_definition.id
                JOIN mesh.permission AS permission
                  ON permission.id = role_permission.permission_id
                 AND permission.permission_key = ANY(ARRAY[
                     'device.read', 'network.read', 'policy.approve', 'policy.read', 'policy.publish', 'policy.validate',
                     'route.read', 'share.accept', 'share.offer', 'share.read', 'share.revoke'
                 ]::TEXT[])
                 AND 'network' = ANY(permission.allowed_scope_kinds)
                WHERE binding.deployment_id = authority.deployment_id
                  AND binding.workspace_id = authority.workspace_id
                  AND binding.network_id = network.id
                  AND binding.principal_id = authority.principal_id
                  AND binding.workspace_membership_id = authority.membership_id
                  AND binding.state = 'active'
                  AND binding.valid_from <= GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp())
                  AND (binding.expires_at IS NULL OR binding.expires_at > GREATEST(p_evaluated_at, pg_catalog.transaction_timestamp()))
                  AND role_definition.state = 'active'
                  AND role_permission.state = 'active'
                ) AS granted
                ORDER BY granted.permission_key
            ) END AS permissions
        FROM authority
        JOIN mesh.network AS network
          ON network.workspace_id = authority.workspace_id
        WHERE network.state = 'active'
          AND (p_after_network_public_id IS NULL OR network.public_id > p_after_network_public_id)
          AND (p_network_public_id IS NULL OR network.public_id = p_network_public_id)
    ), usable_permissions AS (
        -- A key shows only what it may use: its person's live permissions
        -- that are also on the database allowlist for keys.
        SELECT
            scope_permissions.public_id,
            scope_permissions.display_name,
            scope_permissions.workspace_key,
            scope_permissions.network_key,
            CASE WHEN scope_permissions.session_kind = 'interactive' THEN scope_permissions.permissions
            ELSE ARRAY(
                SELECT granted.permission_key
                FROM pg_catalog.unnest(scope_permissions.permissions) AS granted(permission_key)
                WHERE EXISTS (
                    SELECT 1 FROM mesh.api_key_permission AS key_permission
                    JOIN mesh.permission AS permission ON permission.id = key_permission.permission_id
                    WHERE permission.permission_key = granted.permission_key
                      AND (key_permission.key_access = 'read'
                           OR mesh_ops.api_key_access_internal_v1(p_session_public_id) = 'read_write'))
                ORDER BY granted.permission_key
            ) END AS permissions
        FROM scope_permissions
    ), scopes AS (
        SELECT usable_permissions.*
        FROM usable_permissions
        -- Readable exactly as the projection: route.read alone is not.
        WHERE pg_catalog.cardinality(pg_catalog.array_remove(usable_permissions.permissions, 'route.read')) > 0
        ORDER BY usable_permissions.public_id
        LIMIT p_limit
    )
    SELECT pg_catalog.jsonb_build_object(
        'workspace_id', authority.workspace_public_id,
        'workspace_display_name', authority.workspace_display_name,
        'workspace_display_code', (SELECT identity.display_code FROM mesh_ops.tenant_display_identity AS identity
            WHERE identity.workspace_public_id = authority.workspace_public_id),
        'scopes', COALESCE(
            (
                SELECT pg_catalog.jsonb_agg(
                    pg_catalog.jsonb_build_object(
                        'network_id', scopes.public_id,
                        'network_display_name', scopes.display_name,
                        'network_display_code', (SELECT identity.display_code FROM mesh_ops.tenant_display_identity AS identity
                            WHERE identity.network_public_id = scopes.public_id),
                        'workspace_key', scopes.workspace_key,
                        'network_key', scopes.network_key,
                        'route_read', 'route.read' = ANY(scopes.permissions),
                        'permissions', pg_catalog.to_jsonb(pg_catalog.array_remove(scopes.permissions, 'route.read'))
                    )
                    ORDER BY scopes.public_id
                )
                FROM scopes
            ),
            '[]'::JSONB
        )
    )
    INTO result
    FROM authority;

    PERFORM pg_catalog.set_config(
        'mesh.requested_workspace_public_id',
        COALESCE(previous_requested_workspace_public_id, ''),
        TRUE
    );
    PERFORM pg_catalog.set_config(
        'mesh.console_management_scope_workspace_public_id',
        COALESCE(previous_projection_workspace_public_id, ''),
        TRUE
    );
    RETURN result;
EXCEPTION
    WHEN OTHERS THEN
        PERFORM pg_catalog.set_config(
            'mesh.requested_workspace_public_id',
            COALESCE(previous_requested_workspace_public_id, ''),
            TRUE
        );
        PERFORM pg_catalog.set_config(
            'mesh.console_management_scope_workspace_public_id',
            COALESCE(previous_projection_workspace_public_id, ''),
            TRUE
        );
        RAISE;
END;
$function$;

CREATE OR REPLACE FUNCTION mesh_ops.create_api_key_v1(p_session_public_id uuid, p_deployment_public_id uuid, p_principal_public_id uuid, p_identity_subject_public_id uuid, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id uuid, p_key_public_id uuid, p_key_session_public_id uuid, p_name text, p_expires_at timestamp with time zone, p_digest_algorithm text, p_digest_key_id text, p_digest bytea, p_change_public_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog'
 SET join_collapse_limit TO '1'
 SET from_collapse_limit TO '1'
 SET plan_cache_mode TO 'force_generic_plan'
AS $function$
DECLARE
    v_now TIMESTAMPTZ := pg_catalog.transaction_timestamp();
    v_workspace BIGINT;
    v_actor_session mesh.account_session%ROWTYPE;
    v_actor RECORD;
    v_workspace_count BIGINT;
    v_principal_count BIGINT;
    v_key_session mesh.account_session%ROWTYPE;
    v_key mesh.api_key%ROWTYPE;
BEGIN
    IF NOT mesh_ops.is_uuid_v7_internal_v1(p_session_public_id)
        OR NOT mesh_ops.is_uuid_v7_internal_v1(p_deployment_public_id)
        OR NOT mesh_ops.is_uuid_v7_internal_v1(p_principal_public_id)
        OR NOT mesh_ops.is_uuid_v7_internal_v1(p_identity_subject_public_id)
        OR NOT mesh_ops.is_uuid_v7_internal_v1(p_workspace_public_id)
        OR NOT mesh_ops.is_uuid_v7_internal_v1(p_key_public_id)
        OR NOT mesh_ops.is_uuid_v7_internal_v1(p_key_session_public_id)
        OR NOT mesh_ops.is_uuid_v7_internal_v1(p_change_public_id)
        OR p_key_public_id = p_key_session_public_id
        OR p_key_session_public_id = p_session_public_id
        OR p_session_version IS NULL OR p_session_version <= 0
        OR p_principal_authority_generation IS NULL OR p_principal_authority_generation <= 0
        OR p_account_session_generation IS NULL OR p_account_session_generation <= 0
        OR p_provider_generation IS NULL OR p_provider_generation <= 0
        OR p_deployment_recovery_epoch IS NULL OR p_deployment_recovery_epoch <= 0
        OR p_name IS NULL OR pg_catalog.char_length(p_name) NOT BETWEEN 1 AND 64
        OR p_name <> pg_catalog.btrim(p_name) OR p_name ~ '[[:cntrl:]]'
        OR p_expires_at IS NULL OR NOT pg_catalog.isfinite(p_expires_at)
        OR p_expires_at < v_now + INTERVAL '7 days'
        OR p_expires_at > v_now + INTERVAL '365 days'
        OR p_digest_algorithm IS DISTINCT FROM 'hmac-sha256-v1'
        OR p_digest_key_id IS NULL OR pg_catalog.char_length(p_digest_key_id) NOT BETWEEN 1 AND 128
        OR p_digest_key_id <> pg_catalog.btrim(p_digest_key_id)
        OR p_digest_key_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]*$'
        OR p_digest IS NULL OR pg_catalog.octet_length(p_digest) <> 32
        OR p_digest = pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex') THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid API key creation input';
    END IF;

    v_workspace := mesh_ops.enter_workspace_management_scope_v1(p_workspace_public_id);
    IF v_workspace IS NULL OR NOT mesh_ops.session_bound_to_workspace_v1(p_session_public_id, v_workspace) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key creation is not authorized';
    END IF;

    -- Lock order matches resolve_workspace_permission_v1 and logout_all:
    -- workspace -> creator session -> account -> route -> membership -> advisory lock.
    PERFORM 1 FROM mesh.workspace AS workspace
    WHERE workspace.id = v_workspace AND workspace.state = 'active' AND workspace.deleted_at IS NULL
    FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key creation is not authorized';
    END IF;

    SELECT session.* INTO v_actor_session
    FROM mesh.account_session AS session
    WHERE session.public_id = p_session_public_id
      AND session.kind = 'interactive'
      AND session.state = 'active'
      AND session.version = p_session_version
      AND session.login_workspace_id = v_workspace
    FOR SHARE;
    IF v_actor_session.id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key creation is not authorized';
    END IF;

    PERFORM 1 FROM mesh.account AS account
    WHERE account.deployment_id = v_actor_session.deployment_id
      AND account.principal_id = v_actor_session.principal_id
      AND account.recovery_state = 'verified'
      AND account.session_generation = p_account_session_generation
    FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key creation is not authorized';
    END IF;

    SELECT * INTO v_actor FROM mesh_ops.resolve_account_session_v1(
        p_session_public_id, p_deployment_public_id, p_principal_public_id,
        p_identity_subject_public_id, p_session_version, p_principal_authority_generation,
        p_account_session_generation, p_provider_generation, p_deployment_recovery_epoch, v_now
    );
    IF NOT FOUND OR v_actor.deployment_id <> v_actor_session.deployment_id
        OR v_actor.principal_id <> v_actor_session.principal_id THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key creation is not authorized';
    END IF;

    PERFORM 1 FROM mesh.workspace_identity_provider AS route
    WHERE route.deployment_id = v_actor_session.deployment_id
      AND route.workspace_id = v_workspace
      AND route.identity_provider_id = v_actor_session.identity_provider_id
      AND route.identity_provider_client_id = v_actor_session.identity_provider_client_id
      AND route.state = 'active'
      AND route.deleted_at IS NULL
      AND route.organization_digest_algorithm IS NULL
      AND route.organization_digest_key_id IS NULL
      AND route.organization_digest IS NULL
      AND (route.minimum_assurance IS NULL OR route.minimum_assurance = v_actor_session.acr)
    FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key creation is not authorized';
    END IF;

    PERFORM 1 FROM mesh.workspace_membership AS membership
    WHERE membership.deployment_id = v_actor_session.deployment_id
      AND membership.workspace_id = v_workspace
      AND membership.principal_id = v_actor_session.principal_id
      AND membership.state = 'active'
      AND membership.valid_from <= v_now
      AND (membership.expires_at IS NULL OR membership.expires_at > v_now)
    FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key creation is not authorized';
    END IF;

    -- Interim re-auth guard until step-up authentication replaces it.
    IF v_actor_session.authentication_time < v_now - INTERVAL '15 minutes' THEN
        RAISE EXCEPTION USING ERRCODE = 'MTA20', MESSAGE = 'API key creation requires recent authentication';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('mesh.api_key.quota', v_workspace)
    );

    SELECT
        pg_catalog.count(*),
        pg_catalog.count(*) FILTER (WHERE session.principal_id = v_actor_session.principal_id)
    INTO v_workspace_count, v_principal_count
    FROM mesh.account_session AS session
    WHERE session.login_workspace_id = v_workspace
      AND session.state = 'api_key'
      AND session.absolute_expires_at > v_now;

    IF v_principal_count >= 20 THEN
        RAISE EXCEPTION USING ERRCODE = 'MTA21', MESSAGE = 'principal API key limit reached';
    END IF;
    IF v_workspace_count >= 500 THEN
        RAISE EXCEPTION USING ERRCODE = 'MTA21', MESSAGE = 'Workspace API key limit reached';
    END IF;

    PERFORM pg_catalog.set_config('mesh.change_public_id', p_change_public_id::TEXT, TRUE);

    INSERT INTO mesh.account_session (
        public_id, deployment_id, principal_id, identity_provider_id, identity_subject_id,
        identity_provider_client_id, login_workspace_id, token_digest_algorithm,
        token_digest_key_id, token_digest, provider_generation, authentication_time,
        acr, amr, principal_authority_generation, account_session_generation,
        deployment_recovery_epoch, issued_at, last_used_at, idle_expires_at,
        absolute_expires_at, state, kind, created_at, updated_at
    ) VALUES (
        p_key_session_public_id, v_actor_session.deployment_id, v_actor_session.principal_id,
        v_actor_session.identity_provider_id, v_actor_session.identity_subject_id,
        v_actor_session.identity_provider_client_id, v_workspace, p_digest_algorithm,
        p_digest_key_id, p_digest, v_actor_session.provider_generation,
        v_actor_session.authentication_time, v_actor_session.acr, v_actor_session.amr,
        v_actor_session.principal_authority_generation, v_actor_session.account_session_generation,
        v_actor_session.deployment_recovery_epoch, v_now, v_now, p_expires_at,
        p_expires_at, 'api_key', 'api_key', v_now, v_now
    )
    RETURNING * INTO v_key_session;

    INSERT INTO mesh.api_key (
        public_id, deployment_id, workspace_id, owner_kind, principal_id,
        account_session_id, created_by_session_id, name, created_at, expires_at, access
    ) VALUES (
        p_key_public_id, v_actor_session.deployment_id, v_workspace, 'principal',
        v_actor_session.principal_id, v_key_session.id, v_actor_session.id,
        p_name, v_now, p_expires_at, 'read_write'
    )
    RETURNING * INTO v_key;

    RETURN pg_catalog.jsonb_build_object(
        'key', mesh_ops.api_key_document_internal_v1(
            v_key, v_key_session, p_workspace_public_id, p_principal_public_id, NULL, v_now
        )
    );
END;
$function$;

CREATE OR REPLACE FUNCTION mesh_ops.create_api_key_v2(p_session_public_id uuid, p_deployment_public_id uuid, p_principal_public_id uuid, p_identity_subject_public_id uuid, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id uuid, p_step_up_transaction_public_id uuid, p_key_public_id uuid, p_key_session_public_id uuid, p_name text, p_expires_at timestamp with time zone, p_digest_algorithm text, p_digest_key_id text, p_digest bytea, p_change_public_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog'
 SET join_collapse_limit TO '1'
 SET from_collapse_limit TO '1'
 SET plan_cache_mode TO 'force_generic_plan'
AS $function$
DECLARE
    v_now TIMESTAMPTZ := pg_catalog.transaction_timestamp();
    v_grant_now TIMESTAMPTZ;
    v_consumed_at TIMESTAMPTZ;
    v_workspace BIGINT;
    v_actor_session mesh.account_session%ROWTYPE;
    v_actor RECORD;
    v_grant mesh.step_up_grant%ROWTYPE;
    v_expected_op_hash BYTEA;
    v_workspace_count BIGINT;
    v_principal_count BIGINT;
    v_key_session mesh.account_session%ROWTYPE;
    v_key mesh.api_key%ROWTYPE;
BEGIN
    IF NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_session_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_deployment_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_principal_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_identity_subject_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_workspace_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_step_up_transaction_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_key_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_key_session_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_change_public_id)
        OR p_key_public_id = p_key_session_public_id
        OR p_key_session_public_id = p_session_public_id
        OR p_step_up_transaction_public_id IN (
            p_session_public_id, p_key_public_id, p_key_session_public_id, p_change_public_id
        )
        OR p_session_version IS NULL OR p_session_version <= 0
        OR p_principal_authority_generation IS NULL OR p_principal_authority_generation <= 0
        OR p_account_session_generation IS NULL OR p_account_session_generation <= 0
        OR p_provider_generation IS NULL OR p_provider_generation <= 0
        OR p_deployment_recovery_epoch IS NULL OR p_deployment_recovery_epoch <= 0
        OR p_name IS NULL OR pg_catalog.char_length(p_name) NOT BETWEEN 1 AND 64
        OR p_name <> pg_catalog.btrim(p_name) OR p_name ~ '[[:cntrl:]]'
        OR p_expires_at IS NULL OR NOT pg_catalog.isfinite(p_expires_at)
        OR p_expires_at < v_now + INTERVAL '7 days'
        OR p_expires_at > v_now + INTERVAL '365 days'
        OR p_digest_algorithm IS DISTINCT FROM 'hmac-sha256-v1'
        OR p_digest_key_id IS NULL OR pg_catalog.char_length(p_digest_key_id) NOT BETWEEN 1 AND 128
        OR p_digest_key_id <> pg_catalog.btrim(p_digest_key_id)
        OR p_digest_key_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]*$'
        OR p_digest IS NULL OR pg_catalog.octet_length(p_digest) <> 32
        OR p_digest = pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex') THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid API key creation input';
    END IF;

    v_workspace := mesh_ops.enter_workspace_management_scope_v1(p_workspace_public_id);
    IF v_workspace IS NULL OR NOT mesh_ops.session_bound_to_workspace_v1(p_session_public_id, v_workspace) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key creation is not authorized';
    END IF;

    -- Lock order: workspace -> actor_session -> account -> route -> membership
    -- -> step_up_grant (FOR UPDATE) -> advisory quota lock.
    PERFORM 1 FROM mesh.workspace AS workspace
    WHERE workspace.id = v_workspace AND workspace.state = 'active' AND workspace.deleted_at IS NULL
    ORDER BY workspace.id FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key creation is not authorized';
    END IF;

    SELECT session.* INTO v_actor_session
    FROM mesh.account_session AS session
    WHERE session.public_id = p_session_public_id
      AND session.kind = 'interactive'
      AND session.state = 'active'
      AND session.version = p_session_version
      AND session.login_workspace_id = v_workspace
    ORDER BY session.id FOR SHARE;
    IF v_actor_session.id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key creation is not authorized';
    END IF;

    PERFORM 1 FROM mesh.account AS account
    WHERE account.deployment_id = v_actor_session.deployment_id
      AND account.principal_id = v_actor_session.principal_id
      AND account.recovery_state = 'verified'
      AND account.session_generation = p_account_session_generation
    ORDER BY account.id FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key creation is not authorized';
    END IF;

    SELECT * INTO v_actor FROM mesh_ops.resolve_account_session_v1(
        p_session_public_id, p_deployment_public_id, p_principal_public_id,
        p_identity_subject_public_id, p_session_version, p_principal_authority_generation,
        p_account_session_generation, p_provider_generation, p_deployment_recovery_epoch, v_now
    );
    IF NOT FOUND OR v_actor.deployment_id <> v_actor_session.deployment_id
        OR v_actor.principal_id <> v_actor_session.principal_id THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key creation is not authorized';
    END IF;

    PERFORM 1 FROM mesh.workspace_identity_provider AS route
    WHERE route.deployment_id = v_actor_session.deployment_id
      AND route.workspace_id = v_workspace
      AND route.identity_provider_id = v_actor_session.identity_provider_id
      AND route.identity_provider_client_id = v_actor_session.identity_provider_client_id
      AND route.state = 'active' AND route.deleted_at IS NULL
      AND route.organization_digest_algorithm IS NULL
      AND route.organization_digest_key_id IS NULL
      AND route.organization_digest IS NULL
      AND (route.minimum_assurance IS NULL OR route.minimum_assurance = v_actor_session.acr)
    ORDER BY route.id FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key creation is not authorized';
    END IF;

    PERFORM 1 FROM mesh.workspace_membership AS membership
    WHERE membership.deployment_id = v_actor_session.deployment_id
      AND membership.workspace_id = v_workspace
      AND membership.principal_id = v_actor_session.principal_id
      AND membership.state = 'active'
      AND membership.valid_from <= v_now
      AND (membership.expires_at IS NULL OR membership.expires_at > v_now)
    ORDER BY membership.id FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key creation is not authorized';
    END IF;

    v_expected_op_hash := mesh_ops.step_up_operation_hash_internal_v1(
        p_deployment_public_id, p_workspace_public_id, p_principal_public_id,
        p_session_public_id, 'create_api_key'
    );
    SELECT grant_row.* INTO v_grant
    FROM mesh.step_up_grant AS grant_row
    JOIN mesh.auth_transaction AS auth ON auth.id = grant_row.auth_transaction_id
    WHERE auth.public_id = p_step_up_transaction_public_id
      AND grant_row.deployment_id = v_actor_session.deployment_id
      AND grant_row.workspace_id = v_workspace
      AND grant_row.principal_id = v_actor_session.principal_id
      AND grant_row.account_session_id = v_actor_session.id
      AND grant_row.account_session_generation = p_account_session_generation
      AND grant_row.operation_kind = 'create_api_key'
      AND grant_row.operation_semantic_hash = v_expected_op_hash
    FOR UPDATE OF grant_row;

    v_grant_now := pg_catalog.clock_timestamp();
    IF v_grant.id IS NULL OR v_grant.version <> 1 OR v_grant.consumed_at IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'MTA20', MESSAGE = 'API key creation requires fresh step-up authentication';
    END IF;
    v_consumed_at := GREATEST(v_grant_now, v_grant.issued_at);
    IF v_consumed_at >= v_grant.expires_at THEN
        RAISE EXCEPTION USING ERRCODE = 'MTA20', MESSAGE = 'API key creation requires fresh step-up authentication';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('mesh.api_key.quota', v_workspace)
    );

    SELECT
        pg_catalog.count(*),
        pg_catalog.count(*) FILTER (WHERE session.principal_id = v_actor_session.principal_id)
    INTO v_workspace_count, v_principal_count
    FROM mesh.account_session AS session
    WHERE session.login_workspace_id = v_workspace
      AND session.state = 'api_key'
      AND session.absolute_expires_at > v_now;

    IF v_principal_count >= 20 THEN
        RAISE EXCEPTION USING ERRCODE = 'MTA21', MESSAGE = 'principal API key limit reached';
    END IF;
    IF v_workspace_count >= 500 THEN
        RAISE EXCEPTION USING ERRCODE = 'MTA21', MESSAGE = 'Workspace API key limit reached';
    END IF;

    PERFORM pg_catalog.set_config('mesh.change_public_id', p_change_public_id::TEXT, TRUE);

    UPDATE mesh.step_up_grant AS grant_row
    SET consumed_at = v_consumed_at,
        consumed_target_public_id = p_key_public_id,
        version = 2
    WHERE grant_row.id = v_grant.id AND grant_row.version = 1 AND grant_row.consumed_at IS NULL;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'MTA20', MESSAGE = 'step-up re-authentication is required';
    END IF;

    -- Keep v_actor_session.authentication_time (never grant.authentication_time,
    -- which can be up to +5s ahead of DB clock_timestamp()).
    INSERT INTO mesh.account_session (
        public_id, deployment_id, principal_id, identity_provider_id, identity_subject_id,
        identity_provider_client_id, login_workspace_id, token_digest_algorithm,
        token_digest_key_id, token_digest, provider_generation, authentication_time,
        acr, amr, principal_authority_generation, account_session_generation,
        deployment_recovery_epoch, issued_at, last_used_at, idle_expires_at,
        absolute_expires_at, state, kind, created_at, updated_at
    ) VALUES (
        p_key_session_public_id, v_actor_session.deployment_id, v_actor_session.principal_id,
        v_actor_session.identity_provider_id, v_actor_session.identity_subject_id,
        v_actor_session.identity_provider_client_id, v_workspace, p_digest_algorithm,
        p_digest_key_id, p_digest, v_actor_session.provider_generation,
        v_actor_session.authentication_time, v_actor_session.acr, v_actor_session.amr,
        v_actor_session.principal_authority_generation, v_actor_session.account_session_generation,
        v_actor_session.deployment_recovery_epoch, v_now, v_now, p_expires_at,
        p_expires_at, 'api_key', 'api_key', v_now, v_now
    )
    RETURNING * INTO v_key_session;

    INSERT INTO mesh.api_key (
        public_id, deployment_id, workspace_id, owner_kind, principal_id,
        account_session_id, created_by_session_id, name, created_at, expires_at, access
    ) VALUES (
        p_key_public_id, v_actor_session.deployment_id, v_workspace, 'principal',
        v_actor_session.principal_id, v_key_session.id, v_actor_session.id,
        p_name, v_now, p_expires_at, 'read_write'
    )
    RETURNING * INTO v_key;

    RETURN pg_catalog.jsonb_build_object(
        'key', mesh_ops.api_key_document_internal_v1(
            v_key, v_key_session, p_workspace_public_id, p_principal_public_id, NULL, v_now
        )
    );
END;
$function$;

CREATE OR REPLACE FUNCTION mesh_ops.create_api_key_v3(p_session_public_id uuid, p_deployment_public_id uuid, p_principal_public_id uuid, p_identity_subject_public_id uuid, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id uuid, p_key_public_id uuid, p_key_session_public_id uuid, p_name text, p_expires_at timestamp with time zone, p_digest_algorithm text, p_digest_key_id text, p_digest bytea, p_change_public_id uuid, p_access text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog'
 SET join_collapse_limit TO '1'
 SET from_collapse_limit TO '1'
 SET plan_cache_mode TO 'force_generic_plan'
AS $function$
DECLARE
    v_now TIMESTAMPTZ := pg_catalog.transaction_timestamp();
    v_workspace BIGINT;
    v_actor_session mesh.account_session%ROWTYPE;
    v_actor RECORD;
    v_workspace_count BIGINT;
    v_principal_count BIGINT;
    v_key_session mesh.account_session%ROWTYPE;
    v_key mesh.api_key%ROWTYPE;
BEGIN
    IF p_access IS NULL OR p_access NOT IN ('read', 'read_write') THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'API key access is invalid';
    END IF;
    IF NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_session_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_deployment_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_principal_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_identity_subject_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_workspace_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_key_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_key_session_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_change_public_id)
        OR p_key_public_id = p_key_session_public_id
        OR p_key_session_public_id = p_session_public_id
        OR p_session_version IS NULL OR p_session_version <= 0
        OR p_principal_authority_generation IS NULL OR p_principal_authority_generation <= 0
        OR p_account_session_generation IS NULL OR p_account_session_generation <= 0
        OR p_provider_generation IS NULL OR p_provider_generation <= 0
        OR p_deployment_recovery_epoch IS NULL OR p_deployment_recovery_epoch <= 0
        OR p_name IS NULL OR pg_catalog.char_length(p_name) NOT BETWEEN 1 AND 64
        OR p_name <> pg_catalog.btrim(p_name) OR p_name ~ '[[:cntrl:]]'
        OR p_expires_at IS NULL OR NOT pg_catalog.isfinite(p_expires_at)
        OR p_expires_at < v_now + INTERVAL '7 days'
        OR p_expires_at > v_now + INTERVAL '365 days'
        OR p_digest_algorithm IS DISTINCT FROM 'hmac-sha256-v1'
        OR p_digest_key_id IS NULL OR pg_catalog.char_length(p_digest_key_id) NOT BETWEEN 1 AND 128
        OR p_digest_key_id <> pg_catalog.btrim(p_digest_key_id)
        OR p_digest_key_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]*$'
        OR p_digest IS NULL OR pg_catalog.octet_length(p_digest) <> 32
        OR p_digest = pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex') THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid API key creation input';
    END IF;

    v_workspace := mesh_ops.enter_workspace_management_scope_v1(p_workspace_public_id);
    IF v_workspace IS NULL OR NOT mesh_ops.session_bound_to_workspace_v1(p_session_public_id, v_workspace) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key creation is not authorized';
    END IF;

    -- Lock order: workspace -> actor_session -> account -> route -> membership
    -- -> advisory quota locks (Workspace, then person).
    PERFORM 1 FROM mesh.workspace AS workspace
    WHERE workspace.id = v_workspace AND workspace.state = 'active' AND workspace.deleted_at IS NULL
    ORDER BY workspace.id FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key creation is not authorized';
    END IF;

    SELECT session.* INTO v_actor_session
    FROM mesh.account_session AS session
    WHERE session.public_id = p_session_public_id
      AND session.kind = 'interactive'
      AND session.state = 'active'
      AND session.version = p_session_version
      AND session.login_workspace_id = v_workspace
    ORDER BY session.id FOR SHARE;
    IF v_actor_session.id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key creation is not authorized';
    END IF;

    PERFORM 1 FROM mesh.account AS account
    WHERE account.deployment_id = v_actor_session.deployment_id
      AND account.principal_id = v_actor_session.principal_id
      AND account.recovery_state = 'verified'
      AND account.session_generation = p_account_session_generation
    ORDER BY account.id FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key creation is not authorized';
    END IF;

    SELECT * INTO v_actor FROM mesh_ops.resolve_account_session_v1(
        p_session_public_id, p_deployment_public_id, p_principal_public_id,
        p_identity_subject_public_id, p_session_version, p_principal_authority_generation,
        p_account_session_generation, p_provider_generation, p_deployment_recovery_epoch, v_now
    );
    IF NOT FOUND OR v_actor.deployment_id <> v_actor_session.deployment_id
        OR v_actor.principal_id <> v_actor_session.principal_id THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key creation is not authorized';
    END IF;

    PERFORM 1 FROM mesh.workspace_identity_provider AS route
    WHERE route.deployment_id = v_actor_session.deployment_id
      AND route.workspace_id = v_workspace
      AND route.identity_provider_id = v_actor_session.identity_provider_id
      AND route.identity_provider_client_id = v_actor_session.identity_provider_client_id
      AND route.state = 'active' AND route.deleted_at IS NULL
      AND route.organization_digest_algorithm IS NULL
      AND route.organization_digest_key_id IS NULL
      AND route.organization_digest IS NULL
      AND (route.minimum_assurance IS NULL OR route.minimum_assurance = v_actor_session.acr)
    ORDER BY route.id FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key creation is not authorized';
    END IF;

    PERFORM 1 FROM mesh.workspace_membership AS membership
    WHERE membership.deployment_id = v_actor_session.deployment_id
      AND membership.workspace_id = v_workspace
      AND membership.principal_id = v_actor_session.principal_id
      AND membership.state = 'active'
      AND membership.valid_from <= v_now
      AND (membership.expires_at IS NULL OR membership.expires_at > v_now)
    ORDER BY membership.id FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key creation is not authorized';
    END IF;


    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('mesh.api_key.quota', v_workspace)
    );
    -- A person's limit counts every Workspace: serialized per person, after
    -- the Workspace lock (schema 329, TD-CORE-167).
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('mesh.api_key.principal_quota', v_actor_session.principal_id)
    );

    SELECT pg_catalog.count(*)
    INTO v_workspace_count
    FROM mesh.account_session AS session
    WHERE session.login_workspace_id = v_workspace
      AND session.state = 'api_key'
      AND session.absolute_expires_at > v_now;

    v_principal_count := mesh_ops.count_principal_live_api_keys_internal_v1(
        v_actor_session.deployment_id, v_actor_session.principal_id, v_now);
    IF v_principal_count >= 20 THEN
        RAISE EXCEPTION USING ERRCODE = 'MTA21', MESSAGE = 'principal API key limit reached';
    END IF;
    IF v_workspace_count >= 500 THEN
        RAISE EXCEPTION USING ERRCODE = 'MTA21', MESSAGE = 'Workspace API key limit reached';
    END IF;

    PERFORM pg_catalog.set_config('mesh.change_public_id', p_change_public_id::TEXT, TRUE);


    -- The key Session carries its creator's sign-in time and assurance.
    INSERT INTO mesh.account_session (
        public_id, deployment_id, principal_id, identity_provider_id, identity_subject_id,
        identity_provider_client_id, login_workspace_id, token_digest_algorithm,
        token_digest_key_id, token_digest, provider_generation, authentication_time,
        acr, amr, principal_authority_generation, account_session_generation,
        deployment_recovery_epoch, issued_at, last_used_at, idle_expires_at,
        absolute_expires_at, state, kind, created_at, updated_at
    ) VALUES (
        p_key_session_public_id, v_actor_session.deployment_id, v_actor_session.principal_id,
        v_actor_session.identity_provider_id, v_actor_session.identity_subject_id,
        v_actor_session.identity_provider_client_id, v_workspace, p_digest_algorithm,
        p_digest_key_id, p_digest, v_actor_session.provider_generation,
        v_actor_session.authentication_time, v_actor_session.acr, v_actor_session.amr,
        v_actor_session.principal_authority_generation, v_actor_session.account_session_generation,
        v_actor_session.deployment_recovery_epoch, v_now, v_now, p_expires_at,
        p_expires_at, 'api_key', 'api_key', v_now, v_now
    )
    RETURNING * INTO v_key_session;

    INSERT INTO mesh.api_key (
        public_id, deployment_id, workspace_id, owner_kind, principal_id,
        account_session_id, created_by_session_id, name, created_at, expires_at, access
    ) VALUES (
        p_key_public_id, v_actor_session.deployment_id, v_workspace, 'principal',
        v_actor_session.principal_id, v_key_session.id, v_actor_session.id,
        p_name, v_now, p_expires_at, p_access
    )
    RETURNING * INTO v_key;

    RETURN pg_catalog.jsonb_build_object(
        'key', mesh_ops.api_key_with_access_internal_v1(mesh_ops.api_key_document_internal_v1(
            v_key, v_key_session, p_workspace_public_id, p_principal_public_id, NULL, v_now
        ))
    );
END;
$function$;

CREATE OR REPLACE FUNCTION mesh_ops.issue_enrollment_key_v1(p_session_public_id uuid, p_deployment_public_id uuid, p_principal_public_id uuid, p_identity_subject_public_id uuid, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id uuid, p_network_public_id uuid, p_key_public_id uuid, p_digest_key_id text, p_token_digest bytea, p_token_fingerprint bytea, p_key_lifetime_seconds bigint, p_device_lifetime_seconds bigint, p_device_never_expires boolean, p_description text, p_change_public_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
DECLARE
    v_scope RECORD;
    v_grant RECORD;
    v_now TIMESTAMPTZ := pg_catalog.transaction_timestamp();
    v_issuer BIGINT;
    v_profile BIGINT;
    v_usable BIGINT;
    v_credential mesh.enrollment_credential%ROWTYPE;
    v_revision BIGINT;
    v_api_key BIGINT;
    v_key_expires_at TIMESTAMPTZ;
    v_remaining BIGINT;
    v_key_lifetime BIGINT := p_key_lifetime_seconds;
    v_device_lifetime BIGINT := p_device_lifetime_seconds;
BEGIN
    PERFORM mesh_ops.bind_actor_credential_internal_v1(p_session_public_id);
    IF p_key_public_id IS NULL OR pg_catalog.get_byte(pg_catalog.uuid_send(p_key_public_id), 6) >> 4 <> 7
        OR p_change_public_id IS NULL
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_change_public_id), 6) >> 4 <> 7
        OR p_digest_key_id IS NULL OR p_token_digest IS NULL OR p_token_fingerprint IS NULL
        OR p_key_lifetime_seconds IS NULL OR p_key_lifetime_seconds NOT BETWEEN 300 AND 2592000
        OR p_device_never_expires IS NULL
        OR (p_device_never_expires AND p_device_lifetime_seconds IS NOT NULL)
        OR (NOT p_device_never_expires AND (p_device_lifetime_seconds IS NULL
            OR p_device_lifetime_seconds NOT BETWEEN 3600 AND 15552000))
        OR p_deployment_recovery_epoch IS NULL OR p_deployment_recovery_epoch <= 0 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'enrollment key request is invalid';
    END IF;
    SELECT * INTO v_scope FROM mesh_ops.network_member_scope_internal_v1(
        p_session_public_id, p_workspace_public_id, p_network_public_id);
    IF v_scope.network_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'enrollment key issue is not authorized: scope';
    END IF;
    SELECT * INTO v_grant FROM mesh_ops.resolve_network_permission_v2(
        p_session_public_id, p_deployment_public_id, p_principal_public_id,
        p_identity_subject_public_id, p_session_version, p_principal_authority_generation,
        p_account_session_generation, p_provider_generation, p_deployment_recovery_epoch,
        p_workspace_public_id, p_network_public_id, 'enrollment_credential.issue', v_now
    ) LIMIT 1;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'enrollment key issue is not authorized: permission';
    END IF;
    SELECT principal.id INTO v_issuer FROM mesh.principal AS principal
    JOIN mesh.deployment AS deployment ON deployment.id = principal.deployment_id
    WHERE principal.deployment_id = v_scope.deployment_id AND principal.public_id = p_principal_public_id
      AND principal.kind = 'account' AND principal.state = 'active' AND principal.deleted_at IS NULL
      AND deployment.recovery_epoch = p_deployment_recovery_epoch;
    IF v_issuer IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'enrollment key issue is not authorized: issuer';
    END IF;

    -- Schema 327: an API key issues only Enrollment keys, and Devices, that
    -- end no later than itself.
    SELECT key_of.api_key_id, key_of.absolute_expires_at INTO v_api_key, v_key_expires_at
    FROM mesh_ops.api_key_of_session_internal_v1(p_session_public_id) AS key_of;
    IF v_api_key IS NOT NULL THEN
        v_remaining := pg_catalog.floor(pg_catalog.date_part('epoch', v_key_expires_at - v_now))::BIGINT;
        -- A Device lives its lifetime from when it enrolls, which can be as
        -- late as the Enrollment key's end: both together fit the API key's
        -- remaining life (at least 300 s of key and 3600 s of Device).
        IF p_device_never_expires OR v_remaining < 3900 THEN
            RAISE EXCEPTION USING ERRCODE = '22023',
                MESSAGE = 'an API key issues only Enrollment keys and Devices that end with it';
        END IF;
        -- Devices first: an Enrollment key needs a short life, a Device a long
        -- one.
        v_device_lifetime := LEAST(p_device_lifetime_seconds, v_remaining - 300);
        v_key_lifetime := LEAST(p_key_lifetime_seconds, v_remaining - v_device_lifetime);
    END IF;

    PERFORM pg_catalog.set_config('mesh.change_public_id', p_change_public_id::TEXT, TRUE);
    INSERT INTO mesh.enrollment_profile (
        public_id, workspace_id, network_id, created_by_principal_id, display_name, name_key,
        node_lifetime_seconds, ephemeral_mode, credential_use_policy, credential_max_uses, state,
        interactive_authorization_enabled, created_at, updated_at
    ) VALUES (
        pg_catalog.uuidv7(), v_scope.workspace_id, v_scope.network_id, v_issuer, 'Enrollment keys',
        'enrollment-keys', 15552000, 'persistent', 'bounded', 1, 'active', FALSE, v_now, v_now
    )
    ON CONFLICT (workspace_id, network_id) WHERE name_key = 'enrollment-keys' AND deleted_at IS NULL
    DO NOTHING;
    -- Keys of one Network are serialized by their profile's row lock.
    SELECT profile.id INTO v_profile FROM mesh.enrollment_profile AS profile
    WHERE profile.workspace_id = v_scope.workspace_id AND profile.network_id = v_scope.network_id
      AND profile.name_key = 'enrollment-keys' AND profile.deleted_at IS NULL
      AND profile.state = 'active' AND profile.ephemeral_mode = 'persistent'
      AND profile.credential_use_policy = 'bounded' AND profile.credential_max_uses = 1
      AND NOT profile.interactive_authorization_enabled
    FOR UPDATE;
    IF v_profile IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'the Network''s enrollment key profile is not usable';
    END IF;
    SELECT pg_catalog.count(*) INTO v_usable FROM (
        SELECT 1 FROM mesh.enrollment_credential AS credential
        WHERE credential.workspace_id = v_scope.workspace_id AND credential.network_id = v_scope.network_id
          AND credential.enrollment_profile_id = v_profile AND credential.state = 'active'
          AND credential.deleted_at IS NULL AND credential.use_limit_kind = 'bounded'
          AND credential.used_count < credential.max_uses AND credential.expires_at > v_now
        LIMIT 100
    ) AS usable;
    IF v_usable >= 100 THEN
        RAISE EXCEPTION USING ERRCODE = 'MTE02', MESSAGE = 'the Network already has 100 usable enrollment keys';
    END IF;

    INSERT INTO mesh.enrollment_credential (
        public_id, workspace_id, network_id, enrollment_profile_id, issuer_principal_id,
        digest_algorithm, digest_key_id, token_digest, token_fingerprint, issued_recovery_epoch,
        use_limit_kind, max_uses, used_count, valid_from, expires_at, state,
        device_lifetime_seconds, device_never_expires, description, created_at, updated_at,
        created_by_api_key_id
    ) VALUES (
        p_key_public_id, v_scope.workspace_id, v_scope.network_id, v_profile, v_issuer,
        'hmac-sha256-v1', p_digest_key_id, p_token_digest, p_token_fingerprint, p_deployment_recovery_epoch,
        'bounded', 1, 0, v_now, v_now + pg_catalog.make_interval(secs => v_key_lifetime), 'active',
        v_device_lifetime, p_device_never_expires, NULLIF(p_description, ''), v_now, v_now,
        v_api_key
    )
    RETURNING * INTO v_credential;
    SELECT revision.network_revision INTO STRICT v_revision FROM mesh_ops.network_revision AS revision
    WHERE revision.workspace_id = v_scope.workspace_id AND revision.network_id = v_scope.network_id;

    RETURN pg_catalog.jsonb_build_object(
        'network_id', p_network_public_id,
        'network_revision', v_revision,
        'key', mesh_ops.enrollment_key_document_internal_v1(v_credential),
        'authority', mesh_ops.enrollment_key_authority_internal_v1(
            v_grant.role_binding_public_id, v_grant.role_definition_public_id,
            v_grant.binding_authority_generation, v_grant.membership_authority_generation,
            v_grant.workspace_owner_authority_generation)
    );
END;
$function$;

CREATE OR REPLACE FUNCTION mesh_ops.revoke_enrollment_key_v1(p_session_public_id uuid, p_deployment_public_id uuid, p_principal_public_id uuid, p_identity_subject_public_id uuid, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id uuid, p_network_public_id uuid, p_key_public_id uuid, p_change_public_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
DECLARE
    v_scope RECORD;
    v_grant RECORD;
    v_now TIMESTAMPTZ := pg_catalog.transaction_timestamp();
    v_before mesh.enrollment_credential%ROWTYPE;
    v_after mesh.enrollment_credential%ROWTYPE;
    v_revision BIGINT;
BEGIN
    PERFORM mesh_ops.bind_actor_credential_internal_v1(p_session_public_id);
    IF p_key_public_id IS NULL OR p_change_public_id IS NULL
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_change_public_id), 6) >> 4 <> 7 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'enrollment key revocation is invalid';
    END IF;
    SELECT * INTO v_scope FROM mesh_ops.network_member_scope_internal_v1(
        p_session_public_id, p_workspace_public_id, p_network_public_id);
    IF v_scope.network_id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'enrollment key revocation is not authorized';
    END IF;
    SELECT * INTO v_grant FROM mesh_ops.resolve_network_permission_v2(
        p_session_public_id, p_deployment_public_id, p_principal_public_id,
        p_identity_subject_public_id, p_session_version, p_principal_authority_generation,
        p_account_session_generation, p_provider_generation, p_deployment_recovery_epoch,
        p_workspace_public_id, p_network_public_id, 'enrollment_credential.revoke', v_now
    ) LIMIT 1;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'enrollment key revocation is not authorized';
    END IF;
    SELECT credential.* INTO v_before FROM mesh.enrollment_credential AS credential
    JOIN mesh.enrollment_profile AS profile
      ON profile.workspace_id = credential.workspace_id AND profile.network_id = credential.network_id
     AND profile.id = credential.enrollment_profile_id
    WHERE credential.workspace_id = v_scope.workspace_id AND credential.network_id = v_scope.network_id
      AND credential.public_id = p_key_public_id AND profile.name_key = 'enrollment-keys'
      AND credential.deleted_at IS NULL
    FOR UPDATE OF credential;
    IF v_before.id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'P0002', MESSAGE = 'enrollment key is unavailable';
    END IF;
    IF v_before.state <> 'active' THEN
        RAISE EXCEPTION USING ERRCODE = 'MTE01', MESSAGE = 'enrollment key is already revoked';
    END IF;
    IF v_before.used_count > 0 THEN
        RAISE EXCEPTION USING ERRCODE = 'MTE03', MESSAGE = 'enrollment key already enrolled its Device';
    END IF;
    PERFORM pg_catalog.set_config('mesh.change_public_id', p_change_public_id::TEXT, TRUE);
    UPDATE mesh.enrollment_credential AS credential
    SET state = 'revoked', revoked_at = GREATEST(v_now, credential.valid_from),
        version = credential.version + 1, updated_at = GREATEST(v_now, credential.updated_at)
    WHERE credential.id = v_before.id
    RETURNING * INTO v_after;
    SELECT revision.network_revision INTO STRICT v_revision FROM mesh_ops.network_revision AS revision
    WHERE revision.workspace_id = v_scope.workspace_id AND revision.network_id = v_scope.network_id;

    RETURN pg_catalog.jsonb_build_object(
        'network_id', p_network_public_id,
        'network_revision', v_revision,
        'before', mesh_ops.enrollment_key_document_internal_v1(v_before),
        'key', mesh_ops.enrollment_key_document_internal_v1(v_after),
        'authority', mesh_ops.enrollment_key_authority_internal_v1(
            v_grant.role_binding_public_id, v_grant.role_definition_public_id,
            v_grant.binding_authority_generation, v_grant.membership_authority_generation,
            v_grant.workspace_owner_authority_generation)
    );
END;
$function$;

CREATE OR REPLACE FUNCTION mesh_ops.revoke_api_key_v1(p_session_public_id uuid, p_deployment_public_id uuid, p_principal_public_id uuid, p_identity_subject_public_id uuid, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id uuid, p_member_public_id uuid, p_key_public_id uuid, p_change_public_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog'
 SET join_collapse_limit TO '1'
 SET from_collapse_limit TO '1'
 SET plan_cache_mode TO 'force_generic_plan'
AS $function$
DECLARE
    v_now TIMESTAMPTZ := pg_catalog.transaction_timestamp();
    v_workspace BIGINT;
    v_owner BIGINT;
    v_caller_kind TEXT;
    v_actor RECORD;
    v_actor_acr TEXT;
    v_grant RECORD;
    v_member BIGINT;
    v_membership mesh.workspace_membership%ROWTYPE;
    v_key mesh.api_key%ROWTYPE;
    v_key_session mesh.account_session%ROWTYPE;
    v_last_used TIMESTAMPTZ;
    v_target_principal_public_id UUID;
    v_revoked_by TEXT;
    v_authority JSONB;
BEGIN
    PERFORM mesh_ops.bind_actor_credential_internal_v1(p_session_public_id);
    IF NOT mesh_ops.is_uuid_v7_internal_v1(p_session_public_id)
        OR NOT mesh_ops.is_uuid_v7_internal_v1(p_deployment_public_id)
        OR NOT mesh_ops.is_uuid_v7_internal_v1(p_principal_public_id)
        OR NOT mesh_ops.is_uuid_v7_internal_v1(p_identity_subject_public_id)
        OR NOT mesh_ops.is_uuid_v7_internal_v1(p_workspace_public_id)
        OR NOT mesh_ops.is_uuid_v7_internal_v1(p_key_public_id)
        OR NOT mesh_ops.is_uuid_v7_internal_v1(p_change_public_id)
        OR (p_member_public_id IS NOT NULL AND NOT mesh_ops.is_uuid_v7_internal_v1(p_member_public_id))
        OR p_session_version IS NULL OR p_session_version <= 0
        OR p_principal_authority_generation IS NULL OR p_principal_authority_generation <= 0
        OR p_account_session_generation IS NULL OR p_account_session_generation <= 0
        OR p_provider_generation IS NULL OR p_provider_generation <= 0
        OR p_deployment_recovery_epoch IS NULL OR p_deployment_recovery_epoch <= 0 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid API key revocation input';
    END IF;

    v_workspace := mesh_ops.enter_workspace_management_scope_v1(p_workspace_public_id);
    IF v_workspace IS NULL OR NOT mesh_ops.session_bound_to_workspace_v1(p_session_public_id, v_workspace) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key revocation is not authorized';
    END IF;

    IF p_member_public_id IS NOT NULL THEN
        -- Path 3: manager revoking a member's key (always human-only).
        SELECT workspace.owner_principal_id INTO v_owner FROM mesh.workspace AS workspace
        WHERE workspace.id = v_workspace AND workspace.state = 'active' AND workspace.deleted_at IS NULL
        FOR NO KEY UPDATE;
        IF v_owner IS NULL THEN
            RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key revocation is not authorized';
        END IF;

        SELECT * INTO v_actor FROM mesh_ops.resolve_account_session_v1(
            p_session_public_id, p_deployment_public_id, p_principal_public_id,
            p_identity_subject_public_id, p_session_version, p_principal_authority_generation,
            p_account_session_generation, p_provider_generation, p_deployment_recovery_epoch, v_now
        );
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key revocation is not authorized';
        END IF;

        SELECT * INTO v_grant FROM mesh_ops.resolve_workspace_permission_v1(
            p_session_public_id, p_deployment_public_id, p_principal_public_id,
            p_identity_subject_public_id, p_session_version, p_principal_authority_generation,
            p_account_session_generation, p_provider_generation, p_deployment_recovery_epoch,
            p_workspace_public_id, 'member.manage', v_now
        ) LIMIT 1;
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key revocation is not authorized';
        END IF;

        SELECT principal.id INTO v_member FROM mesh.principal AS principal
        WHERE principal.deployment_id = v_actor.deployment_id
          AND principal.public_id = p_member_public_id
          AND principal.kind = 'account' AND principal.deleted_at IS NULL;
        SELECT membership.* INTO v_membership FROM mesh.workspace_membership AS membership
        WHERE membership.workspace_id = v_workspace AND membership.principal_id = v_member
          AND membership.state <> 'revoked'
        FOR SHARE;
        IF v_membership.id IS NULL THEN
            RAISE EXCEPTION USING ERRCODE = 'P0002', MESSAGE = 'Workspace member is unavailable';
        END IF;
        IF v_member = v_owner OR v_member = v_actor.principal_id THEN
            RAISE EXCEPTION USING ERRCODE = 'MTM02', MESSAGE = 'nobody manages the API keys of the owner or themselves';
        END IF;
        IF EXISTS (
            SELECT 1 FROM mesh.workspace_role_assignment AS assignment
            JOIN mesh.builtin_role AS role ON role.role_key = assignment.role_key
            WHERE assignment.workspace_id = v_workspace AND assignment.workspace_membership_id = v_membership.id
              AND assignment.state = 'active'
              AND NOT (role.assignable_by && mesh_ops.workspace_role_assigners_v1(v_workspace, v_actor.principal_id, v_now))
        ) THEN
            RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'the member holds a role beyond the delegation ceiling';
        END IF;

        SELECT key_row.* INTO v_key FROM mesh.api_key AS key_row
        WHERE key_row.workspace_id = v_workspace
          AND key_row.principal_id = v_member
          AND key_row.public_id = p_key_public_id;
        IF v_key.id IS NULL THEN
            RAISE EXCEPTION USING ERRCODE = 'P0002', MESSAGE = 'API key is unavailable';
        END IF;
        SELECT session.* INTO STRICT v_key_session FROM mesh.account_session AS session
        WHERE session.id = v_key.account_session_id
        FOR UPDATE;

        v_target_principal_public_id := p_member_public_id;
        v_revoked_by := 'manager';
        v_authority := pg_catalog.jsonb_strip_nulls(pg_catalog.jsonb_build_object(
            'binding_id', v_grant.role_binding_public_id,
            'role_id', v_grant.role_definition_public_id,
            'binding_generation', COALESCE(v_grant.binding_authority_generation, 0),
            'membership_generation', COALESCE(v_grant.membership_authority_generation, 0),
            'owner_generation', COALESCE(v_grant.workspace_owner_authority_generation, 0)
        ));
    ELSE
        SELECT session.kind INTO v_caller_kind FROM mesh.account_session AS session
        WHERE session.public_id = p_session_public_id;
        IF v_caller_kind IS NULL THEN
            RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key revocation is not authorized';
        END IF;

        PERFORM 1 FROM mesh.workspace AS workspace
        WHERE workspace.id = v_workspace AND workspace.state = 'active' AND workspace.deleted_at IS NULL
        FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key revocation is not authorized';
        END IF;

        IF v_caller_kind = 'interactive' THEN
            -- Path 1: key owner revoking from an interactive Session.
            -- Do not lock the actor's Session so we never lock two Sessions out of id order.
            SELECT * INTO v_actor FROM mesh_ops.resolve_account_session_v1(
                p_session_public_id, p_deployment_public_id, p_principal_public_id,
                p_identity_subject_public_id, p_session_version, p_principal_authority_generation,
                p_account_session_generation, p_provider_generation, p_deployment_recovery_epoch, v_now
            );
            IF NOT FOUND THEN
                RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key revocation is not authorized';
            END IF;

            SELECT session.acr INTO v_actor_acr FROM mesh.account_session AS session
            WHERE session.public_id = p_session_public_id;
            IF NOT EXISTS (
                SELECT 1 FROM mesh.workspace_identity_provider AS route
                WHERE route.deployment_id = v_actor.deployment_id
                  AND route.workspace_id = v_workspace
                  AND route.identity_provider_id = v_actor.identity_provider_id
                  AND route.identity_provider_client_id = v_actor.identity_provider_client_id
                  AND route.state = 'active' AND route.deleted_at IS NULL
                  AND route.organization_digest_algorithm IS NULL
                  AND route.organization_digest_key_id IS NULL
                  AND route.organization_digest IS NULL
                  AND (route.minimum_assurance IS NULL OR route.minimum_assurance = v_actor_acr)
            ) OR NOT EXISTS (
                SELECT 1 FROM mesh.workspace_membership AS membership
                WHERE membership.deployment_id = v_actor.deployment_id
                  AND membership.workspace_id = v_workspace
                  AND membership.principal_id = v_actor.principal_id
                  AND membership.state = 'active'
                  AND membership.valid_from <= v_now
                  AND (membership.expires_at IS NULL OR membership.expires_at > v_now)
            ) THEN
                RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key revocation is not authorized';
            END IF;

            SELECT key_row.* INTO v_key FROM mesh.api_key AS key_row
            WHERE key_row.workspace_id = v_workspace
              AND key_row.principal_id = v_actor.principal_id
              AND key_row.public_id = p_key_public_id;
            IF v_key.id IS NULL THEN
                RAISE EXCEPTION USING ERRCODE = 'P0002', MESSAGE = 'API key is unavailable';
            END IF;
            SELECT session.* INTO STRICT v_key_session FROM mesh.account_session AS session
            WHERE session.id = v_key.account_session_id
            FOR UPDATE;

            v_target_principal_public_id := p_principal_public_id;
            v_revoked_by := 'owner';
        ELSIF v_caller_kind = 'api_key' THEN
            -- Path 2: API key self-revocation. Lock caller's Session FOR UPDATE first
            -- (no SHARE -> UPDATE upgrade, matches session -> account lock order).
            SELECT session.* INTO v_key_session FROM mesh.account_session AS session
            WHERE session.public_id = p_session_public_id
            FOR UPDATE;

            IF v_key_session.id IS NULL
                OR v_key_session.kind <> 'api_key'
                OR v_key_session.state <> 'api_key'
                OR v_key_session.login_workspace_id <> v_workspace
                OR v_key_session.version <> p_session_version
                OR v_key_session.principal_authority_generation <> p_principal_authority_generation
                OR v_key_session.account_session_generation <> p_account_session_generation
                OR v_key_session.provider_generation <> p_provider_generation
                OR v_key_session.deployment_recovery_epoch <> p_deployment_recovery_epoch
                OR v_key_session.authentication_time > v_now
                OR v_key_session.idle_expires_at <= v_now
                OR v_key_session.absolute_expires_at <= v_now THEN
                RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key revocation is not authorized';
            END IF;

            IF NOT EXISTS (
                SELECT 1
                FROM mesh.deployment AS deployment
                JOIN mesh.principal AS principal
                  ON principal.deployment_id = deployment.id AND principal.id = v_key_session.principal_id
                JOIN mesh.account AS account
                  ON account.deployment_id = deployment.id AND account.principal_id = principal.id
                JOIN mesh.identity_subject AS subject
                  ON subject.deployment_id = deployment.id
                 AND subject.identity_provider_id = v_key_session.identity_provider_id
                 AND subject.principal_id = principal.id
                 AND subject.id = v_key_session.identity_subject_id
                JOIN mesh.identity_provider AS provider
                  ON provider.deployment_id = deployment.id AND provider.id = v_key_session.identity_provider_id
                JOIN mesh.identity_provider_client AS client
                  ON client.deployment_id = deployment.id
                 AND client.identity_provider_id = provider.id
                 AND client.id = v_key_session.identity_provider_client_id
                JOIN mesh.workspace_identity_provider AS route
                  ON route.deployment_id = deployment.id AND route.workspace_id = v_workspace
                 AND route.identity_provider_id = provider.id
                 AND route.identity_provider_client_id = client.id
                JOIN mesh.workspace_membership AS membership
                  ON membership.deployment_id = deployment.id AND membership.workspace_id = v_workspace
                 AND membership.principal_id = principal.id
                WHERE deployment.id = v_key_session.deployment_id
                  AND deployment.installation_public_id = p_deployment_public_id
                  AND deployment.state = 'active' AND deployment.recovery_state = 'verified'
                  AND deployment.recovery_epoch = p_deployment_recovery_epoch AND deployment.deleted_at IS NULL
                  AND principal.public_id = p_principal_public_id
                  AND principal.kind = 'account' AND principal.state = 'active'
                  AND principal.authority_generation = p_principal_authority_generation
                  AND principal.deleted_at IS NULL
                  AND account.recovery_state = 'verified'
                  AND account.session_generation = p_account_session_generation
                  AND subject.public_id = p_identity_subject_public_id
                  AND subject.state = 'active' AND subject.deleted_at IS NULL
                  AND provider.state = 'active' AND provider.recovery_state = 'verified'
                  AND provider.current_generation = p_provider_generation AND provider.deleted_at IS NULL
                  AND client.state = 'active' AND client.deleted_at IS NULL
                  AND route.state = 'active' AND route.deleted_at IS NULL
                  AND route.organization_digest_algorithm IS NULL
                  AND route.organization_digest_key_id IS NULL AND route.organization_digest IS NULL
                  AND (route.minimum_assurance IS NULL OR route.minimum_assurance = v_key_session.acr)
                  AND membership.state = 'active' AND membership.valid_from <= v_now
                  AND (membership.expires_at IS NULL OR membership.expires_at > v_now)
            ) THEN
                RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key revocation is not authorized';
            END IF;

            -- Resolve only the caller's own key; never probe p_key_public_id first (no IDOR oracle).
            SELECT key_row.* INTO v_key FROM mesh.api_key AS key_row
            WHERE key_row.account_session_id = v_key_session.id
              AND key_row.workspace_id = v_workspace
              AND key_row.principal_id = v_key_session.principal_id;
            IF v_key.id IS NULL THEN
                RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key revocation is not authorized';
            END IF;
            IF v_key.public_id <> p_key_public_id THEN
                RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key may only revoke itself';
            END IF;

            v_target_principal_public_id := p_principal_public_id;
            v_revoked_by := 'self_key';
        ELSE
            RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key revocation is not authorized';
        END IF;
    END IF;

    IF v_key_session.state <> 'api_key' THEN
        RAISE EXCEPTION USING ERRCODE = 'MTA22', MESSAGE = 'API key is already ended';
    END IF;
    IF v_key_session.absolute_expires_at <= v_now THEN
        RAISE EXCEPTION USING ERRCODE = 'MTA22', MESSAGE = 'API key has expired';
    END IF;

    PERFORM pg_catalog.set_config('mesh.change_public_id', p_change_public_id::TEXT, TRUE);

    UPDATE mesh.account_session AS session
    SET state = 'revoked',
        ended_at = GREATEST(v_now, session.issued_at),
        end_reason = 'api_key_revoked',
        version = session.version + 1,
        updated_at = GREATEST(v_now, session.updated_at)
    WHERE session.id = v_key_session.id
    RETURNING * INTO v_key_session;

    SELECT usage.last_used_at INTO v_last_used FROM mesh.api_key_usage AS usage
    WHERE usage.api_key_id = v_key.id;

    RETURN pg_catalog.jsonb_build_object(
        'key', mesh_ops.api_key_document_internal_v1(
            v_key, v_key_session, p_workspace_public_id, v_target_principal_public_id, v_last_used, v_now
        ),
        'session_id', v_key_session.public_id,
        'session_version', v_key_session.version,
        'revoked_by', v_revoked_by
    ) || CASE
        WHEN v_authority IS NOT NULL THEN pg_catalog.jsonb_build_object('authority', v_authority)
        ELSE '{}'::JSONB
    END;
END;
$function$;

CREATE OR REPLACE FUNCTION mesh_ops.extend_device_v1(p_session_public_id uuid, p_deployment_public_id uuid, p_principal_public_id uuid, p_identity_subject_public_id uuid, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id uuid, p_network_public_id uuid, p_device_public_id uuid, p_expected_version bigint, p_extension_seconds bigint, p_change_public_id uuid, p_evaluated_at timestamp with time zone)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
DECLARE
    v_workspace BIGINT := mesh_ops.current_workspace_id();
    v_network BIGINT := mesh_ops.current_network_id();
    v_grant RECORD;
    v_device mesh.device%ROWTYPE;
    v_before JSONB;
    v_now TIMESTAMPTZ := pg_catalog.transaction_timestamp();
    v_expires_at TIMESTAMPTZ;
    v_key_limit TIMESTAMPTZ;
    v_network_revision BIGINT;
    v_inventory_revision BIGINT;
    v_group_revision BIGINT;
BEGIN
    IF v_workspace IS NULL OR v_network IS NULL
        OR p_device_public_id IS NULL OR p_expected_version IS NULL OR p_expected_version < 1
        OR p_extension_seconds IS NULL OR p_extension_seconds NOT BETWEEN 3600 AND 604800
        OR p_extension_seconds % 60 <> 0
        OR p_change_public_id IS NULL OR p_evaluated_at IS NULL
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_change_public_id), 6) >> 4 <> 7 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'Device extension is invalid';
    END IF;
    SELECT * INTO v_grant FROM mesh_ops.resolve_network_permission_v2(
        p_session_public_id, p_deployment_public_id, p_principal_public_id,
        p_identity_subject_public_id, p_session_version, p_principal_authority_generation,
        p_account_session_generation, p_provider_generation, p_deployment_recovery_epoch,
        p_workspace_public_id, p_network_public_id, 'device.manage', pg_catalog.transaction_timestamp()
    ) LIMIT 1;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Device extension is not authorized';
    END IF;

    -- Serializes with registration, publication and other map inputs.
    PERFORM 1 FROM mesh_ops.network_revision AS revision
    WHERE revision.workspace_id = v_workspace AND revision.network_id = v_network
    FOR UPDATE;
    SELECT * INTO v_device FROM mesh.device AS device
    WHERE device.workspace_id = v_workspace AND device.network_id = v_network
      AND device.public_id = p_device_public_id AND device.deleted_at IS NULL
    FOR UPDATE;
    IF v_device.id IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'P0002', MESSAGE = 'Device is unavailable';
    END IF;
    IF v_device.version <> p_expected_version THEN
        RAISE EXCEPTION USING ERRCODE = '40001', MESSAGE = 'Device changed';
    END IF;
    v_expires_at := v_now + pg_catalog.make_interval(secs => p_extension_seconds);
    -- Schema 329: a Device enrolled through an API key's Enrollment key never
    -- outlives that key, and one whose key has ended is not extended.
    v_key_limit := mesh_ops.api_key_device_limit_internal_v1(v_device.id);
    IF v_key_limit IS NOT NULL THEN
        IF v_key_limit <= v_now THEN
            RAISE EXCEPTION USING ERRCODE = 'MTL01',
                MESSAGE = 'a Device enrolled through an API key that has ended cannot be extended';
        END IF;
        v_expires_at := LEAST(v_expires_at, v_key_limit);
    END IF;
    -- Schema 283: a signed-out Device waits for its owner to sign in.
    IF v_device.state NOT IN ('active', 'suspended') OR v_device.ownership <> 'member'
        OR v_device.signed_out_at IS NOT NULL
        OR v_device.expires_at >= mesh_ops.device_never_expires_v1()
        OR v_device.expires_at > v_now + INTERVAL '1 day'
        OR v_expires_at <= v_device.expires_at THEN
        RAISE EXCEPTION USING ERRCODE = 'MTL01',
            MESSAGE = 'only a member Device that expired or expires within a day can be extended';
    END IF;
    v_before := mesh_ops.device_lifecycle_document_internal_v1(v_device);
    PERFORM pg_catalog.set_config('mesh.change_public_id', p_change_public_id::TEXT, TRUE);
    UPDATE mesh.device SET expires_at = v_expires_at, version = version + 1, updated_at = v_now
    WHERE id = v_device.id RETURNING * INTO v_device;

    UPDATE mesh_ops.network_revision AS revision
    SET network_revision = revision.network_revision + 1,
        inventory_revision = revision.inventory_revision + 1,
        updated_at = v_now
    WHERE revision.workspace_id = v_workspace AND revision.network_id = v_network
    RETURNING revision.network_revision, revision.inventory_revision, revision.group_revision
    INTO v_network_revision, v_inventory_revision, v_group_revision;

    RETURN pg_catalog.jsonb_build_object(
        'before', v_before,
        'after', mesh_ops.device_lifecycle_document_internal_v1(v_device),
        'network_revision', v_network_revision,
        'inventory_revision', v_inventory_revision,
        'group_revision', v_group_revision,
        'role_binding_id', v_grant.role_binding_public_id,
        'permission', 'device.manage'
    );
END;
$function$;

CREATE OR REPLACE FUNCTION mesh_ops.list_api_keys_v1(p_session_public_id uuid, p_deployment_public_id uuid, p_principal_public_id uuid, p_identity_subject_public_id uuid, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id uuid, p_member_public_id uuid, p_after_created_at timestamp with time zone, p_after_public_id uuid, p_limit integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog'
 SET join_collapse_limit TO '1'
 SET from_collapse_limit TO '1'
 SET plan_cache_mode TO 'force_generic_plan'
AS $function$
DECLARE
    v_now TIMESTAMPTZ := pg_catalog.transaction_timestamp();
    v_workspace BIGINT;
    v_owner BIGINT;
    v_actor RECORD;
    v_actor_acr TEXT;
    v_target_principal_id BIGINT;
    v_target_principal_public_id UUID;
    v_membership mesh.workspace_membership%ROWTYPE;
    v_keys JSONB;
    v_has_more BOOLEAN;
BEGIN
    IF NOT mesh_ops.is_uuid_v7_internal_v1(p_session_public_id)
        OR NOT mesh_ops.is_uuid_v7_internal_v1(p_deployment_public_id)
        OR NOT mesh_ops.is_uuid_v7_internal_v1(p_principal_public_id)
        OR NOT mesh_ops.is_uuid_v7_internal_v1(p_identity_subject_public_id)
        OR NOT mesh_ops.is_uuid_v7_internal_v1(p_workspace_public_id)
        OR (p_member_public_id IS NOT NULL AND NOT mesh_ops.is_uuid_v7_internal_v1(p_member_public_id))
        OR (p_after_created_at IS NULL) <> (p_after_public_id IS NULL)
        OR (p_after_created_at IS NOT NULL AND NOT pg_catalog.isfinite(p_after_created_at))
        OR (p_after_public_id IS NOT NULL AND NOT mesh_ops.is_uuid_v7_internal_v1(p_after_public_id))
        OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 10
        OR p_session_version IS NULL OR p_session_version <= 0
        OR p_principal_authority_generation IS NULL OR p_principal_authority_generation <= 0
        OR p_account_session_generation IS NULL OR p_account_session_generation <= 0
        OR p_provider_generation IS NULL OR p_provider_generation <= 0
        OR p_deployment_recovery_epoch IS NULL OR p_deployment_recovery_epoch <= 0 THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid API key list input';
    END IF;

    v_workspace := mesh_ops.enter_workspace_management_scope_v1(p_workspace_public_id);
    IF v_workspace IS NULL OR NOT mesh_ops.session_bound_to_workspace_v1(p_session_public_id, v_workspace) THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key listing is not authorized';
    END IF;

    SELECT workspace.owner_principal_id INTO v_owner FROM mesh.workspace AS workspace
    WHERE workspace.id = v_workspace AND workspace.state = 'active' AND workspace.deleted_at IS NULL;
    IF v_owner IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key listing is not authorized';
    END IF;

    SELECT * INTO v_actor FROM mesh_ops.resolve_account_session_v1(
        p_session_public_id, p_deployment_public_id, p_principal_public_id,
        p_identity_subject_public_id, p_session_version, p_principal_authority_generation,
        p_account_session_generation, p_provider_generation, p_deployment_recovery_epoch, v_now
    );
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key listing is not authorized';
    END IF;

    IF p_member_public_id IS NULL THEN
        SELECT session.acr INTO v_actor_acr FROM mesh.account_session AS session
        WHERE session.public_id = p_session_public_id;
        IF NOT EXISTS (
            SELECT 1 FROM mesh.workspace_identity_provider AS route
            WHERE route.deployment_id = v_actor.deployment_id
              AND route.workspace_id = v_workspace
              AND route.identity_provider_id = v_actor.identity_provider_id
              AND route.identity_provider_client_id = v_actor.identity_provider_client_id
              AND route.state = 'active' AND route.deleted_at IS NULL
              AND route.organization_digest_algorithm IS NULL
              AND route.organization_digest_key_id IS NULL
              AND route.organization_digest IS NULL
              AND (route.minimum_assurance IS NULL OR route.minimum_assurance = v_actor_acr)
        ) OR NOT EXISTS (
            SELECT 1 FROM mesh.workspace_membership AS membership
            WHERE membership.deployment_id = v_actor.deployment_id
              AND membership.workspace_id = v_workspace
              AND membership.principal_id = v_actor.principal_id
              AND membership.state = 'active'
              AND membership.valid_from <= v_now
              AND (membership.expires_at IS NULL OR membership.expires_at > v_now)
        ) THEN
            RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key listing is not authorized';
        END IF;
        v_target_principal_id := v_actor.principal_id;
        v_target_principal_public_id := p_principal_public_id;
    ELSE
        PERFORM 1 FROM mesh_ops.resolve_workspace_permission_v1(
            p_session_public_id, p_deployment_public_id, p_principal_public_id,
            p_identity_subject_public_id, p_session_version, p_principal_authority_generation,
            p_account_session_generation, p_provider_generation, p_deployment_recovery_epoch,
            p_workspace_public_id, 'member.manage', v_now
        ) LIMIT 1;
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'API key listing is not authorized';
        END IF;

        SELECT principal.id INTO v_target_principal_id FROM mesh.principal AS principal
        WHERE principal.deployment_id = v_actor.deployment_id
          AND principal.public_id = p_member_public_id
          AND principal.kind = 'account' AND principal.deleted_at IS NULL;
        SELECT membership.* INTO v_membership FROM mesh.workspace_membership AS membership
        WHERE membership.workspace_id = v_workspace AND membership.principal_id = v_target_principal_id
          AND membership.state <> 'revoked';
        IF v_membership.id IS NULL THEN
            RAISE EXCEPTION USING ERRCODE = 'P0002', MESSAGE = 'Workspace member is unavailable';
        END IF;
        IF v_target_principal_id = v_owner OR v_target_principal_id = v_actor.principal_id THEN
            RAISE EXCEPTION USING ERRCODE = 'MTM02', MESSAGE = 'nobody manages the API keys of the owner or themselves';
        END IF;
        IF EXISTS (
            SELECT 1 FROM mesh.workspace_role_assignment AS assignment
            JOIN mesh.builtin_role AS role ON role.role_key = assignment.role_key
            WHERE assignment.workspace_id = v_workspace AND assignment.workspace_membership_id = v_membership.id
              AND assignment.state = 'active'
              AND NOT (role.assignable_by && mesh_ops.workspace_role_assigners_v1(v_workspace, v_actor.principal_id, v_now))
        ) THEN
            RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'the member holds a role beyond the delegation ceiling';
        END IF;
        v_target_principal_public_id := p_member_public_id;
    END IF;

    IF p_after_created_at IS NULL THEN
        WITH page AS (
            SELECT
                pg_catalog.row_number() OVER (ORDER BY key_row.created_at DESC, key_row.public_id DESC) AS row_num,
                mesh_ops.api_key_document_internal_v1(
                    key_row, session, p_workspace_public_id, v_target_principal_public_id,
                    usage.last_used_at, v_now
                ) AS document
            FROM mesh.api_key AS key_row
            JOIN mesh.account_session AS session
              ON session.deployment_id = key_row.deployment_id
             AND session.principal_id = key_row.principal_id
             AND session.id = key_row.account_session_id
            LEFT JOIN mesh.api_key_usage AS usage
              ON usage.api_key_id = key_row.id
            WHERE key_row.workspace_id = v_workspace
              AND key_row.principal_id = v_target_principal_id
            ORDER BY key_row.created_at DESC, key_row.public_id DESC
            LIMIT p_limit + 1
        )
        SELECT
            COALESCE(pg_catalog.jsonb_agg(page.document ORDER BY page.row_num) FILTER (WHERE page.row_num <= p_limit), '[]'::JSONB),
            pg_catalog.count(*) > p_limit
        INTO v_keys, v_has_more
        FROM page;
    ELSE
        WITH page AS (
            SELECT
                pg_catalog.row_number() OVER (ORDER BY key_row.created_at DESC, key_row.public_id DESC) AS row_num,
                mesh_ops.api_key_document_internal_v1(
                    key_row, session, p_workspace_public_id, v_target_principal_public_id,
                    usage.last_used_at, v_now
                ) AS document
            FROM mesh.api_key AS key_row
            JOIN mesh.account_session AS session
              ON session.deployment_id = key_row.deployment_id
             AND session.principal_id = key_row.principal_id
             AND session.id = key_row.account_session_id
            LEFT JOIN mesh.api_key_usage AS usage
              ON usage.api_key_id = key_row.id
            WHERE key_row.workspace_id = v_workspace
              AND key_row.principal_id = v_target_principal_id
              AND (key_row.created_at, key_row.public_id) < (p_after_created_at, p_after_public_id)
            ORDER BY key_row.created_at DESC, key_row.public_id DESC
            LIMIT p_limit + 1
        )
        SELECT
            COALESCE(pg_catalog.jsonb_agg(page.document ORDER BY page.row_num) FILTER (WHERE page.row_num <= p_limit), '[]'::JSONB),
            pg_catalog.count(*) > p_limit
        INTO v_keys, v_has_more
        FROM page;
    END IF;

    RETURN pg_catalog.jsonb_build_object(
        'workspace_id', p_workspace_public_id,
        'principal_id', v_target_principal_public_id,
        'keys', v_keys,
        'has_more', v_has_more
    );
END;
$function$;

CREATE FUNCTION mesh_ops.list_api_keys_v2(p_session_public_id uuid, p_deployment_public_id uuid, p_principal_public_id uuid, p_identity_subject_public_id uuid, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id uuid, p_member_public_id uuid, p_after_created_at timestamp with time zone, p_after_public_id uuid, p_limit integer)
RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
BEGIN
    RETURN mesh_ops.api_key_result_with_access_internal_v1(mesh_ops.list_api_keys_v1(p_session_public_id, p_deployment_public_id, p_principal_public_id, p_identity_subject_public_id, p_session_version, p_principal_authority_generation, p_account_session_generation, p_provider_generation, p_deployment_recovery_epoch, p_workspace_public_id, p_member_public_id, p_after_created_at, p_after_public_id, p_limit));
END;
$function$;

REVOKE ALL ON FUNCTION mesh_ops.list_api_keys_v2(p_session_public_id UUID, p_deployment_public_id UUID, p_principal_public_id UUID, p_identity_subject_public_id UUID, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id UUID, p_member_public_id UUID, p_after_created_at timestamp with time zone, p_after_public_id UUID, p_limit integer)
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer,
         mesh_share_writer, mesh_control_rights;
GRANT EXECUTE ON FUNCTION mesh_ops.list_api_keys_v2(p_session_public_id uuid, p_deployment_public_id uuid, p_principal_public_id uuid, p_identity_subject_public_id uuid, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id uuid, p_member_public_id uuid, p_after_created_at timestamp with time zone, p_after_public_id uuid, p_limit integer) TO mesh_api_rights;

CREATE FUNCTION mesh_ops.read_api_key_v2(p_session_public_id uuid, p_deployment_public_id uuid, p_principal_public_id uuid, p_identity_subject_public_id uuid, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id uuid, p_key_public_id uuid)
RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
BEGIN
    RETURN mesh_ops.api_key_result_with_access_internal_v1(mesh_ops.read_api_key_v1(p_session_public_id, p_deployment_public_id, p_principal_public_id, p_identity_subject_public_id, p_session_version, p_principal_authority_generation, p_account_session_generation, p_provider_generation, p_deployment_recovery_epoch, p_workspace_public_id, p_key_public_id));
END;
$function$;

REVOKE ALL ON FUNCTION mesh_ops.read_api_key_v2(p_session_public_id UUID, p_deployment_public_id UUID, p_principal_public_id UUID, p_identity_subject_public_id UUID, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id UUID, p_key_public_id UUID)
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer,
         mesh_share_writer, mesh_control_rights;
GRANT EXECUTE ON FUNCTION mesh_ops.read_api_key_v2(p_session_public_id uuid, p_deployment_public_id uuid, p_principal_public_id uuid, p_identity_subject_public_id uuid, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id uuid, p_key_public_id uuid) TO mesh_api_rights;

CREATE FUNCTION mesh_ops.revoke_api_key_v2(p_session_public_id uuid, p_deployment_public_id uuid, p_principal_public_id uuid, p_identity_subject_public_id uuid, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id uuid, p_member_public_id uuid, p_key_public_id uuid, p_change_public_id uuid)
RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
BEGIN
    RETURN mesh_ops.api_key_result_with_access_internal_v1(mesh_ops.revoke_api_key_v1(p_session_public_id, p_deployment_public_id, p_principal_public_id, p_identity_subject_public_id, p_session_version, p_principal_authority_generation, p_account_session_generation, p_provider_generation, p_deployment_recovery_epoch, p_workspace_public_id, p_member_public_id, p_key_public_id, p_change_public_id));
END;
$function$;

REVOKE ALL ON FUNCTION mesh_ops.revoke_api_key_v2(p_session_public_id UUID, p_deployment_public_id UUID, p_principal_public_id UUID, p_identity_subject_public_id UUID, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id UUID, p_member_public_id UUID, p_key_public_id UUID, p_change_public_id UUID)
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer,
         mesh_share_writer, mesh_control_rights;
GRANT EXECUTE ON FUNCTION mesh_ops.revoke_api_key_v2(p_session_public_id uuid, p_deployment_public_id uuid, p_principal_public_id uuid, p_identity_subject_public_id uuid, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id uuid, p_member_public_id uuid, p_key_public_id uuid, p_change_public_id uuid) TO mesh_api_rights;

REVOKE ALL ON FUNCTION mesh_ops.create_api_key_v3(
    UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, BIGINT, BIGINT,
    UUID, UUID, UUID, TEXT, TIMESTAMPTZ, TEXT, TEXT, BYTEA, UUID, TEXT
) FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer,
       mesh_share_writer, mesh_control_rights;
GRANT EXECUTE ON FUNCTION mesh_ops.create_api_key_v3(
    UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, BIGINT, BIGINT,
    UUID, UUID, UUID, TEXT, TIMESTAMPTZ, TEXT, TEXT, BYTEA, UUID, TEXT
) TO mesh_api_rights;

-- resolve_api_key_v2: what v1 resolves, with the key's access, so the API
-- refuses a write to a read-only key before it reaches SQL (the resolvers
-- refuse it again).
CREATE FUNCTION mesh_ops.resolve_api_key_v2(
    p_expected_deployment_public_id UUID,
    p_expected_recovery_epoch BIGINT,
    p_key_public_id UUID
)
RETURNS TABLE (
    session_public_id UUID,
    deployment_public_id UUID,
    principal_public_id UUID,
    identity_subject_public_id UUID,
    login_workspace_public_id UUID,
    authentication_time TIMESTAMPTZ,
    acr TEXT,
    amr TEXT[],
    session_version BIGINT,
    principal_authority_generation BIGINT,
    account_session_generation BIGINT,
    provider_generation BIGINT,
    deployment_recovery_epoch BIGINT,
    idle_expires_at TIMESTAMPTZ,
    absolute_expires_at TIMESTAMPTZ,
    api_key_public_id UUID,
    token_digest_algorithm TEXT,
    token_digest_key_id TEXT,
    token_digest BYTEA,
    last_used_at TIMESTAMPTZ,
    access TEXT
)
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
    SELECT resolved.session_public_id, resolved.deployment_public_id, resolved.principal_public_id,
        resolved.identity_subject_public_id, resolved.login_workspace_public_id, resolved.authentication_time,
        resolved.acr, resolved.amr, resolved.session_version, resolved.principal_authority_generation,
        resolved.account_session_generation, resolved.provider_generation, resolved.deployment_recovery_epoch,
        resolved.idle_expires_at, resolved.absolute_expires_at, resolved.api_key_public_id,
        resolved.token_digest_algorithm, resolved.token_digest_key_id, resolved.token_digest,
        resolved.last_used_at, key_row.access
    FROM mesh_ops.resolve_api_key_v1(p_expected_deployment_public_id, p_expected_recovery_epoch, p_key_public_id)
        AS resolved
    JOIN mesh.api_key AS key_row ON key_row.public_id = resolved.api_key_public_id;
$function$;

REVOKE ALL ON FUNCTION mesh_ops.resolve_api_key_v2(UUID, BIGINT, UUID)
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer,
         mesh_share_writer, mesh_control_rights;
GRANT EXECUTE ON FUNCTION mesh_ops.resolve_api_key_v2(UUID, BIGINT, UUID)
    TO mesh_api_rights;
