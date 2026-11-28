-- Schema 324 (V1-80 A4): real step-up re-authentication for API key creation.
--
-- Adds mesh.step_up_grant (single-use, <= 5 minute proof bound to one exact
-- interactive Session, Workspace, Principal, operation hash, and monotonic
-- IdP auth_time) without altering mesh.auth_transaction.
--
-- Adds five mesh_api_rights OIDC step-up lifecycle functions (create, load,
-- claim, fail, complete), mesh_ops.create_api_key_v2 (mesh_api_rights only,
-- atomically consuming one step_up_grant; create_api_key_v1 stays intact for
-- rolling upgrades), and extends list_due_oidc_browser_v1 /
-- expire_oidc_browser_v1 so worker expiry erases abandoned step-up PKCE.

CREATE FUNCTION mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_id UUID)
RETURNS BOOLEAN
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog
AS $function$
    SELECT p_id IS NOT NULL
       AND pg_catalog.get_byte(pg_catalog.uuid_send(p_id), 6) >> 4 = 7
       AND pg_catalog.get_byte(pg_catalog.uuid_send(p_id), 8) >> 6 = 2;
$function$;
REVOKE ALL ON FUNCTION mesh_ops.is_uuid_v7_rfc9562_internal_v1(UUID)
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer,
         mesh_share_writer, mesh_api_rights, mesh_control_rights;

CREATE FUNCTION mesh_ops.step_up_operation_hash_internal_v1(
    p_deployment_public_id UUID,
    p_workspace_public_id UUID,
    p_principal_public_id UUID,
    p_session_public_id UUID,
    p_operation_kind TEXT
)
RETURNS BYTEA
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog
AS $function$
    SELECT pg_catalog.sha256(
        pg_catalog.convert_to('meshtransit/step-up/v1', 'UTF8')
        || '\x00'::BYTEA
        || pg_catalog.convert_to(
            pg_catalog.lower(p_deployment_public_id::TEXT) || ':'
            || pg_catalog.lower(p_workspace_public_id::TEXT) || ':'
            || pg_catalog.lower(p_principal_public_id::TEXT) || ':'
            || pg_catalog.lower(p_session_public_id::TEXT) || ':'
            || p_operation_kind,
            'UTF8'
        )
    );
$function$;
REVOKE ALL ON FUNCTION mesh_ops.step_up_operation_hash_internal_v1(UUID, UUID, UUID, UUID, TEXT)
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer,
         mesh_share_writer, mesh_api_rights, mesh_control_rights;

CREATE FUNCTION mesh_ops.assert_fresh_step_up_change_internal_v1(p_forbidden_id UUID)
RETURNS VOID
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
    v_change_text TEXT;
    v_change_id UUID;
    v_xact_id BIGINT := (pg_catalog.pg_current_xact_id()::TEXT)::BIGINT;
BEGIN
    v_change_text := NULLIF(pg_catalog.current_setting('mesh.change_public_id', TRUE), '');
    IF v_change_text IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'step-up operation requires fresh owned change context';
    END IF;
    BEGIN
        v_change_id := v_change_text::UUID;
    EXCEPTION WHEN invalid_text_representation THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'step-up operation requires fresh owned change context';
    END;
    IF NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(v_change_id)
        OR v_change_id = p_forbidden_id
        OR EXISTS (SELECT 1 FROM mesh_audit.authority_mutation AS mutation
            WHERE mutation.change_public_id = v_change_id)
        OR EXISTS (SELECT 1 FROM mesh_audit.authority_mutation AS mutation
            WHERE mutation.transaction_id = v_xact_id) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'step-up operation requires fresh owned change context';
    END IF;
END;
$function$;
REVOKE ALL ON FUNCTION mesh_ops.assert_fresh_step_up_change_internal_v1(UUID)
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer,
         mesh_share_writer, mesh_api_rights, mesh_control_rights;

CREATE TABLE mesh.step_up_grant (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    public_id UUID NOT NULL UNIQUE,
    deployment_id BIGINT NOT NULL REFERENCES mesh.deployment (id) ON DELETE RESTRICT,
    workspace_id BIGINT NOT NULL,
    principal_id BIGINT NOT NULL,
    account_session_id BIGINT NOT NULL,
    auth_transaction_id BIGINT NOT NULL UNIQUE REFERENCES mesh.auth_transaction (id) ON DELETE RESTRICT,
    operation_kind TEXT NOT NULL
        CONSTRAINT step_up_grant_operation_kind_check CHECK (operation_kind IN ('create_api_key')),
    operation_semantic_hash BYTEA NOT NULL
        CONSTRAINT step_up_grant_operation_hash_check CHECK (pg_catalog.octet_length(operation_semantic_hash) = 32),
    account_session_generation BIGINT NOT NULL
        CONSTRAINT step_up_grant_session_gen_check CHECK (account_session_generation > 0),
    authentication_time TIMESTAMPTZ NOT NULL
        CONSTRAINT step_up_grant_auth_time_check CHECK (
            pg_catalog.isfinite(authentication_time)
            AND authentication_time > TIMESTAMPTZ '1970-01-01 00:00:00+00'
            AND pg_catalog.date_trunc('second', authentication_time) = authentication_time
        ),
    issued_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    consumed_target_public_id UUID,
    version BIGINT NOT NULL DEFAULT 1
        CONSTRAINT step_up_grant_version_check CHECK (version IN (1, 2)),
    CONSTRAINT step_up_grant_public_id_v7_check CHECK (
        pg_catalog.get_byte(pg_catalog.uuid_send(public_id), 6) >> 4 = 7
        AND pg_catalog.get_byte(pg_catalog.uuid_send(public_id), 8) >> 6 = 2
    ),
    CONSTRAINT step_up_grant_lifetime_check CHECK (
        pg_catalog.isfinite(issued_at)
        AND pg_catalog.isfinite(expires_at)
        AND expires_at > issued_at
        AND expires_at <= issued_at + INTERVAL '5 minutes'
    ),
    CONSTRAINT step_up_grant_consumption_check CHECK (
        (version = 1 AND consumed_at IS NULL AND consumed_target_public_id IS NULL)
        OR (
            version = 2
            AND consumed_at IS NOT NULL
            AND consumed_target_public_id IS NOT NULL
            AND pg_catalog.isfinite(consumed_at)
            AND consumed_at >= issued_at
            AND consumed_at < expires_at
            AND pg_catalog.get_byte(pg_catalog.uuid_send(consumed_target_public_id), 6) >> 4 = 7
            AND pg_catalog.get_byte(pg_catalog.uuid_send(consumed_target_public_id), 8) >> 6 = 2
        )
    ),
    CONSTRAINT step_up_grant_workspace_scope_fk FOREIGN KEY (deployment_id, workspace_id)
        REFERENCES mesh.workspace (deployment_id, id) ON DELETE RESTRICT,
    CONSTRAINT step_up_grant_account_scope_fk FOREIGN KEY (deployment_id, principal_id)
        REFERENCES mesh.account (deployment_id, principal_id) ON DELETE RESTRICT,
    CONSTRAINT step_up_grant_session_scope_fk FOREIGN KEY (deployment_id, principal_id, account_session_id)
        REFERENCES mesh.account_session (deployment_id, principal_id, id) ON DELETE RESTRICT,
    CONSTRAINT step_up_grant_session_auth_time_unique UNIQUE (
        deployment_id, principal_id, account_session_id, authentication_time
    )
);

ALTER TABLE mesh.step_up_grant ENABLE ROW LEVEL SECURITY;
ALTER TABLE mesh.step_up_grant FORCE ROW LEVEL SECURITY;
CREATE POLICY step_up_grant_migrator_policy ON mesh.step_up_grant
    FOR ALL TO mesh_migrator USING (TRUE) WITH CHECK (TRUE);

REVOKE ALL ON TABLE mesh.step_up_grant
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer,
         mesh_share_writer, mesh_api_rights, mesh_control_rights;
REVOKE ALL ON SEQUENCE mesh.step_up_grant_id_seq
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer,
         mesh_share_writer, mesh_api_rights, mesh_control_rights;

CREATE FUNCTION mesh_ops.step_up_grant_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
SET join_collapse_limit = 1
SET from_collapse_limit = 1
SET plan_cache_mode = force_generic_plan
AS $function$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'step-up grant history cannot be deleted';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.version <> 1 OR NEW.consumed_at IS NOT NULL OR NEW.consumed_target_public_id IS NOT NULL THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'invalid initial step-up grant state';
        END IF;
        IF NOT EXISTS (
            SELECT 1 FROM mesh.auth_transaction AS auth
            WHERE auth.id = NEW.auth_transaction_id
              AND auth.deployment_id = NEW.deployment_id
              AND auth.workspace_id = NEW.workspace_id
              AND auth.principal_id = NEW.principal_id
              AND auth.operation_kind = 'step_up'
              AND auth.account_session_generation = NEW.account_session_generation
              AND auth.operation_semantic_hash = NEW.operation_semantic_hash
              AND auth.state = 'succeeded'
              AND auth.consumed_result_kind = 'step_up'
              AND auth.consumed_result_public_id = NEW.public_id
        ) OR NOT EXISTS (
            SELECT 1 FROM mesh.account_session AS session
            WHERE session.id = NEW.account_session_id
              AND session.deployment_id = NEW.deployment_id
              AND session.principal_id = NEW.principal_id
              AND session.kind = 'interactive'
              AND session.state = 'active'
              AND session.login_workspace_id = NEW.workspace_id
              AND session.account_session_generation = NEW.account_session_generation
              AND NEW.authentication_time > session.authentication_time
        ) THEN
            RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'step-up grant binding is invalid';
        END IF;
        RETURN NEW;
    END IF;
    IF OLD.version <> 1 OR NEW.version <> 2 OR OLD.consumed_at IS NOT NULL OR NEW.consumed_at IS NULL
        OR (pg_catalog.to_jsonb(NEW) - ARRAY['consumed_at', 'consumed_target_public_id', 'version']::TEXT[])
            IS DISTINCT FROM
           (pg_catalog.to_jsonb(OLD) - ARRAY['consumed_at', 'consumed_target_public_id', 'version']::TEXT[]) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'step-up grant transition is invalid';
    END IF;
    RETURN NEW;
END;
$function$;
REVOKE ALL ON FUNCTION mesh_ops.step_up_grant_guard()
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer,
         mesh_share_writer, mesh_api_rights, mesh_control_rights;

CREATE TRIGGER step_up_grant_lifecycle_guard
BEFORE INSERT OR UPDATE OR DELETE ON mesh.step_up_grant
FOR EACH ROW EXECUTE FUNCTION mesh_ops.step_up_grant_guard();

CREATE TRIGGER step_up_grant_authority_mutation
AFTER INSERT OR UPDATE OR DELETE ON mesh.step_up_grant
FOR EACH ROW EXECUTE FUNCTION mesh_audit.capture_authority_mutation('step_up_grant', 'public_id');

CREATE FUNCTION mesh_ops.create_step_up_auth_transaction_v1(
    p_transaction_public_id UUID,
    p_deployment_public_id UUID,
    p_workspace_public_id UUID,
    p_session_public_id UUID,
    p_principal_public_id UUID,
    p_identity_subject_public_id UUID,
    p_session_version BIGINT,
    p_principal_authority_generation BIGINT,
    p_account_session_generation BIGINT,
    p_provider_public_id UUID,
    p_client_public_id UUID,
    p_provider_generation BIGINT,
    p_recovery_epoch BIGINT,
    p_issuer TEXT,
    p_discovery_uri TEXT,
    p_authorization_endpoint TEXT,
    p_token_endpoint TEXT,
    p_jwks_uri TEXT,
    p_oidc_client_id TEXT,
    p_client_auth_method TEXT,
    p_scopes TEXT[],
    p_allowed_algorithms TEXT[],
    p_redirect_id TEXT,
    p_redirect_uri TEXT,
    p_return_route_id TEXT,
    p_operation_kind TEXT,
    p_operation_semantic_hash BYTEA,
    p_state_digest_algorithm TEXT,
    p_state_digest_key_id TEXT,
    p_state_digest BYTEA,
    p_nonce_digest_algorithm TEXT,
    p_nonce_digest_key_id TEXT,
    p_nonce_digest BYTEA,
    p_verifier_encryption_algorithm TEXT,
    p_verifier_encryption_key_id TEXT,
    p_verifier_ciphertext BYTEA,
    p_binding_semantic_hash BYTEA,
    p_created_at TIMESTAMPTZ,
    p_expires_at TIMESTAMPTZ
)
RETURNS TABLE (
    transaction_public_id UUID,
    transaction_version BIGINT,
    transaction_created_at TIMESTAMPTZ,
    transaction_expires_at TIMESTAMPTZ
)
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
    v_now TIMESTAMPTZ := pg_catalog.transaction_timestamp();
    v_prev_req_ws TEXT := COALESCE(pg_catalog.current_setting('mesh.requested_workspace_public_id', TRUE), '');
    v_prev_ws_id TEXT := COALESCE(pg_catalog.current_setting('mesh.workspace_id', TRUE), '');
    v_deployment_id BIGINT;
    v_workspace_id BIGINT;
    v_provider_id BIGINT;
    v_client_id BIGINT;
    v_min_assurance TEXT;
    v_actor_session mesh.account_session%ROWTYPE;
    v_actor RECORD;
    v_expected_op_hash BYTEA;
    v_zero_hash BYTEA := pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex');
BEGIN
    IF NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_transaction_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_deployment_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_workspace_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_session_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_principal_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_identity_subject_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_provider_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_client_public_id)
        OR p_transaction_public_id = p_session_public_id
        OR p_session_version IS NULL OR p_session_version <= 0
        OR p_principal_authority_generation IS NULL OR p_principal_authority_generation <= 0
        OR p_account_session_generation IS NULL OR p_account_session_generation <= 0
        OR p_provider_generation IS NULL OR p_provider_generation <= 0
        OR p_recovery_epoch IS NULL OR p_recovery_epoch <= 0
        OR p_operation_kind IS DISTINCT FROM 'create_api_key'
        OR p_operation_semantic_hash IS NULL OR pg_catalog.octet_length(p_operation_semantic_hash) <> 32
        OR p_binding_semantic_hash IS NULL OR pg_catalog.octet_length(p_binding_semantic_hash) <> 32
        OR p_binding_semantic_hash = v_zero_hash
        OR p_state_digest_algorithm IS DISTINCT FROM 'hmac-sha256-v1'
        OR p_nonce_digest_algorithm IS DISTINCT FROM 'hmac-sha256-v1'
        OR p_state_digest_key_id IS DISTINCT FROM p_nonce_digest_key_id
        OR p_state_digest IS NULL OR pg_catalog.octet_length(p_state_digest) <> 32 OR p_state_digest = v_zero_hash
        OR p_nonce_digest IS NULL OR pg_catalog.octet_length(p_nonce_digest) <> 32 OR p_nonce_digest = v_zero_hash
        OR p_state_digest = p_nonce_digest
        OR p_verifier_encryption_algorithm IS DISTINCT FROM 'aead-aes-256-gcm-v1'
        OR p_verifier_ciphertext IS NULL OR pg_catalog.octet_length(p_verifier_ciphertext) NOT BETWEEN 95 AND 222
        OR p_created_at IS NULL OR NOT pg_catalog.isfinite(p_created_at)
        OR p_expires_at IS NULL OR NOT pg_catalog.isfinite(p_expires_at)
        OR p_created_at < v_now - INTERVAL '2 minutes'
        OR p_created_at > v_now + INTERVAL '30 seconds'
        OR p_expires_at <= v_now
        OR p_expires_at <= p_created_at
        OR p_expires_at > p_created_at + INTERVAL '5 minutes' THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'invalid step-up authentication transaction input';
    END IF;

    v_expected_op_hash := mesh_ops.step_up_operation_hash_internal_v1(
        p_deployment_public_id, p_workspace_public_id, p_principal_public_id,
        p_session_public_id, p_operation_kind
    );
    IF p_operation_semantic_hash <> v_expected_op_hash THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'invalid step-up authentication transaction input';
    END IF;

    PERFORM mesh_ops.assert_fresh_step_up_change_internal_v1(p_transaction_public_id);

    BEGIN
        PERFORM pg_catalog.set_config('mesh.workspace_id', '', TRUE);
        v_workspace_id := mesh_ops.enter_workspace_management_scope_v1(p_workspace_public_id);
        IF v_workspace_id IS NULL OR NOT mesh_ops.session_bound_to_workspace_v1(p_session_public_id, v_workspace_id) THEN
            RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'step-up authentication is not authorized';
        END IF;

        -- Canonical lock order: deployment -> workspace -> provider -> generation
        -- -> client -> workspace_identity_provider -> account_session -> principal
        -- -> account -> identity_subject -> workspace_membership.
        SELECT deployment.id INTO v_deployment_id FROM mesh.deployment AS deployment
        WHERE deployment.installation_public_id = p_deployment_public_id
          AND deployment.state = 'active' AND deployment.recovery_state = 'verified'
          AND deployment.deleted_at IS NULL AND deployment.recovery_epoch = p_recovery_epoch
        ORDER BY deployment.id FOR SHARE;
        IF v_deployment_id IS NULL THEN
            RAISE EXCEPTION USING ERRCODE = '23503', MESSAGE = 'OIDC step-up route is unavailable';
        END IF;

        PERFORM 1 FROM mesh.workspace AS workspace
        WHERE workspace.id = v_workspace_id AND workspace.deployment_id = v_deployment_id
          AND workspace.state = 'active' AND workspace.deleted_at IS NULL
        ORDER BY workspace.id FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'step-up authentication is not authorized';
        END IF;

        SELECT provider.id INTO v_provider_id FROM mesh.identity_provider AS provider
        WHERE provider.deployment_id = v_deployment_id AND provider.public_id = p_provider_public_id
          AND provider.state = 'active' AND provider.recovery_state = 'verified'
          AND provider.deleted_at IS NULL AND provider.current_generation = p_provider_generation
          AND provider.issuer = p_issuer AND provider.discovery_uri = p_discovery_uri
          AND provider.authorization_endpoint = p_authorization_endpoint
          AND provider.token_endpoint = p_token_endpoint AND provider.jwks_uri = p_jwks_uri
        ORDER BY provider.id FOR SHARE;
        IF v_provider_id IS NULL THEN
            RAISE EXCEPTION USING ERRCODE = '23503', MESSAGE = 'OIDC step-up route is unavailable';
        END IF;

        PERFORM 1 FROM mesh.identity_provider_generation AS generation
        WHERE generation.deployment_id = v_deployment_id AND generation.identity_provider_id = v_provider_id
          AND generation.generation = p_provider_generation AND generation.state = 'current'
          AND generation.valid_from <= v_now AND generation.valid_until IS NULL
        ORDER BY generation.id FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '23503', MESSAGE = 'OIDC step-up route is unavailable';
        END IF;

        SELECT client.id INTO v_client_id FROM mesh.identity_provider_client AS client
        WHERE client.deployment_id = v_deployment_id AND client.identity_provider_id = v_provider_id
          AND client.public_id = p_client_public_id AND client.state = 'active' AND client.deleted_at IS NULL
          AND client.client_kind = 'confidential' AND client.client_id = p_oidc_client_id
          AND client.client_auth_method = p_client_auth_method AND client.pkce_s256_required
          AND 'authorization_code' = ANY (client.allowed_flows)
          AND client.allowed_scopes = p_scopes AND client.allowed_algorithms = p_allowed_algorithms
          AND p_redirect_uri = ANY (client.redirect_uris)
        ORDER BY client.id FOR SHARE;
        IF v_client_id IS NULL THEN
            RAISE EXCEPTION USING ERRCODE = '23503', MESSAGE = 'OIDC step-up route is unavailable';
        END IF;

        SELECT route.minimum_assurance INTO v_min_assurance FROM mesh.workspace_identity_provider AS route
        WHERE route.deployment_id = v_deployment_id AND route.workspace_id = v_workspace_id
          AND route.identity_provider_id = v_provider_id AND route.identity_provider_client_id = v_client_id
          AND route.state = 'active' AND route.deleted_at IS NULL
          AND route.organization_digest_algorithm IS NULL
          AND route.organization_digest_key_id IS NULL
          AND route.organization_digest IS NULL
        ORDER BY route.id FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '23503', MESSAGE = 'OIDC step-up route is unavailable';
        END IF;

        SELECT session.* INTO v_actor_session FROM mesh.account_session AS session
        WHERE session.public_id = p_session_public_id
          AND session.deployment_id = v_deployment_id
          AND session.kind = 'interactive' AND session.state = 'active'
          AND session.version = p_session_version
          AND session.login_workspace_id = v_workspace_id
          AND session.identity_provider_id = v_provider_id
          AND session.identity_provider_client_id = v_client_id
          AND (v_min_assurance IS NULL OR v_min_assurance = session.acr)
        ORDER BY session.id FOR SHARE;
        IF v_actor_session.id IS NULL THEN
            RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'step-up authentication is not authorized';
        END IF;

        PERFORM 1 FROM mesh.principal AS principal
        WHERE principal.id = v_actor_session.principal_id AND principal.deployment_id = v_deployment_id
          AND principal.public_id = p_principal_public_id AND principal.kind = 'account'
          AND principal.state = 'active' AND principal.deleted_at IS NULL
          AND principal.authority_generation = p_principal_authority_generation
        ORDER BY principal.id FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'step-up authentication is not authorized';
        END IF;

        PERFORM 1 FROM mesh.account AS account
        WHERE account.deployment_id = v_deployment_id AND account.principal_id = v_actor_session.principal_id
          AND account.recovery_state = 'verified' AND account.session_generation = p_account_session_generation
        ORDER BY account.id FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'step-up authentication is not authorized';
        END IF;

        PERFORM 1 FROM mesh.identity_subject AS subject
        WHERE subject.id = v_actor_session.identity_subject_id AND subject.deployment_id = v_deployment_id
          AND subject.identity_provider_id = v_provider_id AND subject.principal_id = v_actor_session.principal_id
          AND subject.public_id = p_identity_subject_public_id
          AND subject.state = 'active' AND subject.deleted_at IS NULL
        ORDER BY subject.id FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'step-up authentication is not authorized';
        END IF;

        PERFORM 1 FROM mesh.workspace_membership AS membership
        WHERE membership.deployment_id = v_deployment_id AND membership.workspace_id = v_workspace_id
          AND membership.principal_id = v_actor_session.principal_id
          AND membership.state = 'active' AND membership.valid_from <= v_now
          AND (membership.expires_at IS NULL OR membership.expires_at > v_now)
        ORDER BY membership.id FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'step-up authentication is not authorized';
        END IF;

        SELECT * INTO v_actor FROM mesh_ops.resolve_account_session_v1(
            p_session_public_id, p_deployment_public_id, p_principal_public_id,
            p_identity_subject_public_id, p_session_version, p_principal_authority_generation,
            p_account_session_generation, p_provider_generation, p_recovery_epoch, v_now
        );
        IF NOT FOUND OR v_actor.deployment_id <> v_deployment_id
            OR v_actor.principal_id <> v_actor_session.principal_id THEN
            RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'step-up authentication is not authorized';
        END IF;

        RETURN QUERY
        INSERT INTO mesh.auth_transaction AS auth (
            public_id, deployment_id, workspace_id, identity_provider_id, identity_provider_client_id,
            principal_id, flow_kind, operation_kind, operation_semantic_hash,
            state_digest_algorithm, state_digest_key_id, state_digest,
            nonce_digest_algorithm, nonce_digest_key_id, nonce_digest,
            pkce_verifier_encryption_algorithm, pkce_verifier_encryption_key_id, pkce_verifier_ciphertext,
            redirect_id, return_route_id, expected_organization_digest_algorithm,
            expected_organization_digest_key_id, expected_organization_digest,
            provider_generation, deployment_recovery_epoch, account_session_generation,
            expires_at, consumed_at, consumed_result_kind, consumed_result_public_id,
            failure_class, state, version, created_at, updated_at, binding_semantic_hash
        ) VALUES (
            p_transaction_public_id, v_deployment_id, v_workspace_id, v_provider_id, v_client_id,
            v_actor_session.principal_id, 'browser_authorization_code', 'step_up', p_operation_semantic_hash,
            p_state_digest_algorithm, p_state_digest_key_id, p_state_digest,
            p_nonce_digest_algorithm, p_nonce_digest_key_id, p_nonce_digest,
            p_verifier_encryption_algorithm, p_verifier_encryption_key_id, p_verifier_ciphertext,
            p_redirect_id, p_return_route_id, NULL, NULL, NULL,
            p_provider_generation, p_recovery_epoch, p_account_session_generation,
            p_expires_at, NULL, NULL, NULL,
            NULL, 'pending', 1, p_created_at, p_created_at, p_binding_semantic_hash
        )
        RETURNING auth.public_id, auth.version, auth.created_at, auth.expires_at;

        PERFORM pg_catalog.set_config('mesh.requested_workspace_public_id', v_prev_req_ws, TRUE);
        PERFORM pg_catalog.set_config('mesh.workspace_id', v_prev_ws_id, TRUE);
    EXCEPTION WHEN OTHERS THEN
        PERFORM pg_catalog.set_config('mesh.requested_workspace_public_id', v_prev_req_ws, TRUE);
        PERFORM pg_catalog.set_config('mesh.workspace_id', v_prev_ws_id, TRUE);
        RAISE;
    END;
END;
$function$;
REVOKE ALL ON FUNCTION mesh_ops.create_step_up_auth_transaction_v1(
    UUID, UUID, UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, UUID, UUID, BIGINT, BIGINT,
    TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT[], TEXT[], TEXT, TEXT, TEXT, TEXT, BYTEA,
    TEXT, TEXT, BYTEA, TEXT, TEXT, BYTEA, TEXT, TEXT, BYTEA, BYTEA, TIMESTAMPTZ, TIMESTAMPTZ
) FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer,
       mesh_control_rights;
GRANT EXECUTE ON FUNCTION mesh_ops.create_step_up_auth_transaction_v1(
    UUID, UUID, UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, UUID, UUID, BIGINT, BIGINT,
    TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT[], TEXT[], TEXT, TEXT, TEXT, TEXT, BYTEA,
    TEXT, TEXT, BYTEA, TEXT, TEXT, BYTEA, TEXT, TEXT, BYTEA, BYTEA, TIMESTAMPTZ, TIMESTAMPTZ
) TO mesh_api_rights;

CREATE FUNCTION mesh_ops.load_oidc_step_up_pending_v1(
    p_deployment_public_id UUID,
    p_workspace_public_id UUID,
    p_session_public_id UUID,
    p_principal_public_id UUID,
    p_identity_subject_public_id UUID,
    p_session_version BIGINT,
    p_principal_authority_generation BIGINT,
    p_account_session_generation BIGINT,
    p_provider_public_id UUID,
    p_client_public_id UUID,
    p_provider_generation BIGINT,
    p_recovery_epoch BIGINT,
    p_issuer TEXT,
    p_discovery_uri TEXT,
    p_authorization_endpoint TEXT,
    p_token_endpoint TEXT,
    p_jwks_uri TEXT,
    p_oidc_client_id TEXT,
    p_client_auth_method TEXT,
    p_scopes TEXT[],
    p_allowed_algorithms TEXT[],
    p_redirect_uri TEXT,
    p_state_algorithm TEXT,
    p_state_key_id TEXT,
    p_state_digest BYTEA,
    p_redirect_id TEXT,
    p_return_route_id TEXT,
    p_operation_kind TEXT
)
RETURNS TABLE (
    transaction_public_id UUID, transaction_version BIGINT, transaction_state TEXT,
    transaction_flow_kind TEXT, transaction_operation_kind TEXT,
    transaction_workspace_public_id UUID, transaction_principal_public_id UUID,
    transaction_account_session_generation BIGINT, transaction_operation_hash BYTEA,
    transaction_state_algorithm TEXT, transaction_state_key_id TEXT, transaction_state_digest BYTEA,
    transaction_nonce_algorithm TEXT, transaction_nonce_key_id TEXT, transaction_nonce_digest BYTEA,
    transaction_cipher_algorithm TEXT, transaction_cipher_key_id TEXT, transaction_ciphertext BYTEA,
    transaction_binding_hash BYTEA, transaction_created_at TIMESTAMPTZ, transaction_expires_at TIMESTAMPTZ
)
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
    v_observed_at TIMESTAMPTZ := pg_catalog.clock_timestamp();
    v_prev_req_ws TEXT := COALESCE(pg_catalog.current_setting('mesh.requested_workspace_public_id', TRUE), '');
    v_prev_ws_id TEXT := COALESCE(pg_catalog.current_setting('mesh.workspace_id', TRUE), '');
    v_workspace_id BIGINT;
    v_actor RECORD;
    v_expected_op_hash BYTEA;
    v_zero_hash BYTEA := pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex');
BEGIN
    IF NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_deployment_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_workspace_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_session_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_principal_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_identity_subject_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_provider_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_client_public_id)
        OR p_operation_kind IS DISTINCT FROM 'create_api_key'
        OR p_state_algorithm IS DISTINCT FROM 'hmac-sha256-v1'
        OR p_state_key_id IS NULL OR pg_catalog.octet_length(p_state_key_id) NOT BETWEEN 1 AND 128
        OR p_state_key_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]*$'
        OR p_state_digest IS NULL OR pg_catalog.octet_length(p_state_digest) <> 32
        OR p_state_digest = v_zero_hash
        OR p_redirect_id IS NULL OR pg_catalog.octet_length(p_redirect_id) NOT BETWEEN 1 AND 128
        OR p_return_route_id IS NULL OR pg_catalog.octet_length(p_return_route_id) NOT BETWEEN 1 AND 128 THEN
        RETURN;
    END IF;

    v_expected_op_hash := mesh_ops.step_up_operation_hash_internal_v1(
        p_deployment_public_id, p_workspace_public_id, p_principal_public_id,
        p_session_public_id, p_operation_kind
    );

    BEGIN
        PERFORM pg_catalog.set_config('mesh.workspace_id', '', TRUE);
        v_workspace_id := mesh_ops.enter_workspace_management_scope_v1(p_workspace_public_id);
        IF v_workspace_id IS NOT NULL
            AND mesh_ops.session_bound_to_workspace_v1(p_session_public_id, v_workspace_id) THEN
            SELECT * INTO v_actor FROM mesh_ops.resolve_account_session_v1(
                p_session_public_id, p_deployment_public_id, p_principal_public_id,
                p_identity_subject_public_id, p_session_version, p_principal_authority_generation,
                p_account_session_generation, p_provider_generation, p_recovery_epoch, v_observed_at
            );
            IF FOUND THEN
                RETURN QUERY
                SELECT auth.public_id, auth.version, auth.state, auth.flow_kind, auth.operation_kind,
                    workspace.public_id, principal.public_id, auth.account_session_generation,
                    auth.operation_semantic_hash, auth.state_digest_algorithm, auth.state_digest_key_id,
                    auth.state_digest, auth.nonce_digest_algorithm, auth.nonce_digest_key_id,
                    auth.nonce_digest, auth.pkce_verifier_encryption_algorithm,
                    auth.pkce_verifier_encryption_key_id, auth.pkce_verifier_ciphertext,
                    auth.binding_semantic_hash, auth.created_at, auth.expires_at
                FROM mesh.auth_transaction AS auth
                JOIN mesh.deployment AS deployment ON deployment.id = auth.deployment_id
                JOIN mesh.workspace AS workspace ON workspace.id = auth.workspace_id AND workspace.deployment_id = deployment.id
                JOIN mesh.principal AS principal ON principal.id = auth.principal_id AND principal.deployment_id = deployment.id
                JOIN mesh.identity_provider AS provider ON provider.id = auth.identity_provider_id AND provider.deployment_id = deployment.id
                JOIN mesh.identity_provider_generation AS generation
                  ON generation.deployment_id = provider.deployment_id
                 AND generation.identity_provider_id = provider.id
                 AND generation.generation = provider.current_generation
                JOIN mesh.identity_provider_client AS client
                  ON client.deployment_id = provider.deployment_id
                 AND client.identity_provider_id = provider.id
                 AND client.id = auth.identity_provider_client_id
                JOIN mesh.workspace_identity_provider AS route
                  ON route.deployment_id = deployment.id AND route.workspace_id = workspace.id
                 AND route.identity_provider_id = provider.id AND route.identity_provider_client_id = client.id
                JOIN mesh.workspace_membership AS membership
                  ON membership.deployment_id = deployment.id AND membership.workspace_id = workspace.id
                 AND membership.principal_id = principal.id
                JOIN mesh.account_session AS session
                  ON session.public_id = p_session_public_id AND session.deployment_id = deployment.id
                 AND session.principal_id = principal.id AND session.login_workspace_id = workspace.id
                 AND session.identity_provider_id = provider.id AND session.identity_provider_client_id = client.id
                WHERE deployment.id = v_actor.deployment_id
                  AND deployment.installation_public_id = p_deployment_public_id
                  AND deployment.state = 'active' AND deployment.recovery_state = 'verified'
                  AND deployment.deleted_at IS NULL AND deployment.recovery_epoch = p_recovery_epoch
                  AND workspace.id = v_workspace_id AND workspace.state = 'active' AND workspace.deleted_at IS NULL
                  AND principal.id = v_actor.principal_id AND principal.state = 'active' AND principal.deleted_at IS NULL
                  AND provider.public_id = p_provider_public_id AND provider.state = 'active'
                  AND provider.recovery_state = 'verified' AND provider.deleted_at IS NULL
                  AND provider.current_generation = p_provider_generation
                  AND provider.issuer = p_issuer AND provider.discovery_uri = p_discovery_uri
                  AND provider.authorization_endpoint = p_authorization_endpoint
                  AND provider.token_endpoint = p_token_endpoint AND provider.jwks_uri = p_jwks_uri
                  AND generation.state = 'current' AND generation.valid_from <= v_observed_at AND generation.valid_until IS NULL
                  AND client.public_id = p_client_public_id AND client.state = 'active' AND client.deleted_at IS NULL
                  AND client.client_kind = 'confidential' AND client.client_id = p_oidc_client_id
                  AND client.client_auth_method = p_client_auth_method AND client.pkce_s256_required
                  AND 'authorization_code' = ANY (client.allowed_flows)
                  AND client.allowed_scopes = p_scopes AND client.allowed_algorithms = p_allowed_algorithms
                  AND p_redirect_uri = ANY (client.redirect_uris)
                  AND route.state = 'active' AND route.deleted_at IS NULL
                  AND route.organization_digest_algorithm IS NULL
                  AND route.organization_digest_key_id IS NULL
                  AND route.organization_digest IS NULL
                  AND (route.minimum_assurance IS NULL OR route.minimum_assurance = session.acr)
                  AND membership.state = 'active' AND membership.valid_from <= v_observed_at
                  AND (membership.expires_at IS NULL OR membership.expires_at > v_observed_at)
                  AND session.kind = 'interactive' AND session.state = 'active' AND session.version = p_session_version
                  AND auth.provider_generation = p_provider_generation
                  AND auth.deployment_recovery_epoch = p_recovery_epoch
                  AND auth.account_session_generation = p_account_session_generation
                  AND auth.operation_kind = 'step_up'
                  AND auth.operation_semantic_hash = v_expected_op_hash
                  AND auth.state_digest_algorithm = p_state_algorithm
                  AND auth.state_digest_key_id = p_state_key_id
                  AND auth.state_digest = p_state_digest
                  AND auth.redirect_id = p_redirect_id AND auth.return_route_id = p_return_route_id
                  AND auth.state = 'pending' AND auth.version = 1
                  AND auth.flow_kind = 'browser_authorization_code'
                  AND auth.consumed_at IS NULL AND auth.consumed_result_kind IS NULL
                  AND auth.consumed_result_public_id IS NULL AND auth.failure_class IS NULL
                  AND auth.binding_semantic_hash IS NOT NULL
                  AND pg_catalog.octet_length(auth.pkce_verifier_ciphertext) BETWEEN 95 AND 222
                  AND auth.created_at <= v_observed_at AND auth.expires_at > v_observed_at
                  AND auth.expires_at <= auth.created_at + INTERVAL '5 minutes';
            END IF;
        END IF;
        PERFORM pg_catalog.set_config('mesh.requested_workspace_public_id', v_prev_req_ws, TRUE);
        PERFORM pg_catalog.set_config('mesh.workspace_id', v_prev_ws_id, TRUE);
    EXCEPTION WHEN OTHERS THEN
        PERFORM pg_catalog.set_config('mesh.requested_workspace_public_id', v_prev_req_ws, TRUE);
        PERFORM pg_catalog.set_config('mesh.workspace_id', v_prev_ws_id, TRUE);
        RAISE;
    END;
END;
$function$;
REVOKE ALL ON FUNCTION mesh_ops.load_oidc_step_up_pending_v1(
    UUID, UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, UUID, UUID, BIGINT, BIGINT,
    TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT[], TEXT[], TEXT, TEXT, TEXT, BYTEA,
    TEXT, TEXT, TEXT
) FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer,
       mesh_control_rights;
GRANT EXECUTE ON FUNCTION mesh_ops.load_oidc_step_up_pending_v1(
    UUID, UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, UUID, UUID, BIGINT, BIGINT,
    TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT[], TEXT[], TEXT, TEXT, TEXT, BYTEA,
    TEXT, TEXT, TEXT
) TO mesh_api_rights;

CREATE FUNCTION mesh_ops.claim_oidc_step_up_v1(
    p_deployment_public_id UUID,
    p_workspace_public_id UUID,
    p_session_public_id UUID,
    p_principal_public_id UUID,
    p_identity_subject_public_id UUID,
    p_session_version BIGINT,
    p_principal_authority_generation BIGINT,
    p_account_session_generation BIGINT,
    p_provider_public_id UUID,
    p_client_public_id UUID,
    p_provider_generation BIGINT,
    p_recovery_epoch BIGINT,
    p_issuer TEXT,
    p_discovery_uri TEXT,
    p_authorization_endpoint TEXT,
    p_token_endpoint TEXT,
    p_jwks_uri TEXT,
    p_oidc_client_id TEXT,
    p_client_auth_method TEXT,
    p_scopes TEXT[],
    p_allowed_algorithms TEXT[],
    p_redirect_uri TEXT,
    p_state_algorithm TEXT,
    p_state_key_id TEXT,
    p_state_digest BYTEA,
    p_redirect_id TEXT,
    p_return_route_id TEXT,
    p_operation_kind TEXT,
    p_transaction_public_id UUID,
    p_expected_version BIGINT,
    p_binding_hash BYTEA
)
RETURNS TABLE (
    transaction_public_id UUID, transaction_version BIGINT,
    transaction_created_at TIMESTAMPTZ, transaction_expires_at TIMESTAMPTZ,
    transaction_consumed_at TIMESTAMPTZ, transaction_binding_hash BYTEA
)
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
    v_prev_req_ws TEXT := COALESCE(pg_catalog.current_setting('mesh.requested_workspace_public_id', TRUE), '');
    v_prev_ws_id TEXT := COALESCE(pg_catalog.current_setting('mesh.workspace_id', TRUE), '');
    v_deployment_id BIGINT;
    v_workspace_id BIGINT;
    v_provider_id BIGINT;
    v_client_id BIGINT;
    v_actor_session mesh.account_session%ROWTYPE;
    v_actor RECORD;
    v_target mesh.auth_transaction%ROWTYPE;
    v_observed_at TIMESTAMPTZ;
    v_expected_op_hash BYTEA;
    v_zero_hash BYTEA := pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex');
BEGIN
    IF NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_transaction_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_deployment_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_workspace_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_session_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_principal_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_identity_subject_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_provider_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_client_public_id)
        OR p_expected_version IS DISTINCT FROM 1
        OR p_operation_kind IS DISTINCT FROM 'create_api_key'
        OR p_binding_hash IS NULL OR pg_catalog.octet_length(p_binding_hash) <> 32 OR p_binding_hash = v_zero_hash
        OR p_state_algorithm IS DISTINCT FROM 'hmac-sha256-v1'
        OR p_state_key_id IS NULL OR pg_catalog.octet_length(p_state_key_id) NOT BETWEEN 1 AND 128
        OR p_state_digest IS NULL OR pg_catalog.octet_length(p_state_digest) <> 32 OR p_state_digest = v_zero_hash
        OR p_redirect_id IS NULL OR p_return_route_id IS NULL THEN
        RETURN;
    END IF;

    PERFORM mesh_ops.assert_fresh_step_up_change_internal_v1(p_transaction_public_id);
    v_expected_op_hash := mesh_ops.step_up_operation_hash_internal_v1(
        p_deployment_public_id, p_workspace_public_id, p_principal_public_id,
        p_session_public_id, p_operation_kind
    );

    BEGIN
        PERFORM pg_catalog.set_config('mesh.workspace_id', '', TRUE);
        v_workspace_id := mesh_ops.enter_workspace_management_scope_v1(p_workspace_public_id);
        <<claim>>
        BEGIN
            IF v_workspace_id IS NULL OR NOT mesh_ops.session_bound_to_workspace_v1(p_session_public_id, v_workspace_id) THEN
                EXIT claim;
            END IF;
            -- Canonical lock order matching create/complete and logout_all.
            SELECT deployment.id INTO v_deployment_id FROM mesh.deployment AS deployment
            WHERE deployment.installation_public_id = p_deployment_public_id ORDER BY deployment.id FOR SHARE;
            IF v_deployment_id IS NULL THEN EXIT claim; END IF;
            PERFORM 1 FROM mesh.workspace AS workspace WHERE workspace.id = v_workspace_id ORDER BY workspace.id FOR SHARE;
            IF NOT FOUND THEN EXIT claim; END IF;
            SELECT provider.id INTO v_provider_id FROM mesh.identity_provider AS provider
            WHERE provider.deployment_id = v_deployment_id AND provider.public_id = p_provider_public_id
            ORDER BY provider.id FOR SHARE;
            IF v_provider_id IS NULL THEN EXIT claim; END IF;
            PERFORM 1 FROM mesh.identity_provider_generation AS generation
            WHERE generation.deployment_id = v_deployment_id AND generation.identity_provider_id = v_provider_id
              AND generation.generation = p_provider_generation ORDER BY generation.id FOR SHARE;
            IF NOT FOUND THEN EXIT claim; END IF;
            SELECT client.id INTO v_client_id FROM mesh.identity_provider_client AS client
            WHERE client.deployment_id = v_deployment_id AND client.identity_provider_id = v_provider_id
              AND client.public_id = p_client_public_id ORDER BY client.id FOR SHARE;
            IF v_client_id IS NULL THEN EXIT claim; END IF;
            PERFORM 1 FROM mesh.workspace_identity_provider AS route
            WHERE route.deployment_id = v_deployment_id AND route.workspace_id = v_workspace_id
              AND route.identity_provider_id = v_provider_id AND route.identity_provider_client_id = v_client_id
            ORDER BY route.id FOR SHARE;
            IF NOT FOUND THEN EXIT claim; END IF;
            SELECT session.* INTO v_actor_session FROM mesh.account_session AS session
            WHERE session.public_id = p_session_public_id AND session.deployment_id = v_deployment_id
            ORDER BY session.id FOR SHARE;
            IF v_actor_session.id IS NULL THEN EXIT claim; END IF;
            PERFORM 1 FROM mesh.principal AS principal
            WHERE principal.id = v_actor_session.principal_id ORDER BY principal.id FOR SHARE;
            IF NOT FOUND THEN EXIT claim; END IF;
            PERFORM 1 FROM mesh.account AS account
            WHERE account.deployment_id = v_deployment_id AND account.principal_id = v_actor_session.principal_id
            ORDER BY account.id FOR SHARE;
            IF NOT FOUND THEN EXIT claim; END IF;
            PERFORM 1 FROM mesh.identity_subject AS subject
            WHERE subject.id = v_actor_session.identity_subject_id ORDER BY subject.id FOR SHARE;
            IF NOT FOUND THEN EXIT claim; END IF;
            PERFORM 1 FROM mesh.workspace_membership AS membership
            WHERE membership.deployment_id = v_deployment_id AND membership.workspace_id = v_workspace_id
              AND membership.principal_id = v_actor_session.principal_id
            ORDER BY membership.id FOR SHARE;
            IF NOT FOUND THEN EXIT claim; END IF;
            SELECT auth.* INTO v_target FROM mesh.auth_transaction AS auth
            WHERE auth.deployment_id = v_deployment_id AND auth.public_id = p_transaction_public_id
            ORDER BY auth.id FOR UPDATE;
            IF v_target.id IS NULL THEN EXIT claim; END IF;

            v_observed_at := pg_catalog.clock_timestamp();
            SELECT * INTO v_actor FROM mesh_ops.resolve_account_session_v1(
                p_session_public_id, p_deployment_public_id, p_principal_public_id,
                p_identity_subject_public_id, p_session_version, p_principal_authority_generation,
                p_account_session_generation, p_provider_generation, p_recovery_epoch, v_observed_at
            );
            IF NOT FOUND OR v_actor.deployment_id <> v_deployment_id
                OR v_actor.principal_id <> v_actor_session.principal_id THEN EXIT claim; END IF;

            IF NOT EXISTS (
                SELECT 1 FROM mesh.auth_transaction AS auth
                JOIN mesh.deployment AS deployment ON deployment.id = auth.deployment_id
                JOIN mesh.workspace AS workspace ON workspace.id = auth.workspace_id AND workspace.deployment_id = deployment.id
                JOIN mesh.identity_provider AS provider ON provider.id = auth.identity_provider_id AND provider.deployment_id = deployment.id
                JOIN mesh.identity_provider_generation AS generation
                  ON generation.deployment_id = provider.deployment_id AND generation.identity_provider_id = provider.id
                 AND generation.generation = provider.current_generation
                JOIN mesh.identity_provider_client AS client
                  ON client.deployment_id = provider.deployment_id AND client.identity_provider_id = provider.id
                 AND client.id = auth.identity_provider_client_id
                JOIN mesh.workspace_identity_provider AS route
                  ON route.deployment_id = deployment.id AND route.workspace_id = workspace.id
                 AND route.identity_provider_id = provider.id AND route.identity_provider_client_id = client.id
                JOIN mesh.workspace_membership AS membership
                  ON membership.deployment_id = deployment.id AND membership.workspace_id = workspace.id
                 AND membership.principal_id = auth.principal_id
                WHERE auth.id = v_target.id AND deployment.id = v_deployment_id
                  AND deployment.state = 'active' AND deployment.recovery_state = 'verified'
                  AND deployment.deleted_at IS NULL AND deployment.recovery_epoch = p_recovery_epoch
                  AND workspace.id = v_workspace_id AND workspace.state = 'active' AND workspace.deleted_at IS NULL
                  AND provider.id = v_provider_id AND provider.state = 'active'
                  AND provider.recovery_state = 'verified' AND provider.deleted_at IS NULL
                  AND provider.current_generation = p_provider_generation
                  AND provider.issuer = p_issuer AND provider.discovery_uri = p_discovery_uri
                  AND provider.authorization_endpoint = p_authorization_endpoint
                  AND provider.token_endpoint = p_token_endpoint AND provider.jwks_uri = p_jwks_uri
                  AND generation.state = 'current' AND generation.valid_from <= v_observed_at AND generation.valid_until IS NULL
                  AND client.id = v_client_id AND client.state = 'active' AND client.deleted_at IS NULL
                  AND client.client_kind = 'confidential' AND client.client_id = p_oidc_client_id
                  AND client.client_auth_method = p_client_auth_method AND client.pkce_s256_required
                  AND 'authorization_code' = ANY (client.allowed_flows)
                  AND client.allowed_scopes = p_scopes AND client.allowed_algorithms = p_allowed_algorithms
                  AND p_redirect_uri = ANY (client.redirect_uris)
                  AND route.state = 'active' AND route.deleted_at IS NULL
                  AND route.organization_digest_algorithm IS NULL
                  AND route.organization_digest_key_id IS NULL
                  AND route.organization_digest IS NULL
                  AND (route.minimum_assurance IS NULL OR route.minimum_assurance = v_actor_session.acr)
                  AND membership.state = 'active' AND membership.valid_from <= v_observed_at
                  AND (membership.expires_at IS NULL OR membership.expires_at > v_observed_at)
                  AND v_actor_session.kind = 'interactive' AND v_actor_session.state = 'active'
                  AND v_actor_session.version = p_session_version
                  AND v_actor_session.login_workspace_id = v_workspace_id
                  AND v_actor_session.identity_provider_id = v_provider_id
                  AND v_actor_session.identity_provider_client_id = v_client_id
                  AND auth.principal_id = v_actor_session.principal_id
                  AND auth.account_session_generation = p_account_session_generation
                  AND auth.operation_kind = 'step_up' AND auth.operation_semantic_hash = v_expected_op_hash
                  AND auth.provider_generation = p_provider_generation
                  AND auth.deployment_recovery_epoch = p_recovery_epoch
                  AND auth.state_digest_algorithm = p_state_algorithm AND auth.state_digest_key_id = p_state_key_id
                  AND auth.state_digest = p_state_digest AND auth.redirect_id = p_redirect_id
                  AND auth.return_route_id = p_return_route_id
                  AND auth.state = 'pending' AND auth.version = 1 AND auth.binding_semantic_hash = p_binding_hash
                  AND auth.flow_kind = 'browser_authorization_code'
                  AND auth.consumed_at IS NULL AND auth.consumed_result_kind IS NULL
                  AND auth.consumed_result_public_id IS NULL AND auth.failure_class IS NULL
                  AND auth.pkce_verifier_encryption_algorithm = 'aead-aes-256-gcm-v1'
                  AND pg_catalog.octet_length(auth.pkce_verifier_ciphertext) BETWEEN 95 AND 222
                  AND auth.created_at <= v_observed_at AND auth.expires_at > v_observed_at
                  AND auth.expires_at <= auth.created_at + INTERVAL '5 minutes'
            ) THEN EXIT claim; END IF;

            RETURN QUERY
            UPDATE mesh.auth_transaction AS auth
            SET state = 'consuming', version = auth.version + 1, consumed_at = v_observed_at,
                updated_at = GREATEST(v_observed_at, auth.updated_at)
            WHERE auth.id = v_target.id AND auth.state = 'pending' AND auth.version = 1
            RETURNING auth.public_id, auth.version, auth.created_at, auth.expires_at,
                auth.consumed_at, auth.binding_semantic_hash;
        END claim;
        PERFORM pg_catalog.set_config('mesh.requested_workspace_public_id', v_prev_req_ws, TRUE);
        PERFORM pg_catalog.set_config('mesh.workspace_id', v_prev_ws_id, TRUE);
    EXCEPTION WHEN OTHERS THEN
        PERFORM pg_catalog.set_config('mesh.requested_workspace_public_id', v_prev_req_ws, TRUE);
        PERFORM pg_catalog.set_config('mesh.workspace_id', v_prev_ws_id, TRUE);
        RAISE;
    END;
END;
$function$;
REVOKE ALL ON FUNCTION mesh_ops.claim_oidc_step_up_v1(
    UUID, UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, UUID, UUID, BIGINT, BIGINT,
    TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT[], TEXT[], TEXT, TEXT, TEXT, BYTEA,
    TEXT, TEXT, TEXT, UUID, BIGINT, BYTEA
) FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer,
       mesh_control_rights;
GRANT EXECUTE ON FUNCTION mesh_ops.claim_oidc_step_up_v1(
    UUID, UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, UUID, UUID, BIGINT, BIGINT,
    TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT[], TEXT[], TEXT, TEXT, TEXT, BYTEA,
    TEXT, TEXT, TEXT, UUID, BIGINT, BYTEA
) TO mesh_api_rights;

CREATE FUNCTION mesh_ops.fail_oidc_step_up_v1(
    p_deployment_public_id UUID,
    p_provider_public_id UUID,
    p_client_public_id UUID,
    p_provider_generation BIGINT,
    p_recovery_epoch BIGINT,
    p_transaction_public_id UUID,
    p_expected_version BIGINT,
    p_binding_hash BYTEA,
    p_consumed_at TIMESTAMPTZ
)
RETURNS TABLE (
    transaction_public_id UUID,
    transaction_version BIGINT,
    transaction_created_at TIMESTAMPTZ,
    transaction_expires_at TIMESTAMPTZ,
    transaction_consumed_at TIMESTAMPTZ,
    transaction_binding_hash BYTEA,
    terminal_state TEXT,
    terminal_failure_class TEXT,
    terminal_at TIMESTAMPTZ,
    stream_internal_id BIGINT,
    next_sequence BIGINT,
    latest_event_hash BYTEA
)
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
    v_auth_id BIGINT;
    v_consumed_at TIMESTAMPTZ;
    v_expires_at TIMESTAMPTZ;
    v_head_id BIGINT;
    v_head_seq BIGINT;
    v_head_hash BYTEA;
    v_finished_at TIMESTAMPTZ;
    v_finished_state TEXT;
    v_finished_class TEXT;
BEGIN
    IF NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_deployment_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_provider_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_client_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_transaction_public_id)
        OR p_expected_version IS DISTINCT FROM 2
        OR p_provider_generation IS NULL OR p_provider_generation <= 0
        OR p_recovery_epoch IS NULL OR p_recovery_epoch <= 0
        OR p_binding_hash IS NULL OR pg_catalog.octet_length(p_binding_hash) <> 32
        OR p_consumed_at IS NULL OR NOT pg_catalog.isfinite(p_consumed_at) THEN
        RETURN;
    END IF;

    PERFORM mesh_ops.assert_fresh_step_up_change_internal_v1(p_transaction_public_id);

    -- Resolve immutable scope only: no active route/session check may strand PKCE.
    SELECT auth.id, auth.consumed_at, auth.expires_at
    INTO v_auth_id, v_consumed_at, v_expires_at
    FROM mesh.auth_transaction AS auth
    JOIN mesh.deployment AS deployment ON deployment.id = auth.deployment_id
    JOIN mesh.identity_provider AS provider
      ON provider.deployment_id = auth.deployment_id AND provider.id = auth.identity_provider_id
    JOIN mesh.identity_provider_client AS client
      ON client.deployment_id = auth.deployment_id
     AND client.identity_provider_id = auth.identity_provider_id
     AND client.id = auth.identity_provider_client_id
    WHERE deployment.installation_public_id = p_deployment_public_id
      AND provider.public_id = p_provider_public_id
      AND client.public_id = p_client_public_id
      AND auth.public_id = p_transaction_public_id
      AND auth.provider_generation = p_provider_generation
      AND auth.deployment_recovery_epoch = p_recovery_epoch
      AND auth.version = p_expected_version
      AND auth.binding_semantic_hash = p_binding_hash
      AND auth.consumed_at = p_consumed_at
      AND auth.state = 'consuming'
      AND auth.flow_kind = 'browser_authorization_code'
      AND auth.operation_kind = 'step_up'
      AND auth.principal_id IS NOT NULL
      AND auth.workspace_id IS NOT NULL
      AND auth.consumed_result_kind IS NULL
      AND auth.consumed_result_public_id IS NULL
      AND auth.failure_class IS NULL
      AND auth.pkce_verifier_ciphertext IS NOT NULL
    FOR UPDATE OF auth;
    IF v_auth_id IS NULL THEN RETURN; END IF;

    SELECT head.stream_internal_id, head.next_sequence, head.latest_event_hash
    INTO STRICT v_head_id, v_head_seq, v_head_hash
    FROM mesh_audit.lock_deployment_stream_head(p_deployment_public_id) AS head;

    v_finished_at := pg_catalog.clock_timestamp();
    IF v_finished_at < v_consumed_at THEN RETURN; END IF;
    IF v_finished_at < v_expires_at THEN
        v_finished_state := 'failed'; v_finished_class := 'authentication_failed';
    ELSE
        v_finished_state := 'expired'; v_finished_class := 'deadline_expired';
    END IF;

    RETURN QUERY
    UPDATE mesh.auth_transaction AS auth
    SET state = v_finished_state,
        failure_class = v_finished_class,
        pkce_verifier_encryption_algorithm = NULL,
        pkce_verifier_encryption_key_id = NULL,
        pkce_verifier_ciphertext = NULL,
        version = auth.version + 1,
        updated_at = GREATEST(auth.updated_at, v_finished_at)
    WHERE auth.id = v_auth_id AND auth.state = 'consuming' AND auth.version = 2
    RETURNING auth.public_id, auth.version, auth.created_at, auth.expires_at,
        auth.consumed_at, auth.binding_semantic_hash, auth.state, auth.failure_class,
        v_finished_at, v_head_id, v_head_seq, v_head_hash;
END;
$function$;
REVOKE ALL ON FUNCTION mesh_ops.fail_oidc_step_up_v1(
    UUID, UUID, UUID, BIGINT, BIGINT, UUID, BIGINT, BYTEA, TIMESTAMPTZ
) FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer,
       mesh_control_rights;
GRANT EXECUTE ON FUNCTION mesh_ops.fail_oidc_step_up_v1(
    UUID, UUID, UUID, BIGINT, BIGINT, UUID, BIGINT, BYTEA, TIMESTAMPTZ
) TO mesh_api_rights;

CREATE FUNCTION mesh_ops.complete_oidc_step_up_v1(
    p_deployment_public_id UUID,
    p_workspace_public_id UUID,
    p_session_public_id UUID,
    p_principal_public_id UUID,
    p_identity_subject_public_id UUID,
    p_session_version BIGINT,
    p_principal_authority_generation BIGINT,
    p_account_session_generation BIGINT,
    p_provider_public_id UUID,
    p_client_public_id UUID,
    p_provider_generation BIGINT,
    p_recovery_epoch BIGINT,
    p_issuer TEXT,
    p_discovery_uri TEXT,
    p_authorization_endpoint TEXT,
    p_token_endpoint TEXT,
    p_jwks_uri TEXT,
    p_oidc_client_id TEXT,
    p_client_auth_method TEXT,
    p_scopes TEXT[],
    p_allowed_algorithms TEXT[],
    p_redirect_uri TEXT,
    p_redirect_id TEXT,
    p_return_route_id TEXT,
    p_operation_kind TEXT,
    p_transaction_public_id UUID,
    p_transaction_version BIGINT,
    p_binding_hash BYTEA,
    p_consumed_at TIMESTAMPTZ,
    p_subject_algorithm TEXT,
    p_active_key_id TEXT,
    p_active_digest BYTEA,
    p_previous_key_id TEXT,
    p_previous_digest BYTEA,
    p_grant_public_id UUID,
    p_authentication_time TIMESTAMPTZ,
    p_acr TEXT,
    p_provider_expires_at TIMESTAMPTZ
)
RETURNS TABLE (
    transaction_public_id UUID,
    transaction_version BIGINT,
    transaction_binding_hash BYTEA,
    transaction_consumed_at TIMESTAMPTZ,
    grant_public_id UUID,
    issued_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    stream_internal_id BIGINT,
    next_sequence BIGINT,
    latest_event_hash BYTEA
)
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
    v_prev_req_ws TEXT := COALESCE(pg_catalog.current_setting('mesh.requested_workspace_public_id', TRUE), '');
    v_prev_ws_id TEXT := COALESCE(pg_catalog.current_setting('mesh.workspace_id', TRUE), '');
    v_deployment_id BIGINT;
    v_workspace_id BIGINT;
    v_provider_id BIGINT;
    v_client_id BIGINT;
    v_actor_session mesh.account_session%ROWTYPE;
    v_actor RECORD;
    v_subject mesh.identity_subject%ROWTYPE;
    v_target mesh.auth_transaction%ROWTYPE;
    v_head_id BIGINT;
    v_head_seq BIGINT;
    v_head_hash BYTEA;
    v_decision_at TIMESTAMPTZ;
    v_expires_at TIMESTAMPTZ;
    v_expected_op_hash BYTEA;
    v_zero_hash BYTEA := pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex');
BEGIN
    IF NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_deployment_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_workspace_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_session_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_principal_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_identity_subject_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_provider_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_client_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_transaction_public_id)
        OR NOT mesh_ops.is_uuid_v7_rfc9562_internal_v1(p_grant_public_id)
        OR p_grant_public_id = p_transaction_public_id
        OR p_grant_public_id = p_session_public_id
        OR p_transaction_version IS DISTINCT FROM 2
        OR p_operation_kind IS DISTINCT FROM 'create_api_key'
        OR p_binding_hash IS NULL OR pg_catalog.octet_length(p_binding_hash) <> 32 OR p_binding_hash = v_zero_hash
        OR p_consumed_at IS NULL OR NOT pg_catalog.isfinite(p_consumed_at)
        OR p_subject_algorithm IS DISTINCT FROM 'hmac-sha256-v1'
        OR p_active_key_id IS NULL OR pg_catalog.octet_length(p_active_key_id) NOT BETWEEN 1 AND 128
        OR p_active_digest IS NULL OR pg_catalog.octet_length(p_active_digest) <> 32 OR p_active_digest = v_zero_hash
        OR (p_previous_key_id IS NULL) <> (p_previous_digest IS NULL)
        OR (p_previous_digest IS NOT NULL AND (pg_catalog.octet_length(p_previous_digest) <> 32 OR p_previous_digest = v_zero_hash))
        OR p_authentication_time IS NULL OR NOT pg_catalog.isfinite(p_authentication_time)
        OR p_authentication_time <= TIMESTAMPTZ '1970-01-01 00:00:00+00'
        OR pg_catalog.date_trunc('second', p_authentication_time) <> p_authentication_time
        OR p_provider_expires_at IS NULL OR NOT pg_catalog.isfinite(p_provider_expires_at)
        OR (p_acr IS NOT NULL AND (pg_catalog.octet_length(p_acr) NOT BETWEEN 1 AND 128
            OR p_acr <> pg_catalog.btrim(p_acr) OR p_acr ~ '[[:cntrl:]]')) THEN
        RETURN;
    END IF;

    PERFORM mesh_ops.assert_fresh_step_up_change_internal_v1(p_transaction_public_id);
    v_expected_op_hash := mesh_ops.step_up_operation_hash_internal_v1(
        p_deployment_public_id, p_workspace_public_id, p_principal_public_id,
        p_session_public_id, p_operation_kind
    );

    BEGIN
        PERFORM pg_catalog.set_config('mesh.workspace_id', '', TRUE);
        v_workspace_id := mesh_ops.enter_workspace_management_scope_v1(p_workspace_public_id);
        <<complete_step_up>>
        BEGIN
            IF v_workspace_id IS NULL OR NOT mesh_ops.session_bound_to_workspace_v1(p_session_public_id, v_workspace_id) THEN
                EXIT complete_step_up;
            END IF;

            -- Canonical lock order: deployment -> workspace -> provider -> generation
            -- -> client -> workspace_identity_provider -> account_session -> principal
            -- -> account -> identity_subject -> workspace_membership -> auth_transaction
            -- -> audit_stream. No table lock, no FOR UPDATE on provider/subject.
            SELECT deployment.id INTO v_deployment_id FROM mesh.deployment AS deployment
            WHERE deployment.installation_public_id = p_deployment_public_id ORDER BY deployment.id FOR SHARE;
            IF v_deployment_id IS NULL THEN EXIT complete_step_up; END IF;
            PERFORM 1 FROM mesh.workspace AS workspace WHERE workspace.id = v_workspace_id ORDER BY workspace.id FOR SHARE;
            IF NOT FOUND THEN EXIT complete_step_up; END IF;
            SELECT provider.id INTO v_provider_id FROM mesh.identity_provider AS provider
            WHERE provider.deployment_id = v_deployment_id AND provider.public_id = p_provider_public_id
            ORDER BY provider.id FOR SHARE;
            IF v_provider_id IS NULL THEN EXIT complete_step_up; END IF;
            PERFORM 1 FROM mesh.identity_provider_generation AS generation
            WHERE generation.deployment_id = v_deployment_id AND generation.identity_provider_id = v_provider_id
              AND generation.generation = p_provider_generation ORDER BY generation.id FOR SHARE;
            IF NOT FOUND THEN EXIT complete_step_up; END IF;
            SELECT client.id INTO v_client_id FROM mesh.identity_provider_client AS client
            WHERE client.deployment_id = v_deployment_id AND client.identity_provider_id = v_provider_id
              AND client.public_id = p_client_public_id ORDER BY client.id FOR SHARE;
            IF v_client_id IS NULL THEN EXIT complete_step_up; END IF;
            PERFORM 1 FROM mesh.workspace_identity_provider AS route
            WHERE route.deployment_id = v_deployment_id AND route.workspace_id = v_workspace_id
              AND route.identity_provider_id = v_provider_id AND route.identity_provider_client_id = v_client_id
            ORDER BY route.id FOR SHARE;
            IF NOT FOUND THEN EXIT complete_step_up; END IF;
            SELECT session.* INTO v_actor_session FROM mesh.account_session AS session
            WHERE session.public_id = p_session_public_id AND session.deployment_id = v_deployment_id
            ORDER BY session.id FOR SHARE;
            IF v_actor_session.id IS NULL THEN EXIT complete_step_up; END IF;
            PERFORM 1 FROM mesh.principal AS principal
            WHERE principal.id = v_actor_session.principal_id ORDER BY principal.id FOR SHARE;
            IF NOT FOUND THEN EXIT complete_step_up; END IF;
            PERFORM 1 FROM mesh.account AS account
            WHERE account.deployment_id = v_deployment_id AND account.principal_id = v_actor_session.principal_id
            ORDER BY account.id FOR SHARE;
            IF NOT FOUND THEN EXIT complete_step_up; END IF;
            SELECT subject.* INTO v_subject FROM mesh.identity_subject AS subject
            WHERE subject.id = v_actor_session.identity_subject_id ORDER BY subject.id FOR SHARE;
            IF v_subject.id IS NULL THEN EXIT complete_step_up; END IF;
            PERFORM 1 FROM mesh.workspace_membership AS membership
            WHERE membership.deployment_id = v_deployment_id AND membership.workspace_id = v_workspace_id
              AND membership.principal_id = v_actor_session.principal_id
            ORDER BY membership.id FOR SHARE;
            IF NOT FOUND THEN EXIT complete_step_up; END IF;
            SELECT auth.* INTO v_target FROM mesh.auth_transaction AS auth
            WHERE auth.deployment_id = v_deployment_id AND auth.public_id = p_transaction_public_id
            ORDER BY auth.id FOR UPDATE;
            IF v_target.id IS NULL THEN EXIT complete_step_up; END IF;

            SELECT head.stream_internal_id, head.next_sequence, head.latest_event_hash
            INTO STRICT v_head_id, v_head_seq, v_head_hash
            FROM mesh_audit.lock_deployment_stream_head(p_deployment_public_id) AS head;

            v_decision_at := pg_catalog.clock_timestamp();

            SELECT * INTO v_actor FROM mesh_ops.resolve_account_session_v1(
                p_session_public_id, p_deployment_public_id, p_principal_public_id,
                p_identity_subject_public_id, p_session_version, p_principal_authority_generation,
                p_account_session_generation, p_provider_generation, p_recovery_epoch, v_decision_at
            );
            IF NOT FOUND OR v_actor.deployment_id <> v_deployment_id
                OR v_actor.principal_id <> v_actor_session.principal_id THEN EXIT complete_step_up; END IF;

            -- Verify subject matches exact active identity_subject of this Session,
            -- and no duplicate subject exists on the provider for this digest.
            IF v_subject.deployment_id <> v_deployment_id
                OR v_subject.identity_provider_id <> v_provider_id
                OR v_subject.principal_id <> v_actor_session.principal_id
                OR v_subject.public_id <> p_identity_subject_public_id
                OR v_subject.state <> 'active' OR v_subject.deleted_at IS NOT NULL
                OR v_subject.subject_digest_algorithm <> p_subject_algorithm
                OR NOT (
                    (v_subject.subject_digest_key_id = p_active_key_id AND v_subject.subject_digest = p_active_digest)
                    OR (p_previous_key_id IS NOT NULL AND v_subject.subject_digest_key_id = p_previous_key_id
                        AND v_subject.subject_digest = p_previous_digest)
                )
                OR EXISTS (
                    SELECT 1 FROM mesh.identity_subject AS other
                    WHERE other.deployment_id = v_deployment_id AND other.identity_provider_id = v_provider_id
                      AND other.id <> v_subject.id AND other.subject_digest_algorithm = p_subject_algorithm
                      AND (
                          (other.subject_digest_key_id = p_active_key_id AND other.subject_digest = p_active_digest)
                          OR (p_previous_key_id IS NOT NULL AND other.subject_digest_key_id = p_previous_key_id
                              AND other.subject_digest = p_previous_digest)
                      )
                ) THEN EXIT complete_step_up; END IF;

            -- Strict auth_time freshness & per-session monotonicity.
            IF p_authentication_time <= v_actor_session.authentication_time
                OR p_authentication_time < pg_catalog.date_trunc('second', v_target.created_at) - INTERVAL '5 seconds'
                OR p_authentication_time > v_decision_at + INTERVAL '5 seconds'
                OR p_authentication_time < v_decision_at - INTERVAL '5 minutes'
                OR v_decision_at < v_target.consumed_at
                OR v_decision_at >= v_target.expires_at
                OR v_decision_at >= p_provider_expires_at
                OR EXISTS (
                    SELECT 1 FROM mesh.step_up_grant AS prev
                    WHERE prev.deployment_id = v_deployment_id
                      AND prev.principal_id = v_actor_session.principal_id
                      AND prev.account_session_id = v_actor_session.id
                      AND prev.authentication_time >= p_authentication_time
                ) THEN EXIT complete_step_up; END IF;

            IF NOT EXISTS (
                SELECT 1 FROM mesh.auth_transaction AS auth
                JOIN mesh.deployment AS deployment ON deployment.id = auth.deployment_id
                JOIN mesh.workspace AS workspace ON workspace.id = auth.workspace_id AND workspace.deployment_id = deployment.id
                JOIN mesh.identity_provider AS provider ON provider.id = auth.identity_provider_id AND provider.deployment_id = deployment.id
                JOIN mesh.identity_provider_generation AS generation
                  ON generation.deployment_id = provider.deployment_id AND generation.identity_provider_id = provider.id
                 AND generation.generation = provider.current_generation
                JOIN mesh.identity_provider_client AS client
                  ON client.deployment_id = provider.deployment_id AND client.identity_provider_id = provider.id
                 AND client.id = auth.identity_provider_client_id
                JOIN mesh.workspace_identity_provider AS route
                  ON route.deployment_id = deployment.id AND route.workspace_id = workspace.id
                 AND route.identity_provider_id = provider.id AND route.identity_provider_client_id = client.id
                JOIN mesh.workspace_membership AS membership
                  ON membership.deployment_id = deployment.id AND membership.workspace_id = workspace.id
                 AND membership.principal_id = auth.principal_id
                WHERE auth.id = v_target.id AND deployment.id = v_deployment_id
                  AND deployment.state = 'active' AND deployment.recovery_state = 'verified'
                  AND deployment.deleted_at IS NULL AND deployment.recovery_epoch = p_recovery_epoch
                  AND workspace.id = v_workspace_id AND workspace.state = 'active' AND workspace.deleted_at IS NULL
                  AND provider.id = v_provider_id AND provider.state = 'active'
                  AND provider.recovery_state = 'verified' AND provider.deleted_at IS NULL
                  AND provider.current_generation = p_provider_generation
                  AND provider.issuer = p_issuer AND provider.discovery_uri = p_discovery_uri
                  AND provider.authorization_endpoint = p_authorization_endpoint
                  AND provider.token_endpoint = p_token_endpoint AND provider.jwks_uri = p_jwks_uri
                  AND generation.state = 'current' AND generation.valid_from <= v_decision_at AND generation.valid_until IS NULL
                  AND client.id = v_client_id AND client.state = 'active' AND client.deleted_at IS NULL
                  AND client.client_kind = 'confidential' AND client.client_id = p_oidc_client_id
                  AND client.client_auth_method = p_client_auth_method AND client.pkce_s256_required
                  AND 'authorization_code' = ANY (client.allowed_flows)
                  AND client.allowed_scopes = p_scopes AND client.allowed_algorithms = p_allowed_algorithms
                  AND p_redirect_uri = ANY (client.redirect_uris)
                  AND route.state = 'active' AND route.deleted_at IS NULL
                  AND route.organization_digest_algorithm IS NULL
                  AND route.organization_digest_key_id IS NULL
                  AND route.organization_digest IS NULL
                  AND (route.minimum_assurance IS NULL OR route.minimum_assurance = p_acr)
                  AND membership.state = 'active' AND membership.valid_from <= v_decision_at
                  AND (membership.expires_at IS NULL OR membership.expires_at > v_decision_at)
                  AND v_actor_session.kind = 'interactive' AND v_actor_session.state = 'active'
                  AND v_actor_session.version = p_session_version
                  AND v_actor_session.login_workspace_id = v_workspace_id
                  AND v_actor_session.identity_provider_id = v_provider_id
                  AND v_actor_session.identity_provider_client_id = v_client_id
                  AND auth.principal_id = v_actor_session.principal_id
                  AND auth.account_session_generation = p_account_session_generation
                  AND auth.operation_kind = 'step_up' AND auth.operation_semantic_hash = v_expected_op_hash
                  AND auth.provider_generation = p_provider_generation
                  AND auth.deployment_recovery_epoch = p_recovery_epoch
                  AND auth.redirect_id = p_redirect_id AND auth.return_route_id = p_return_route_id
                  AND auth.state = 'consuming' AND auth.version = 2
                  AND auth.consumed_at = p_consumed_at AND auth.binding_semantic_hash = p_binding_hash
                  AND auth.flow_kind = 'browser_authorization_code'
                  AND auth.consumed_result_kind IS NULL AND auth.consumed_result_public_id IS NULL
                  AND auth.failure_class IS NULL
                  AND auth.pkce_verifier_encryption_algorithm = 'aead-aes-256-gcm-v1'
                  AND auth.pkce_verifier_encryption_key_id IS NOT NULL
                  AND auth.pkce_verifier_ciphertext IS NOT NULL
            ) THEN EXIT complete_step_up; END IF;

            UPDATE mesh.auth_transaction AS auth
            SET state = 'succeeded',
                consumed_result_kind = 'step_up',
                consumed_result_public_id = p_grant_public_id,
                pkce_verifier_encryption_algorithm = NULL,
                pkce_verifier_encryption_key_id = NULL,
                pkce_verifier_ciphertext = NULL,
                version = auth.version + 1,
                updated_at = GREATEST(auth.updated_at, v_decision_at)
            WHERE auth.id = v_target.id AND auth.state = 'consuming' AND auth.version = 2;
            IF NOT FOUND THEN
                EXIT complete_step_up;
            END IF;

            v_expires_at := v_decision_at + INTERVAL '5 minutes';
            INSERT INTO mesh.step_up_grant (
                public_id, deployment_id, workspace_id, principal_id, account_session_id,
                auth_transaction_id, operation_kind, operation_semantic_hash,
                account_session_generation, authentication_time, issued_at, expires_at, version
            ) VALUES (
                p_grant_public_id, v_deployment_id, v_workspace_id, v_actor_session.principal_id,
                v_actor_session.id, v_target.id, p_operation_kind, v_expected_op_hash,
                p_account_session_generation, p_authentication_time, v_decision_at, v_expires_at, 1
            );

            RETURN QUERY SELECT
                v_target.public_id, v_target.version + 1, v_target.binding_semantic_hash,
                v_target.consumed_at, p_grant_public_id, v_decision_at, v_expires_at,
                v_head_id, v_head_seq, v_head_hash;
        END complete_step_up;
        PERFORM pg_catalog.set_config('mesh.requested_workspace_public_id', v_prev_req_ws, TRUE);
        PERFORM pg_catalog.set_config('mesh.workspace_id', v_prev_ws_id, TRUE);
    EXCEPTION WHEN OTHERS THEN
        PERFORM pg_catalog.set_config('mesh.requested_workspace_public_id', v_prev_req_ws, TRUE);
        PERFORM pg_catalog.set_config('mesh.workspace_id', v_prev_ws_id, TRUE);
        RAISE;
    END;
END;
$function$;
REVOKE ALL ON FUNCTION mesh_ops.complete_oidc_step_up_v1(
    UUID, UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, UUID, UUID, BIGINT, BIGINT,
    TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT[], TEXT[], TEXT, TEXT, TEXT, TEXT,
    UUID, BIGINT, BYTEA, TIMESTAMPTZ, TEXT, TEXT, BYTEA, TEXT, BYTEA, UUID, TIMESTAMPTZ,
    TEXT, TIMESTAMPTZ
) FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer,
       mesh_control_rights;
GRANT EXECUTE ON FUNCTION mesh_ops.complete_oidc_step_up_v1(
    UUID, UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, UUID, UUID, BIGINT, BIGINT,
    TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT[], TEXT[], TEXT, TEXT, TEXT, TEXT,
    UUID, BIGINT, BYTEA, TIMESTAMPTZ, TEXT, TEXT, BYTEA, TEXT, BYTEA, UUID, TIMESTAMPTZ,
    TEXT, TIMESTAMPTZ
) TO mesh_api_rights;

CREATE FUNCTION mesh_ops.create_api_key_v2(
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
    p_step_up_transaction_public_id UUID,
    p_key_public_id UUID,
    p_key_session_public_id UUID,
    p_name TEXT,
    p_expires_at TIMESTAMPTZ,
    p_digest_algorithm TEXT,
    p_digest_key_id TEXT,
    p_digest BYTEA,
    p_change_public_id UUID
)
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
        account_session_id, created_by_session_id, name, created_at, expires_at
    ) VALUES (
        p_key_public_id, v_actor_session.deployment_id, v_workspace, 'principal',
        v_actor_session.principal_id, v_key_session.id, v_actor_session.id,
        p_name, v_now, p_expires_at
    )
    RETURNING * INTO v_key;

    RETURN pg_catalog.jsonb_build_object(
        'key', mesh_ops.api_key_document_internal_v1(
            v_key, v_key_session, p_workspace_public_id, p_principal_public_id, NULL, v_now
        )
    );
END;
$function$;
REVOKE ALL ON FUNCTION mesh_ops.create_api_key_v2(
    UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, BIGINT, BIGINT,
    UUID, UUID, UUID, UUID, TEXT, TIMESTAMPTZ, TEXT, TEXT, BYTEA, UUID
) FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer,
       mesh_share_writer, mesh_control_rights;
GRANT EXECUTE ON FUNCTION mesh_ops.create_api_key_v2(
    UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, BIGINT, BIGINT,
    UUID, UUID, UUID, UUID, TEXT, TIMESTAMPTZ, TEXT, TEXT, BYTEA, UUID
) TO mesh_api_rights;

-- Extend abandoned OIDC browser expiry to also erase PKCE ciphertexts on
-- abandoned step_up transactions while keeping the JSON shape identical.
CREATE OR REPLACE FUNCTION mesh_ops.list_due_oidc_browser_v1(p_deployment_public_id UUID, p_limit INTEGER)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, mesh, mesh_ops
AS $function$
DECLARE
    decision_at TIMESTAMPTZ := pg_catalog.clock_timestamp();
    result JSONB;
BEGIN
    PERFORM pg_catalog.set_config('mesh.requested_workspace_public_id', '', TRUE);
    IF p_deployment_public_id IS NULL
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_deployment_public_id), 6) >> 4 <> 7
        OR p_limit IS NULL OR p_limit < 1 OR p_limit > 128 THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'invalid browser expiry selection';
    END IF;
    SELECT COALESCE(pg_catalog.jsonb_agg(
        pg_catalog.jsonb_build_object(
            'deployment_public_id', p_deployment_public_id,
            'transaction_public_id', candidate.public_id,
            'state', candidate.state, 'version', candidate.version,
            'created_at', candidate.created_at, 'expires_at', candidate.expires_at,
            'consumed_at', candidate.consumed_at,
            'binding_hash', pg_catalog.encode(candidate.binding_semantic_hash, 'hex')
        ) ORDER BY candidate.expires_at, candidate.id
    ), '[]'::JSONB) INTO result
    FROM (
        SELECT auth.id, auth.public_id, auth.state, auth.version, auth.created_at,
            auth.expires_at, auth.consumed_at, auth.binding_semantic_hash
        FROM mesh.auth_transaction AS auth
        WHERE auth.deployment_id = (
            SELECT deployment.id FROM mesh.deployment AS deployment
            WHERE deployment.installation_public_id = p_deployment_public_id
        )
          AND auth.state IN ('pending', 'consuming') AND auth.expires_at <= decision_at
          AND ((auth.state = 'pending' AND auth.version = 1 AND auth.consumed_at IS NULL)
            OR (auth.state = 'consuming' AND auth.version = 2 AND auth.consumed_at < auth.expires_at))
          AND auth.flow_kind = 'browser_authorization_code'
          AND (
              (auth.operation_kind = 'login' AND auth.principal_id IS NULL
               AND auth.account_session_generation IS NULL AND auth.operation_semantic_hash IS NULL)
              OR (auth.operation_kind = 'step_up' AND auth.workspace_id IS NOT NULL
                  AND auth.principal_id IS NOT NULL AND auth.account_session_generation > 0
                  AND pg_catalog.octet_length(auth.operation_semantic_hash) = 32)
          )
          AND auth.expected_organization_digest_algorithm IS NULL
          AND auth.expected_organization_digest_key_id IS NULL
          AND auth.expected_organization_digest IS NULL
          AND auth.consumed_result_kind IS NULL AND auth.consumed_result_public_id IS NULL
          AND auth.failure_class IS NULL AND auth.pkce_verifier_ciphertext IS NOT NULL
          AND auth.binding_semantic_hash IS NOT NULL
          AND auth.binding_semantic_hash <> pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex')
        ORDER BY auth.expires_at, auth.id LIMIT p_limit
    ) AS candidate;
    RETURN result;
EXCEPTION WHEN OTHERS THEN
    PERFORM pg_catalog.set_config('mesh.requested_workspace_public_id', '', TRUE);
    RAISE;
END;
$function$;

CREATE OR REPLACE FUNCTION mesh_ops.expire_oidc_browser_v1(
    p_deployment_public_id UUID, p_transaction_public_id UUID, p_expected_version BIGINT,
    p_created_at TIMESTAMPTZ, p_expires_at TIMESTAMPTZ, p_consumed_at TIMESTAMPTZ, p_binding_hash BYTEA
)
RETURNS TABLE (
    transaction_version BIGINT, transaction_consumed_at TIMESTAMPTZ, expired_at TIMESTAMPTZ,
    stream_internal_id BIGINT, next_sequence BIGINT, latest_event_hash BYTEA
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, mesh, mesh_ops, mesh_audit
AS $function$
DECLARE
    auth_row mesh.auth_transaction%ROWTYPE;
    head_id BIGINT;
    head_sequence BIGINT;
    head_hash BYTEA;
    decision_at TIMESTAMPTZ;
    change_id UUID;
    transaction_value BIGINT := (pg_catalog.pg_current_xact_id()::TEXT)::BIGINT;
BEGIN
    PERFORM pg_catalog.set_config('mesh.requested_workspace_public_id', '', TRUE);
    IF p_deployment_public_id IS NULL OR p_transaction_public_id IS NULL
        OR p_expected_version IS NULL OR p_expected_version NOT IN (1, 2)
        OR p_created_at IS NULL OR p_expires_at IS NULL OR p_binding_hash IS NULL
        OR pg_catalog.octet_length(p_binding_hash) <> 32
        OR p_binding_hash = pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex') THEN RETURN; END IF;
    change_id := pg_catalog.current_setting('mesh.change_public_id', TRUE)::UUID;
    IF change_id IS NULL OR pg_catalog.get_byte(pg_catalog.uuid_send(change_id), 6) >> 4 <> 7
        OR pg_catalog.get_byte(pg_catalog.uuid_send(change_id), 8) & 192 <> 128
        OR change_id = p_transaction_public_id
        OR EXISTS (SELECT 1 FROM mesh_audit.authority_mutation AS mutation
            WHERE mutation.change_public_id = change_id)
        OR EXISTS (SELECT 1 FROM mesh_audit.authority_mutation AS mutation
            WHERE mutation.transaction_id = transaction_value) THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'browser expiry requires fresh owned unit';
    END IF;
    SELECT auth.* INTO auth_row
    FROM mesh.auth_transaction AS auth
    JOIN mesh.deployment AS deployment ON deployment.id = auth.deployment_id
    WHERE deployment.installation_public_id = p_deployment_public_id
      AND auth.public_id = p_transaction_public_id AND auth.version = p_expected_version
      AND auth.created_at = p_created_at AND auth.expires_at = p_expires_at
      AND auth.consumed_at IS NOT DISTINCT FROM p_consumed_at
      AND auth.binding_semantic_hash = p_binding_hash
      AND ((auth.state = 'pending' AND auth.version = 1 AND auth.consumed_at IS NULL)
        OR (auth.state = 'consuming' AND auth.version = 2 AND auth.consumed_at < auth.expires_at))
      AND auth.flow_kind = 'browser_authorization_code'
      AND (
          (auth.operation_kind = 'login' AND auth.principal_id IS NULL
           AND auth.account_session_generation IS NULL AND auth.operation_semantic_hash IS NULL)
          OR (auth.operation_kind = 'step_up' AND auth.workspace_id IS NOT NULL
              AND auth.principal_id IS NOT NULL AND auth.account_session_generation > 0
              AND pg_catalog.octet_length(auth.operation_semantic_hash) = 32)
      )
      AND auth.expected_organization_digest_algorithm IS NULL
      AND auth.expected_organization_digest_key_id IS NULL AND auth.expected_organization_digest IS NULL
      AND auth.consumed_result_kind IS NULL AND auth.consumed_result_public_id IS NULL
      AND auth.failure_class IS NULL AND auth.pkce_verifier_ciphertext IS NOT NULL
    FOR UPDATE OF auth;
    IF NOT FOUND THEN RETURN; END IF;

    SELECT stream.id, stream.next_sequence, stream.latest_event_hash
    INTO head_id, head_sequence, head_hash FROM mesh_audit.audit_stream AS stream
    WHERE stream.deployment_id = auth_row.deployment_id AND stream.scope_kind = 'deployment'
      AND stream.workspace_id IS NULL AND stream.network_id IS NULL FOR UPDATE OF stream;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '23503', MESSAGE = 'browser expiry stream unavailable';
    END IF;
    decision_at := pg_catalog.clock_timestamp();
    IF decision_at < auth_row.expires_at OR decision_at < auth_row.updated_at THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'browser expiry deadline not due';
    END IF;
    UPDATE mesh.auth_transaction AS auth
    SET state = 'expired', version = auth.version + 1, failure_class = 'deadline_expired',
        consumed_at = COALESCE(auth.consumed_at, decision_at), updated_at = decision_at,
        pkce_verifier_encryption_algorithm = NULL, pkce_verifier_encryption_key_id = NULL,
        pkce_verifier_ciphertext = NULL WHERE auth.id = auth_row.id;
    RETURN QUERY SELECT auth_row.version + 1, COALESCE(auth_row.consumed_at, decision_at),
        decision_at, head_id, head_sequence, head_hash;
EXCEPTION WHEN OTHERS THEN
    PERFORM pg_catalog.set_config('mesh.requested_workspace_public_id', '', TRUE);
    RAISE;
END;
$function$;

CREATE OR REPLACE FUNCTION mesh_ops.append_oidc_expiry_evidence_v1(
    p_deployment_public_id UUID, p_transaction_public_id UUID, p_stream_id BIGINT,
    p_event_public_id UUID, p_outbox_public_id UUID, p_sequence BIGINT,
    p_previous_hash BYTEA, p_event_hash BYTEA, p_before_hash BYTEA, p_after_hash BYTEA, p_payload JSONB
)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, mesh, mesh_ops, mesh_audit
AS $function$
DECLARE
    change_id UUID;
    transaction_value BIGINT;
    auth_row mesh.auth_transaction%ROWTYPE;
    previous_version BIGINT;
BEGIN
    PERFORM pg_catalog.set_config('mesh.requested_workspace_public_id', '', TRUE);
    change_id := pg_catalog.current_setting('mesh.change_public_id', TRUE)::UUID;
    transaction_value := (pg_catalog.pg_current_xact_id()::TEXT)::BIGINT;
    IF p_deployment_public_id IS NULL OR p_transaction_public_id IS NULL
        OR p_stream_id IS NULL OR p_stream_id <= 0
        OR p_sequence IS NULL OR p_sequence <= 0 OR p_sequence = 9223372036854775807
        OR p_previous_hash IS NULL OR pg_catalog.octet_length(p_previous_hash) <> 32
        OR p_event_hash IS NULL OR pg_catalog.octet_length(p_event_hash) <> 32
        OR p_event_hash = pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex')
        OR change_id IS NULL OR p_event_public_id IS NULL OR p_outbox_public_id IS NULL
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_event_public_id), 6) >> 4 <> 7
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_outbox_public_id), 6) >> 4 <> 7
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_event_public_id), 8) & 192 <> 128
        OR pg_catalog.get_byte(pg_catalog.uuid_send(p_outbox_public_id), 8) & 192 <> 128
        OR p_event_public_id = p_outbox_public_id OR p_event_public_id = change_id
        OR p_outbox_public_id = change_id OR p_event_public_id = p_transaction_public_id
        OR p_outbox_public_id = p_transaction_public_id THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'invalid browser expiry evidence head';
    END IF;
    SELECT auth.* INTO auth_row
    FROM mesh.auth_transaction AS auth
    JOIN mesh.deployment AS deployment ON deployment.id = auth.deployment_id
    JOIN mesh_audit.audit_stream AS stream ON stream.deployment_id = auth.deployment_id
      AND stream.id = p_stream_id AND stream.scope_kind = 'deployment'
      AND stream.workspace_id IS NULL AND stream.network_id IS NULL
    JOIN mesh_audit.authority_mutation AS mutation
      ON mutation.change_public_id = change_id AND mutation.transaction_id = transaction_value
      AND mutation.aggregate_kind = 'auth_transaction' AND mutation.row_public_id = auth.public_id
      AND mutation.operation = 'update' AND mutation.before_version IN (1, 2)
      AND mutation.after_version = auth.version
    WHERE deployment.installation_public_id = p_deployment_public_id
      AND auth.public_id = p_transaction_public_id AND auth.state = 'expired'
      AND auth.version IN (2, 3) AND auth.failure_class = 'deadline_expired'
      AND auth.flow_kind = 'browser_authorization_code'
      AND (
          (auth.operation_kind = 'login' AND auth.principal_id IS NULL)
          OR (auth.operation_kind = 'step_up' AND auth.principal_id IS NOT NULL)
      )
      AND auth.consumed_result_kind IS NULL
      AND auth.consumed_result_public_id IS NULL
      AND auth.pkce_verifier_encryption_algorithm IS NULL
      AND auth.pkce_verifier_encryption_key_id IS NULL AND auth.pkce_verifier_ciphertext IS NULL;
    previous_version := auth_row.version - 1;
    IF NOT FOUND
        OR (SELECT pg_catalog.count(*) FROM mesh_audit.authority_mutation AS mutation
            WHERE mutation.change_public_id = change_id AND mutation.transaction_id = transaction_value) <> 1
        OR EXISTS (SELECT 1 FROM mesh_audit.audit_event_identity AS event
            WHERE event.change_public_id = change_id AND event.transaction_id = transaction_value)
        OR EXISTS (SELECT 1 FROM mesh_ops.outbox_event AS event
            WHERE event.change_public_id = change_id AND event.transaction_id = transaction_value)
        OR p_payload IS NULL OR pg_catalog.jsonb_typeof(p_payload) <> 'object'
        OR p_payload - ARRAY['transaction_public_id', 'previous_state', 'previous_version',
            'expires_at', 'consumed_at', 'expired_at']::TEXT[] <> '{}'::JSONB
        OR (p_payload->>'transaction_public_id') IS DISTINCT FROM p_transaction_public_id::TEXT
        OR (p_payload->>'previous_version')::BIGINT IS DISTINCT FROM previous_version
        OR (p_payload->>'previous_state') IS DISTINCT FROM
            (CASE previous_version WHEN 1 THEN 'pending' ELSE 'consuming' END)
        OR (p_payload->>'expires_at')::TIMESTAMPTZ IS DISTINCT FROM auth_row.expires_at
        OR (p_payload->>'consumed_at')::TIMESTAMPTZ IS DISTINCT FROM auth_row.consumed_at
        OR (p_payload->>'expired_at')::TIMESTAMPTZ IS DISTINCT FROM auth_row.updated_at
        OR p_before_hash IS NULL OR pg_catalog.octet_length(p_before_hash) <> 32
        OR p_after_hash IS NULL OR pg_catalog.octet_length(p_after_hash) <> 32 THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'invalid browser expiry evidence';
    END IF;
    RETURN mesh_audit.append_authority_evidence(
        p_stream_id, p_event_public_id, p_outbox_public_id, p_sequence, p_previous_hash, p_event_hash,
        'auth_transaction', p_transaction_public_id, auth_row.version, NULL::BIGINT, NULL::UUID,
        'auth_transaction.expired', 'system.lifecycle', p_transaction_public_id,
        p_before_hash, p_after_hash, p_payload, 'identity.auth_transaction.expired', p_payload
    );
EXCEPTION WHEN OTHERS THEN
    PERFORM pg_catalog.set_config('mesh.requested_workspace_public_id', '', TRUE);
    RAISE;
END;
$function$;
