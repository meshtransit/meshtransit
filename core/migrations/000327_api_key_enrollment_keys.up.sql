-- Schema 327 (V1-80 A5e): personal API keys issue Enrollment keys, which
-- end with them.
--
-- * mesh.enrollment_credential.created_by_api_key_id names the API key that
--   issued an Enrollment key; such a key never makes a Device that never
--   expires (CHECK).
-- * mesh.api_key_permission gains enrollment_credential.issue and .revoke,
--   so a key may list, issue and revoke Enrollment keys with its person's
--   live permissions, in its own Workspace only (the resolvers' rule).
-- * issue_enrollment_key_v1 (same signature, so the running image is covered
--   at once): an API key's Enrollment key plus the lifetime of the Device it
--   makes fit in what the API key has left, so no Device outlives the API
--   key's own end; never "never expires".
-- * lock_registration_credential and _v2 (same signatures): an Enrollment key whose
--   API key has ended (revoked, expired, ended with its person's Sessions)
--   reads as revoked, so it enrolls nothing. This is checked when the key is
--   used, so no Session-ending function changes.

ALTER TABLE mesh.enrollment_credential
    ADD COLUMN created_by_api_key_id BIGINT;
ALTER TABLE mesh.enrollment_credential
    ADD CONSTRAINT enrollment_credential_api_key_fk FOREIGN KEY (created_by_api_key_id)
        REFERENCES mesh.api_key (id) ON DELETE RESTRICT NOT VALID;
ALTER TABLE mesh.enrollment_credential
    VALIDATE CONSTRAINT enrollment_credential_api_key_fk;
ALTER TABLE mesh.enrollment_credential
    ADD CONSTRAINT enrollment_credential_api_key_lifetime_check
        CHECK (created_by_api_key_id IS NULL OR NOT device_never_expires) NOT VALID;
ALTER TABLE mesh.enrollment_credential
    VALIDATE CONSTRAINT enrollment_credential_api_key_lifetime_check;

INSERT INTO mesh.api_key_permission (permission_id)
SELECT permission.id
FROM mesh.permission AS permission
WHERE permission.permission_key IN ('enrollment_credential.issue', 'enrollment_credential.revoke')
ON CONFLICT (permission_id) DO NOTHING;
-- The API key behind a Session (none for a person's Session), and whether an
-- API key is live: SQL helpers, so the restated functions read no Session
-- row themselves and keep their plans.
CREATE FUNCTION mesh_ops.api_key_of_session_internal_v1(p_session_public_id UUID)
RETURNS TABLE (api_key_id BIGINT, absolute_expires_at TIMESTAMPTZ)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
    SELECT key_row.id, session.absolute_expires_at
    FROM mesh.account_session AS session
    JOIN mesh.api_key AS key_row
      ON key_row.deployment_id = session.deployment_id
     AND key_row.account_session_id = session.id
    WHERE session.public_id = p_session_public_id
      AND session.kind = 'api_key';
$function$;
REVOKE ALL ON FUNCTION mesh_ops.api_key_of_session_internal_v1(UUID)
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer,
       mesh_share_writer, mesh_api_rights, mesh_control_rights;

CREATE FUNCTION mesh_ops.api_key_live_internal_v1(p_api_key_id BIGINT, p_at TIMESTAMPTZ)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
    SELECT EXISTS (
        SELECT 1 FROM mesh.api_key AS key_row
        JOIN mesh.account_session AS session ON session.id = key_row.account_session_id
        WHERE key_row.id = p_api_key_id
          AND session.kind = 'api_key' AND session.state = 'api_key'
          AND session.absolute_expires_at > p_at);
$function$;
REVOKE ALL ON FUNCTION mesh_ops.api_key_live_internal_v1(BIGINT, TIMESTAMPTZ)
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer,
       mesh_share_writer, mesh_api_rights, mesh_control_rights;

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

CREATE OR REPLACE FUNCTION mesh_ops.lock_registration_credential(p_credential_public_id uuid)
 RETURNS TABLE(credential_internal_id bigint, profile_internal_id bigint, issuer_internal_id bigint, issuer_public_id text, credential_state text, use_limit_kind text, max_uses bigint, used_count bigint, issued_recovery_epoch bigint, valid_from timestamp with time zone, expires_at timestamp with time zone, credential_version bigint)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'mesh', 'mesh_ops'
AS $function$
DECLARE
    scoped_workspace_id BIGINT;
    scoped_network_id BIGINT;
BEGIN
    BEGIN
        scoped_workspace_id := NULLIF(
            pg_catalog.current_setting('mesh.workspace_id', TRUE),
            ''
        )::BIGINT;
        scoped_network_id := NULLIF(
            pg_catalog.current_setting('mesh.network_id', TRUE),
            ''
        )::BIGINT;
    EXCEPTION
        WHEN invalid_text_representation OR numeric_value_out_of_range THEN
            RAISE EXCEPTION USING
                ERRCODE = '42501',
                MESSAGE = 'transaction Network scope is unavailable';
    END;

    IF scoped_workspace_id IS NULL OR scoped_network_id IS NULL THEN
        RAISE EXCEPTION USING
            ERRCODE = '42501',
            MESSAGE = 'transaction Network scope is unavailable';
    END IF;

    RETURN QUERY
    SELECT
        credential.id,
        credential.enrollment_profile_id,
        credential.issuer_principal_id,
        principal.public_id::TEXT,
        CASE
            -- Schema 327: an API key's Enrollment key ends with the API key.
            WHEN credential.state = 'active' AND credential.created_by_api_key_id IS NOT NULL
                AND NOT mesh_ops.api_key_live_internal_v1(credential.created_by_api_key_id,
                    pg_catalog.transaction_timestamp())
            THEN 'revoked'
            WHEN credential.state = 'active' AND credential.used_count < credential.max_uses
                AND profile.name_key = 'enrollment-keys'
                AND NOT mesh_ops.network_member_active_internal_v1(
                    credential.workspace_id, credential.network_id, credential.issuer_principal_id,
                    pg_catalog.transaction_timestamp())
            THEN 'revoked'
            ELSE credential.state
        END,
        credential.use_limit_kind,
        credential.max_uses,
        credential.used_count,
        credential.issued_recovery_epoch,
        credential.valid_from,
        credential.expires_at,
        credential.version
    FROM mesh.enrollment_credential AS credential
    JOIN mesh.principal AS principal ON principal.id = credential.issuer_principal_id
    JOIN mesh.enrollment_profile AS profile ON profile.id = credential.enrollment_profile_id
    WHERE credential.workspace_id = scoped_workspace_id
      AND credential.network_id = scoped_network_id
      AND credential.public_id = p_credential_public_id
      AND profile.device_kind = 'standard'
    FOR UPDATE OF credential;

    IF NOT FOUND THEN
        RAISE EXCEPTION USING
            ERRCODE = '23503',
            MESSAGE = 'scoped enrollment credential is unavailable';
    END IF;
END;
$function$;

CREATE OR REPLACE FUNCTION mesh_ops.lock_registration_credential_v2(p_credential_public_id uuid)
 RETURNS TABLE(credential_internal_id bigint, profile_internal_id bigint, issuer_internal_id bigint, issuer_public_id text, credential_state text, use_limit_kind text, max_uses bigint, used_count bigint, issued_recovery_epoch bigint, valid_from timestamp with time zone, expires_at timestamp with time zone, credential_version bigint, device_lifetime_seconds bigint, device_never_expires boolean)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
DECLARE
    v_workspace BIGINT := mesh_ops.current_workspace_id();
    v_network BIGINT := mesh_ops.current_network_id();
    v_now TIMESTAMPTZ := pg_catalog.transaction_timestamp();
BEGIN
    IF v_workspace IS NULL OR v_network IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'transaction Network scope is unavailable';
    END IF;
    RETURN QUERY
    SELECT credential.id, credential.enrollment_profile_id, credential.issuer_principal_id,
        principal.public_id::TEXT,
        CASE
            -- Schema 327: an API key's Enrollment key ends with the API key.
            WHEN credential.state = 'active' AND credential.created_by_api_key_id IS NOT NULL
                AND NOT mesh_ops.api_key_live_internal_v1(credential.created_by_api_key_id, v_now)
            THEN 'revoked'
            WHEN credential.state = 'active' AND credential.used_count < credential.max_uses
                AND profile.name_key = 'enrollment-keys'
                AND NOT mesh_ops.network_member_active_internal_v1(
                    credential.workspace_id, credential.network_id, credential.issuer_principal_id, v_now)
            THEN 'revoked'
            ELSE credential.state
        END,
        credential.use_limit_kind, credential.max_uses,
        credential.used_count, credential.issued_recovery_epoch, credential.valid_from,
        credential.expires_at, credential.version, credential.device_lifetime_seconds,
        credential.device_never_expires
    FROM mesh.enrollment_credential AS credential
    JOIN mesh.principal AS principal ON principal.id = credential.issuer_principal_id
    JOIN mesh.enrollment_profile AS profile ON profile.id = credential.enrollment_profile_id
    WHERE credential.workspace_id = v_workspace AND credential.network_id = v_network
      AND credential.public_id = p_credential_public_id
      AND profile.device_kind = 'standard'
    FOR UPDATE OF credential;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '23503', MESSAGE = 'scoped enrollment credential is unavailable';
    END IF;
END;
$function$;
