-- Schema 339 (federated sign-up intent, docs federated-signup-confirm-design
-- §9): a sign-in with an identity Core does not know no longer creates an
-- Account unless the person chose to sign up, and the choices made when an
-- Account is created are kept.
--
-- * mesh.account_consent holds an Account's current choices: the terms
--   version accepted (NULL while the deployment publishes none) and whether
--   product mail is welcome, with the version of the words shown. The audit
--   events that create the Account carry the same values: the hash-chained
--   stream is the history.
-- * sign_up_account_v2 answers a known identity with {created:false,
--   known:true} and, without p_create, an unknown one with {created:false,
--   known:false} (the "no account" page); otherwise it signs up through v1
--   and records the choices. v1 stays for the previous image. v1 reads the
--   subjects again in its own snapshot: when a subject deleted in between
--   makes v1 create an Account nobody asked for, MTS04 rolls it back.
-- * accept_workspace_invitation_v3 accepts through v2 and records the
--   choices when the invitation created the Account.

CREATE TABLE mesh.account_consent (
    deployment_id BIGINT NOT NULL,
    account_id BIGINT NOT NULL,
    terms_version TEXT
        CONSTRAINT account_consent_terms_version_check CHECK (
            terms_version IS NULL OR terms_version ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$'),
    terms_accepted_at TIMESTAMPTZ,
    marketing_opt_in BOOLEAN NOT NULL,
    marketing_text_version TEXT
        CONSTRAINT account_consent_marketing_text_check CHECK (
            marketing_text_version IS NULL OR marketing_text_version ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$'),
    source TEXT NOT NULL
        CONSTRAINT account_consent_source_check CHECK (source IN ('signup', 'invitation')),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (deployment_id, account_id),
    CONSTRAINT account_consent_terms_check CHECK ((terms_version IS NULL) = (terms_accepted_at IS NULL)),
    CONSTRAINT account_consent_marketing_check CHECK (NOT marketing_opt_in OR marketing_text_version IS NOT NULL),
    CONSTRAINT account_consent_account_fk FOREIGN KEY (deployment_id, account_id)
        REFERENCES mesh.account (deployment_id, id) ON DELETE CASCADE
);

ALTER TABLE mesh.account_consent ENABLE ROW LEVEL SECURITY;
ALTER TABLE mesh.account_consent FORCE ROW LEVEL SECURITY;
CREATE POLICY account_consent_migrator_policy ON mesh.account_consent
    FOR ALL TO mesh_migrator USING (TRUE) WITH CHECK (TRUE);
REVOKE ALL ON TABLE mesh.account_consent
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer,
         mesh_share_writer, mesh_api_rights, mesh_control_rights;

-- record_account_consent_internal_v1 writes the first choices of a new
-- Account (internal: called only by the functions below, never granted).
CREATE FUNCTION mesh_ops.record_account_consent_internal_v1(
    p_principal_public_id UUID, p_terms_version TEXT, p_marketing BOOLEAN, p_marketing_text_version TEXT,
    p_source TEXT)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
    v_now TIMESTAMPTZ := pg_catalog.clock_timestamp();
    v_rows BIGINT;
BEGIN
    IF p_marketing IS NULL OR (p_marketing AND p_marketing_text_version IS NULL) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'consent input is invalid';
    END IF;
    INSERT INTO mesh.account_consent (deployment_id, account_id, terms_version, terms_accepted_at,
        marketing_opt_in, marketing_text_version, source, created_at, updated_at)
    SELECT account.deployment_id, account.id, p_terms_version,
        CASE WHEN p_terms_version IS NULL THEN NULL ELSE v_now END, p_marketing,
        p_marketing_text_version, p_source, v_now, v_now
    FROM mesh.account AS account
    JOIN mesh.principal AS principal
      ON principal.deployment_id = account.deployment_id AND principal.id = account.principal_id
    WHERE principal.public_id = p_principal_public_id;
    -- Only for an Account created in this transaction: anything but one row
    -- is a broken invariant, never a silent no-op.
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows <> 1 THEN
        RAISE EXCEPTION USING ERRCODE = 'XX000', MESSAGE = 'consent row was not written';
    END IF;
END;
$function$;
REVOKE ALL ON FUNCTION mesh_ops.record_account_consent_internal_v1(UUID, TEXT, BOOLEAN, TEXT, TEXT)
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer,
         mesh_api_rights, mesh_control_rights;

CREATE FUNCTION mesh_ops.sign_up_account_v2(
    p_deployment_public_id UUID, p_provider_public_id UUID, p_client_public_id UUID,
    p_provider_generation BIGINT, p_recovery_epoch BIGINT,
    p_transaction_public_id UUID, p_transaction_version BIGINT, p_binding_hash BYTEA,
    p_consumed_at TIMESTAMPTZ, p_subject_algorithm TEXT, p_active_key_id TEXT, p_active_digest BYTEA,
    p_previous_key_id TEXT, p_previous_digest BYTEA, p_display_name TEXT,
    p_workspace_public_id UUID, p_membership_public_id UUID, p_routing_public_id UUID,
    p_realm_public_id UUID, p_ipv4_pool_public_id UUID, p_ipv6_pool_public_id UUID, p_ipv6_prefix CIDR,
    p_source_digest BYTEA, p_source_daily_limit INTEGER, p_hourly_limit INTEGER,
    p_change_public_id UUID, p_create BOOLEAN, p_terms_version TEXT, p_marketing BOOLEAN,
    p_marketing_text_version TEXT
)
RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
PARALLEL UNSAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
    v_matched BIGINT;
    v_result JSONB;
BEGIN
    IF p_create IS NULL OR p_marketing IS NULL
        OR p_subject_algorithm IS DISTINCT FROM 'hmac-sha256-v1' OR pg_catalog.length(p_active_digest) <> 32
        OR (p_terms_version IS NOT NULL AND p_terms_version !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$')
        OR (p_marketing_text_version IS NOT NULL
            AND p_marketing_text_version !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$') THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'sign-up input is invalid';
    END IF;
    -- Known or not, under the provider of this exact sign-in (v1 checks the
    -- transaction again and serializes creation on the deployment row).
    SELECT pg_catalog.count(*) INTO v_matched
    FROM mesh.identity_subject AS subject
    JOIN mesh.identity_provider AS provider
      ON provider.deployment_id = subject.deployment_id AND provider.id = subject.identity_provider_id
    JOIN mesh.deployment AS deployment ON deployment.id = subject.deployment_id
    WHERE deployment.installation_public_id = p_deployment_public_id
      AND provider.public_id = p_provider_public_id
      AND subject.subject_digest_algorithm = p_subject_algorithm AND subject.state <> 'deleted'
      AND ((subject.subject_digest_key_id = p_active_key_id AND subject.subject_digest = p_active_digest)
           OR (subject.subject_digest_key_id = p_previous_key_id AND subject.subject_digest = p_previous_digest));
    IF v_matched = 0 AND NOT p_create THEN
        RETURN pg_catalog.jsonb_build_object('created', FALSE, 'known', FALSE);
    END IF;
    v_result := mesh_ops.sign_up_account_v1(
        p_deployment_public_id, p_provider_public_id, p_client_public_id, p_provider_generation, p_recovery_epoch,
        p_transaction_public_id, p_transaction_version, p_binding_hash, p_consumed_at, p_subject_algorithm,
        p_active_key_id, p_active_digest, p_previous_key_id, p_previous_digest, p_display_name,
        p_workspace_public_id, p_membership_public_id, p_routing_public_id, p_realm_public_id,
        p_ipv4_pool_public_id, p_ipv6_pool_public_id, p_ipv6_prefix, p_source_digest, p_source_daily_limit,
        p_hourly_limit, p_change_public_id);
    IF (v_result ->> 'created')::BOOLEAN AND NOT p_create THEN
        -- The subject seen above was deleted before v1 looked: no Account
        -- unless the person chose to sign up (rolls back v1's work).
        RAISE EXCEPTION USING ERRCODE = 'MTS04', MESSAGE = 'no account for this identity';
    END IF;
    IF (v_result ->> 'created')::BOOLEAN THEN
        PERFORM mesh_ops.record_account_consent_internal_v1((v_result ->> 'principal_id')::UUID, p_terms_version,
            p_marketing, p_marketing_text_version, 'signup');
        RETURN v_result || pg_catalog.jsonb_build_object('known', FALSE);
    END IF;
    RETURN v_result || pg_catalog.jsonb_build_object('known', TRUE);
END;
$function$;
REVOKE ALL ON FUNCTION mesh_ops.sign_up_account_v2(
    UUID, UUID, UUID, BIGINT, BIGINT, UUID, BIGINT, BYTEA, TIMESTAMPTZ, TEXT, TEXT, BYTEA, TEXT, BYTEA, TEXT,
    UUID, UUID, UUID, UUID, UUID, UUID, CIDR, BYTEA, INTEGER, INTEGER, UUID, BOOLEAN, TEXT, BOOLEAN, TEXT
) FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer,
       mesh_control_rights;
GRANT EXECUTE ON FUNCTION mesh_ops.sign_up_account_v2(
    UUID, UUID, UUID, BIGINT, BIGINT, UUID, BIGINT, BYTEA, TIMESTAMPTZ, TEXT, TEXT, BYTEA, TEXT, BYTEA, TEXT,
    UUID, UUID, UUID, UUID, UUID, UUID, CIDR, BYTEA, INTEGER, INTEGER, UUID, BOOLEAN, TEXT, BOOLEAN, TEXT
) TO mesh_api_rights;

CREATE FUNCTION mesh_ops.accept_workspace_invitation_v3(
    p_deployment_public_id UUID, p_provider_public_id UUID, p_client_public_id UUID,
    p_provider_generation BIGINT, p_recovery_epoch BIGINT,
    p_transaction_public_id UUID, p_transaction_version BIGINT, p_binding_hash BYTEA,
    p_consumed_at TIMESTAMPTZ, p_subject_algorithm TEXT, p_active_key_id TEXT, p_active_digest BYTEA,
    p_previous_key_id TEXT, p_previous_digest BYTEA, p_token_digest BYTEA,
    p_change_public_id UUID, p_verified_email TEXT, p_terms_version TEXT, p_marketing BOOLEAN,
    p_marketing_text_version TEXT
)
RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
PARALLEL UNSAFE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
    v_result JSONB;
BEGIN
    IF p_marketing IS NULL
        OR (p_terms_version IS NOT NULL AND p_terms_version !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$')
        OR (p_marketing_text_version IS NOT NULL
            AND p_marketing_text_version !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$') THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invitation input is invalid';
    END IF;
    v_result := mesh_ops.accept_workspace_invitation_v2(
        p_deployment_public_id, p_provider_public_id, p_client_public_id, p_provider_generation,
        p_recovery_epoch, p_transaction_public_id, p_transaction_version, p_binding_hash, p_consumed_at,
        p_subject_algorithm, p_active_key_id, p_active_digest, p_previous_key_id, p_previous_digest,
        p_token_digest, p_change_public_id, p_verified_email);
    IF (v_result ->> 'account_created')::BOOLEAN THEN
        PERFORM mesh_ops.record_account_consent_internal_v1((v_result ->> 'principal_id')::UUID, p_terms_version,
            p_marketing, p_marketing_text_version, 'invitation');
    END IF;
    RETURN v_result;
END;
$function$;
REVOKE ALL ON FUNCTION mesh_ops.accept_workspace_invitation_v3(
    UUID, UUID, UUID, BIGINT, BIGINT, UUID, BIGINT, BYTEA, TIMESTAMPTZ, TEXT, TEXT, BYTEA, TEXT, BYTEA, BYTEA, UUID,
    TEXT, TEXT, BOOLEAN, TEXT
) FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer,
       mesh_control_rights;
GRANT EXECUTE ON FUNCTION mesh_ops.accept_workspace_invitation_v3(
    UUID, UUID, UUID, BIGINT, BIGINT, UUID, BIGINT, BYTEA, TIMESTAMPTZ, TEXT, TEXT, BYTEA, TEXT, BYTEA, BYTEA, UUID,
    TEXT, TEXT, BOOLEAN, TEXT
) TO mesh_api_rights;
