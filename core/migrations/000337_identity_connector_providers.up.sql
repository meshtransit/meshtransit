-- Schema 337: each sign-in connector of the identity broker is its own
-- identity provider (GitHub, Microsoft and password sign-in next to Google).
-- The broker keeps one issuer; the connector ID tells the providers apart, so
-- every rule already keyed on the provider (Workspace routes, invitation
-- acceptance, sign-up, the email gate of schema 319, subject digests)
-- distinguishes them unchanged.
--
-- * identity_provider.connector_id, connector_kind and upstream_digest: all
--   three or none. The row of a deployment from before this schema has none
--   until setup adopts it for its connector; a migration cannot read the
--   running configuration, and a second Google row would give every Google
--   person a new, empty Account (the subject digest names the provider).
-- * They go from none to a value once and never change again, nor do the
--   issuer and deployment of a row that has them, and such a row is never
--   deleted (MTI01): a connector ID pointed at another upstream would map
--   that upstream's user IDs onto the people of the old one. A new upstream
--   takes a new ID.
-- * The issuer is unique per connector, with at most one row without one.
-- * provision_workspace_v1 gives a new Workspace a route for every active
--   connector of the broker, each at its own priority (the active-priority
--   index allows one route per priority), so a Workspace founded through
--   GitHub can still admit Google members.
-- * workspace.sign_in_methods_customized marks a Workspace whose admin chose
--   its methods; a connector added later starts suspended there. The
--   migration role may read Workspaces (setup's connector step adds routes).
-- * identity_link_request never takes operator-approved recovery: with
--   account linking deferred, binding a new identity without the old one is
--   the classic support-desk takeover.
-- * read_identity_connectors_v1 lets Core check at start that its login
--   routes and connector file match these rows.
--
-- Older Core keeps working: the new columns are nullable and the functions it
-- calls keep their signatures.

ALTER TABLE mesh.identity_provider
    ADD COLUMN connector_id TEXT,
    ADD COLUMN connector_kind TEXT,
    ADD COLUMN upstream_digest BYTEA,
    ADD CONSTRAINT identity_provider_connector_check CHECK (
        (connector_id IS NULL AND connector_kind IS NULL AND upstream_digest IS NULL)
        OR (
            connector_id IS NOT NULL AND connector_kind IS NOT NULL AND upstream_digest IS NOT NULL
            AND connector_id ~ '^[a-z][a-z0-9-]{0,62}$'
            AND connector_kind IN ('google', 'oidc', 'github', 'microsoft', 'password')
            AND pg_catalog.octet_length(upstream_digest) = 32
        )
    );

ALTER TABLE mesh.identity_provider
    DROP CONSTRAINT identity_provider_deployment_id_issuer_key,
    ADD CONSTRAINT identity_provider_issuer_connector_key
        UNIQUE NULLS NOT DISTINCT (deployment_id, issuer, connector_id);

CREATE FUNCTION mesh.identity_provider_connector_immutable()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $function$
BEGIN
    IF OLD.connector_id IS NULL THEN
        RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
    END IF;
    IF TG_OP = 'DELETE' OR (
        NEW.connector_id IS DISTINCT FROM OLD.connector_id
        OR NEW.connector_kind IS DISTINCT FROM OLD.connector_kind
        OR NEW.upstream_digest IS DISTINCT FROM OLD.upstream_digest
        OR NEW.issuer IS DISTINCT FROM OLD.issuer
        OR NEW.deployment_id IS DISTINCT FROM OLD.deployment_id
    ) THEN
        RAISE EXCEPTION USING ERRCODE = 'MTI01', MESSAGE = 'an identity connector never changes once set';
    END IF;
    RETURN NEW;
END;
$function$;
REVOKE ALL ON FUNCTION mesh.identity_provider_connector_immutable() FROM PUBLIC;

CREATE TRIGGER identity_provider_connector_immutable
BEFORE UPDATE OF connector_id, connector_kind, upstream_digest, issuer, deployment_id OR DELETE
ON mesh.identity_provider
FOR EACH ROW EXECUTE FUNCTION mesh.identity_provider_connector_immutable();

ALTER TABLE mesh.workspace
    ADD COLUMN sign_in_methods_customized BOOLEAN NOT NULL DEFAULT FALSE;

-- Setup's connector step (migration role) reads every Workspace of the
-- deployment to give it a route to a new connector; it never writes one.
CREATE POLICY workspace_migrator_read_policy ON mesh.workspace
    FOR SELECT TO mesh_migrator USING (TRUE);

ALTER TABLE mesh.identity_link_request
    ADD CONSTRAINT identity_link_request_no_approved_recovery_check CHECK (proof_kind <> 'approved_recovery');

CREATE OR REPLACE FUNCTION mesh_ops.provision_workspace_v1(
    p_deployment_id BIGINT,
    p_owner_principal_id BIGINT,
    p_workspace_public_id UUID,
    p_display_name TEXT,
    p_membership_public_id UUID,
    p_routing_public_id UUID,
    p_identity_provider_id BIGINT,
    p_identity_provider_client_id BIGINT,
    p_minimum_assurance TEXT,
    p_realm_public_id UUID,
    p_ipv4_pool_public_id UUID,
    p_ipv6_pool_public_id UUID,
    p_ipv6_prefix CIDR,
    p_valid_from TIMESTAMPTZ
)
RETURNS BIGINT
LANGUAGE plpgsql
VOLATILE
PARALLEL UNSAFE
SECURITY DEFINER
SET search_path = pg_catalog, mesh
AS $function$
DECLARE
    workspace_internal_id BIGINT;
    realm_internal_id BIGINT;
    previous_requested_workspace TEXT;
    previous_workspace TEXT;
BEGIN
    IF p_deployment_id IS NULL OR p_owner_principal_id IS NULL OR p_workspace_public_id IS NULL
        OR p_display_name IS NULL OR p_membership_public_id IS NULL OR p_routing_public_id IS NULL
        OR p_identity_provider_id IS NULL OR p_identity_provider_client_id IS NULL
        OR p_realm_public_id IS NULL OR p_ipv4_pool_public_id IS NULL OR p_ipv6_pool_public_id IS NULL
        OR p_ipv6_prefix IS NULL OR pg_catalog.family(p_ipv6_prefix) <> 6
        OR pg_catalog.masklen(p_ipv6_prefix) <> 48
        OR NOT (p_ipv6_prefix <<= 'fd00::/8'::CIDR)
        OR p_valid_from IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid Workspace provisioning input';
    END IF;
    IF pg_catalog.current_setting('mesh.change_public_id', TRUE) IS NULL
        OR pg_catalog.current_setting('mesh.change_public_id', TRUE) = '' THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'Workspace provisioning requires an audited change';
    END IF;

    previous_requested_workspace := pg_catalog.current_setting('mesh.requested_workspace_public_id', TRUE);
    previous_workspace := pg_catalog.current_setting('mesh.workspace_id', TRUE);
    PERFORM pg_catalog.set_config('mesh.requested_workspace_public_id', p_workspace_public_id::TEXT, TRUE);

    INSERT INTO mesh.workspace (public_id, deployment_id, owner_principal_id, display_name, name_key, state)
    VALUES (p_workspace_public_id, p_deployment_id, p_owner_principal_id, p_display_name,
        pg_catalog.lower(p_display_name), 'active')
    RETURNING id INTO workspace_internal_id;
    PERFORM pg_catalog.set_config('mesh.workspace_id', workspace_internal_id::TEXT, TRUE);

    INSERT INTO mesh.workspace_membership (public_id, deployment_id, workspace_id, principal_id, state, valid_from)
    VALUES (p_membership_public_id, p_deployment_id, workspace_internal_id, p_owner_principal_id, 'active', p_valid_from);

    INSERT INTO mesh.workspace_identity_provider (
        public_id, deployment_id, workspace_id, identity_provider_id, identity_provider_client_id,
        admission_mode, minimum_assurance, routing_priority, state
    ) VALUES (
        p_routing_public_id, p_deployment_id, workspace_internal_id, p_identity_provider_id,
        p_identity_provider_client_id, 'invitation_only', p_minimum_assurance, 10, 'active'
    );

    -- Schema 337: the other active connectors of the same broker, through the
    -- same Core client, each one priority further down.
    INSERT INTO mesh.workspace_identity_provider (
        public_id, deployment_id, workspace_id, identity_provider_id, identity_provider_client_id,
        admission_mode, minimum_assurance, routing_priority, state
    )
    SELECT pg_catalog.uuidv7(), p_deployment_id, workspace_internal_id, sibling.id, sibling_client.id,
        'invitation_only', p_minimum_assurance,
        (10 + pg_catalog.row_number() OVER (ORDER BY sibling.id))::INTEGER, 'active'
    FROM mesh.identity_provider AS chosen
    JOIN mesh.identity_provider_client AS chosen_client
      ON chosen_client.deployment_id = chosen.deployment_id AND chosen_client.identity_provider_id = chosen.id
     AND chosen_client.id = p_identity_provider_client_id
    JOIN mesh.identity_provider AS sibling
      ON sibling.deployment_id = chosen.deployment_id AND sibling.issuer = chosen.issuer AND sibling.id <> chosen.id
    JOIN mesh.identity_provider_client AS sibling_client
      ON sibling_client.deployment_id = sibling.deployment_id AND sibling_client.identity_provider_id = sibling.id
     AND sibling_client.client_id = chosen_client.client_id
     AND sibling_client.state = 'active' AND sibling_client.deleted_at IS NULL
    WHERE chosen.deployment_id = p_deployment_id AND chosen.id = p_identity_provider_id
      AND sibling.connector_id IS NOT NULL AND sibling.state = 'active' AND sibling.deleted_at IS NULL;

    INSERT INTO mesh.address_realm (public_id, deployment_id, workspace_id, kind, ipv4_enabled, ipv6_enabled, state)
    VALUES (p_realm_public_id, p_deployment_id, workspace_internal_id, 'workspace_overlay', TRUE, TRUE, 'active')
    RETURNING id INTO realm_internal_id;

    INSERT INTO mesh.address_pool (
        public_id, deployment_id, workspace_id, address_realm_id, purpose, prefix, family, state
    ) VALUES
        (p_ipv4_pool_public_id, p_deployment_id, workspace_internal_id, realm_internal_id,
            'node_overlay', '100.64.0.0/10'::CIDR, 4, 'active'),
        (p_ipv6_pool_public_id, p_deployment_id, workspace_internal_id, realm_internal_id,
            'node_overlay', p_ipv6_prefix, 6, 'active');

    PERFORM pg_catalog.set_config('mesh.requested_workspace_public_id', COALESCE(previous_requested_workspace, ''), TRUE);
    PERFORM pg_catalog.set_config('mesh.workspace_id', COALESCE(previous_workspace, ''), TRUE);
    RETURN workspace_internal_id;
END;
$function$;

REVOKE ALL ON FUNCTION mesh_ops.provision_workspace_v1(
    BIGINT, BIGINT, UUID, TEXT, UUID, UUID, BIGINT, BIGINT, TEXT, UUID, UUID, UUID, CIDR, TIMESTAMPTZ
) FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer;

CREATE FUNCTION mesh_ops.read_identity_connectors_v1(p_deployment_public_id UUID)
RETURNS TABLE (
    provider_public_id UUID, issuer TEXT, connector_id TEXT, connector_kind TEXT, upstream_digest BYTEA, state TEXT
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
    SELECT provider.public_id, provider.issuer, provider.connector_id, provider.connector_kind,
        provider.upstream_digest, provider.state
    FROM mesh.identity_provider AS provider
    JOIN mesh.deployment AS deployment ON deployment.id = provider.deployment_id
    WHERE deployment.installation_public_id = p_deployment_public_id
      AND provider.deleted_at IS NULL
    ORDER BY provider.id
    LIMIT 65;
$function$;
REVOKE ALL ON FUNCTION mesh_ops.read_identity_connectors_v1(UUID)
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer,
       mesh_share_writer, mesh_api_rights, mesh_control_rights;
-- Every role that composes the login check (api, and the combined control
-- and worker images) may run it; group roles only.
GRANT EXECUTE ON FUNCTION mesh_ops.read_identity_connectors_v1(UUID)
    TO mesh_api_rights, mesh_control_rights, mesh_worker;
