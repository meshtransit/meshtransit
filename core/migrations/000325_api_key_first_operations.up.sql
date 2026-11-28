-- Schema 325 (V1-80 A5): the first operations open to API keys.
--
-- The first operations open to keys only read, so mesh.api_key_permission
-- (read permissions, schema 320) is unchanged: a key that can mint
-- Enrollment keys or export audit waits for its own, separate fences.
-- * console_summary_authority_internal_v2 admits an API key, in its own
--   Workspace only, and shows it only the permissions it may use.
--   read_console_network_summar{ies,y}_v2 use it; the v1 functions stay
--   for the running image.
-- * list_workspace_audit_events_v2 returns the v1 page plus a page-level
--   "credentials" object naming the API key behind each event a key wrote.
--   The sealed record shape (record_version 2) is unchanged.
-- * read_api_key_by_step_up_v1 lets a retried creation return the key its
--   step-up grant already created, as metadata only.
-- * count_live_api_keys_v1 feeds the meshtransit_api_keys_active gauge.
--
-- Every new function is SECURITY DEFINER, owned by mesh_migrator, and
-- granted to a group role only (mesh_api_rights), except the worker's
-- count, which follows network_summary_lag_v1 and goes to mesh_worker.

CREATE FUNCTION mesh_ops.console_summary_authority_internal_v2(p_session_public_id uuid, p_deployment_public_id uuid, p_principal_public_id uuid, p_identity_subject_public_id uuid, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id uuid, p_evaluated_at timestamp with time zone, p_after_network_public_id uuid, p_network_public_id uuid, p_limit integer)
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
          AND session.authentication_time <= p_evaluated_at
          AND session.idle_expires_at > p_evaluated_at
          AND session.absolute_expires_at > p_evaluated_at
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
          AND membership.valid_from <= p_evaluated_at
          AND (membership.expires_at IS NULL OR membership.expires_at > p_evaluated_at)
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
                  AND assignment.valid_from <= p_evaluated_at
                  AND (assignment.expires_at IS NULL OR assignment.expires_at > p_evaluated_at)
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
                  AND binding.valid_from <= p_evaluated_at
                  AND (binding.expires_at IS NULL OR binding.expires_at > p_evaluated_at)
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
                    WHERE permission.permission_key = granted.permission_key)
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

REVOKE ALL ON FUNCTION mesh_ops.console_summary_authority_internal_v2(UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, BIGINT, BIGINT, UUID, TIMESTAMP WITH TIME ZONE, UUID, UUID, INTEGER)
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer,
       mesh_share_writer, mesh_api_rights, mesh_control_rights;

CREATE FUNCTION mesh_ops.read_console_network_summaries_v2(p_session_public_id uuid, p_deployment_public_id uuid, p_principal_public_id uuid, p_identity_subject_public_id uuid, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id uuid, p_evaluated_at timestamp with time zone, p_after_network_public_id uuid, p_limit integer, p_query text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
DECLARE
    v_authority JSONB;
    v_scope JSONB;
    v_seen INTEGER := 0;
    v_picked JSONB := '[]'::JSONB;
    v_name TEXT := pg_catalog.lower(p_query);
    v_digits TEXT := pg_catalog.regexp_replace(COALESCE(p_query, ''), '[\s-]', '', 'g');
    v_items JSONB := '[]'::JSONB;
    v_summary mesh_ops.network_summary;
    v_more BOOLEAN := FALSE;
    v_truncated BOOLEAN;
BEGIN
    IF p_evaluated_at IS NULL OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 50
       OR (p_query IS NOT NULL AND pg_catalog.char_length(p_query) NOT BETWEEN 1 AND 128) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid Network summary page';
    END IF;
    v_authority := mesh_ops.console_summary_authority_internal_v2(
        p_session_public_id, p_deployment_public_id, p_principal_public_id, p_identity_subject_public_id,
        p_session_version, p_principal_authority_generation, p_account_session_generation,
        p_provider_generation, p_deployment_recovery_epoch, p_workspace_public_id, p_evaluated_at,
        -- Without a search a page reads only what follows the cursor, one
        -- more than the page; a search reads every Network once (≤ 5 000).
        CASE WHEN p_query IS NULL THEN p_after_network_public_id END, NULL,
        CASE WHEN p_query IS NULL THEN p_limit + 1 ELSE 5001 END);
    IF v_authority IS NULL THEN
        RETURN NULL;
    END IF;
    v_truncated := p_query IS NOT NULL AND pg_catalog.jsonb_array_length(v_authority -> 'scopes') > 5000;
    FOR v_scope IN SELECT value FROM pg_catalog.jsonb_array_elements(v_authority -> 'scopes') LOOP
        v_seen := v_seen + 1;
        EXIT WHEN v_seen > 5000;
        CONTINUE WHEN p_after_network_public_id IS NOT NULL
            AND (v_scope ->> 'network_id')::UUID <= p_after_network_public_id;
        IF p_query IS NULL
           OR pg_catalog.strpos(pg_catalog.lower(v_scope ->> 'network_display_name'), v_name) > 0
           OR (v_digits ~ '^[0-9]+$' AND pg_catalog.strpos(v_scope ->> 'network_display_code', v_digits) > 0) THEN
            IF pg_catalog.jsonb_array_length(v_picked) = p_limit THEN
                v_more := TRUE;
                EXIT;
            END IF;
            v_picked := v_picked || pg_catalog.jsonb_build_array(v_scope);
        END IF;
    END LOOP;
    FOR v_scope IN SELECT value FROM pg_catalog.jsonb_array_elements(v_picked) LOOP
        SELECT * INTO v_summary FROM mesh_ops.network_summary AS summary
        WHERE summary.workspace_id = (v_scope ->> 'workspace_key')::BIGINT
          AND summary.network_id = (v_scope ->> 'network_key')::BIGINT;
        IF NOT FOUND THEN
            v_summary := NULL;
        END IF;
        v_items := v_items || pg_catalog.jsonb_build_array(
            mesh_ops.console_network_summary_item_internal_v1(v_scope, v_summary, NULL));
    END LOOP;
    RETURN pg_catalog.jsonb_build_object(
        'items', v_items,
        'next_after', CASE WHEN v_more THEN v_picked -> -1 ->> 'network_id' END,
        'searched_all', NOT v_truncated OR v_more);
END;
$function$;

REVOKE ALL ON FUNCTION mesh_ops.read_console_network_summaries_v2(UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, BIGINT, BIGINT, UUID, TIMESTAMP WITH TIME ZONE, UUID, INTEGER, TEXT)
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer,
       mesh_share_writer, mesh_api_rights, mesh_control_rights;
GRANT EXECUTE ON FUNCTION mesh_ops.read_console_network_summaries_v2(UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, BIGINT, BIGINT, UUID, TIMESTAMP WITH TIME ZONE, UUID, INTEGER, TEXT) TO mesh_api_rights;

CREATE FUNCTION mesh_ops.read_console_network_summary_v2(p_session_public_id uuid, p_deployment_public_id uuid, p_principal_public_id uuid, p_identity_subject_public_id uuid, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id uuid, p_network_public_id uuid, p_evaluated_at timestamp with time zone)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
DECLARE
    v_authority JSONB;
    v_scope JSONB;
    v_summary mesh_ops.network_summary;
BEGIN
    IF p_workspace_public_id IS NULL OR p_network_public_id IS NULL OR p_evaluated_at IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid Network summary read';
    END IF;
    v_authority := mesh_ops.console_summary_authority_internal_v2(
        p_session_public_id, p_deployment_public_id, p_principal_public_id, p_identity_subject_public_id,
        p_session_version, p_principal_authority_generation, p_account_session_generation,
        p_provider_generation, p_deployment_recovery_epoch, p_workspace_public_id, p_evaluated_at,
        NULL, p_network_public_id, 1);
    v_scope := v_authority -> 'scopes' -> 0;
    -- An unknown Network, another Workspace's, and one the Session may not
    -- read answer the same.
    IF v_scope IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Network summary is not authorized';
    END IF;
    SELECT * INTO v_summary FROM mesh_ops.network_summary AS summary
    WHERE summary.workspace_id = (v_scope ->> 'workspace_key')::BIGINT
      AND summary.network_id = (v_scope ->> 'network_key')::BIGINT;
    IF NOT FOUND THEN
        v_summary := NULL;
    END IF;
    RETURN mesh_ops.console_network_summary_item_internal_v1(v_scope, v_summary,
        mesh_ops.console_network_live_figures_internal_v1((v_scope ->> 'workspace_key')::BIGINT,
            (v_scope ->> 'network_key')::BIGINT, p_evaluated_at));
END;
$function$;

REVOKE ALL ON FUNCTION mesh_ops.read_console_network_summary_v2(UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, BIGINT, BIGINT, UUID, UUID, TIMESTAMP WITH TIME ZONE)
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer,
       mesh_share_writer, mesh_api_rights, mesh_control_rights;
GRANT EXECUTE ON FUNCTION mesh_ops.read_console_network_summary_v2(UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, BIGINT, BIGINT, UUID, UUID, TIMESTAMP WITH TIME ZONE) TO mesh_api_rights;

CREATE FUNCTION mesh_ops.list_workspace_audit_events_v2(p_session_public_id uuid, p_deployment_public_id uuid, p_principal_public_id uuid, p_identity_subject_public_id uuid, p_session_version bigint, p_principal_authority_generation bigint, p_account_session_generation bigint, p_provider_generation bigint, p_deployment_recovery_epoch bigint, p_workspace_public_id uuid, p_network_public_id uuid, p_since timestamp with time zone, p_until timestamp with time zone, p_target_kinds text[], p_target_public_id uuid, p_actor_public_id uuid, p_actor_kind text, p_action text, p_result text, p_correlation_public_id uuid, p_change_public_id uuid, p_cursor_occurred_at timestamp with time zone, p_cursor_event_public_id uuid, p_limit integer)
RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
    v_page JSONB;
    v_credentials JSONB;
BEGIN
    -- v1 validates the input, the Session, its Workspace binding and audit.read.
    v_page := mesh_ops.list_workspace_audit_events_v1(
        p_session_public_id, p_deployment_public_id, p_principal_public_id, p_identity_subject_public_id,
        p_session_version, p_principal_authority_generation, p_account_session_generation, p_provider_generation,
        p_deployment_recovery_epoch, p_workspace_public_id, p_network_public_id, p_since,
        p_until, p_target_kinds, p_target_public_id, p_actor_public_id,
        p_actor_kind, p_action, p_result, p_correlation_public_id,
        p_change_public_id, p_cursor_occurred_at, p_cursor_event_public_id, p_limit);
    IF v_page IS NULL THEN
        RETURN NULL;
    END IF;
    -- At most one page (100 events). Each LATERAL ... LIMIT 1 is one probe
    -- of a unique index (identity public ID, then the event's primary key,
    -- which prunes partitions on occurred_at), so the plan stays per event
    -- whatever the table statistics say.
    SELECT COALESCE(pg_catalog.jsonb_object_agg(
        identity.public_id::TEXT,
        pg_catalog.jsonb_build_object(
            'kind', event.actor_credential_kind,
            'id', event.actor_credential_public_id,
            'name', key_row.name)), '{}'::JSONB)
    INTO v_credentials
    FROM pg_catalog.jsonb_array_elements(v_page -> 'records') AS record(value)
    CROSS JOIN LATERAL (
        SELECT found.id, found.public_id, found.occurred_at, found.stream_id
        FROM mesh_audit.audit_event_identity AS found
        WHERE found.public_id = (record.value ->> 'event_id')::UUID
        LIMIT 1
    ) AS identity
    CROSS JOIN LATERAL (
        SELECT found.deployment_id, found.workspace_id, found.actor_credential_kind,
            found.actor_credential_public_id
        FROM mesh_audit.audit_event AS found
        WHERE found.occurred_at = identity.occurred_at
          AND found.event_identity_id = identity.id
        LIMIT 1
    ) AS event
    JOIN mesh_audit.audit_stream AS stream
      ON stream.id = identity.stream_id
     AND stream.workspace_public_id = p_workspace_public_id
    JOIN mesh.api_key AS key_row
      ON key_row.deployment_id = event.deployment_id
     AND key_row.workspace_id = event.workspace_id
     AND key_row.public_id = event.actor_credential_public_id
    WHERE event.actor_credential_kind = 'api_key';
    RETURN v_page || pg_catalog.jsonb_build_object('credentials', v_credentials);
END;
$function$;
REVOKE ALL ON FUNCTION mesh_ops.list_workspace_audit_events_v2(UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, BIGINT, BIGINT, UUID, UUID, TIMESTAMP WITH TIME ZONE, TIMESTAMP WITH TIME ZONE, TEXT[], UUID, UUID, TEXT, TEXT, TEXT, UUID, UUID, TIMESTAMP WITH TIME ZONE, UUID, INTEGER)
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer,
       mesh_share_writer, mesh_api_rights, mesh_control_rights;
GRANT EXECUTE ON FUNCTION mesh_ops.list_workspace_audit_events_v2(UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, BIGINT, BIGINT, UUID, UUID, TIMESTAMP WITH TIME ZONE, TIMESTAMP WITH TIME ZONE, TEXT[], UUID, UUID, TEXT, TEXT, TEXT, UUID, UUID, TIMESTAMP WITH TIME ZONE, UUID, INTEGER) TO mesh_api_rights;
CREATE FUNCTION mesh_ops.read_api_key_by_step_up_v1(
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
    SELECT workspace.id INTO v_workspace
    FROM mesh.workspace AS workspace
    WHERE workspace.deployment_id = v_actor.deployment_id
      AND workspace.public_id = p_workspace_public_id
      AND workspace.id = v_actor.login_workspace_id;
    IF v_workspace IS NULL THEN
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
REVOKE ALL ON FUNCTION mesh_ops.read_api_key_by_step_up_v1(
    UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, BIGINT, BIGINT, UUID, UUID)
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer,
       mesh_share_writer, mesh_api_rights, mesh_control_rights;
GRANT EXECUTE ON FUNCTION mesh_ops.read_api_key_by_step_up_v1(
    UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, BIGINT, BIGINT, UUID, UUID) TO mesh_api_rights;

CREATE FUNCTION mesh_ops.count_live_api_keys_v1(p_deployment_public_id UUID)
RETURNS BIGINT
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
    -- Bounded by the per-Workspace limit (500) times the Workspaces; reads the
    -- partial index of key rows only.
    SELECT pg_catalog.count(*)
    FROM mesh.account_session AS session
    JOIN mesh.deployment AS deployment ON deployment.id = session.deployment_id
    WHERE deployment.installation_public_id = p_deployment_public_id
      AND session.state = 'api_key'
      AND session.kind = 'api_key'
      AND session.absolute_expires_at > pg_catalog.transaction_timestamp();
$function$;
REVOKE ALL ON FUNCTION mesh_ops.count_live_api_keys_v1(UUID)
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer,
       mesh_share_writer, mesh_api_rights, mesh_control_rights;
GRANT EXECUTE ON FUNCTION mesh_ops.count_live_api_keys_v1(UUID) TO mesh_worker;
