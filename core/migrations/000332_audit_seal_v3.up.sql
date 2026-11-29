-- Schema 332: seal v3 covers the API key behind an audit event (TD-SEC-106).
--
-- Schema 323 records actor_credential_kind and actor_credential_public_id on
-- an event made with an API key, but seal v2 does not cover them: someone
-- able to write the database could drop or change "via API key X" unseen.
-- From this schema an event with a credential is sealed with v3: the v2
-- fields, then the credential kind and public ID, under the domain
-- meshtransit/audit-event/v3. Every other event keeps seal v2 byte for byte,
-- so existing evidence, verifiers and readers are unchanged; an event made
-- with a key before this schema stays v2 (its credential stays unsealed).
--
-- The list and export record a v3 event as record_version 3 with
-- actor_credential_kind and actor_credential_id; a v2 event keeps the v2
-- shape exactly. With the credential sealed, keys may export audit
-- (audit.export, read access).

ALTER TABLE mesh_audit.audit_event
    DROP CONSTRAINT audit_event_seal_check,
    ADD CONSTRAINT audit_event_seal_check CHECK (
        (hash_version IS NULL AND previous_seal_hash IS NULL AND seal_hash IS NULL
            AND payload_canonical IS NULL)
        OR (hash_version IN (2, 3)
            AND pg_catalog.octet_length(previous_seal_hash) = 32
            AND pg_catalog.octet_length(seal_hash) = 32
            AND payload_canonical IS NOT NULL
            AND (hash_version = 2 OR actor_credential_kind IS NOT NULL))
    ) NOT VALID;
ALTER TABLE mesh_audit.audit_event VALIDATE CONSTRAINT audit_event_seal_check;

CREATE OR REPLACE FUNCTION mesh_audit.seal_audit_event()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
    v_event_public_id UUID;
    v_stream_id BIGINT;
    v_sequence BIGINT;
    v_change_public_id UUID;
    v_stream_public_id UUID;
    v_stream_deployment_id BIGINT;
    v_stream_workspace_id BIGINT;
    v_stream_network_id BIGINT;
    v_workspace_public_id UUID;
    v_network_public_id UUID;
    v_previous_seal BYTEA;
    v_sealed_sequence BIGINT;
    v_canonical TEXT;
    v_seal BYTEA;
    v_version SMALLINT;
BEGIN
    IF NEW.hash_version IS NOT NULL OR NEW.previous_seal_hash IS NOT NULL
        OR NEW.seal_hash IS NOT NULL OR NEW.payload_canonical IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'audit seal is computed by the database';
    END IF;

    SELECT identity.public_id, identity.stream_id, identity.stream_sequence, identity.change_public_id
    INTO v_event_public_id, v_stream_id, v_sequence, v_change_public_id
    FROM mesh_audit.audit_event_identity AS identity
    WHERE identity.id = NEW.event_identity_id AND identity.occurred_at = NEW.occurred_at;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '23503', MESSAGE = 'audit event identity is unavailable';
    END IF;

    SELECT stream.public_id, stream.deployment_id, stream.workspace_id, stream.network_id,
        stream.workspace_public_id, stream.network_public_id, stream.latest_seal_hash,
        stream.sealed_sequence
    INTO v_stream_public_id, v_stream_deployment_id, v_stream_workspace_id, v_stream_network_id,
        v_workspace_public_id, v_network_public_id, v_previous_seal, v_sealed_sequence
    FROM mesh_audit.audit_stream AS stream
    WHERE stream.id = v_stream_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = '23503', MESSAGE = 'audit stream is unavailable';
    END IF;
    IF v_stream_deployment_id <> NEW.deployment_id
        OR v_stream_workspace_id IS DISTINCT FROM NEW.workspace_id
        OR v_stream_network_id IS DISTINCT FROM NEW.network_id THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'audit event scope differs from its stream';
    END IF;
    IF v_sealed_sequence IS NOT NULL AND v_sequence <> v_sealed_sequence + 1 THEN
        RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = 'audit seal sequence is not contiguous';
    END IF;

    v_canonical := NEW.payload::TEXT;
    -- Seal v3 (schema 332): an event made with a credential also seals it.
    v_version := CASE WHEN NEW.actor_credential_kind IS NULL THEN 2 ELSE 3 END;
    v_seal := pg_catalog.sha256(
        pg_catalog.convert_to('meshtransit/audit-event/v' || v_version::TEXT, 'UTF8') || '\x00'::BYTEA
        || mesh_audit.audit_seal_field(v_previous_seal)
        || mesh_audit.audit_seal_field(pg_catalog.uuid_send(v_stream_public_id))
        || mesh_audit.audit_seal_field(pg_catalog.int8send(v_sequence))
        || mesh_audit.audit_seal_field(pg_catalog.uuid_send(v_event_public_id))
        || mesh_audit.audit_seal_field(pg_catalog.int8send(
            (EXTRACT(EPOCH FROM NEW.occurred_at) * 1000000)::BIGINT))
        || mesh_audit.audit_seal_field(pg_catalog.uuid_send(v_workspace_public_id))
        || mesh_audit.audit_seal_field(pg_catalog.uuid_send(v_network_public_id))
        || mesh_audit.audit_seal_field(pg_catalog.uuid_send(v_change_public_id))
        || mesh_audit.audit_seal_field(pg_catalog.uuid_send(NEW.actor_principal_public_id))
        || mesh_audit.audit_seal_field(pg_catalog.convert_to(NEW.action, 'UTF8'))
        || mesh_audit.audit_seal_field(pg_catalog.convert_to(NEW.permission, 'UTF8'))
        || mesh_audit.audit_seal_field(pg_catalog.convert_to(NEW.target_kind, 'UTF8'))
        || mesh_audit.audit_seal_field(pg_catalog.uuid_send(NEW.target_public_id))
        || mesh_audit.audit_seal_field(pg_catalog.convert_to(NEW.result, 'UTF8'))
        || mesh_audit.audit_seal_field(pg_catalog.uuid_send(NEW.correlation_public_id))
        || mesh_audit.audit_seal_field(NEW.before_semantic_hash)
        || mesh_audit.audit_seal_field(NEW.after_semantic_hash)
        || mesh_audit.audit_seal_field(pg_catalog.int8send(NEW.payload_version::BIGINT))
        || mesh_audit.audit_seal_field(pg_catalog.convert_to(v_canonical, 'UTF8'))
        || CASE WHEN v_version = 3 THEN
               mesh_audit.audit_seal_field(pg_catalog.convert_to(NEW.actor_credential_kind, 'UTF8'))
               || mesh_audit.audit_seal_field(pg_catalog.uuid_send(NEW.actor_credential_public_id))
           ELSE '\x'::BYTEA END
    );

    NEW.hash_version := v_version;
    NEW.previous_seal_hash := v_previous_seal;
    NEW.seal_hash := v_seal;
    NEW.payload_canonical := v_canonical;
    UPDATE mesh_audit.audit_stream
    SET latest_seal_hash = v_seal, sealed_sequence = v_sequence
    WHERE id = v_stream_id;
    RETURN NEW;
END;
$function$;

CREATE OR REPLACE FUNCTION mesh_ops.list_workspace_audit_events_v1(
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
    p_network_public_id UUID,
    p_since TIMESTAMPTZ,
    p_until TIMESTAMPTZ,
    p_target_kinds TEXT[],
    p_target_public_id UUID,
    p_actor_public_id UUID,
    p_actor_kind TEXT,
    p_action TEXT,
    p_result TEXT,
    p_correlation_public_id UUID,
    p_change_public_id UUID,
    p_cursor_occurred_at TIMESTAMPTZ,
    p_cursor_event_public_id UUID,
    p_limit INTEGER
)
RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
PARALLEL UNSAFE
SECURITY DEFINER
SET search_path = pg_catalog, mesh, mesh_ops
AS $function$
DECLARE
    evaluated_at TIMESTAMPTZ := pg_catalog.transaction_timestamp();
    scoped_workspace_id BIGINT;
    scoped_network_id BIGINT;
    result JSONB;
BEGIN
    IF p_since IS NULL OR p_until IS NULL OR p_since >= p_until
        OR p_limit IS NULL OR p_limit < 1 OR p_limit > 100
        OR (p_target_kinds IS NOT NULL AND (
            pg_catalog.cardinality(p_target_kinds) NOT BETWEEN 1 AND 16
            OR EXISTS (SELECT 1 FROM pg_catalog.unnest(p_target_kinds) AS kind(value)
                WHERE kind.value IS NULL OR kind.value !~ '^[a-z][a-z0-9_]{0,63}$')))
        OR (p_actor_kind IS NOT NULL AND p_actor_kind NOT IN ('principal', 'system'))
        OR (p_actor_kind = 'system' AND p_actor_public_id IS NOT NULL)
        OR (p_action IS NOT NULL AND p_action !~ '^[a-z][a-z0-9_.]{0,127}$')
        OR (p_result IS NOT NULL AND p_result NOT IN ('succeeded', 'denied', 'failed'))
        OR ((p_cursor_occurred_at IS NULL) <> (p_cursor_event_public_id IS NULL)) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'audit history query is invalid';
    END IF;

    scoped_workspace_id := mesh_ops.enter_workspace_management_scope_v1(p_workspace_public_id);
    IF scoped_workspace_id IS NULL
        OR NOT mesh_ops.session_bound_to_workspace_v1(p_session_public_id, scoped_workspace_id) THEN
        RETURN NULL;
    END IF;
    IF p_network_public_id IS NOT NULL THEN
        SELECT network.id INTO scoped_network_id
        FROM mesh.network AS network
        WHERE network.workspace_id = scoped_workspace_id
          AND network.public_id = p_network_public_id;
        IF scoped_network_id IS NULL THEN
            RETURN NULL;
        END IF;
    END IF;

    PERFORM 1 FROM mesh_ops.resolve_workspace_permission_v1(
        p_session_public_id, p_deployment_public_id, p_principal_public_id,
        p_identity_subject_public_id, p_session_version, p_principal_authority_generation,
        p_account_session_generation, p_provider_generation, p_deployment_recovery_epoch,
        p_workspace_public_id, 'audit.read', evaluated_at
    );
    IF NOT FOUND THEN
        IF scoped_network_id IS NULL THEN
            RETURN NULL;
        END IF;
        PERFORM 1 FROM mesh_ops.resolve_network_permission_v2(
            p_session_public_id, p_deployment_public_id, p_principal_public_id,
            p_identity_subject_public_id, p_session_version, p_principal_authority_generation,
            p_account_session_generation, p_provider_generation, p_deployment_recovery_epoch,
            p_workspace_public_id, p_network_public_id, 'audit.read', evaluated_at
        );
        IF NOT FOUND THEN
            RETURN NULL;
        END IF;
    END IF;

    WITH page AS (
        SELECT event.occurred_at, event.actor_principal_public_id, event.action, event.permission,
            event.result, event.target_kind, event.target_public_id, event.correlation_public_id,
            event.before_semantic_hash, event.after_semantic_hash, event.payload_version, event.payload,
            event.hash_version, event.previous_seal_hash, event.seal_hash, event.payload_canonical,
            event.actor_credential_kind, event.actor_credential_public_id,
            identity.public_id AS event_public_id, identity.stream_sequence,
            identity.change_public_id, stream.public_id AS stream_public_id,
            stream.workspace_public_id, stream.network_public_id
        FROM mesh_audit.audit_event AS event
        JOIN mesh_audit.audit_event_identity AS identity
          ON identity.id = event.event_identity_id AND identity.occurred_at = event.occurred_at
        JOIN mesh_audit.audit_stream AS stream ON stream.id = identity.stream_id
        WHERE event.workspace_id = scoped_workspace_id
          AND (scoped_network_id IS NULL OR event.network_id = scoped_network_id)
          AND event.occurred_at >= p_since AND event.occurred_at < p_until
          AND (p_target_kinds IS NULL OR event.target_kind = ANY (p_target_kinds))
          AND (p_target_public_id IS NULL OR event.target_public_id = p_target_public_id)
          AND (p_actor_public_id IS NULL OR event.actor_principal_public_id = p_actor_public_id)
          AND (p_actor_kind IS NULL
              OR (p_actor_kind = 'system') = (event.actor_principal_public_id IS NULL))
          AND (p_action IS NULL OR event.action = p_action)
          AND (p_result IS NULL OR event.result = p_result)
          AND (p_correlation_public_id IS NULL OR event.correlation_public_id = p_correlation_public_id)
          AND (p_change_public_id IS NULL OR identity.change_public_id = p_change_public_id)
          AND (p_cursor_occurred_at IS NULL
              OR (event.occurred_at, identity.public_id) < (p_cursor_occurred_at, p_cursor_event_public_id))
        ORDER BY event.occurred_at DESC, identity.public_id DESC
        LIMIT p_limit + 1
    ), numbered AS (
        SELECT page.*, pg_catalog.row_number() OVER (
            ORDER BY page.occurred_at DESC, page.event_public_id DESC) AS position
        FROM page
    ), shown AS (
        SELECT * FROM numbered WHERE position <= p_limit
    )
    SELECT pg_catalog.jsonb_build_object(
        'records', COALESCE((
            SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
                'record_version', CASE WHEN shown.hash_version = 3 THEN 3 ELSE 2 END,
                'event_id', shown.event_public_id,
                'event_time', pg_catalog.to_char(shown.occurred_at AT TIME ZONE 'UTC',
                    'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                'stream_id', shown.stream_public_id,
                'sequence', shown.stream_sequence,
                'workspace_id', COALESCE(shown.workspace_public_id::TEXT, ''),
                'network_id', COALESCE(shown.network_public_id::TEXT, ''),
                'change_id', shown.change_public_id,
                'actor_kind', CASE WHEN shown.actor_principal_public_id IS NULL
                    THEN 'system' ELSE 'principal' END,
                'actor_principal_id', COALESCE(shown.actor_principal_public_id::TEXT, ''),
                'action', shown.action,
                'permission', shown.permission,
                'result', shown.result,
                'target_kind', shown.target_kind,
                'target_id', shown.target_public_id,
                'correlation_id', COALESCE(shown.correlation_public_id::TEXT, ''),
                'before_semantic_hash', COALESCE(pg_catalog.encode(shown.before_semantic_hash, 'hex'), ''),
                'after_semantic_hash', COALESCE(pg_catalog.encode(shown.after_semantic_hash, 'hex'), ''),
                'payload_version', shown.payload_version,
                'payload', shown.payload,
                'payload_canonical', COALESCE(shown.payload_canonical, shown.payload::TEXT),
                'integrity', CASE WHEN shown.hash_version IN (2, 3) THEN pg_catalog.jsonb_build_object(
                        'status', 'sealed', 'hash_version', shown.hash_version,
                        'previous_seal', pg_catalog.encode(shown.previous_seal_hash, 'hex'),
                        'seal', pg_catalog.encode(shown.seal_hash, 'hex'))
                    ELSE pg_catalog.jsonb_build_object('status', 'legacy_unsealed') END
            ) || CASE WHEN shown.hash_version = 3 THEN pg_catalog.jsonb_build_object(
                    'actor_credential_kind', shown.actor_credential_kind,
                    'actor_credential_id', shown.actor_credential_public_id)
                ELSE '{}'::JSONB END ORDER BY shown.position)
            FROM shown
        ), '[]'::JSONB),
        'has_more', (SELECT pg_catalog.count(*) > p_limit FROM numbered),
        'actors', COALESCE((
            SELECT pg_catalog.jsonb_object_agg(principal.public_id::TEXT, account.display_name)
            FROM mesh.principal AS principal
            JOIN mesh.account AS account
              ON account.deployment_id = principal.deployment_id AND account.principal_id = principal.id
            WHERE principal.public_id IN (
                    SELECT DISTINCT shown.actor_principal_public_id FROM shown
                    WHERE shown.actor_principal_public_id IS NOT NULL)
              AND EXISTS (
                  SELECT 1 FROM mesh.workspace_membership AS membership
                  WHERE membership.workspace_id = scoped_workspace_id
                    AND membership.deployment_id = principal.deployment_id
                    AND membership.principal_id = principal.id)
        ), '{}'::JSONB)
    ) INTO result;
    RETURN result;
END;
$function$;

CREATE OR REPLACE FUNCTION mesh_ops.export_workspace_audit_events_v1(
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
    p_network_public_id UUID,
    p_since TIMESTAMPTZ,
    p_until TIMESTAMPTZ,
    p_cursor_occurred_at TIMESTAMPTZ,
    p_cursor_event_public_id UUID,
    p_limit INTEGER
)
RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
PARALLEL UNSAFE
SECURITY DEFINER
SET search_path = pg_catalog, mesh, mesh_ops
AS $function$
DECLARE
    evaluated_at TIMESTAMPTZ := pg_catalog.transaction_timestamp();
    scoped_workspace_id BIGINT;
    scoped_network_id BIGINT;
    result JSONB;
BEGIN
    IF p_since IS NULL OR p_until IS NULL OR p_since >= p_until
        OR p_limit IS NULL OR p_limit < 1 OR p_limit > 500
        OR ((p_cursor_occurred_at IS NULL) <> (p_cursor_event_public_id IS NULL)) THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'audit export query is invalid';
    END IF;

    scoped_workspace_id := mesh_ops.enter_workspace_management_scope_v1(p_workspace_public_id);
    IF scoped_workspace_id IS NULL
        OR NOT mesh_ops.session_bound_to_workspace_v1(p_session_public_id, scoped_workspace_id) THEN
        RETURN NULL;
    END IF;
    IF p_network_public_id IS NOT NULL THEN
        SELECT network.id INTO scoped_network_id
        FROM mesh.network AS network
        WHERE network.workspace_id = scoped_workspace_id
          AND network.public_id = p_network_public_id;
        IF scoped_network_id IS NULL THEN
            RETURN NULL;
        END IF;
    END IF;

    PERFORM 1 FROM mesh_ops.resolve_workspace_permission_v1(
        p_session_public_id, p_deployment_public_id, p_principal_public_id,
        p_identity_subject_public_id, p_session_version, p_principal_authority_generation,
        p_account_session_generation, p_provider_generation, p_deployment_recovery_epoch,
        p_workspace_public_id, 'audit.export', evaluated_at
    );
    IF NOT FOUND THEN
        IF scoped_network_id IS NULL THEN
            RETURN NULL;
        END IF;
        PERFORM 1 FROM mesh_ops.resolve_network_permission_v2(
            p_session_public_id, p_deployment_public_id, p_principal_public_id,
            p_identity_subject_public_id, p_session_version, p_principal_authority_generation,
            p_account_session_generation, p_provider_generation, p_deployment_recovery_epoch,
            p_workspace_public_id, p_network_public_id, 'audit.export', evaluated_at
        );
        IF NOT FOUND THEN
            RETURN NULL;
        END IF;
    END IF;

    WITH page AS (
        SELECT event.occurred_at, event.actor_principal_public_id, event.action, event.permission,
            event.result, event.target_kind, event.target_public_id, event.correlation_public_id,
            event.before_semantic_hash, event.after_semantic_hash, event.payload_version, event.payload,
            event.hash_version, event.previous_seal_hash, event.seal_hash, event.payload_canonical,
            event.actor_credential_kind, event.actor_credential_public_id,
            identity.public_id AS event_public_id, identity.stream_sequence,
            identity.change_public_id, stream.public_id AS stream_public_id,
            stream.workspace_public_id, stream.network_public_id
        FROM mesh_audit.audit_event AS event
        JOIN mesh_audit.audit_event_identity AS identity
          ON identity.id = event.event_identity_id AND identity.occurred_at = event.occurred_at
        JOIN mesh_audit.audit_stream AS stream ON stream.id = identity.stream_id
        WHERE event.workspace_id = scoped_workspace_id
          AND (scoped_network_id IS NULL OR event.network_id = scoped_network_id)
          AND event.occurred_at >= p_since AND event.occurred_at < p_until
          AND (p_cursor_occurred_at IS NULL
              OR (event.occurred_at, identity.public_id) > (p_cursor_occurred_at, p_cursor_event_public_id))
        ORDER BY event.occurred_at, identity.public_id
        LIMIT p_limit + 1
    ), numbered AS (
        SELECT page.*, pg_catalog.row_number() OVER (
            ORDER BY page.occurred_at, page.event_public_id) AS position
        FROM page
    ), shown AS (
        SELECT * FROM numbered WHERE position <= p_limit
    )
    SELECT pg_catalog.jsonb_build_object(
        'records', COALESCE((
            SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
                'record_version', CASE WHEN shown.hash_version = 3 THEN 3 ELSE 2 END,
                'event_id', shown.event_public_id,
                'event_time', pg_catalog.to_char(shown.occurred_at AT TIME ZONE 'UTC',
                    'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                'stream_id', shown.stream_public_id,
                'sequence', shown.stream_sequence,
                'workspace_id', COALESCE(shown.workspace_public_id::TEXT, ''),
                'network_id', COALESCE(shown.network_public_id::TEXT, ''),
                'change_id', shown.change_public_id,
                'actor_kind', CASE WHEN shown.actor_principal_public_id IS NULL
                    THEN 'system' ELSE 'principal' END,
                'actor_principal_id', COALESCE(shown.actor_principal_public_id::TEXT, ''),
                'action', shown.action,
                'permission', shown.permission,
                'result', shown.result,
                'target_kind', shown.target_kind,
                'target_id', shown.target_public_id,
                'correlation_id', COALESCE(shown.correlation_public_id::TEXT, ''),
                'before_semantic_hash', COALESCE(pg_catalog.encode(shown.before_semantic_hash, 'hex'), ''),
                'after_semantic_hash', COALESCE(pg_catalog.encode(shown.after_semantic_hash, 'hex'), ''),
                'payload_version', shown.payload_version,
                'payload', shown.payload,
                'payload_canonical', COALESCE(shown.payload_canonical, shown.payload::TEXT),
                'integrity', CASE WHEN shown.hash_version IN (2, 3) THEN pg_catalog.jsonb_build_object(
                        'status', 'sealed', 'hash_version', shown.hash_version,
                        'previous_seal', pg_catalog.encode(shown.previous_seal_hash, 'hex'),
                        'seal', pg_catalog.encode(shown.seal_hash, 'hex'))
                    ELSE pg_catalog.jsonb_build_object('status', 'legacy_unsealed') END
            ) || CASE WHEN shown.hash_version = 3 THEN pg_catalog.jsonb_build_object(
                    'actor_credential_kind', shown.actor_credential_kind,
                    'actor_credential_id', shown.actor_credential_public_id)
                ELSE '{}'::JSONB END ORDER BY shown.position)
            FROM shown
        ), '[]'::JSONB),
        'has_more', (SELECT pg_catalog.count(*) > p_limit FROM numbered),
        'actors', COALESCE((
            SELECT pg_catalog.jsonb_object_agg(principal.public_id::TEXT, account.display_name)
            FROM mesh.principal AS principal
            JOIN mesh.account AS account
              ON account.deployment_id = principal.deployment_id AND account.principal_id = principal.id
            WHERE principal.public_id IN (
                    SELECT DISTINCT shown.actor_principal_public_id FROM shown
                    WHERE shown.actor_principal_public_id IS NOT NULL)
              AND EXISTS (
                  SELECT 1 FROM mesh.workspace_membership AS membership
                  WHERE membership.workspace_id = scoped_workspace_id
                    AND membership.deployment_id = principal.deployment_id
                    AND membership.principal_id = principal.id)
        ), '{}'::JSONB)
    ) INTO result;
    RETURN result;
END;
$function$;

-- With the credential sealed and exported, a key may export audit.
INSERT INTO mesh.api_key_permission (permission_id, key_access)
SELECT permission.id, 'read'
FROM mesh.permission AS permission
WHERE permission.permission_key = 'audit.export'
ON CONFLICT (permission_id) DO NOTHING;
