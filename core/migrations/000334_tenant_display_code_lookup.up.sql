-- Schema 334: the public API takes the 12-digit Workspace and Network IDs
-- people see (owner 2026-11-29: users only ever deal with those; UUIDs stay
-- internal). The bearer API translates a 12-digit path segment to the
-- tenant's public ID with this lookup before routing; every authority check
-- after it is unchanged, so an unknown code and a code the caller may not
-- see both answer 404. Codes are immutable (schema 077), so Core caches
-- the answers.
CREATE FUNCTION mesh_ops.resolve_tenant_display_code_v1(p_kind TEXT, p_code TEXT)
RETURNS UUID
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
    SELECT CASE p_kind WHEN 'workspace' THEN identity.workspace_public_id
                       ELSE identity.network_public_id END
    FROM mesh_ops.tenant_display_identity AS identity
    WHERE p_kind IN ('workspace', 'network')
      AND p_code ~ '^[0-9]{12}$'
      AND identity.display_code = p_code;
$function$;
REVOKE ALL ON FUNCTION mesh_ops.resolve_tenant_display_code_v1(TEXT, TEXT)
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer,
         mesh_api_rights, mesh_control_rights;
GRANT EXECUTE ON FUNCTION mesh_ops.resolve_tenant_display_code_v1(TEXT, TEXT) TO mesh_api_rights;
