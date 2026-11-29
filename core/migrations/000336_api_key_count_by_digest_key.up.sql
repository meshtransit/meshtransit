-- Schema 336: live personal API keys by the digest key that verifies them
-- (TD-OPS-38), so an operator sees when a retired digest key no longer
-- verifies any live key and can be dropped. Bounded: a keyring holds at most
-- a few dozen key IDs; the answer stops at 129 rows, so Core can tell a
-- longer one (it refuses more than 128) from a complete one.
CREATE FUNCTION mesh_ops.count_live_api_keys_by_digest_key_v1(p_deployment_public_id UUID)
RETURNS TABLE (digest_key_id TEXT, live BIGINT)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
    SELECT session.token_digest_key_id, pg_catalog.count(*)
    FROM mesh.account_session AS session
    JOIN mesh.deployment AS deployment ON deployment.id = session.deployment_id
    WHERE deployment.installation_public_id = p_deployment_public_id
      AND session.state = 'api_key'
      AND session.kind = 'api_key'
      AND session.absolute_expires_at > pg_catalog.transaction_timestamp()
    GROUP BY session.token_digest_key_id
    ORDER BY session.token_digest_key_id
    LIMIT 129;
$function$;
REVOKE ALL ON FUNCTION mesh_ops.count_live_api_keys_by_digest_key_v1(UUID)
    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer,
       mesh_share_writer, mesh_api_rights, mesh_control_rights;
GRANT EXECUTE ON FUNCTION mesh_ops.count_live_api_keys_by_digest_key_v1(UUID) TO mesh_worker;
