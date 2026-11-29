-- Schema 328 (V1-80 A7): a personal API key is made only with a step-up grant.
--
-- create_api_key_v1 (schema 322) checked only that the interactive session
-- signed in within the last 15 minutes; it spent no step-up grant. Schema 324
-- kept it for rolling upgrades next to version 2, which spends the single-use
-- grant of a forced re-authentication. Core from schema 324 on calls version
-- 2 only; Core built at schemas 322-323 called version 1, but no such image
-- was ever deployed (the POC went from 319 to 327). So the API role loses it: a
-- session can no longer make a key without signing in again. The function
-- stays, owned by the migrator, for tests that seed keys.

REVOKE EXECUTE ON FUNCTION mesh_ops.create_api_key_v1(
    UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, BIGINT, BIGINT,
    UUID, UUID, UUID, TEXT, TIMESTAMPTZ, TEXT, TEXT, BYTEA, UUID
) FROM mesh_api_rights;
