-- Schema 333: a Deployment entitlement may carry the api_keys capability
-- (TD-CORE-163). Core accepts it so the issuer can add it once every Core it
-- serves runs this schema; nothing enforces it yet: every plan makes API
-- keys in Release 1. A Core before this schema refuses such an entitlement
-- whole, so the issuer must wait for this version.
ALTER TABLE mesh.deployment_entitlement
    DROP CONSTRAINT deployment_entitlement_capabilities_check,
    ADD CONSTRAINT deployment_entitlement_capabilities_check CHECK (
        capabilities <@ ARRAY['api_keys', 'cloud_billing', 'platform_operations']::TEXT[]
        AND pg_catalog.array_position(capabilities, NULL) IS NULL
        AND pg_catalog.cardinality(capabilities) <= 3
    );
