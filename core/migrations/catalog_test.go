package migrations

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"meshtransit.net/core/internal/domain/connectionlog"
	"meshtransit.net/core/internal/domain/node/distribution"
	"meshtransit.net/shared/internet"
)

func TestCatalogContainsOrderedFoundations(t *testing.T) {
	t.Parallel()

	catalog := Catalog()
	if len(catalog) != 339 {
		t.Fatalf("len(Catalog()) = %d, want 339", len(catalog))
	}
	cleanup := catalog[88]
	if cleanup.Description != expiredUnprovisionedShareCleanupDescription {
		t.Fatalf("migration 89 description = %q, want expired Contract cleanup", cleanup.Description)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.revoke_resource_share_v6",
		"FROM mesh_ops.revoke_resource_share_v5",
		"p_occurred_at < contract_row.expires_at",
		"expired Trust Contract requires endpoint reconciliation",
		"state = 'withdrawn'",
		"sharing_revision = revision.sharing_revision + 1",
		"SECURITY DEFINER",
	} {
		if !strings.Contains(cleanup.SQL, required) {
			t.Errorf("expired Trust Contract cleanup SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{"GRANT EXECUTE", "BYPASSRLS", "DROP "} {
		if strings.Contains(cleanup.SQL, forbidden) {
			t.Errorf("expired Trust Contract cleanup SQL contains unsafe capability %q", forbidden)
		}
	}
	cleanupOwnership := ExpiredUnprovisionedShareCleanupOwnershipSQL()
	for _, required := range []string{
		"OWNER TO mesh_share_writer",
		"REVOKE ALL ON FUNCTION mesh_ops.revoke_resource_share_v5",
		"GRANT EXECUTE ON FUNCTION mesh_ops.revoke_resource_share_v6",
		"TO mesh_runtime",
	} {
		if !strings.Contains(cleanupOwnership, required) {
			t.Errorf("expired Trust Contract cleanup ownership SQL missing %q", required)
		}
	}
	reconciliation := catalog[55]
	if reconciliation.Description != "Resource sharing Private Endpoint route reconciliation and withdrawal" {
		t.Fatalf("migration 56 description = %q, want endpoint reconciliation", reconciliation.Description)
	}
	for _, required := range []string{
		"CREATE TABLE mesh_ops.private_endpoint_route_intent",
		"CREATE FUNCTION mesh_ops.read_private_endpoint_publication_snapshot_v2",
		"CREATE FUNCTION mesh_ops.stage_private_endpoint_route_v1",
		"CREATE OR REPLACE FUNCTION mesh_ops.reject_private_endpoint_readiness_change",
		"CREATE FUNCTION mesh_ops.list_private_endpoint_withdrawal_candidates_v1",
		"CREATE FUNCTION mesh_ops.read_private_endpoint_withdrawal_snapshot_v1",
		"CREATE FUNCTION mesh_ops.finalize_private_endpoint_withdrawal_v1",
		"'route_present', route_present_value",
		"TO mesh_worker",
		"FORCE ROW LEVEL SECURITY",
		"p_reason NOT IN ('expired', 'invalidated')",
		"route_revision = revision.route_revision + 1",
		"dns_revision = revision.dns_revision + 1",
		"sharing_revision = revision.sharing_revision + 1",
	} {
		if !strings.Contains(reconciliation.SQL, required) {
			t.Errorf("Resource Sharing endpoint reconciliation SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT INSERT ON mesh_ops.private_endpoint_route_intent TO mesh_worker",
		"GRANT UPDATE ON mesh.private_endpoint TO mesh_worker",
		"GRANT UPDATE ON mesh.imported_resource_dns_publication TO mesh_worker",
		"BYPASSRLS",
		"DROP ",
	} {
		if strings.Contains(reconciliation.SQL, forbidden) {
			t.Errorf("Resource Sharing endpoint reconciliation SQL contains unsafe capability %q", forbidden)
		}
	}
	endpointPublication := catalog[54]
	if endpointPublication.Description != "Resource sharing Private Endpoint readiness and DNS publication" {
		t.Fatalf("migration 55 description = %q, want endpoint publication", endpointPublication.Description)
	}
	for _, required := range []string{
		"CREATE TABLE mesh.private_endpoint_readiness",
		"CREATE TABLE mesh.imported_resource_dns_publication",
		"CREATE FUNCTION mesh_ops.list_private_endpoint_publication_candidates_v1",
		"CREATE FUNCTION mesh_ops.read_private_endpoint_publication_snapshot_v1",
		"CREATE FUNCTION mesh_ops.lock_private_endpoint_network_revision_internal_v1",
		"CREATE FUNCTION mesh_ops.assert_private_endpoint_scope_internal_v1",
		"CREATE FUNCTION mesh_ops.publish_private_endpoint_v1",
		"CREATE FUNCTION mesh_ops.withdraw_private_endpoint_publication_internal_v1",
		"CREATE FUNCTION mesh_ops.revoke_resource_share_v4",
		"GRANT EXECUTE ON FUNCTION mesh_ops.publish_private_endpoint_v1",
		"TO mesh_worker",
		"FORCE ROW LEVEL SECURITY",
		"route_snapshot_hash",
		"dns_revision = revision.dns_revision + 1",
		"route_revision = revision.route_revision + 1",
	} {
		if !strings.Contains(endpointPublication.SQL, required) {
			t.Errorf("Resource Sharing endpoint publication SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT INSERT ON mesh.private_endpoint_readiness TO mesh_worker",
		"GRANT UPDATE ON mesh.private_endpoint_readiness TO mesh_worker",
		"GRANT INSERT ON mesh.imported_resource_dns_publication TO mesh_worker",
		"GRANT UPDATE ON mesh.imported_resource_dns_publication TO mesh_worker",
		"GRANT UPDATE ON mesh.imported_resource_dns_publication TO mesh_share_writer",
		"BYPASSRLS",
		"DROP ",
	} {
		if strings.Contains(endpointPublication.SQL, forbidden) {
			t.Errorf("Resource Sharing endpoint publication SQL contains unsafe capability %q", forbidden)
		}
	}
	deploymentCapabilities := catalog[56]
	if deploymentCapabilities.Description != "Console Deployment capability projection" {
		t.Fatalf("migration 57 description = %q, want Console Deployment capability projection", deploymentCapabilities.Description)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.read_console_deployment_capabilities_v1",
		"deployment.profile = 'self_hosted'",
		"session.login_workspace_id",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_console_deployment_capabilities_v1",
		"TO mesh_runtime",
	} {
		if !strings.Contains(deploymentCapabilities.SQL, required) {
			t.Errorf("Console Deployment capability SQL missing %q", required)
		}
	}
	sharingScopes := catalog[57]
	if sharingScopes.Description != "Console sharing management scope projection" {
		t.Fatalf("migration 58 description = %q, want Console sharing management scope projection", sharingScopes.Description)
	}
	for _, required := range []string{
		"CREATE OR REPLACE FUNCTION mesh_ops.read_console_management_scopes_v1",
		"'policy.approve', 'share.accept', 'share.offer', 'share.read', 'share.revoke'",
		"ARRAY(\n                SELECT DISTINCT permission.permission_key",
		"binding.workspace_membership_id = authority.membership_id",
		"pg_catalog.cardinality(scope_permissions.permissions) > 0",
		"pg_catalog.to_jsonb(scopes.permissions)",
		"REVOKE ALL ON FUNCTION mesh_ops.read_console_management_scopes_v1",
		"TO mesh_runtime",
	} {
		if !strings.Contains(sharingScopes.SQL, required) {
			t.Errorf("Console sharing scope SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE",
		"GRANT ALL", "BYPASSRLS", "ALTER DEFAULT PRIVILEGES", "DROP ",
	} {
		if strings.Contains(sharingScopes.SQL, forbidden) {
			t.Errorf("Console sharing scope SQL contains excessive capability %q", forbidden)
		}
	}
	publicationOwnership := ResourceSharingEndpointPublicationOwnershipSQL()
	for _, required := range []string{
		"OWNER TO mesh_share_writer",
		"GRANT EXECUTE ON FUNCTION mesh_ops.assert_private_endpoint_scope_internal_v1",
		"TO mesh_migrator",
		"REVOKE ALL ON FUNCTION mesh_ops.revoke_resource_share_v3",
		"GRANT EXECUTE ON FUNCTION mesh_ops.revoke_resource_share_v4",
		"TO mesh_runtime",
	} {
		if !strings.Contains(publicationOwnership, required) {
			t.Errorf("Resource Sharing endpoint publication ownership SQL missing %q", required)
		}
	}
	privateEndpointAuthority := catalog[53]
	if privateEndpointAuthority.Description != "Resource sharing Private Endpoint provisioning authority" {
		t.Fatalf("migration 54 description = %q, want Private Endpoint provisioning authority", privateEndpointAuthority.Description)
	}
	for _, required := range []string{
		"CREATE TABLE mesh.federation_alias_lease",
		"CREATE TABLE mesh.private_endpoint",
		"CREATE TABLE mesh_ops.federation_alias_pool_cursor",
		"CREATE FUNCTION mesh_ops.activate_resource_share_v2",
		"CREATE FUNCTION mesh_ops.revoke_resource_share_v3",
		"CREATE UNIQUE INDEX federation_alias_lease_current_address_uidx",
		"CREATE POLICY private_endpoint_runtime_policy",
		"CREATE POLICY private_endpoint_share_writer_policy",
		"state IN ('provisioning', 'ready', 'revoked', 'expired', 'invalidated')",
		"FORCE ROW LEVEL SECURITY",
	} {
		if !strings.Contains(privateEndpointAuthority.SQL, required) {
			t.Errorf("Resource Sharing Private Endpoint SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT INSERT ON mesh.private_endpoint TO mesh_runtime",
		"GRANT UPDATE ON mesh.private_endpoint TO mesh_runtime",
		"GRANT DELETE ON mesh.private_endpoint TO mesh_runtime",
		"GRANT EXECUTE ON FUNCTION mesh_ops.activate_resource_share_v2",
		"BYPASSRLS",
		"DROP ",
	} {
		if strings.Contains(privateEndpointAuthority.SQL, forbidden) {
			t.Errorf("Resource Sharing Private Endpoint SQL contains unsafe capability %q", forbidden)
		}
	}
	privateEndpointOwnership := ResourceSharingPrivateEndpointFunctionOwnershipSQL()
	for _, required := range []string{
		"OWNER TO mesh_share_writer",
		"REVOKE ALL ON FUNCTION mesh_ops.activate_resource_share_v1",
		"REVOKE ALL ON FUNCTION mesh_ops.revoke_resource_share_v2",
		"GRANT EXECUTE ON FUNCTION mesh_ops.activate_resource_share_v2",
		"GRANT EXECUTE ON FUNCTION mesh_ops.revoke_resource_share_v3",
		"TO mesh_runtime",
	} {
		if !strings.Contains(privateEndpointOwnership, required) {
			t.Errorf("Resource Sharing Private Endpoint ownership SQL missing %q", required)
		}
	}
	accessNameAuthority := catalog[52]
	if accessNameAuthority.Description != "Resource sharing consumer access-name authority" {
		t.Fatalf("migration 53 description = %q, want access-name authority", accessNameAuthority.Description)
	}
	for _, required := range []string{
		"CREATE TABLE mesh.imported_resource_access_name",
		"CREATE UNIQUE INDEX imported_resource_access_name_current_uidx",
		"CREATE FUNCTION mesh_ops.decide_resource_share_offer_v2",
		"CREATE FUNCTION mesh_ops.revoke_resource_share_v2",
		"CREATE POLICY imported_resource_access_name_runtime_policy",
		"CREATE POLICY imported_resource_access_name_share_writer_policy",
		"state IN ('reserved', 'withdrawn')",
		"FORCE ROW LEVEL SECURITY",
		"p_access_name !~",
	} {
		if !strings.Contains(accessNameAuthority.SQL, required) {
			t.Errorf("Resource Sharing access-name SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT INSERT ON mesh.imported_resource_access_name TO mesh_runtime",
		"GRANT UPDATE ON mesh.imported_resource_access_name TO mesh_runtime",
		"GRANT DELETE ON mesh.imported_resource_access_name TO mesh_runtime",
		"GRANT EXECUTE ON FUNCTION mesh_ops.decide_resource_share_offer_v2",
		"BYPASSRLS",
		"DROP ",
		"state IN ('reserved', 'published'",
	} {
		if strings.Contains(accessNameAuthority.SQL, forbidden) {
			t.Errorf("Resource Sharing access-name SQL contains unsafe capability %q", forbidden)
		}
	}
	accessNameOwnership := ResourceSharingAccessNameFunctionOwnershipSQL()
	for _, required := range []string{
		"OWNER TO mesh_share_writer",
		"REVOKE ALL ON FUNCTION mesh_ops.decide_resource_share_offer_v1",
		"REVOKE ALL ON FUNCTION mesh_ops.revoke_resource_share_v1",
		"GRANT EXECUTE ON FUNCTION mesh_ops.decide_resource_share_offer_v2",
		"GRANT EXECUTE ON FUNCTION mesh_ops.revoke_resource_share_v2",
		"TO mesh_runtime",
	} {
		if !strings.Contains(accessNameOwnership, required) {
			t.Errorf("Resource Sharing access-name ownership SQL missing %q", required)
		}
	}
	importedPolicy := catalog[51]
	if importedPolicy.Description != "policy Imported Resource destination provenance" {
		t.Fatalf("migration 52 description = %q, want Imported Resource provenance", importedPolicy.Description)
	}
	for _, required := range []string{
		"CREATE TABLE mesh.compiled_policy_imported_resource_destination",
		"CREATE FUNCTION mesh_ops.attach_policy_imported_resource_destinations_internal_v1",
		"RENAME TO publish_compiled_policy_local_v1",
		"CREATE FUNCTION mesh_ops.publish_compiled_policy(",
		"CREATE FUNCTION mesh_ops.resolve_imported_policy_destinations_v1",
		"CREATE FUNCTION mesh_ops.lock_and_resolve_policy_imported_resources_internal_v1",
		"CREATE FUNCTION mesh_ops.read_policy_simulation_baseline_v2",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_policy_simulation_baseline_v2",
		"CREATE FUNCTION mesh_ops.explain_active_policy_v2",
		"GRANT EXECUTE ON FUNCTION mesh_ops.explain_active_policy_v2",
		"GRANT SELECT ON mesh.compiled_policy_imported_resource_destination TO mesh_runtime",
		"FORCE ROW LEVEL SECURITY",
	} {
		if !strings.Contains(importedPolicy.SQL, required) {
			t.Errorf("Imported Resource policy SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"publish_compiled_policy_v2",
		"GRANT INSERT ON mesh.compiled_policy_imported_resource_destination",
		"GRANT UPDATE ON mesh.compiled_policy_imported_resource_destination",
		"GRANT DELETE ON mesh.compiled_policy_imported_resource_destination",
		"GRANT EXECUTE ON FUNCTION mesh_ops.attach_policy_imported_resource_destinations_internal_v1",
		"BYPASSRLS",
		"ALTER DEFAULT PRIVILEGES",
		"DROP ",
	} {
		if strings.Contains(importedPolicy.SQL, forbidden) {
			t.Errorf("Imported Resource policy SQL contains unsafe capability %q", forbidden)
		}
	}
	policyImportedOwnership := PolicyImportedResourceFunctionOwnershipSQL()
	for _, required := range []string{
		"OWNER TO mesh_share_writer",
		"GRANT EXECUTE ON FUNCTION mesh_ops.resolve_imported_policy_destinations_v1",
		"GRANT EXECUTE ON FUNCTION mesh_ops.lock_and_resolve_policy_imported_resources_internal_v1",
		"TO mesh_migrator",
		"TO mesh_runtime",
	} {
		if !strings.Contains(policyImportedOwnership, required) {
			t.Errorf("Imported Resource resolver ownership SQL missing %q", required)
		}
	}
	resourceSharing := catalog[50]
	if resourceSharing.Description != "Resource sharing authority foundation" {
		t.Fatalf("migration 51 description = %q, want Resource sharing authority foundation", resourceSharing.Description)
	}
	for _, required := range []string{
		"CREATE TABLE mesh.resource_export",
		"CREATE TABLE mesh.share_offer",
		"CREATE TABLE mesh.trust_contract",
		"CREATE TABLE mesh.imported_resource",
		"CREATE FUNCTION mesh_ops.create_resource_share_offer_v1",
		"CREATE FUNCTION mesh_ops.decide_resource_share_offer_v1",
		"CREATE FUNCTION mesh_ops.activate_resource_share_v1",
		"CREATE FUNCTION mesh_ops.revoke_resource_share_v1",
		"provider_authority_generation",
		"consumer_authority_generation",
		"resource_public_id UUID NOT NULL",
		"CREATE POLICY resource_export_runtime_policy",
		"CREATE POLICY imported_resource_runtime_policy",
		"deployment.recovery_epoch = p_recovery_epoch",
		"state IN ('activating', 'active', 'revoked', 'expired', 'invalidated')",
		"FORCE ROW LEVEL SECURITY",
		"TO mesh_share_writer",
	} {
		if !strings.Contains(resourceSharing.SQL, required) {
			t.Errorf("Resource sharing authority SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"REVOKE ALL ON ALL SEQUENCES",
		"GRANT INSERT ON mesh.resource_export TO mesh_runtime",
		"GRANT UPDATE ON mesh.resource_export TO mesh_runtime",
		"GRANT DELETE ON mesh.resource_export TO mesh_runtime",
		"GRANT EXECUTE ON FUNCTION mesh_ops.create_resource_share_offer_v1",
		"BYPASSRLS",
		"DROP ",
	} {
		if strings.Contains(resourceSharing.SQL, forbidden) {
			t.Errorf("Resource sharing authority SQL contains unsafe capability %q", forbidden)
		}
	}
	ownership := ResourceSharingFunctionOwnershipSQL()
	if strings.Contains(ownership, "GRANT EXECUTE ON FUNCTION mesh_ops.set_share_scope_v1") {
		t.Error("Resource Sharing ownership SQL exposes direct share scope capability")
	}
	for _, required := range []string{
		"OWNER TO mesh_share_writer",
		"GRANT EXECUTE ON FUNCTION mesh_ops.create_resource_share_offer_v1",
		"GRANT EXECUTE ON FUNCTION mesh_ops.decide_resource_share_offer_v1",
		"GRANT EXECUTE ON FUNCTION mesh_ops.activate_resource_share_v1",
		"GRANT EXECUTE ON FUNCTION mesh_ops.revoke_resource_share_v1",
		"TO mesh_runtime",
	} {
		if !strings.Contains(ownership, required) {
			t.Errorf("Resource sharing ownership hardening SQL missing %q", required)
		}
	}
	managementScopes := catalog[49]
	if managementScopes.Description != "Console management scope projection" {
		t.Fatalf("migration 50 description = %q, want Console management scope projection", managementScopes.Description)
	}
	for _, required := range []string{
		"CREATE POLICY network_console_management_scope_projection_policy",
		"'mesh.console_management_scope_workspace_public_id'",
		"CREATE FUNCTION mesh_ops.read_console_management_scopes_v1",
		"SECURITY DEFINER",
		"session.login_workspace_id",
		"membership.state = 'active'",
		"binding.state = 'active'",
		"permission.permission_key = 'policy.approve'",
		"p_after_network_public_id",
		"p_limit > 101",
		"previous_projection_workspace_public_id",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_console_management_scopes_v1",
		"TO mesh_runtime",
	} {
		if !strings.Contains(managementScopes.SQL, required) {
			t.Errorf("Console management scope SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE",
		"GRANT ALL", "BYPASSRLS", "ALTER DEFAULT PRIVILEGES", "DROP ",
	} {
		if strings.Contains(managementScopes.SQL, forbidden) {
			t.Errorf("Console management scope SQL contains excessive capability %q", forbidden)
		}
	}
	approvalManagement := catalog[48]
	if approvalManagement.Description != "Policy approval management read API" {
		t.Fatalf("migration 49 description = %q, want Policy approval management read API", approvalManagement.Description)
	}
	for _, required := range []string{
		"CREATE INDEX policy_approval_request_management_cursor_idx",
		"CREATE INDEX policy_approval_request_management_state_cursor_idx",
		"CREATE FUNCTION mesh_ops.policy_approval_request_payload_v1",
		"CREATE FUNCTION mesh_ops.read_policy_approval_request_management_v1",
		"CREATE FUNCTION mesh_ops.list_policy_approval_requests_management_v1",
		"request.workspace_id = mesh_ops.current_workspace_id()",
		"request.network_id = mesh_ops.current_network_id()",
		"proposer.deployment_id = request.deployment_id",
		"approver.deployment_id = evidence.deployment_id",
		"p_state NOT IN ('pending', 'approved', 'consumed')",
		"REVOKE ALL ON FUNCTION mesh_ops.policy_approval_request_payload_v1(BIGINT)",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_policy_approval_request_management_v1(UUID)",
		"TO mesh_runtime",
	} {
		if !strings.Contains(approvalManagement.SQL, required) {
			t.Errorf("Policy approval management read SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE",
		"GRANT ALL", "BYPASSRLS", "ALTER DEFAULT PRIVILEGES", "DROP ",
	} {
		if strings.Contains(approvalManagement.SQL, forbidden) {
			t.Errorf("Policy approval management read SQL contains excessive capability %q", forbidden)
		}
	}
	approvalGate := catalog[47]
	if approvalGate.Description != "Policy approval publication gate" {
		t.Fatalf("migration 48 description = %q, want Policy approval publication gate", approvalGate.Description)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.lock_policy_approval_for_publication_v1",
		"CREATE FUNCTION mesh_ops.consume_policy_approval_for_publication_v1",
		"FOR UPDATE OF request",
		"FOR SHARE OF evidence",
		"request_row.state <> 'approved'",
		"current_network <> request_row.proposed_network_revision",
		"release_row.semantic_hash <> p_candidate_hash",
		"state = 'consumed'",
		"consumed_policy_release_id = release_row.id",
		"GRANT EXECUTE ON FUNCTION mesh_ops.consume_policy_approval_for_publication_v1",
		"TO mesh_runtime",
	} {
		if !strings.Contains(approvalGate.SQL, required) {
			t.Errorf("Policy approval publication gate SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE",
		"GRANT ALL", "BYPASSRLS", "DROP ",
	} {
		if strings.Contains(approvalGate.SQL, forbidden) {
			t.Errorf("Policy approval publication gate SQL contains excessive capability %q", forbidden)
		}
	}
	approvalPersistence := catalog[46]
	if approvalPersistence.Description != "Policy approval persistence" {
		t.Fatalf("migration 47 description = %q, want Policy approval persistence", approvalPersistence.Description)
	}
	for _, required := range []string{
		"CREATE TABLE mesh.policy_approval_request",
		"CREATE TABLE mesh.policy_approval_evidence",
		"CREATE FUNCTION mesh_ops.create_policy_approval_request_v1",
		"CREATE FUNCTION mesh_ops.lock_policy_approval_request_v1",
		"CREATE FUNCTION mesh_ops.approve_policy_approval_request_v1",
		"CREATE FUNCTION mesh_ops.load_policy_approval_evidence_v1",
		"proposed_network_revision = baseline_network_revision + 1",
		"FROM mesh_ops.lock_network_revision() AS revision",
		"OR current_isolation <> p_baseline_isolation",
		"state = 'consumed'",
		"FOR UPDATE OF request",
		"FORCE ROW LEVEL SECURITY",
		"GRANT EXECUTE ON FUNCTION mesh_ops.create_policy_approval_request_v1",
		"TO mesh_runtime",
	} {
		if !strings.Contains(approvalPersistence.SQL, required) {
			t.Errorf("Policy approval persistence SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT",
		"GRANT INSERT",
		"GRANT UPDATE",
		"GRANT DELETE",
		"GRANT ALL",
		"BYPASSRLS",
		"DROP ",
	} {
		if strings.Contains(approvalPersistence.SQL, forbidden) {
			t.Errorf("Policy approval persistence SQL contains excessive capability %q", forbidden)
		}
	}

	simulationBaseline := catalog[45]
	if simulationBaseline.Description != "Policy simulation active baseline" {
		t.Fatalf("migration 46 description = %q, want Policy simulation baseline", simulationBaseline.Description)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.read_policy_simulation_baseline_v1",
		"'policy.validate'",
		"FROM mesh_ops.resolve_network_permission_v1",
		"FROM mesh_ops.read_network_revision_v1()",
		"JOIN mesh.compiled_policy_rule",
		"LEFT JOIN mesh.compiled_policy_resource_destination",
		"LEFT JOIN mesh.compiled_policy_resource_group_destination",
		"LIMIT p_rule_limit",
		"SECURITY DEFINER",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_policy_simulation_baseline_v1",
		"TO mesh_runtime",
	} {
		if !strings.Contains(simulationBaseline.SQL, required) {
			t.Errorf("Policy simulation baseline SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT",
		"GRANT INSERT",
		"GRANT UPDATE",
		"GRANT DELETE",
		"GRANT ALL",
		"BYPASSRLS",
		"DROP ",
	} {
		if strings.Contains(simulationBaseline.SQL, forbidden) {
			t.Errorf("Policy simulation baseline SQL contains excessive capability %q", forbidden)
		}
	}

	persistence := catalog[26]
	if persistence.Description != "OIDC authentication transaction persistence" {
		t.Fatalf("migration 27 description = %q, want OIDC transaction persistence", persistence.Description)
	}
	for _, required := range []string{
		"ADD COLUMN authorization_endpoint TEXT",
		"ADD COLUMN token_endpoint TEXT",
		"ADD COLUMN binding_semantic_hash BYTEA",
		"auth_transaction_open_expiry_idx",
		"workspace_oidc_auth_transaction_scope_policy",
		"workspace_oidc_auth_transaction_lock_policy",
		"mesh.requested_workspace_public_id",
		"CREATE FUNCTION mesh_audit.lock_deployment_stream_head",
		"CREATE FUNCTION mesh_ops.create_oidc_auth_transaction_v1",
		"CREATE FUNCTION mesh_ops.load_oidc_auth_transaction_creation_v1",
		"provider.authorization_endpoint = p_authorization_endpoint",
		"provider.token_endpoint = p_token_endpoint",
		"provider.current_generation = p_provider_generation",
		"generation.valid_from <= pg_catalog.transaction_timestamp()",
		"deployment.recovery_epoch = p_recovery_epoch",
		"workspace_provider.organization_digest IS NULL",
		"FOR SHARE OF",
		"GRANT EXECUTE ON FUNCTION mesh_ops.create_oidc_auth_transaction_v1",
	} {
		if !strings.Contains(persistence.SQL, required) {
			t.Errorf("OIDC transaction persistence SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT",
		"GRANT INSERT",
		"GRANT UPDATE",
		"GRANT DELETE",
		"GRANT ALL",
		"BYPASSRLS",
		"DROP ",
	} {
		if strings.Contains(persistence.SQL, forbidden) {
			t.Errorf("OIDC transaction persistence SQL contains excessive capability %q", forbidden)
		}
	}

	rotation := catalog[25]
	if rotation.Description != "authenticated Node-key rotation authority" {
		t.Fatalf("migration 26 description = %q, want Node-key rotation authority", rotation.Description)
	}
	for _, required := range []string{
		"device_node_key_epoch_key_history_uidx",
		"workspace_node_key_rotation_scope_policy",
		"network_node_key_rotation_scope_policy",
		"CREATE FUNCTION mesh_ops.resolve_node_key_rotation_scope",
		"p_old_node_key = p_new_node_key THEN",
		"node_key.public_key IN (p_old_node_key, p_new_node_key)",
		"mesh.node_key_rotation_workspace_id",
		"COALESCE(previous_workspace_id, '')",
		"SECURITY DEFINER",
		"GRANT EXECUTE ON FUNCTION mesh_ops.resolve_node_key_rotation_scope",
	} {
		if !strings.Contains(rotation.SQL, required) {
			t.Errorf("Node-key rotation migration SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT",
		"GRANT INSERT",
		"GRANT UPDATE",
		"GRANT DELETE",
		"BYPASSRLS",
		"DROP ",
	} {
		if strings.Contains(rotation.SQL, forbidden) {
			t.Errorf("Node-key rotation migration SQL contains excessive capability %q", forbidden)
		}
	}
	for index, migration := range catalog {
		if migration.Version != int64(index+1) {
			t.Fatalf("migration %d version = %d, want %d", index, migration.Version, index+1)
		}
		digest := sha256.Sum256([]byte(migration.SQL))
		if migration.Checksum != hex.EncodeToString(digest[:]) {
			t.Fatalf("migration %d checksum = %q, want SHA-256 of SQL", migration.Version, migration.Checksum)
		}
	}

	platform := catalog[0]
	if platform.Description != "platform migration foundation" {
		t.Fatalf("migration 1 description = %q, want platform foundation", platform.Description)
	}
	for _, required := range []string{
		"REVOKE ALL ON DATABASE",
		"GRANT CONNECT ON DATABASE",
		"CREATE SCHEMA mesh;",
		"CREATE SCHEMA mesh_ops;",
		"CREATE SCHEMA mesh_audit;",
		"CREATE TABLE mesh_ops.schema_migration",
		"CREATE TABLE mesh_ops.schema_compatibility",
		"CREATE TABLE mesh_ops.data_backfill",
	} {
		if !strings.Contains(platform.SQL, required) {
			t.Errorf("migration SQL missing %q", required)
		}
	}
	if strings.Contains(platform.SQL, "CREATE TABLE mesh.") {
		t.Fatal("platform migration created a business table")
	}

	authority := catalog[1]
	if authority.Description != "tenancy and address authority foundation" {
		t.Fatalf("migration 2 description = %q, want tenancy and address authority foundation", authority.Description)
	}
	for _, required := range []string{
		"REVOKE ALL ON DATABASE",
		"GRANT CONNECT ON DATABASE",
		"CREATE TABLE mesh.deployment",
		"CREATE TABLE mesh.principal",
		"CREATE TABLE mesh.workspace",
		"CREATE TABLE mesh.network",
		"CREATE TABLE mesh.address_realm",
		"CREATE TABLE mesh.address_pool",
		"CREATE TABLE mesh.network_prefix",
		"CREATE TABLE mesh_ops.network_revision",
		"EXCLUDE USING gist",
		"prefix inet_ops WITH &&",
		"ENABLE ROW LEVEL SECURITY",
		"FORCE ROW LEVEL SECURITY",
		"CREATE POLICY",
		"GRANT SELECT",
	} {
		if !strings.Contains(authority.SQL, required) {
			t.Errorf("authority migration SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT INSERT",
		"GRANT UPDATE",
		"GRANT DELETE",
		"CREATE TABLE mesh.device",
		"CREATE TABLE mesh.access_rule",
		"CREATE TABLE mesh.enrollment",
	} {
		if strings.Contains(authority.SQL, forbidden) {
			t.Errorf("authority migration SQL contains deferred capability %q", forbidden)
		}
	}

	integrity := catalog[2]
	if integrity.Description != "audit and outbox integrity foundation" {
		t.Fatalf("migration 3 description = %q, want audit and outbox integrity foundation", integrity.Description)
	}
	for _, required := range []string{
		"CREATE TABLE mesh_ops.outbox_event",
		"CREATE TABLE mesh_audit.audit_stream",
		"CREATE TABLE mesh_audit.audit_event_identity",
		"CREATE TABLE mesh_audit.authority_mutation",
		"CREATE TABLE mesh_audit.audit_event",
		"PARTITION BY RANGE (occurred_at)",
		"CREATE TABLE mesh_audit.audit_event_default",
		"CREATE CONSTRAINT TRIGGER authority_mutation_evidence_check",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog, mesh_audit, mesh_ops, mesh",
		"REVOKE ALL ON FUNCTION mesh_audit.append_authority_evidence",
		"ENABLE ROW LEVEL SECURITY",
		"FORCE ROW LEVEL SECURITY",
		"CREATE TRIGGER deployment_authority_mutation",
		"CREATE TRIGGER principal_authority_mutation",
		"CREATE TRIGGER workspace_authority_mutation",
		"CREATE TRIGGER network_authority_mutation",
		"CREATE TRIGGER address_realm_authority_mutation",
		"CREATE TRIGGER address_pool_authority_mutation",
		"CREATE TRIGGER network_prefix_authority_mutation",
		"outbox_event_pending_idx",
	} {
		if !strings.Contains(integrity.SQL, required) {
			t.Errorf("integrity migration SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT INSERT ON mesh_ops.outbox_event TO mesh_runtime",
		"GRANT UPDATE ON mesh_ops.outbox_event TO mesh_worker",
		"GRANT EXECUTE ON FUNCTION mesh_audit.append_authority_evidence TO mesh_runtime",
	} {
		if strings.Contains(integrity.SQL, forbidden) {
			t.Errorf("integrity migration SQL exposes deferred serving capability %q", forbidden)
		}
	}

	delivery := catalog[3]
	if delivery.Description != "outbox worker delivery capability" {
		t.Fatalf("migration 4 description = %q, want outbox worker delivery capability", delivery.Description)
	}
	for _, required := range []string{
		"CREATE POLICY outbox_event_worker_policy",
		"TO mesh_worker",
		"GRANT SELECT (",
		"GRANT UPDATE (",
		"GRANT INSERT (",
		"GRANT USAGE, SELECT ON SEQUENCE mesh_ops.outbox_attempt_id_seq TO mesh_worker",
	} {
		if !strings.Contains(delivery.SQL, required) {
			t.Errorf("outbox delivery migration SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"TO mesh_runtime",
		"GRANT DELETE",
		"GRANT TRUNCATE",
		"GRANT ALL",
		"BYPASSRLS",
	} {
		if strings.Contains(delivery.SQL, forbidden) {
			t.Errorf("outbox delivery migration SQL contains excessive capability %q", forbidden)
		}
	}

	registration := catalog[4]
	if registration.Description != "node enrollment and registration authority" {
		t.Fatalf("migration 5 description = %q, want node enrollment authority", registration.Description)
	}
	for _, required := range []string{
		"CREATE TABLE mesh.enrollment_profile",
		"CREATE TABLE mesh.enrollment_credential",
		"CREATE TABLE mesh.device",
		"CREATE TABLE mesh.device_machine_key_epoch",
		"CREATE TABLE mesh.device_node_key_epoch",
		"CREATE TABLE mesh.pending_registration",
		"CREATE TABLE mesh.enrollment_credential_use",
		"CREATE TABLE mesh.node_address_lease",
		"ENABLE ROW LEVEL SECURITY",
		"FORCE ROW LEVEL SECURITY",
		"CREATE TRIGGER enrollment_credential_authority_mutation",
		"CREATE TRIGGER device_authority_mutation",
		"CREATE TRIGGER node_address_lease_authority_mutation",
		"GRANT EXECUTE ON FUNCTION mesh_audit.append_authority_evidence",
	} {
		if !strings.Contains(registration.SQL, required) {
			t.Errorf("registration migration SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"plaintext",
		"GRANT DELETE",
		"GRANT TRUNCATE",
		"GRANT ALL",
		"BYPASSRLS",
	} {
		if strings.Contains(registration.SQL, forbidden) {
			t.Errorf("registration migration SQL contains forbidden capability %q", forbidden)
		}
	}
	intentHash := catalog[5]
	if intentHash.Description != "registration intent semantic hash" {
		t.Fatalf("migration 6 description = %q, want registration intent semantic hash", intentHash.Description)
	}
	for _, required := range []string{
		"ADD COLUMN request_hash BYTEA",
		"uuid_send(public_id) || pg_catalog.uuid_send(public_id)",
		"ALTER COLUMN request_hash SET NOT NULL",
		"pending_registration_request_hash_check",
	} {
		if !strings.Contains(intentHash.SQL, required) {
			t.Errorf("registration intent hash migration SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT UPDATE",
		"DROP COLUMN",
		"DISABLE ROW LEVEL SECURITY",
	} {
		if strings.Contains(intentHash.SQL, forbidden) {
			t.Errorf("registration intent hash migration SQL contains unsafe change %q", forbidden)
		}
	}
	scopeResolver := catalog[6]
	if scopeResolver.Description != "transaction-local public network scope" {
		t.Fatalf("migration 7 description = %q, want public network scope", scopeResolver.Description)
	}
	for _, required := range []string{
		"CREATE POLICY workspace_scope_resolution_policy",
		"CREATE POLICY network_scope_resolution_policy",
		"'mesh.requested_workspace_public_id'",
		"'mesh.requested_network_public_id'",
		"CREATE FUNCTION mesh_ops.set_network_scope",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog, mesh, mesh_ops",
		"pg_catalog.set_config(",
		"'mesh.workspace_id'",
		"'mesh.network_id'",
		"REVOKE ALL ON FUNCTION mesh_ops.set_network_scope",
		"GRANT EXECUTE ON FUNCTION mesh_ops.set_network_scope",
	} {
		if !strings.Contains(scopeResolver.SQL, required) {
			t.Errorf("network scope migration SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"USING (TRUE)",
		"WITH CHECK (TRUE)",
		"GRANT EXECUTE ON FUNCTION mesh_ops.set_network_scope(UUID, UUID) TO mesh_worker",
		"GRANT SELECT",
		"GRANT INSERT",
		"GRANT UPDATE",
		"GRANT DELETE",
		"BYPASSRLS",
	} {
		if strings.Contains(scopeResolver.SQL, forbidden) {
			t.Errorf("network scope migration SQL contains excessive capability %q", forbidden)
		}
	}
	auditStreamHead := catalog[7]
	if auditStreamHead.Description != "transaction-local network audit stream head" {
		t.Fatalf(
			"migration 8 description = %q, want Network audit stream head",
			auditStreamHead.Description,
		)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_audit.lock_network_stream_head",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog, mesh_audit, mesh_ops",
		"pg_catalog.current_setting('mesh.workspace_id', TRUE)",
		"pg_catalog.current_setting('mesh.network_id', TRUE)",
		"stream.scope_kind = 'network'",
		"FOR UPDATE",
		"REVOKE ALL ON FUNCTION mesh_audit.lock_network_stream_head",
		"GRANT USAGE ON SCHEMA mesh_audit TO mesh_runtime",
		"GRANT EXECUTE ON FUNCTION mesh_audit.lock_network_stream_head() TO mesh_runtime",
	} {
		if !strings.Contains(auditStreamHead.SQL, required) {
			t.Errorf("Network audit stream head migration SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT",
		"GRANT INSERT",
		"GRANT UPDATE",
		"GRANT DELETE",
		"BYPASSRLS",
		"TO mesh_worker",
	} {
		if strings.Contains(auditStreamHead.SQL, forbidden) {
			t.Errorf("Network audit stream head migration SQL contains excessive capability %q", forbidden)
		}
	}
	inventoryAdvance := catalog[8]
	if inventoryAdvance.Description != "transaction-local network inventory revision advance" {
		t.Fatalf(
			"migration 9 description = %q, want Network inventory revision advance",
			inventoryAdvance.Description,
		)
	}
	for _, required := range []string{
		"CREATE POLICY network_revision_scoped_read_policy",
		"FOR SELECT",
		"CREATE POLICY network_revision_scoped_mutation_policy",
		"FOR UPDATE",
		"TO mesh_migrator",
		"CREATE FUNCTION mesh_ops.advance_network_inventory_revision",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog, mesh_ops",
		"pg_catalog.current_setting('mesh.workspace_id', TRUE)",
		"pg_catalog.current_setting('mesh.network_id', TRUE)",
		"UPDATE mesh_ops.network_revision AS revision",
		"network_revision = revision.network_revision + 1",
		"inventory_revision = revision.inventory_revision + 1",
		"REVOKE ALL ON FUNCTION mesh_ops.advance_network_inventory_revision",
		"GRANT EXECUTE ON FUNCTION mesh_ops.advance_network_inventory_revision() TO mesh_runtime",
	} {
		if !strings.Contains(inventoryAdvance.SQL, required) {
			t.Errorf("Network inventory revision migration SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"USING (TRUE)",
		"WITH CHECK (TRUE)",
		"GRANT SELECT",
		"GRANT INSERT",
		"GRANT UPDATE",
		"GRANT DELETE",
		"BYPASSRLS",
		"TO mesh_worker",
	} {
		if strings.Contains(inventoryAdvance.SQL, forbidden) {
			t.Errorf("Network inventory revision migration SQL contains excessive capability %q", forbidden)
		}
	}
	replayEvidence := catalog[9]
	if replayEvidence.Description != "registration idempotency replay evidence" {
		t.Fatalf(
			"migration 10 description = %q, want registration replay evidence",
			replayEvidence.Description,
		)
	}
	for _, required := range []string{
		"ADD COLUMN intent_format_version SMALLINT NOT NULL DEFAULT 1",
		"ALTER COLUMN intent_format_version SET DEFAULT 2",
		"ADD COLUMN requested_node_key BYTEA",
		"ADD COLUMN completed_hostname TEXT",
		"ADD COLUMN completed_disposition TEXT",
		"ADD COLUMN completed_network_revision BIGINT",
		"pending_registration_requested_node_key_check",
		"pg_catalog.octet_length(requested_node_key) = 32",
		"pending_registration_completion_replay_check",
		"completed_disposition IN ('created', 'resumed')",
		"completed_network_revision > 0",
		"GRANT UPDATE (",
		"completed_hostname",
		"completed_disposition",
		"completed_network_revision",
		") ON mesh.pending_registration TO mesh_runtime",
	} {
		if !strings.Contains(replayEvidence.SQL, required) {
			t.Errorf("registration replay evidence migration SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"plaintext",
		"GRANT DELETE",
		"GRANT TRUNCATE",
		"GRANT ALL",
		"BYPASSRLS",
		"DISABLE ROW LEVEL SECURITY",
	} {
		if strings.Contains(replayEvidence.SQL, forbidden) {
			t.Errorf("registration replay evidence migration SQL contains unsafe capability %q", forbidden)
		}
	}
	networkRevisionLock := catalog[10]
	if networkRevisionLock.Description != "transaction-local network revision lock" {
		t.Fatalf(
			"migration 11 description = %q, want Network revision lock",
			networkRevisionLock.Description,
		)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.lock_network_revision",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog, mesh_ops",
		"pg_catalog.current_setting('mesh.workspace_id', TRUE)",
		"pg_catalog.current_setting('mesh.network_id', TRUE)",
		"FROM mesh_ops.network_revision AS revision",
		"FOR UPDATE",
		"REVOKE ALL ON FUNCTION mesh_ops.lock_network_revision",
		"GRANT EXECUTE ON FUNCTION mesh_ops.lock_network_revision() TO mesh_runtime",
	} {
		if !strings.Contains(networkRevisionLock.SQL, required) {
			t.Errorf("Network revision lock migration SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"USING (TRUE)",
		"WITH CHECK (TRUE)",
		"GRANT SELECT",
		"GRANT INSERT",
		"GRANT UPDATE",
		"GRANT DELETE",
		"BYPASSRLS",
		"TO mesh_worker",
	} {
		if strings.Contains(networkRevisionLock.SQL, forbidden) {
			t.Errorf("Network revision lock migration SQL contains excessive capability %q", forbidden)
		}
	}
	registrationTransactionLocks := catalog[11]
	if registrationTransactionLocks.Description != "registration transaction scoped lock helpers" {
		t.Fatalf(
			"migration 12 description = %q, want registration transaction lock helpers",
			registrationTransactionLocks.Description,
		)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.lock_registration_credential",
		"CREATE FUNCTION mesh_ops.lock_registration_prefixes",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog, mesh, mesh_ops",
		"pg_catalog.current_setting('mesh.workspace_id', TRUE)",
		"pg_catalog.current_setting('mesh.network_id', TRUE)",
		"FOR UPDATE OF credential",
		"pg_catalog.pg_advisory_xact_lock(",
		"meshtransit:registration_allocator:",
		"REVOKE ALL ON FUNCTION mesh_ops.lock_registration_credential(UUID) FROM PUBLIC",
		"REVOKE ALL ON FUNCTION mesh_ops.lock_registration_prefixes(BIGINT) FROM PUBLIC",
		"GRANT EXECUTE ON FUNCTION mesh_ops.lock_registration_credential(UUID) TO mesh_runtime",
		"GRANT EXECUTE ON FUNCTION mesh_ops.lock_registration_prefixes(BIGINT) TO mesh_runtime",
	} {
		if !strings.Contains(registrationTransactionLocks.SQL, required) {
			t.Errorf("registration transaction lock migration SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT",
		"GRANT INSERT",
		"GRANT UPDATE",
		"GRANT DELETE",
		"GRANT ALL",
		"BYPASSRLS",
		"FOR UPDATE OF realm, pool, prefix",
		"TO mesh_worker",
	} {
		if strings.Contains(registrationTransactionLocks.SQL, forbidden) {
			t.Errorf("registration transaction lock migration SQL contains excessive capability %q", forbidden)
		}
	}
	intakeScope := catalog[12]
	if intakeScope.Description != "registration intake scope resolution" {
		t.Fatalf(
			"migration 13 description = %q, want registration intake scope resolution",
			intakeScope.Description,
		)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.resolve_registration_intake_scope",
		"RETURNS TABLE (",
		"deployment_public_id UUID",
		"workspace_public_id UUID",
		"network_public_id UUID",
		"recovery_epoch BIGINT",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog, mesh, mesh_ops",
		"credential.public_id = p_credential_public_id",
		"deployment.state = 'active'",
		"deployment.recovery_state = 'verified'",
		"workspace.state = 'active'",
		"network.state = 'active'",
		"REVOKE ALL ON FUNCTION mesh_ops.resolve_registration_intake_scope(UUID) FROM PUBLIC",
		"GRANT EXECUTE ON FUNCTION mesh_ops.resolve_registration_intake_scope(UUID) TO mesh_runtime",
	} {
		if !strings.Contains(intakeScope.SQL, required) {
			t.Errorf("registration intake scope migration SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT",
		"GRANT INSERT",
		"GRANT UPDATE",
		"GRANT DELETE",
		"GRANT ALL",
		"BYPASSRLS",
		"TO mesh_worker",
	} {
		if strings.Contains(intakeScope.SQL, forbidden) {
			t.Errorf("registration intake scope migration SQL contains excessive capability %q", forbidden)
		}
	}
	intakeScopeQuery := catalog[13]
	if intakeScopeQuery.Description != "registration intake scope query correction" {
		t.Fatalf(
			"migration 14 description = %q, want registration intake scope query correction",
			intakeScopeQuery.Description,
		)
	}
	for _, required := range []string{
		"CREATE POLICY workspace_registration_intake_scope_policy",
		"CREATE POLICY network_registration_intake_scope_policy",
		"TO mesh_migrator",
		"credential.workspace_id = workspace.id",
		"credential.network_id = network.id",
		"CREATE OR REPLACE FUNCTION mesh_ops.resolve_registration_intake_scope",
		"LANGUAGE plpgsql",
		"SECURITY DEFINER",
		"mesh.registration_intake_credential_public_id",
		"credential.public_id = p_credential_public_id",
		"REVOKE ALL ON FUNCTION mesh_ops.resolve_registration_intake_scope(UUID) FROM PUBLIC",
		"GRANT EXECUTE ON FUNCTION mesh_ops.resolve_registration_intake_scope(UUID) TO mesh_runtime",
	} {
		if !strings.Contains(intakeScopeQuery.SQL, required) {
			t.Errorf("registration intake scope-query migration SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT",
		"GRANT INSERT",
		"GRANT UPDATE",
		"GRANT DELETE",
		"GRANT ALL",
		"BYPASSRLS",
		"TO mesh_worker",
	} {
		if strings.Contains(intakeScopeQuery.SQL, forbidden) {
			t.Errorf("registration intake scope-query migration SQL contains excessive capability %q", forbidden)
		}
	}
	mapSessionScope := catalog[14]
	if mapSessionScope.Description != "map session scope resolution" {
		t.Fatalf(
			"migration 15 description = %q, want map session scope resolution",
			mapSessionScope.Description,
		)
	}
	for _, required := range []string{
		"CREATE POLICY workspace_map_session_scope_policy",
		"CREATE POLICY network_map_session_scope_policy",
		"TO mesh_migrator",
		"mesh.map_session_workspace_id",
		"mesh.map_session_network_id",
		"CREATE FUNCTION mesh_ops.resolve_map_session_scope",
		"p_machine_key_fingerprint BYTEA",
		"p_node_key BYTEA",
		"RETURNS TABLE (",
		"workspace_public_id UUID",
		"network_public_id UUID",
		"recovery_epoch BIGINT",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog, mesh, mesh_ops",
		"machine.fingerprint = p_machine_key_fingerprint",
		"node_key.public_key = p_node_key",
		"device.state = 'active'",
		"device.deleted_at IS NULL",
		"device.expires_at > pg_catalog.transaction_timestamp()",
		"network.state = 'active'",
		"machine.epoch = device.current_machine_key_epoch",
		"node_key.epoch = device.current_node_key_epoch",
		"deployment.recovery_state = 'verified'",
		"device.expires_at > pg_catalog.transaction_timestamp()",
		"REVOKE ALL ON FUNCTION mesh_ops.resolve_map_session_scope(BYTEA, BYTEA) FROM PUBLIC",
		"GRANT EXECUTE ON FUNCTION mesh_ops.resolve_map_session_scope(BYTEA, BYTEA) TO mesh_runtime",
	} {
		if !strings.Contains(mapSessionScope.SQL, required) {
			t.Errorf("map session scope migration SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT",
		"GRANT INSERT",
		"GRANT UPDATE",
		"GRANT DELETE",
		"GRANT ALL",
		"BYPASSRLS",
		"TO mesh_worker",
	} {
		if strings.Contains(mapSessionScope.SQL, forbidden) {
			t.Errorf("map session scope migration SQL contains excessive capability %q", forbidden)
		}
	}
	peerCandidates := catalog[15]
	if peerCandidates.Description != "bounded map session peer candidate projection" {
		t.Fatalf(
			"migration 16 description = %q, want map peer candidates",
			peerCandidates.Description,
		)
	}
	for _, required := range []string{
		"CREATE POLICY workspace_map_peer_candidate_scope_policy",
		"CREATE POLICY network_map_peer_candidate_scope_policy",
		"TO mesh_migrator",
		"CREATE FUNCTION mesh_ops.load_map_peer_candidates",
		"p_machine_key_fingerprint BYTEA",
		"p_node_key BYTEA",
		"p_limit INTEGER",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog, mesh, mesh_ops",
		"candidate.workspace_id = scoped_workspace_id",
		"candidate.network_id = scoped_network_id",
		"candidate.id <> authenticated_device_id",
		"candidate.state = 'active'",
		"candidate.expires_at > pg_catalog.transaction_timestamp()",
		"machine.state = 'active'",
		"current_node_key.state = 'active'",
		"owner.state = 'active'",
		"lease.state = 'active'",
		"ORDER BY candidate.created_at DESC, candidate.id DESC",
		"LIMIT p_limit",
		"REVOKE ALL ON FUNCTION mesh_ops.load_map_peer_candidates",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_map_peer_candidates(BYTEA, BYTEA, INTEGER)",
	} {
		if !strings.Contains(peerCandidates.SQL, required) {
			t.Errorf("map peer candidate migration SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"USING (TRUE)",
		"WITH CHECK (TRUE)",
		"GRANT SELECT",
		"GRANT INSERT",
		"GRANT UPDATE",
		"GRANT DELETE",
		"GRANT ALL",
		"BYPASSRLS",
		"TO mesh_worker",
	} {
		if strings.Contains(peerCandidates.SQL, forbidden) {
			t.Errorf("map peer candidate migration SQL contains excessive capability %q", forbidden)
		}
	}
	identityProviderAuthority := catalog[16]
	if identityProviderAuthority.Description != "identity provider authority foundation" {
		t.Fatalf(
			"migration 17 description = %q, want identity provider authority foundation",
			identityProviderAuthority.Description,
		)
	}
	for _, required := range []string{
		"CREATE TABLE mesh.identity_provider",
		"CREATE TABLE mesh.identity_provider_generation",
		"CREATE TABLE mesh.identity_provider_client",
		"CREATE TABLE mesh.workspace_identity_provider",
		"identity_provider_current_generation_fk",
		"CREATE CONSTRAINT TRIGGER identity_provider_current_generation_state_check",
		"CREATE CONSTRAINT TRIGGER identity_provider_generation_current_check",
		"workspace_identity_provider_workspace_fk",
		"workspace_identity_provider_client_fk",
		"ENABLE ROW LEVEL SECURITY",
		"FORCE ROW LEVEL SECURITY",
		"CREATE POLICY workspace_identity_provider_exact_scope_policy",
		"CREATE TRIGGER identity_provider_authority_mutation",
		"CREATE TRIGGER identity_provider_generation_authority_mutation",
		"CREATE TRIGGER identity_provider_client_authority_mutation",
		"CREATE TRIGGER workspace_identity_provider_authority_mutation",
		"REVOKE ALL ON",
	} {
		if !strings.Contains(identityProviderAuthority.SQL, required) {
			t.Errorf("identity provider migration SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"client_secret TEXT",
		"provider_token",
		"refresh_token",
		"raw_subject",
		"GRANT SELECT ON",
		"GRANT INSERT ON",
		"GRANT UPDATE ON",
		"GRANT DELETE",
		"GRANT ALL",
		"BYPASSRLS",
		"TO mesh_worker",
	} {
		if strings.Contains(identityProviderAuthority.SQL, forbidden) {
			t.Errorf("identity provider migration SQL contains unsafe capability %q", forbidden)
		}
	}
	accountIdentityPermission := catalog[17]
	if accountIdentityPermission.Description != "account identity and permission catalog foundation" {
		t.Fatalf(
			"migration 18 description = %q, want account identity and permission catalog foundation",
			accountIdentityPermission.Description,
		)
	}
	for _, required := range []string{
		"ADD CONSTRAINT principal_deployment_id_kind_unique",
		"CREATE TABLE mesh.account",
		"account_principal_scope_fk",
		"CREATE TABLE mesh.identity_subject",
		"identity_subject_provider_scope_fk",
		"identity_subject_account_scope_fk",
		"subject_digest_algorithm = 'hmac-sha256-v1'",
		"CREATE TABLE mesh.permission",
		"permission_immutable",
		"catalog_version",
		"'share.read'",
		"'share.offer'",
		"'share.accept'",
		"'share.revoke'",
		"CREATE TRIGGER account_authority_mutation",
		"CREATE TRIGGER identity_subject_authority_mutation",
		"REVOKE ALL ON",
	} {
		if !strings.Contains(accountIdentityPermission.SQL, required) {
			t.Errorf("account identity migration SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"raw_subject",
		"subject TEXT",
		"email TEXT",
		"provider_token",
		"refresh_token",
		"GRANT SELECT ON",
		"GRANT INSERT ON",
		"GRANT UPDATE ON",
		"GRANT DELETE",
		"GRANT ALL",
		"BYPASSRLS",
		"TO mesh_worker",
	} {
		if strings.Contains(accountIdentityPermission.SQL, forbidden) {
			t.Errorf("account identity migration SQL contains unsafe capability %q", forbidden)
		}
	}
	humanAuthenticationSession := catalog[18]
	if humanAuthenticationSession.Description != "human authentication and account session authority" {
		t.Fatalf(
			"migration 19 description = %q, want human authentication and account session authority",
			humanAuthenticationSession.Description,
		)
	}
	for _, required := range []string{
		"CREATE TABLE mesh.auth_transaction",
		"CREATE TABLE mesh.account_session",
		"CREATE TABLE mesh.identity_link_request",
		"CREATE TABLE mesh.oidc_logout_replay",
		"identity_subject_provider_principal_id_unique",
		"auth_transaction_provider_generation_fk",
		"account_session_subject_scope_fk",
		"identity_link_request_current_proof_fk",
		"oidc_logout_replay_provider_client_fk",
		"CREATE FUNCTION mesh_ops.enforce_human_auth_state_transition",
		"CREATE FUNCTION mesh_ops.resolve_account_session",
		"CREATE FUNCTION mesh_ops.revoke_account_session",
		"pg_catalog.set_config(",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog, mesh, mesh_ops",
		"CREATE TRIGGER auth_transaction_authority_mutation",
		"CREATE TRIGGER account_session_authority_mutation",
		"CREATE TRIGGER identity_link_request_authority_mutation",
		"CREATE TRIGGER oidc_logout_replay_authority_mutation",
		"GRANT EXECUTE ON FUNCTION mesh_ops.resolve_account_session",
		"GRANT EXECUTE ON FUNCTION mesh_ops.revoke_account_session",
	} {
		if !strings.Contains(humanAuthenticationSession.SQL, required) {
			t.Errorf("human authentication migration SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"state_token",
		"nonce TEXT",
		"pkce_verifier TEXT",
		"session_token TEXT",
		"provider_token",
		"refresh_token",
		"raw_subject",
		"email TEXT",
		"USING (TRUE)",
		"WITH CHECK (TRUE)",
		"GRANT SELECT",
		"GRANT INSERT",
		"GRANT UPDATE",
		"GRANT DELETE",
		"GRANT ALL",
		"BYPASSRLS",
		"TO mesh_worker",
	} {
		if strings.Contains(humanAuthenticationSession.SQL, forbidden) {
			t.Errorf("human authentication migration SQL contains unsafe capability %q", forbidden)
		}
	}
	compiledPacketPolicy := catalog[19]
	if compiledPacketPolicy.Description != "compiled packet policy authority" {
		t.Fatalf(
			"migration 20 description = %q, want compiled packet policy authority",
			compiledPacketPolicy.Description,
		)
	}
	for _, required := range []string{
		"CREATE TABLE mesh.policy_release",
		"CREATE TABLE mesh.compiled_policy_rule",
		"INT4MULTIRANGE",
		"policy_release_active_uidx",
		"compiled_policy_rule_release_scope_fk",
		"compiled_policy_rule_source_device_scope_fk",
		"compiled_policy_rule_destination_device_scope_fk",
		"compiled_policy_rule_edge_unique",
		"CREATE FUNCTION mesh_ops.advance_network_policy_revision",
		"network_revision = revision.network_revision + 1",
		"policy_revision = revision.policy_revision + 1",
		"ENABLE ROW LEVEL SECURITY",
		"FORCE ROW LEVEL SECURITY",
		"CREATE POLICY policy_release_exact_scope_policy",
		"CREATE POLICY compiled_policy_rule_exact_scope_policy",
		"CREATE TRIGGER policy_release_authority_mutation",
		"CREATE TRIGGER compiled_policy_rule_authority_mutation",
		"CREATE TRIGGER compiled_policy_rule_immutable",
		"GRANT SELECT ON",
		"TO mesh_runtime",
	} {
		if !strings.Contains(compiledPacketPolicy.SQL, required) {
			t.Errorf("compiled packet policy migration SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT INSERT ON",
		"GRANT UPDATE ON",
		"GRANT DELETE",
		"GRANT ALL",
		"BYPASSRLS",
		"TO mesh_worker",
		"TO mesh_observer",
	} {
		if strings.Contains(compiledPacketPolicy.SQL, forbidden) {
			t.Errorf("compiled packet policy migration SQL contains unsafe capability %q", forbidden)
		}
	}
	policyPublication := catalog[20]
	if policyPublication.Description != "atomic packet policy publication" {
		t.Fatalf(
			"migration 21 description = %q, want atomic packet policy publication",
			policyPublication.Description,
		)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.lock_active_policy_release",
		"CREATE FUNCTION mesh_ops.publish_compiled_policy",
		"p_expected_policy_revision",
		"FOR UPDATE",
		"MT001",
		"jsonb_to_recordset",
		"advance_network_policy_revision",
		"activated_network_revision",
		"compiled policy rule count mismatch",
		"GRANT EXECUTE ON FUNCTION mesh_ops.publish_compiled_policy",
		"GRANT EXECUTE ON FUNCTION mesh_ops.lock_active_policy_release",
		"TO mesh_runtime",
	} {
		if !strings.Contains(policyPublication.SQL, required) {
			t.Errorf("policy publication migration SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT INSERT ON",
		"GRANT UPDATE ON",
		"GRANT DELETE",
		"GRANT ALL",
		"BYPASSRLS",
		"TO mesh_worker",
		"TO mesh_observer",
	} {
		if strings.Contains(policyPublication.SQL, forbidden) {
			t.Errorf("policy publication migration SQL contains unsafe capability %q", forbidden)
		}
	}
	mapPeerProtocolIdentity := catalog[21]
	if mapPeerProtocolIdentity.Description != "map peer protocol identity projection" {
		t.Fatalf(
			"migration 22 description = %q, want map peer protocol identity projection",
			mapPeerProtocolIdentity.Description,
		)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.load_map_peer_candidates_v2",
		"numeric_node_id BIGINT",
		"numeric_owner_id BIGINT",
		"mesh_ops.load_map_peer_candidates(",
		"candidate.public_id = projected.node_public_id",
		"owner.public_id = projected.owner_public_id",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog, mesh, mesh_ops",
		"REVOKE ALL ON FUNCTION mesh_ops.load_map_peer_candidates_v2",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_map_peer_candidates_v2",
		"TO mesh_runtime",
	} {
		if !strings.Contains(mapPeerProtocolIdentity.SQL, required) {
			t.Errorf("map peer protocol identity migration SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT",
		"GRANT INSERT",
		"GRANT UPDATE",
		"GRANT DELETE",
		"GRANT ALL",
		"BYPASSRLS",
		"TO mesh_worker",
	} {
		if strings.Contains(mapPeerProtocolIdentity.SQL, forbidden) {
			t.Errorf("map peer protocol identity migration SQL contains unsafe capability %q", forbidden)
		}
	}
	networkIdempotency := catalog[22]
	if networkIdempotency.Description != "network idempotency record foundation" {
		t.Fatalf(
			"migration 23 description = %q, want Network idempotency record foundation",
			networkIdempotency.Description,
		)
	}
	for _, required := range []string{
		"CREATE TABLE mesh_ops.idempotency_record",
		"hmac-sha256-v1",
		"UNIQUE NULLS NOT DISTINCT",
		"idempotency_record_outbox_unique UNIQUE",
		"CREATE FUNCTION mesh_ops.enforce_idempotency_record_transition",
		"CREATE FUNCTION mesh_ops.enforce_idempotency_record_completion",
		"CREATE FUNCTION mesh_ops.claim_network_idempotency",
		"CREATE FUNCTION mesh_ops.load_network_idempotency",
		"CREATE FUNCTION mesh_ops.complete_network_idempotency",
		"CREATE CONSTRAINT TRIGGER idempotency_record_completion",
		"ENABLE ROW LEVEL SECURITY",
		"FORCE ROW LEVEL SECURITY",
		"CREATE POLICY idempotency_record_exact_scope_policy",
		"GRANT EXECUTE ON FUNCTION mesh_ops.claim_network_idempotency",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_network_idempotency",
		"GRANT EXECUTE ON FUNCTION mesh_ops.complete_network_idempotency",
	} {
		if !strings.Contains(networkIdempotency.SQL, required) {
			t.Errorf("Network idempotency migration SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"plaintext",
		"GRANT SELECT ON mesh_ops.idempotency_record TO mesh_runtime",
		"GRANT INSERT (",
		"GRANT UPDATE (",
		"GRANT DELETE",
		"GRANT TRUNCATE",
		"GRANT ALL",
		"BYPASSRLS",
		"TO mesh_worker",
		"TO mesh_observer",
	} {
		if strings.Contains(networkIdempotency.SQL, forbidden) {
			t.Errorf("Network idempotency migration SQL contains unsafe capability %q", forbidden)
		}
	}
	accountSessionResolution := catalog[23]
	if accountSessionResolution.Description != "deployment-bound account session resolution" {
		t.Fatalf(
			"migration 24 description = %q, want deployment-bound account session resolution",
			accountSessionResolution.Description,
		)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.resolve_account_session_v2",
		"p_expected_deployment_public_id UUID",
		"p_expected_recovery_epoch BIGINT",
		"deployment.installation_public_id = p_expected_deployment_public_id",
		"deployment.recovery_epoch = p_expected_recovery_epoch",
		"session.deployment_recovery_epoch = p_expected_recovery_epoch",
		"session.principal_authority_generation",
		"session.account_session_generation",
		"session.provider_generation",
		"GRANT EXECUTE ON FUNCTION mesh_ops.resolve_account_session_v2",
	} {
		if !strings.Contains(accountSessionResolution.SQL, required) {
			t.Errorf("Account Session resolution migration SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT",
		"GRANT INSERT",
		"GRANT UPDATE",
		"GRANT DELETE",
		"GRANT ALL",
		"BYPASSRLS",
		"TO mesh_worker",
		"TO mesh_observer",
	} {
		if strings.Contains(accountSessionResolution.SQL, forbidden) {
			t.Errorf("Account Session resolution migration SQL contains unsafe capability %q", forbidden)
		}
	}
	networkManagementRBAC := catalog[24]
	if networkManagementRBAC.Description != "network management RBAC authority" {
		t.Fatalf(
			"migration 25 description = %q, want Network management RBAC authority",
			networkManagementRBAC.Description,
		)
	}
	for _, required := range []string{
		"CREATE TABLE mesh.workspace_membership",
		"CREATE TABLE mesh.role_definition",
		"CREATE TABLE mesh.role_permission",
		"CREATE TABLE mesh.role_binding",
		"CREATE FUNCTION mesh_ops.resolve_network_permission_v1",
		"p_session_public_id UUID",
		"session.principal_authority_generation = p_principal_authority_generation",
		"membership.state = 'active'",
		"binding.state = 'active'",
		"permission.permission_key = p_permission_key",
		"FOR SHARE OF session",
		"FORCE ROW LEVEL SECURITY",
		"GRANT EXECUTE ON FUNCTION mesh_ops.resolve_network_permission_v1",
	} {
		if !strings.Contains(networkManagementRBAC.SQL, required) {
			t.Errorf("Network management RBAC migration SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT ON mesh.workspace_membership TO mesh_runtime",
		"GRANT SELECT ON mesh.role_binding TO mesh_runtime",
		"GRANT INSERT",
		"GRANT UPDATE",
		"GRANT DELETE",
		"GRANT ALL",
		"BYPASSRLS",
		"TO mesh_worker",
		"TO mesh_observer",
	} {
		if strings.Contains(networkManagementRBAC.SQL, forbidden) {
			t.Errorf("Network management RBAC migration SQL contains unsafe capability %q", forbidden)
		}
	}
	if LatestVersion() != 339 {
		t.Fatalf("LatestVersion() = %d, want 339", LatestVersion())
	}
}

func TestResourceSharingNeverExpiryMigrationSeparatesOfferDeadline(t *testing.T) {
	t.Parallel()
	migration := Catalog()[90]
	if migration.Version != 91 || migration.Description != resourceSharingNeverExpiryDescription {
		t.Fatalf("migration 91 = %+v, want separate sharing deadlines", migration)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.create_resource_share_offer_v2",
		"CREATE FUNCTION mesh_ops.decide_resource_share_offer_base_v2",
		"CREATE FUNCTION mesh_ops.decide_resource_share_offer_v3",
		"p_provider_workspace_id = p_consumer_workspace_id",
		"p_expires_at = TIMESTAMPTZ '2200-01-01 00:00:00+00'",
		"p_occurred_at + INTERVAL '168 hours'",
		"ELSE p_expires_at",
		"OR NOT p_occurred_at < offer_row.expires_at",
		"WHEN export_row.expires_at = TIMESTAMPTZ '2200-01-01 00:00:00+00'",
		"ELSE LEAST(offer_row.expires_at, export_row.expires_at)",
		"FROM mesh_ops.decide_resource_share_offer_base_v2",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog, mesh, mesh_ops",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("migration 91 missing %q", required)
		}
	}
	for _, forbidden := range []string{"GRANT EXECUTE", "BYPASSRLS", "DROP "} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("migration 91 contains unsafe capability %q", forbidden)
		}
	}
	ownership := ResourceSharingNeverExpiryOwnershipSQL()
	for _, required := range []string{
		"OWNER TO mesh_share_writer",
		"GRANT EXECUTE ON FUNCTION mesh_ops.create_resource_share_offer_v2",
		"GRANT EXECUTE ON FUNCTION mesh_ops.decide_resource_share_offer_v3",
		"REVOKE ALL ON FUNCTION mesh_ops.decide_resource_share_offer_base_v2",
	} {
		if !strings.Contains(ownership, required) {
			t.Errorf("migration 91 ownership missing %q", required)
		}
	}
}

func TestNetworkEnrollmentMembershipMigrationKeepsExactScope(t *testing.T) {
	t.Parallel()
	migration := Catalog()[58]
	if migration.Version != 59 || migration.Description != networkEnrollmentMembershipDescription {
		t.Fatalf("migration 59 = %+v, want Network enrollment membership", migration)
	}
	for _, required := range []string{
		"CREATE TABLE mesh.network_membership",
		"CONSTRAINT network_membership_network_scope_fk FOREIGN KEY",
		"CONSTRAINT network_membership_workspace_member_fk FOREIGN KEY",
		"CREATE UNIQUE INDEX network_membership_current_uidx",
		"CREATE TRIGGER network_membership_authority_mutation",
		"ALTER TABLE mesh.network_membership FORCE ROW LEVEL SECURITY",
		"workspace_id = mesh_ops.current_workspace_id()",
		"network_id = mesh_ops.current_network_id()",
		"WITH CHECK (",
		"REVOKE ALL ON TABLE mesh.network_membership",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("Network membership SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE", "BYPASSRLS",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("Network membership SQL grants broad authority through %q", forbidden)
		}
	}
}

func TestBrowserIntentIssueUsesOnlyNarrowRuntimeFunction(t *testing.T) {
	t.Parallel()
	migration := Catalog()[62]
	if migration.Version != 63 || migration.Description != browserRegistrationIntentIssueDescription {
		t.Fatalf("migration 63 = %+v, want browser intent issuance", migration)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.issue_browser_registration_intent_v1",
		"SECURITY DEFINER",
		"FOR SHARE",
		"FOR UPDATE",
		"ON CONFLICT DO NOTHING",
		"current_intent.machine_key <> p_machine_key",
		"current_intent.requested_node_key <> p_requested_node_key",
		"GRANT EXECUTE ON FUNCTION mesh_ops.issue_browser_registration_intent_v1",
		"TO mesh_runtime",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("browser intent issuance SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE", "BYPASSRLS",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("browser intent issuance SQL grants broad authority through %q", forbidden)
		}
	}
}

func TestBrowserFollowupRequiresExactMachineAndNode(t *testing.T) {
	t.Parallel()
	migration := Catalog()[63]
	if migration.Version != 64 || migration.Description != browserRegistrationIntentFollowupDescription {
		t.Fatalf("migration 64 = %+v, want browser followup", migration)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.read_browser_registration_followup_v1",
		"SECURITY DEFINER",
		"intent.token_digest = p_token_digest",
		"intent.machine_key = p_machine_key",
		"intent.machine_key_fingerprint = p_machine_key_fingerprint",
		"intent.requested_node_key = p_requested_node_key",
		"intent.issued_recovery_epoch = p_recovery_epoch",
		"intent.expires_at > pg_catalog.transaction_timestamp()",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_browser_registration_followup_v1",
		"TO mesh_runtime",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("browser followup SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE", "BYPASSRLS",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("browser followup SQL grants broad authority through %q", forbidden)
		}
	}
}

func TestBrowserLandingRequiresCurrentSSOSession(t *testing.T) {
	t.Parallel()
	migration := Catalog()[64]
	if migration.Version != 65 || migration.Description != browserRegistrationLandingDescription {
		t.Fatalf("migration 65 = %+v, want browser landing", migration)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.read_browser_registration_landing_v1",
		"SECURITY DEFINER",
		"mesh_ops.resolve_account_session_v2(",
		"intent.token_digest = p_intent_token_digest",
		"intent.issued_recovery_epoch = admitted.deployment_recovery_epoch",
		"admitted.login_workspace_public_id IS NOT NULL",
		"intent.expires_at > pg_catalog.transaction_timestamp()",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_browser_registration_landing_v1",
		"TO mesh_runtime",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("browser landing SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE", "BYPASSRLS",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("browser landing SQL grants broad authority through %q", forbidden)
		}
	}
}

func TestBrowserApprovalAuthorityLocksAndRechecksExactEligibility(t *testing.T) {
	t.Parallel()
	migration := Catalog()[65]
	if migration.Version != 66 || migration.Description != browserRegistrationApprovalAuthorityDescription {
		t.Fatalf("migration 66 = %+v, want browser approval authority", migration)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.lock_browser_registration_approval_authority_v1",
		"SECURITY DEFINER",
		"FOR UPDATE OF intent",
		"mesh_ops.lock_network_revision()",
		"FOR SHARE OF subject, provider, client",
		"mesh.network_membership",
		"profile.interactive_authorization_enabled",
		"mesh_ops.resolve_account_session_v2(",
		"v_now := pg_catalog.clock_timestamp()",
		"GRANT EXECUTE ON FUNCTION mesh_ops.lock_browser_registration_approval_authority_v1",
		"TO mesh_runtime",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("browser approval authority SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE", "BYPASSRLS",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("browser approval authority SQL grants broad authority through %q", forbidden)
		}
	}
}

func TestBrowserApprovalRecordRequiresNarrowAuthorityAndEvidence(t *testing.T) {
	t.Parallel()
	migration := Catalog()[66]
	if migration.Version != 67 || migration.Description != browserRegistrationApprovalRecordDescription {
		t.Fatalf("migration 67 = %+v, want browser approval record", migration)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.record_browser_registration_approval_v1",
		"SECURITY DEFINER",
		"mesh_ops.lock_browser_registration_approval_authority_v1(",
		"INSERT INTO mesh.pending_registration",
		"'interactive'",
		"'authorized'",
		"UPDATE mesh.browser_registration_intent",
		"state = 'approved'",
		"mesh.change_public_id",
		"GRANT EXECUTE ON FUNCTION mesh_ops.record_browser_registration_approval_v1",
		"TO mesh_runtime",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("browser approval record SQL missing %q", required)
		}
	}
}

func TestBrowserCompletionAuthorityBindsNoiseAndApprovedSession(t *testing.T) {
	t.Parallel()
	migration := Catalog()[67]
	if migration.Version != 68 || migration.Description != browserRegistrationCompletionAuthorityDescription {
		t.Fatalf("migration 68 = %+v, want browser completion authority", migration)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.lock_browser_registration_completion_authority_v1",
		"SECURITY DEFINER",
		"intent.token_digest=p_intent_token_digest",
		"intent.machine_key=p_machine_key",
		"intent.requested_node_key=p_requested_node_key",
		"intent.approved_session_public_id",
		"mesh_ops.lock_browser_registration_approval_authority_v1(",
		"FOR UPDATE",
		"pending_row.state <> 'authorized'",
		"pending_row.request_hash <> expected_request_hash",
		"GRANT EXECUTE ON FUNCTION mesh_ops.lock_browser_registration_completion_authority_v1",
		"CREATE FUNCTION mesh_ops.complete_browser_registration_intent_v1",
		"CREATE FUNCTION mesh_ops.read_completed_browser_registration_v1",
		"intent.approved_workspace_public_id",
		"mesh_ops.set_network_scope(",
		"TO mesh_runtime",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("browser completion authority SQL missing %q", required)
		}
	}
}

func TestSubjectResolutionMigrationIsAdditiveNoGrant(t *testing.T) {
	t.Parallel()
	migration := Catalog()[31]
	for _, required := range []string{"CREATE FUNCTION mesh_ops.resolve_oidc_login_subject_v1", "SECURITY DEFINER", "SET search_path = pg_catalog, mesh, mesh_ops", "matched_subject AS MATERIALIZED", "LIMIT 2", "pg_catalog.count(*) FROM matched_subject", "pg_catalog.clock_timestamp()", "auth.state = 'consuming'", "auth.binding_semantic_hash = p_binding_hash", "auth.consumed_at = p_consumed_at", "provider.current_generation = p_provider_generation", "deployment.recovery_epoch = p_recovery_epoch", "membership.state = 'active'", "membership.expires_at > decision.at", "account.recovery_state = 'verified'", "principal.kind = 'account'", "EXCEPTION WHEN OTHERS THEN", "FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer", "TO mesh_runtime"} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("subject resolution SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{"CREATE TABLE", "CREATE INDEX", "ALTER TABLE", "INSERT INTO", "UPDATE mesh.", "DELETE FROM", "FOR SHARE", "FOR UPDATE", "GRANT SELECT", "GRANT ALL", "DROP ", "BYPASSRLS"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("subject read has excess capability %q", forbidden)
		}
	}
	if migration.MinimumReaderGeneration != 1 || migration.MaximumReaderGeneration != 1 || migration.MinimumWriterGeneration != 1 || migration.MaximumWriterGeneration != 1 {
		t.Fatal("read capability changed application generations")
	}
}

func TestOIDCLoginRouteAdmissionIsNarrowReadOnlyCapability(t *testing.T) {
	t.Parallel()
	admission := Catalog()[27]
	if admission.Description != "durable OIDC login route admission" {
		t.Fatalf("migration 28 description = %q", admission.Description)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.admit_oidc_login_route_v1",
		"RETURNS BOOLEAN", "SECURITY DEFINER", "SET search_path = pg_catalog, mesh, mesh_ops",
		"SELECT EXISTS", "INTO STRICT admitted", "EXCEPTION WHEN OTHERS",
		"mesh.requested_workspace_public_id", "p_workspace_public_id::TEXT",
		"deployment.recovery_epoch = p_recovery_epoch",
		"provider.current_generation = p_provider_generation",
		"provider.authorization_endpoint = p_authorization_endpoint",
		"provider.token_endpoint = p_token_endpoint",
		"client.allowed_scopes = p_scopes", "client.allowed_algorithms = p_allowed_algorithms",
		"p_redirect_uri = ANY (client.redirect_uris)", "workspace_provider.organization_digest IS NULL",
		"FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer", "TO mesh_runtime;",
	} {
		if !strings.Contains(admission.SQL, required) {
			t.Errorf("route admission SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE", "GRANT ALL",
		"INSERT INTO", "UPDATE mesh.", "DELETE FROM", "FOR SHARE", "FOR UPDATE",
		"BYPASSRLS", "ALTER TABLE", "DROP ",
	} {
		if strings.Contains(admission.SQL, forbidden) {
			t.Errorf("route admission SQL contains excessive capability %q", forbidden)
		}
	}
}

func TestOIDCPendingBrowserEvidenceIsReadOnlyAndNotAClaim(t *testing.T) {
	t.Parallel()
	migration := Catalog()[28]
	if migration.Description != "read-only OIDC pending browser evidence" {
		t.Fatal("incorrect migration 29 description")
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.load_oidc_pending_browser_v1", "SECURITY DEFINER",
		"SET search_path = pg_catalog, mesh, mesh_ops", "mesh_ops.admit_oidc_login_route_v1",
		"p_workspace_public_id::TEXT", "EXCEPTION WHEN OTHERS", "pg_catalog.clock_timestamp()",
		"auth.state = 'pending' AND auth.version = 1", "auth.binding_semantic_hash IS NOT NULL",
		"auth.state_digest = p_state_digest", "auth.return_route_id = p_return_route_id",
		"auth.expires_at > observed_at", "provider.current_generation = p_provider_generation",
		"client.allowed_scopes = p_scopes", "client.allowed_algorithms = p_allowed_algorithms",
		"FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer", "TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("pending browser SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT", "GRANT UPDATE", "GRANT INSERT", "GRANT DELETE", "GRANT ALL", "BYPASSRLS",
		"INSERT INTO", "UPDATE mesh.", "DELETE FROM", "ALTER TABLE", "FOR SHARE", "FOR UPDATE", "DROP ",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("pending browser SQL excessive capability %q", forbidden)
		}
	}
}

func TestBrowserClaimMigrationPreservesBindingAndExplicitLockOrder(t *testing.T) {
	t.Parallel()
	migration := Catalog()[29]
	if migration.Description != "single-use OIDC browser transaction claim" {
		t.Fatal("incorrect claim description")
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.claim_oidc_browser_v1", "SECURITY DEFINER", "SET search_path = pg_catalog, mesh, mesh_ops",
		"mesh_ops.admit_oidc_login_route_v1", "EXCEPTION WHEN OTHERS", "p_workspace_public_id::TEXT",
		"auth.state = 'pending' AND auth.version = p_expected_version AND auth.binding_semantic_hash = p_binding_hash",
		"auth.pkce_verifier_encryption_algorithm = 'aead-aes-256-gcm-v1'", "auth.expires_at > observed_at",
		"SET state = 'consuming', version = auth.version + 1, consumed_at = observed_at",
		"FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer", "TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("claim SQL missing %q", required)
		}
	}
	previous := -1
	for _, lock := range []string{
		"FROM mesh.workspace WHERE", "FROM mesh.deployment WHERE", "FROM mesh.identity_provider AS provider",
		"FROM mesh.identity_provider_generation AS generation", "FROM mesh.identity_provider_client AS client",
		"FROM mesh.workspace_identity_provider AS workspace_provider", "FOR UPDATE OF auth", "observed_at := pg_catalog.clock_timestamp()",
	} {
		position := strings.Index(migration.SQL, lock)
		if position <= previous {
			t.Errorf("claim lock/clock order lost at %q", lock)
		}
		previous = position
	}
	for _, forbidden := range []string{"GRANT SELECT", "GRANT UPDATE", "GRANT ALL", "BYPASSRLS", "binding_semantic_hash = observed", "pkce_verifier_ciphertext =", "INSERT INTO", "DELETE FROM", "DROP ", "transaction_timestamp()"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("claim SQL excessive or stale capability %q", forbidden)
		}
	}
}

func TestBrowserFailureMigrationNarrowErasureAndLiveClock(t *testing.T) {
	t.Parallel()
	sql := Catalog()[30].SQL
	for _, required := range []string{"CREATE FUNCTION mesh_ops.fail_oidc_browser_v1", "SECURITY DEFINER", "SET search_path = pg_catalog, mesh, mesh_ops", "auth.version = p_expected_version", "auth.binding_semantic_hash = p_binding_hash", "auth.consumed_at = p_consumed_at", "EXCEPTION WHEN OTHERS", "pkce_verifier_encryption_algorithm = NULL", "pkce_verifier_encryption_key_id = NULL", "pkce_verifier_ciphertext = NULL", "TO mesh_runtime;", "FROM PUBLIC, mesh_worker, mesh_observer"} {
		if !strings.Contains(sql, required) {
			t.Errorf("terminal SQL missing %q", required)
		}
	}
	previous := -1
	for _, required := range []string{"FOR UPDATE OF auth", "FROM mesh_audit.lock_deployment_stream_head", "finished_at := pg_catalog.clock_timestamp()", "UPDATE mesh.auth_transaction AS auth"} {
		position := strings.Index(sql, required)
		if position <= previous {
			t.Errorf("terminal lock/clock order %q", required)
		}
		previous = position
	}
	for _, forbidden := range []string{"admit_oidc_login_route", "FOR SHARE", "transaction_timestamp()", "INSERT INTO", "GRANT SELECT", "GRANT UPDATE", "GRANT ALL", "UPDATE mesh.account", "state = 'succeeded'", "provider.state =", "workspace.state ="} {
		if strings.Contains(sql, forbidden) {
			t.Errorf("terminal excessive capability %q", forbidden)
		}
	}
}

func TestCatalogReturnsDefensiveCopy(t *testing.T) {
	t.Parallel()

	first := Catalog()
	first[0].Description = "changed"
	first[0].SQL = "changed"

	second := Catalog()
	if second[0].Description == "changed" || second[0].SQL == "changed" {
		t.Fatal("Catalog() returned mutable shared state")
	}
}

func TestAccountSessionLogoutIsDeploymentBoundAndLeastPrivilege(t *testing.T) {
	t.Parallel()
	migration := Catalog()[34]
	if migration.Description != "deployment-bound local account session logout" {
		t.Fatalf("migration 35 description = %q", migration.Description)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.logout_account_session_v1",
		"p_expected_deployment_public_id UUID",
		"p_expected_recovery_epoch BIGINT",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog, mesh, mesh_ops",
		"deployment.installation_public_id = p_expected_deployment_public_id",
		"deployment.recovery_epoch = p_expected_recovery_epoch",
		"session.deployment_recovery_epoch = p_expected_recovery_epoch",
		"session.state = 'active'",
		"end_reason = 'local_logout'",
		"version = session.version + 1",
		"pg_catalog.clock_timestamp()",
		"FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer",
		"TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("Account Session logout SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE", "GRANT ALL",
		"BYPASSRLS", "TO mesh_worker;", "TO mesh_observer;", "DROP ", "p_end_reason",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("Account Session logout SQL contains excessive capability %q", forbidden)
		}
	}
}

func TestAccountSessionLogoutEvidenceIsPrincipalBoundAndLeastPrivilege(t *testing.T) {
	t.Parallel()
	migration := Catalog()[35]
	if migration.Description != "audited account session logout evidence" {
		t.Fatalf("migration 36 description = %q", migration.Description)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.logout_account_session_v2",
		"mesh_ops.logout_account_session_v1(",
		"principal_public_id UUID",
		"ended_at TIMESTAMPTZ",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog, mesh, mesh_ops",
		"principal.deployment_id = session.deployment_id",
		"principal.id = session.principal_id",
		"session.state = 'revoked'",
		"session.end_reason = 'local_logout'",
		"account session logout evidence is unavailable",
		"FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer",
		"TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("Account Session logout evidence SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE", "GRANT ALL",
		"BYPASSRLS", "TO mesh_worker;", "TO mesh_observer;", "DROP ",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("Account Session logout evidence SQL contains excessive capability %q", forbidden)
		}
	}
}

func TestResourceGroupAuthorityIsScopedVersionedAndLeastPrivilege(t *testing.T) {
	t.Parallel()
	migration := Catalog()[36]
	if migration.Description != "Resource and Resource Group authority foundation" {
		t.Fatalf("migration 37 description = %q", migration.Description)
	}
	for _, required := range []string{
		"CREATE TABLE mesh.resource (",
		"CREATE TABLE mesh.resource_device_target (",
		"CREATE TABLE mesh.resource_group (",
		"CREATE TABLE mesh.resource_group_version (",
		"CREATE TABLE mesh.resource_group_version_member (",
		"target_generation BIGINT NOT NULL",
		"active_definition_version BIGINT NOT NULL",
		"resource_active_target_generation_fk",
		"resource_group_active_version_fk",
		"DEFERRABLE INITIALLY DEFERRED",
		"capture_authority_mutation('resource'",
		"capture_authority_mutation('resource_group'",
		"CREATE FUNCTION mesh_ops.create_device_resource_v1",
		"CREATE FUNCTION mesh_ops.create_resource_group_v1",
		"CREATE FUNCTION mesh_ops.resolve_resource_v1",
		"CREATE FUNCTION mesh_ops.resolve_resource_group_v1",
		"p_expected_inventory_revision BIGINT",
		"p_expected_group_revision BIGINT",
		"FROM mesh_ops.lock_network_revision()",
		"resource.version = member.resource_version",
		"resource.target_generation = member.target_generation",
		"SECURITY DEFINER",
		"TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("Resource authority SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE", "GRANT ALL",
		"BYPASSRLS", "TO mesh_worker;", "TO mesh_observer;", "DROP ",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("Resource authority SQL contains excessive capability %q", forbidden)
		}
	}
}

func TestResourceManagementReadsAreScopedBoundedAndLeastPrivilege(t *testing.T) {
	t.Parallel()
	migration := Catalog()[37]
	if migration.Description != "Resource management read API" {
		t.Fatalf("migration 38 description = %q", migration.Description)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.read_network_revision_v1",
		"CREATE FUNCTION mesh_ops.read_resource_v2",
		"CREATE FUNCTION mesh_ops.list_resources_v1",
		"CREATE FUNCTION mesh_ops.read_resource_group_v2",
		"CREATE FUNCTION mesh_ops.list_resource_groups_v1",
		"mesh_ops.current_workspace_id()",
		"mesh_ops.current_network_id()",
		"p_limit > 101",
		"ORDER BY resource.public_id",
		"ORDER BY resource_group.public_id",
		"FROM mesh_ops.network_revision AS revision",
		"SECURITY DEFINER",
		"TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("Resource management read SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE", "GRANT ALL",
		"BYPASSRLS", "TO mesh_worker;", "TO mesh_observer;", "FOR UPDATE", "DROP ",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("Resource management read SQL contains excessive capability %q", forbidden)
		}
	}
}

func TestResourceLifecycleIsRetainedVersionedAndLeastPrivilege(t *testing.T) {
	t.Parallel()
	migration := Catalog()[38]
	if migration.Description != "Resource lifecycle authority" {
		t.Fatalf("migration 39 description = %q", migration.Description)
	}
	for _, required := range []string{
		"CREATE OR REPLACE FUNCTION mesh_ops.enforce_resource_authority_transition",
		"CREATE FUNCTION mesh_ops.transition_resource_lifecycle_v1",
		"CREATE FUNCTION mesh_ops.transition_resource_group_lifecycle_v1",
		"p_expected_resource_version BIGINT",
		"p_expected_group_version BIGINT",
		"FROM mesh_ops.lock_network_revision()",
		"FOR SHARE OF workspace, principal, membership",
		"FOR UPDATE;",
		"OLD.state = 'deleted'",
		"state = p_target_state",
		"version = resource.version + 1",
		"version = resource_group.version + 1",
		"GRANT EXECUTE ON FUNCTION mesh_ops.transition_resource_lifecycle_v1",
		"GRANT EXECUTE ON FUNCTION mesh_ops.transition_resource_group_lifecycle_v1",
		"TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("Resource lifecycle SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE", "GRANT ALL",
		"BYPASSRLS", "TO mesh_worker;", "TO mesh_observer;", "DROP ", "DELETE FROM",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("Resource lifecycle SQL contains excessive capability %q", forbidden)
		}
	}
}

func TestResourceTargetRebindingIsVersionedAndLeastPrivilege(t *testing.T) {
	t.Parallel()
	migration := Catalog()[39]
	if migration.Description != "Resource target rebinding authority" {
		t.Fatalf("migration 40 description = %q", migration.Description)
	}
	for _, required := range []string{
		"CREATE OR REPLACE FUNCTION mesh_ops.enforce_resource_authority_transition",
		"CREATE FUNCTION mesh_ops.preview_device_resource_rebind_v1",
		"CREATE FUNCTION mesh_ops.lock_device_resource_rebind_v1",
		"CREATE FUNCTION mesh_ops.rebind_device_resource_v1",
		"p_expected_resource_version BIGINT",
		"FROM mesh_ops.lock_network_revision()",
		"FOR SHARE OF workspace, principal, membership",
		"SET state = 'superseded'",
		"target_generation = advanced_target_generation",
		"version = resource.version + 1",
		"GRANT EXECUTE ON FUNCTION mesh_ops.rebind_device_resource_v1",
		"GRANT EXECUTE ON FUNCTION mesh_ops.preview_device_resource_rebind_v1",
		"GRANT EXECUTE ON FUNCTION mesh_ops.lock_device_resource_rebind_v1",
		"TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("Resource target rebinding SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE", "GRANT ALL",
		"BYPASSRLS", "TO mesh_worker;", "TO mesh_observer;", "DROP ", "DELETE FROM",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("Resource target rebinding SQL contains excessive capability %q", forbidden)
		}
	}
}

func TestResourceGroupReplacementIsImmutableAndLeastPrivilege(t *testing.T) {
	t.Parallel()
	migration := Catalog()[40]
	if migration.Description != "Resource Group definition replacement authority" {
		t.Fatalf("migration 41 description = %q", migration.Description)
	}
	for _, required := range []string{
		"CREATE OR REPLACE FUNCTION mesh_ops.enforce_resource_authority_transition",
		"CREATE FUNCTION mesh_ops.preview_resource_group_replace_v1",
		"CREATE FUNCTION mesh_ops.lock_resource_group_replace_v1",
		"CREATE FUNCTION mesh_ops.replace_resource_group_definition_v1",
		"p_expected_group_version BIGINT",
		"FROM mesh_ops.lock_network_revision()",
		"FOR SHARE OF workspace, principal, membership",
		"INSERT INTO mesh.resource_group_version",
		"INSERT INTO mesh.resource_group_version_member",
		"active_definition_version = advanced_definition_version",
		"version = resource_group.version + 1",
		"GRANT EXECUTE ON FUNCTION mesh_ops.replace_resource_group_definition_v1",
		"GRANT EXECUTE ON FUNCTION mesh_ops.preview_resource_group_replace_v1",
		"GRANT EXECUTE ON FUNCTION mesh_ops.lock_resource_group_replace_v1",
		"TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("Resource Group replacement SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE", "GRANT ALL",
		"BYPASSRLS", "TO mesh_worker;", "TO mesh_observer;", "DROP ", "DELETE FROM",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("Resource Group replacement SQL contains excessive capability %q", forbidden)
		}
	}
}

func TestResourceAuthorityChangeRequiresStepUpAndSecondActor(t *testing.T) {
	t.Parallel()
	migration := Catalog()[41]
	if migration.Description != "protected Resource ownership and custody authority" {
		t.Fatalf("migration 42 description = %q", migration.Description)
	}
	for _, required := range []string{
		"('resource.transfer'",
		"('resource_group.transfer'",
		"CREATE TABLE mesh.resource_authority_change_request",
		"CREATE TABLE mesh.resource_authority_step_up_evidence",
		"CREATE TRIGGER resource_authority_change_request_authority_mutation",
		"CREATE TRIGGER resource_authority_step_up_authority_mutation",
		"EXECUTE FUNCTION mesh_audit.capture_authority_mutation",
		"FORCE ROW LEVEL SECURITY",
		"UNIQUE (account_session_id)",
		"authentication_time > created_at - INTERVAL '5 minutes'",
		"required_confirmations = 1",
		"target_principal_id <> requested_by_principal_id",
		"CREATE FUNCTION mesh_ops.require_resource_authority_step_up_v1",
		"routing.minimum_assurance IS NOT NULL",
		"session.acr = routing.minimum_assurance",
		"CREATE FUNCTION mesh_ops.request_resource_authority_change_v1",
		"CREATE FUNCTION mesh_ops.confirm_resource_authority_change_v1",
		"CREATE FUNCTION mesh_ops.lock_resource_authority_change_request_v1",
		"FOR UPDATE OF session",
		"FOR UPDATE OF request",
		"GRANT EXECUTE ON FUNCTION mesh_ops.confirm_resource_authority_change_v1",
		"REVOKE ALL ON mesh.resource_authority_change_request",
		"TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("Resource authority change SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"GRANT SELECT", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE", "GRANT ALL",
		"BYPASSRLS", "TO mesh_worker;", "TO mesh_observer;", "DROP ", "DELETE FROM",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("Resource authority change SQL contains excessive capability %q", forbidden)
		}
	}
}

func TestPolicyResourceDestinationPinsAuthorityAndExactScope(t *testing.T) {
	t.Parallel()
	migration := Catalog()[42]
	if migration.Description != "policy Resource destination provenance" {
		t.Fatalf("migration 43 description = %q", migration.Description)
	}
	for _, required := range []string{
		"CREATE TABLE mesh.compiled_policy_resource_destination",
		"compiled_policy_resource_destination_rule_scope_fk",
		"compiled_policy_resource_destination_resource_scope_fk",
		"resource_version BIGINT NOT NULL",
		"target_generation BIGINT NOT NULL",
		"inventory_revision BIGINT NOT NULL",
		"resource_semantic_hash BYTEA NOT NULL",
		"FORCE ROW LEVEL SECURITY",
		"CREATE TRIGGER compiled_policy_resource_destination_authority_mutation",
		"CREATE TRIGGER compiled_policy_resource_destination_immutable",
		"CREATE FUNCTION mesh_ops.attach_policy_resource_destinations",
		"FROM mesh.policy_release AS release",
		"FROM mesh.resource AS resource",
		"FOR KEY SHARE OF resource",
		"target.state = 'active'",
		"ERRCODE = 'MT001'",
		"GRANT EXECUTE ON FUNCTION mesh_ops.attach_policy_resource_destinations",
		"TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("policy Resource destination SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"BYPASSRLS", "DROP ", "DELETE FROM", "TO mesh_worker;", "TO mesh_observer;",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("policy Resource destination SQL contains excessive capability %q", forbidden)
		}
	}
}

func TestPolicyResourceGroupDestinationPinsDefinitionMembersAndExactScope(t *testing.T) {
	t.Parallel()
	migration := Catalog()[43]
	if migration.Description != "policy Resource Group destination provenance" {
		t.Fatalf("migration 44 description = %q", migration.Description)
	}
	for _, required := range []string{
		"CREATE TABLE mesh.compiled_policy_resource_group_destination",
		"compiled_policy_resource_group_destination_rule_scope_fk",
		"compiled_policy_resource_group_destination_group_scope_fk",
		"compiled_policy_resource_group_destination_resource_scope_fk",
		"resource_group_version BIGINT NOT NULL",
		"definition_version BIGINT NOT NULL",
		"group_revision BIGINT NOT NULL",
		"resource_group_semantic_hash BYTEA NOT NULL",
		"resource_semantic_hash BYTEA NOT NULL",
		"FORCE ROW LEVEL SECURITY",
		"CREATE TRIGGER compiled_policy_resource_group_destination_authority_mutation",
		"CREATE TRIGGER compiled_policy_resource_group_destination_immutable",
		"CREATE FUNCTION mesh_ops.attach_policy_resource_group_destinations",
		"FROM mesh.resource_group AS resource_group",
		"JOIN mesh.resource_group_version AS version",
		"JOIN mesh.resource_group_version_member AS member",
		"FOR KEY SHARE OF resource_group",
		"FOR KEY SHARE OF resource",
		"target.state = 'active'",
		"ERRCODE = 'MT001'",
		"GRANT EXECUTE ON FUNCTION mesh_ops.attach_policy_resource_group_destinations",
		"TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("policy Resource Group destination SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"BYPASSRLS", "DROP ", "DELETE FROM", "TO mesh_worker;", "TO mesh_observer;",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("policy Resource Group destination SQL contains excessive capability %q", forbidden)
		}
	}
}

func TestAccessGraphExplanationIsBoundedAuthorizedAndReadOnly(t *testing.T) {
	t.Parallel()
	migration := Catalog()[44]
	if migration.Description != "Access Graph active policy explanation" {
		t.Fatalf("migration 45 description = %q", migration.Description)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.explain_active_policy_v1",
		"'policy.explain'",
		"mesh_ops.resolve_network_permission_v1",
		"mesh_ops.read_network_revision_v1",
		"release.state = 'active'",
		"source.state = 'active'",
		"destination.state = 'active'",
		"resource.state = 'active'",
		"p_protocol IS NULL",
		"p_destination_port IS NULL",
		"p_path_limit IS NULL",
		"p_path_limit NOT BETWEEN 1 AND 65",
		"rule.destination_ports @> p_destination_port",
		"compiled_policy_resource_destination",
		"compiled_policy_resource_group_destination",
		"AND resource_provenance.id IS NOT NULL THEN 'invalid'",
		"GRANT EXECUTE ON FUNCTION mesh_ops.explain_active_policy_v1",
		"TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("Access Graph explanation SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"BYPASSRLS", "DROP ", "INSERT INTO", "UPDATE ", "DELETE FROM",
		"TO mesh_worker;", "TO mesh_observer;",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("Access Graph explanation SQL contains excessive capability %q", forbidden)
		}
	}
}

func TestUnifiedDeviceAliasMigrationScopesUniquenessToNetworks(t *testing.T) {
	t.Parallel()
	migration := Catalog()[91]
	if migration.Version != 92 {
		t.Fatalf("migration 92 = %+v, want unified alias sharing", migration)
	}
	for _, required := range []string{
		"ADD CONSTRAINT device_alias_lease_network_scope_check",
		"CHECK (provider_network_id <> consumer_network_id)",
		"DROP INDEX mesh.device_alias_address_retained_uidx",
		"DROP INDEX mesh.federation_alias_lease_current_address_uidx",
		"CREATE TRIGGER device_alias_network_uniqueness BEFORE INSERT ON mesh.device_alias_lease",
		"CREATE TRIGGER federation_alias_network_uniqueness BEFORE INSERT ON mesh.federation_alias_lease",
		"OR lease.consumer_network_id IN (p_provider_network_id, p_consumer_network_id)",
		"CREATE FUNCTION mesh_ops.allocate_network_scoped_alias_v1(",
		"CREATE FUNCTION mesh_ops.activate_resource_share_v4(",
		"allocated_alias := mesh_ops.allocate_network_scoped_alias_v1(",
		"CREATE FUNCTION mesh_ops.reserve_device_aliases_internal_v2(",
		"CREATE FUNCTION mesh_ops.load_device_alias_map_edges_v2(",
		"CASE WHEN self_network=endpoint_row.provider_network_id THEN",
		"CREATE FUNCTION mesh_ops.prepare_device_alias_change_v2(",
		"mesh_ops.reserve_device_aliases_internal_v2(p_endpoint",
		"mesh_ops.load_device_alias_map_edges_v2(fingerprint",
		"CREATE FUNCTION mesh_ops.prepare_device_alias_withdrawal_v2(",
		"CREATE FUNCTION mesh_ops.finalize_device_alias_withdrawal_v2(",
		"CREATE FUNCTION mesh_ops.prepare_device_alias_resource_quarantine_v2(",
		"CREATE FUNCTION mesh_ops.load_device_alias_work_v2(",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("migration 92 missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"profile='cloud'",
		"provider_workspace_id<>consumer_workspace_id AND",
		"provider_workspace_id <> endpoint.consumer_workspace_id",
		"endpoint.provider_workspace_id=endpoint.consumer_workspace_id",
		"CASE WHEN self_workspace=",
		"INSERT INTO mesh.direct_device_endpoint",
		"BYPASSRLS",
		"TO mesh_runtime",
		"TO mesh_worker",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("migration 92 contains %q", forbidden)
		}
	}
	ownership := UnifiedDeviceAliasOwnershipSQL()
	for _, required := range []string{
		"activate_resource_share_v3(\n    BIGINT, BIGINT, BIGINT, BIGINT, UUID, BIGINT, BIGINT, BIGINT, UUID, UUID, TIMESTAMPTZ\n) FROM mesh_runtime;",
		"load_device_alias_map_edges_v1(BYTEA,BYTEA,INTEGER) FROM mesh_runtime;",
		"load_device_alias_work_v1(UUID,UUID,UUID,INTEGER) FROM mesh_worker;",
		"load_device_alias_work_v2(UUID,UUID,UUID,INTEGER) TO mesh_worker;",
	} {
		if !strings.Contains(ownership, required) {
			t.Errorf("schema 92 ownership missing %q", required)
		}
	}
}

func TestAliasMapReaderBoundsPlanning(t *testing.T) {
	t.Parallel()
	migration := Catalog()[92]
	if migration.Version != 93 {
		t.Fatalf("migration 93 = %+v", migration)
	}
	previous := Catalog()[91].SQL
	start := strings.Index(previous, "CREATE FUNCTION mesh_ops.load_device_alias_map_edges_v2(")
	end := strings.Index(previous[start:], "$function$;\n")
	if start < 0 || end < 0 {
		t.Fatal("migration 92 reader not found")
	}
	want := strings.Replace(previous[start:start+end], "load_device_alias_map_edges_v2(", "load_device_alias_map_edges_v3(", 1)
	want = strings.Replace(want, "SET search_path = pg_catalog, mesh, mesh_ops\n",
		"SET search_path = pg_catalog, mesh, mesh_ops\nSET join_collapse_limit = 1\nSET from_collapse_limit = 1\nSET plan_cache_mode = force_generic_plan\n", 1)
	if !strings.Contains(migration.SQL, want) {
		t.Fatal("v3 must be v2 verbatim plus the three planner settings")
	}
	if !strings.Contains(AliasMapReaderOwnershipSQL(), "load_device_alias_map_edges_v2(BYTEA,BYTEA,INTEGER) FROM mesh_runtime;") {
		t.Fatal("schema 93 ownership must close the v2 runtime entry point")
	}
}

func TestShareOfferAccessLabelMigrationFreezesProviderLabels(t *testing.T) {
	t.Parallel()
	migration := Catalog()[93]
	if migration.Version != 94 {
		t.Fatalf("migration 94 = %+v", migration)
	}
	previous := Catalog()[90].SQL
	start := strings.Index(previous, "CREATE FUNCTION mesh_ops.create_resource_share_offer_v2(")
	end := strings.Index(previous[start:], "$function$;\n")
	if start < 0 || end < 0 {
		t.Fatal("migration 91 offer creation not found")
	}
	// v3 must remain v2 apart from the label parameter, validation, binding
	// check and stored column, so every v2 authority check is preserved.
	want := previous[start : start+end]
	for _, edit := range [][2]string{
		{"create_resource_share_offer_v2(", "create_resource_share_offer_v3("},
		{"    p_occurred_at TIMESTAMPTZ\n)", "    p_occurred_at TIMESTAMPTZ,\n    p_access_label TEXT\n)"},
		{"expires_at, state, created_at, updated_at\n    ) VALUES (\n        p_offer_public_id",
			"expires_at, state, created_at, updated_at, access_label\n    ) VALUES (\n        p_offer_public_id"},
		{"'offered', p_occurred_at, p_occurred_at\n    ) RETURNING id, version INTO offer_internal_id",
			"'offered', p_occurred_at, p_occurred_at, p_access_label\n    ) RETURNING id, version INTO offer_internal_id"},
	} {
		if !strings.Contains(want, edit[0]) {
			t.Fatalf("v2 anchor %q not found", edit[0])
		}
		want = strings.Replace(want, edit[0], edit[1], 1)
	}
	for _, inserted := range []string{
		"        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid share access label';\n    END IF;\n",
		"    IF mesh_ops.share_access_label_conflicts_v1(\n        p_provider_workspace_id, p_provider_network_id,\n        p_access_label, resource_internal_id, p_occurred_at\n    ) THEN\n        RAISE EXCEPTION USING ERRCODE = '23505', MESSAGE = 'share access label names another Resource';\n    END IF;\n",
	} {
		if !strings.Contains(migration.SQL, inserted) {
			t.Fatalf("schema 94 missing %q", inserted)
		}
	}
	got := migration.SQL[strings.Index(migration.SQL, "CREATE FUNCTION mesh_ops.create_resource_share_offer_v3("):]
	got = got[:strings.Index(got, "$function$;\n")]
	for _, inserted := range []string{
		"    IF p_access_label IS NULL\n        OR pg_catalog.char_length(p_access_label) NOT BETWEEN 1 AND 63\n        OR pg_catalog.octet_length(p_access_label) <> pg_catalog.char_length(p_access_label)\n        OR p_access_label !~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'\n        OR p_access_label ~ '^[0-9]+$' THEN\n        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid share access label';\n    END IF;\n",
		"    IF mesh_ops.share_access_label_conflicts_v1(\n        p_provider_workspace_id, p_provider_network_id,\n        p_access_label, resource_internal_id, p_occurred_at\n    ) THEN\n        RAISE EXCEPTION USING ERRCODE = '23505', MESSAGE = 'share access label names another Resource';\n    END IF;\n",
	} {
		got = strings.Replace(got, inserted, "", 1)
	}
	if got != want {
		t.Fatal("create v3 must be v2 plus only the label input, binding check and stored column")
	}
	for _, required := range []string{
		"ALTER TABLE mesh.share_offer ADD COLUMN access_label TEXT;",
		"CREATE TRIGGER share_offer_access_label_frozen\nBEFORE UPDATE ON mesh.share_offer",
		"IF OLD.access_label IS DISTINCT FROM NEW.access_label THEN",
		"RETURN p_access_label || '.' || workspace_code || '.' || network_code || '.shared.mesh';",
		"AND locator.local_workspace_id = mesh_ops.current_workspace_id()\n     AND locator.local_network_id = mesh_ops.current_network_id()",
		"IF p_access_name IS NOT NULL AND p_access_name <> effective_access_name THEN",
		"FROM mesh_ops.decide_resource_share_offer_v3(",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_share_offer_access_name_v1(UUID) TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 94 missing %q", required)
		}
	}
	ownership := ShareOfferAccessLabelOwnershipSQL()
	for _, required := range []string{
		"BYTEA, BYTEA, BIGINT, BIGINT, BIGINT, BIGINT, TIMESTAMPTZ, TIMESTAMPTZ, TEXT\n) OWNER TO mesh_share_writer;",
		"BIGINT, BIGINT, BIGINT, BIGINT, BIGINT, TIMESTAMPTZ\n) OWNER TO mesh_share_writer;",
		"BYTEA, BYTEA, BIGINT, BIGINT, BIGINT, BIGINT, TIMESTAMPTZ, TIMESTAMPTZ, TEXT\n) TO mesh_runtime;",
		"BIGINT, BIGINT, BIGINT, BIGINT, BIGINT, TIMESTAMPTZ\n) TO mesh_runtime;",
	} {
		if !strings.Contains(ownership, required) {
			t.Errorf("schema 94 ownership missing %q", required)
		}
	}
}

func TestBuiltinWorkspaceRolesKeepOwnerAndLegacyResolution(t *testing.T) {
	t.Parallel()
	migration := Catalog()[94]
	if migration.Version != 95 {
		t.Fatalf("migration 95 = %+v", migration)
	}
	previous := Catalog()[75].SQL
	start := strings.Index(previous, "CREATE FUNCTION mesh_ops.resolve_network_permission_v2(")
	split := strings.Index(previous, "    -- Members retain the existing exact-Network role resolver and its locks.")
	end := strings.Index(previous[start:], "$function$;\n")
	if start < 0 || split < 0 || end < 0 {
		t.Fatal("migration 76 resolver not found")
	}
	ownerBranch := strings.Replace(previous[start:split],
		"CREATE FUNCTION mesh_ops.resolve_network_permission_v2(",
		"CREATE OR REPLACE FUNCTION mesh_ops.resolve_network_permission_v2(", 1)
	legacyBranch := previous[split : start+end]
	// The owner branch and the legacy custom-role fallback stay verbatim; the
	// built-in branch is inserted between them.
	if !strings.Contains(migration.SQL, ownerBranch) || !strings.Contains(migration.SQL, legacyBranch) {
		t.Fatal("resolver v2 must keep the owner branch and legacy fallback verbatim")
	}
	if strings.Index(migration.SQL, ownerBranch) > strings.Index(migration.SQL, "JOIN mesh.workspace_role_assignment AS assignment") ||
		strings.Index(migration.SQL, "JOIN mesh.workspace_role_assignment AS assignment") > strings.Index(migration.SQL, legacyBranch) {
		t.Fatal("built-in branch must sit between ownership and the legacy fallback")
	}
	for _, required := range []string{
		"CREATE TRIGGER builtin_role_immutable",
		"CREATE TRIGGER builtin_role_permission_immutable",
		"CREATE TRIGGER workspace_role_assignment_transition",
		"mesh_audit.capture_authority_mutation(\n    'workspace_role_assignment', 'public_id'",
		"network_id IS NULL OR role_key IN ('network_admin', 'it_admin', 'auditor')",
		"AND (assignment.network_id IS NULL OR assignment.network_id = network.id)",
		"AND assignment.network_id IS NULL\n     AND assignment.state = 'active'",
		"CREATE OR REPLACE FUNCTION mesh_ops.read_console_management_scopes_v1(",
		"GRANT EXECUTE ON FUNCTION mesh_ops.resolve_workspace_permission_v1(",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 95 missing %q", required)
		}
	}
}

func TestTrustContractExpiryFinalizerIsWorkerOnly(t *testing.T) {
	t.Parallel()
	migration := Catalog()[111]
	if migration.Version != 112 {
		t.Fatalf("migration 112 = %+v", migration)
	}
	for _, required := range []string{
		"WHERE state IN ('activating', 'active');",
		"AND expires_at <= pg_catalog.clock_timestamp()",
		"FOR UPDATE SKIP LOCKED;",
		"OR v_contract.expires_at > pg_catalog.clock_timestamp() THEN",
		"SET state = 'withdrawn', version = version + 1, updated_at = v_decision, withdrawn_at = v_decision",
		"'trust_contract.expired',\n            'system.reconcile',",
		"NULL::UUID,\n            'trust_contract.expired',",
		"Trust Contract expiry mutation set is invalid",
		"Trust Contract expiry evidence mismatch",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 112 missing %q", required)
		}
	}
	for _, forbidden := range []string{"TO mesh_worker", "TO mesh_runtime", "OWNER TO"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 112 must leave exposure to the operator step, found %q", forbidden)
		}
	}
	ownership := TrustContractExpiryOwnershipSQL()
	for _, required := range []string{
		"list_expired_trust_contracts_v1(UUID, TIMESTAMPTZ, UUID, INTEGER)\n    OWNER TO mesh_share_writer;",
		"prepare_trust_contract_expiry_v1(UUID, UUID, UUID)\n    OWNER TO mesh_share_writer;",
		"finalize_trust_contract_expiry_v1(UUID, UUID, UUID, JSONB)\n    OWNER TO mesh_share_writer;",
		"prepare_trust_contract_expiry_v1(UUID, UUID, UUID)\n    TO mesh_worker;",
	} {
		if !strings.Contains(ownership, required) {
			t.Errorf("schema 112 ownership missing %q", required)
		}
	}
	if strings.Contains(ownership, "TO mesh_runtime") {
		t.Error("schema 112 ownership must not expose expiry to runtime")
	}
}

func TestNetworkAliasRangeKeepsAllocationContract(t *testing.T) {
	t.Parallel()
	migration := Catalog()[112]
	if migration.Version != 113 {
		t.Fatalf("migration 113 = %+v", migration)
	}
	for _, required := range []string{
		"CREATE OR REPLACE FUNCTION mesh_ops.allocate_network_scoped_alias_v1(\n    p_deployment_id BIGINT, p_pool_id BIGINT, p_provider_network_id BIGINT, p_consumer_network_id BIGINT\n)",
		"IF pool_row.purpose = 'federation_resource_alias' THEN",
		"IF NOT chosen_prefix <<= pool_row.prefix THEN",
		"attempt_limit := LEAST(maximum_offset, 65536);",
		"'network.update', p_evaluated_at",
		"'network.read', p_evaluated_at",
		"RAISE EXCEPTION USING ERRCODE = 'MTR02'",
		"FOR EACH ROW EXECUTE FUNCTION mesh_audit.capture_authority_mutation('network_alias_range', 'public_id');",
		"ALTER TABLE mesh.network_alias_range FORCE ROW LEVEL SECURITY;",
		"GRANT SELECT ON mesh.network_alias_range TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 113 missing %q", required)
		}
	}
	for _, forbidden := range []string{"GRANT INSERT", "GRANT UPDATE", "TO mesh_worker", "OWNER TO"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 113 must keep writes inside its definer functions, found %q", forbidden)
		}
	}
}

func TestAliasMapReachableSharesIsVerbatimExceptSelection(t *testing.T) {
	t.Parallel()
	previous, migration := Catalog()[92], Catalog()[113]
	if previous.Version != 93 || migration.Version != 114 {
		t.Fatalf("migrations = %d, %d", previous.Version, migration.Version)
	}
	selection := "              AND self_rule.source_device_id = self_id\n" +
		"                WHERE self_revision.workspace_id = self_workspace AND self_revision.network_id = self_network)"
	if !strings.Contains(migration.SQL, selection) {
		t.Fatal("v4 must filter receiving endpoints by this Device's compiled rules")
	}
	// Remove the added selection and rename v4: what remains is v3 verbatim.
	start := strings.Index(migration.SQL, "              -- A receiving Device sees only shares")
	end := strings.Index(migration.SQL, selection)
	body := migration.SQL[:start] + migration.SQL[end+len(selection):]
	body = strings.ReplaceAll(body, "load_device_alias_map_edges_v4", "load_device_alias_map_edges_v3")
	body = strings.Replace(body, "network_id=self_network\n))\n        ORDER BY", "network_id=self_network))\n        ORDER BY", 1)
	original := previous.SQL[strings.Index(previous.SQL, "CREATE FUNCTION mesh_ops.load_device_alias_map_edges_v3("):]
	copied := body[strings.Index(body, "CREATE FUNCTION mesh_ops.load_device_alias_map_edges_v3("):]
	if copied != original {
		t.Fatal("v4 differs from v3 beyond the receiving-side selection")
	}
	ownership := AliasMapReachableSharesOwnershipSQL()
	for _, required := range []string{
		"load_device_alias_map_edges_v4(BYTEA,BYTEA,INTEGER) OWNER TO mesh_device_alias_map_reader;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_device_alias_map_edges_v4(BYTEA,BYTEA,INTEGER) TO mesh_runtime;",
	} {
		if !strings.Contains(ownership, required) {
			t.Errorf("schema 114 ownership missing %q", required)
		}
	}
	if strings.Contains(migration.SQL, "TO mesh_runtime") {
		t.Error("schema 114 must leave runtime exposure to the operator step")
	}
}

func TestAuditPartitionsAndWorkspaceStreams(t *testing.T) {
	t.Parallel()
	migration := Catalog()[114]
	if migration.Version != 115 {
		t.Fatalf("migration 115 = %+v", migration)
	}
	for _, required := range []string{
		"SELECT mesh_ops.ensure_audit_event_partitions_v1(24);",
		"'CREATE TABLE mesh_audit.%I PARTITION OF mesh_audit.audit_event FOR VALUES FROM (%L) TO (%L)'",
		"'ALTER TABLE mesh_audit.%I FORCE ROW LEVEL SECURITY'",
		"GRANT EXECUTE ON FUNCTION mesh_ops.ensure_audit_event_partitions_v1(INTEGER) TO mesh_worker;",
		"ADD CONSTRAINT audit_stream_public_id_key UNIQUE (public_id)",
		"AFTER INSERT ON mesh.workspace",
		"DROP POLICY workspace_audit_stream_backfill ON mesh.workspace;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 115 missing %q", required)
		}
	}
	if strings.Contains(migration.SQL, "TO mesh_runtime") {
		t.Error("schema 115 must not expose audit storage to runtime")
	}
}

func TestAuditEventSealV2(t *testing.T) {
	t.Parallel()
	migration := Catalog()[115]
	if migration.Version != 116 {
		t.Fatalf("migration 116 = %+v", migration)
	}
	for _, required := range []string{
		"pg_catalog.convert_to('meshtransit/audit-event/v2', 'UTF8') || '\\x00'::BYTEA",
		"BEFORE INSERT ON mesh_audit.audit_event",
		"'audit seal is computed by the database'",
		"'audit seal sequence is not contiguous'",
		"ADD CONSTRAINT audit_stream_scope_public_id_check CHECK (",
		"DROP POLICY audit_stream_scope_backfill_network ON mesh.network;",
		"DROP POLICY audit_stream_scope_backfill_workspace ON mesh.workspace;",
		"GRANT EXECUTE ON FUNCTION mesh_audit.lock_workspace_stream_head(UUID, UUID) TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 116 missing %q", required)
		}
	}
	if strings.Count(migration.SQL, "TO mesh_runtime") != 1 {
		t.Error("schema 116 may grant runtime only the Workspace stream head lock")
	}
}

func TestWorkspaceAuditHistory(t *testing.T) {
	t.Parallel()
	migration := Catalog()[116]
	if migration.Version != 117 {
		t.Fatalf("migration 117 = %+v", migration)
	}
	for _, required := range []string{
		"mesh_ops.session_bound_to_workspace_v1(p_session_public_id, scoped_workspace_id)",
		"p_workspace_public_id, 'audit.read', evaluated_at",
		"p_workspace_public_id, p_network_public_id, 'audit.read', evaluated_at",
		"(event.occurred_at, identity.public_id) < (p_cursor_occurred_at, p_cursor_event_public_id)",
		"ORDER BY event.occurred_at DESC, identity.public_id DESC",
		"OR p_limit IS NULL OR p_limit < 1 OR p_limit > 100",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 117 missing %q", required)
		}
	}
	if strings.Count(migration.SQL, "TO mesh_runtime;") != 1 {
		t.Error("schema 117 may grant runtime only the history read")
	}
}

func TestWorkspaceAuditExport(t *testing.T) {
	t.Parallel()
	migration := Catalog()[117]
	if migration.Version != 118 {
		t.Fatalf("migration 118 = %+v", migration)
	}
	for _, required := range []string{
		"p_workspace_public_id, 'audit.export', evaluated_at",
		"p_workspace_public_id, p_network_public_id, 'audit.export', evaluated_at",
		"(event.occurred_at, identity.public_id) > (p_cursor_occurred_at, p_cursor_event_public_id)",
		"ORDER BY event.occurred_at, identity.public_id",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 118 missing %q", required)
		}
	}
	if strings.Contains(migration.SQL, "p_target_kinds") || strings.Count(migration.SQL, "TO mesh_runtime;") != 1 {
		t.Error("schema 118 exports whole streams and grants runtime only the export")
	}
}

func TestWorkspaceGuardrails(t *testing.T) {
	t.Parallel()
	migration := Catalog()[118]
	if migration.Version != 119 {
		t.Fatalf("migration 119 = %+v", migration)
	}
	for _, required := range []string{
		"'security_admin', '01a10e00-0000-7000-8000-000000000006', 'Security admin', FALSE",
		"kind IN ('network_isolation', 'network_sharing', 'external_sharing')",
		"mesh_audit.capture_authority_mutation('guardrail', 'public_id')",
		"OR (p_operation = 'delete' AND p_permission <> 'guardrail.weaken')",
		"p_workspace_public_id, p_permission, evaluated_at",
		"ERRCODE = 'MTG01'",
		"GRANT EXECUTE ON FUNCTION mesh_ops.active_workspace_guardrails_v1() TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 119 missing %q", required)
		}
	}
	if strings.Contains(migration.SQL, "GRANT SELECT") {
		t.Error("schema 119 must not grant direct table access")
	}
}

func TestNetworkDeviceGroups(t *testing.T) {
	t.Parallel()
	migration := Catalog()[119]
	if migration.Version != 120 {
		t.Fatalf("migration 120 = %+v", migration)
	}
	for _, required := range []string{
		"mesh_audit.capture_authority_mutation('device_group', 'public_id')",
		"mesh_audit.capture_authority_mutation('device_group_member', 'public_id')",
		"mesh_audit.capture_authority_mutation('compiled_policy_group_rule', 'public_id')",
		"'device_group.members.manage', p_evaluated_at",
		"ERRCODE = 'MTD05'",
		"group_revision = revision.group_revision + 1",
		"GRANT EXECUTE ON FUNCTION mesh_ops.resolve_group_policy_edges_v1(BIGINT) TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 120 missing %q", required)
		}
	}
	if strings.Contains(migration.SQL, "GRANT SELECT") {
		t.Error("schema 120 must not grant direct table access")
	}
}

func TestIdentityGroupsAndDeviceTags(t *testing.T) {
	t.Parallel()
	migration := Catalog()[120]
	if migration.Version != 121 {
		t.Fatalf("migration 121 = %+v", migration)
	}
	for _, required := range []string{
		"mesh_audit.capture_authority_mutation('identity_group', 'public_id')",
		"mesh_audit.capture_authority_mutation('identity_group_member', 'public_id')",
		"mesh_audit.capture_authority_mutation('device_tag', 'public_id')",
		"mesh_audit.capture_authority_mutation('device_tag_owner', 'public_id')",
		"mesh_audit.capture_authority_mutation('device_tag_assignment', 'public_id')",
		"'identity_group.manage', p_evaluated_at",
		"'device_tag.manage', p_evaluated_at",
		"ERRCODE = 'MTI05'",
		"ERRCODE = 'MTT05'",
		"v_device.owner_principal_id <> v_principal AND NOT v_manage_devices",
		"GRANT EXECUTE ON FUNCTION mesh_audit.lock_workspace_network_stream_head_v1(UUID) TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 121 missing %q", required)
		}
	}
	if strings.Contains(migration.SQL, "GRANT SELECT") {
		t.Error("schema 121 must not grant direct table access")
	}
}

func TestIdentityAndTagRules(t *testing.T) {
	t.Parallel()
	migration := Catalog()[121]
	if migration.Version != 122 {
		t.Fatalf("migration 122 = %+v", migration)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.attach_policy_group_rules_v2(",
		"CREATE OR REPLACE FUNCTION mesh_ops.resolve_group_policy_edges_v1(",
		"GRANT EXECUTE ON FUNCTION mesh_ops.resolve_group_policy_edges_v2(BIGINT) TO mesh_runtime;",
		"SELECT 1 FROM mesh.device_tag_assignment AS assignment WHERE assignment.device_id = device.id",
		"AND membership.state = 'active'",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 122 missing %q", required)
		}
	}
}

func TestAccessGraphGroupEdges(t *testing.T) {
	t.Parallel()
	migration := Catalog()[122]
	if migration.Version != 123 {
		t.Fatalf("migration 123 = %+v", migration)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.read_access_graph_v2(",
		"FROM mesh_ops.resolve_group_policy_edges_v2(v_device_internal) AS edge",
		"ERRCODE = 'MTA01'",
		") TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 123 missing %q", required)
		}
	}
	if strings.Contains(migration.SQL, "GRANT SELECT") {
		t.Error("schema 123 must not grant direct table access")
	}
}

func TestNetworkTagOptions(t *testing.T) {
	t.Parallel()
	migration := Catalog()[123]
	if migration.Version != 124 {
		t.Fatalf("migration 124 = %+v", migration)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.read_network_tag_options_v1(",
		"'device.read', p_evaluated_at",
		"mesh_ops.device_tag_owned_by_internal_v1(",
		"WHERE option.apply <> 'none' OR option.assigned",
		") TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 124 missing %q", required)
		}
	}
}

func TestDeviceLifecycle(t *testing.T) {
	t.Parallel()
	migration := Catalog()[124]
	if migration.Version != 125 {
		t.Fatalf("migration 125 = %+v", migration)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.change_device_lifecycle_v1(",
		"CREATE FUNCTION mesh_ops.read_console_devices_v2(",
		"WHEN 'transfer_member' THEN 'device.transfer'",
		"WHEN 'suspend' THEN 'device.quarantine'",
		"GRANT UPDATE (ownership, suspended_reason, handover_principal_id, hostname_locked)",
		"REFERENCES mesh.principal (id) ON DELETE RESTRICT",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 125 missing %q", required)
		}
	}
	if strings.Contains(migration.SQL, "GRANT SELECT") {
		t.Error("schema 125 must not grant direct table access")
	}
}

func TestMapSessionSuspension(t *testing.T) {
	t.Parallel()
	migration := Catalog()[125]
	if migration.Version != 126 {
		t.Fatalf("migration 126 = %+v", migration)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.map_session_suspended_v1(",
		"AND device.state = 'suspended'",
		"AND machine.epoch = device.current_machine_key_epoch",
		"AND node_key.epoch = device.current_node_key_epoch",
		"GRANT EXECUTE ON FUNCTION mesh_ops.map_session_suspended_v1(BYTEA, BYTEA) TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 126 missing %q", required)
		}
	}
	if strings.Contains(migration.SQL, "GRANT SELECT") {
		t.Error("schema 126 must not grant direct table access")
	}
}

func TestWorkspaceMemberSuspension(t *testing.T) {
	t.Parallel()
	migration := Catalog()[126]
	if migration.Version != 127 {
		t.Fatalf("migration 127 = %+v", migration)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.change_workspace_member_v1(",
		"CREATE OR REPLACE FUNCTION mesh_ops.change_device_lifecycle_v1(",
		"suspended_reason IN ('admin', 'handover', 'member')",
		"'member.manage'",
		"NOT (role.assignable_by && mesh_ops.workspace_role_assigners_v1(v_workspace, v_actor, v_now))",
		"resume the member to resume this Device",
		"AND session.login_workspace_id = v_workspace",
		") TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 127 missing %q", required)
		}
	}
	if strings.Contains(migration.SQL, "GRANT SELECT") {
		t.Error("schema 127 must not grant direct table access")
	}
}

func TestWorkspaceInvitations(t *testing.T) {
	t.Parallel()
	migration := Catalog()[127]
	if migration.Version != 128 {
		t.Fatalf("migration 128 = %+v", migration)
	}
	for _, required := range []string{
		"CREATE TABLE mesh.workspace_invitation (",
		"token_digest BYTEA NOT NULL UNIQUE",
		"WHERE state = 'pending'",
		"'member.invite'",
		"role exceeds the delegation ceiling",
		"capture_authority_mutation('workspace_invitation', 'public_id')",
		"CREATE FUNCTION mesh_ops.change_workspace_invitation_v1(",
		"CREATE FUNCTION mesh_ops.list_workspace_invitations_v1(",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 128 missing %q", required)
		}
	}
	if strings.Contains(migration.SQL, "GRANT SELECT") || strings.Contains(migration.SQL, "token TEXT") {
		t.Error("schema 128 must not grant table access or store a token")
	}
}

func TestWorkspaceInvitationAcceptance(t *testing.T) {
	t.Parallel()
	migration := Catalog()[128]
	if migration.Version != 129 {
		t.Fatalf("migration 129 = %+v", migration)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.preview_workspace_invitation_v1(",
		"CREATE FUNCTION mesh_ops.accept_workspace_invitation_v1(",
		"AND auth.state = 'consuming' AND auth.version = p_transaction_version",
		"AND auth.principal_id IS NULL AND auth.binding_semantic_hash = p_binding_hash",
		"a suspended member cannot accept an invitation",
		"SET state = 'accepted'",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 129 missing %q", required)
		}
	}
}

// Schema 160 binds acceptance to the invited address: under the invitation
// lock it refuses a non-ASCII or differently spelled address before v1
// consumes the link, folds ASCII case only, and keeps v1 for rollback.
func TestInvitationEmailBinding(t *testing.T) {
	t.Parallel()
	migration := Catalog()[159]
	if migration.Version != 160 {
		t.Fatalf("migration 160 = %+v", migration)
	}
	sql := migration.SQL
	body := sql[strings.Index(sql, "AS $function$"):]
	ascii := regexp.MustCompile(`OR pg_catalog\.octet_length\(p_verified_email\) <> pg_catalog\.char_length\(p_verified_email\)\s+` +
		`OR p_verified_email ~ '\[\[:space:\]\[:cntrl:\]\]' THEN\s+RAISE EXCEPTION USING ERRCODE = 'MTV06'`)
	compare := regexp.MustCompile(`IF v_invited IS NOT NULL AND pg_catalog\.translate\(p_verified_email,\s+` +
		`'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz'\) <> v_invited THEN\s+` +
		`RAISE EXCEPTION USING ERRCODE = 'MTV06'`)
	asciiAt, compareAt := ascii.FindStringIndex(body), compare.FindStringIndex(body)
	lockAt := strings.Index(body, "FOR UPDATE OF invitation")
	consumeAt := strings.Index(body, "mesh_ops.accept_workspace_invitation_v1(")
	if asciiAt == nil || compareAt == nil || lockAt < 0 || consumeAt < 0 ||
		asciiAt[1] >= lockAt || lockAt >= compareAt[0] || compareAt[1] >= consumeAt {
		t.Fatal("schema 160 must refuse non-ASCII, lock, then refuse another address, all before v1 consumes the link")
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.accept_workspace_invitation_v2(",
		"AND invitation.state = 'pending'",
		"AND deployment.installation_public_id = p_deployment_public_id",
		"TO mesh_runtime;",
	} {
		if !strings.Contains(sql, required) {
			t.Errorf("schema 160 missing %q", required)
		}
	}
	// lower() follows the database locale and folds non-ASCII letters.
	for _, forbidden := range []string{"lower(p_verified_email)", "REVOKE ALL ON FUNCTION mesh_ops.accept_workspace_invitation_v1",
		"DROP FUNCTION"} {
		if strings.Contains(sql, forbidden) {
			t.Errorf("schema 160 must not contain %q", forbidden)
		}
	}
}

// Schema 161 answers "revoked" only for the exact current keys of a Device
// revoked with them, and only to the runtime role.
func TestMapSessionRevocation(t *testing.T) {
	t.Parallel()
	migration := Catalog()[160]
	if migration.Version != 161 {
		t.Fatalf("migration 161 = %+v", migration)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.map_session_revoked_v1(",
		"AND machine.fingerprint = p_machine_key_fingerprint",
		"AND machine.state = 'revoked'",
		"AND machine.epoch = device.current_machine_key_epoch",
		"AND node_key.public_key = p_node_key",
		"AND node_key.state = 'revoked'",
		"AND node_key.epoch = device.current_node_key_epoch",
		"AND device.state = 'revoked'",
		"GRANT EXECUTE ON FUNCTION mesh_ops.map_session_revoked_v1(BYTEA, BYTEA) TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 161 missing %q", required)
		}
	}
	for _, forbidden := range []string{"INSERT", "UPDATE", "DELETE", "'deleted'", "'expired'"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 161 must only read revoked authority: found %q", forbidden)
		}
	}
}

// Schema 162 advances the Account's session generation and ends every active
// session for the person and the operator, while an administrator ends only
// the sessions signed in to their Workspace, under the suspension guards.
func TestAccountSessionRevocation(t *testing.T) {
	t.Parallel()
	migration := Catalog()[161]
	if migration.Version != 162 {
		t.Fatalf("migration 162 = %+v", migration)
	}
	sql := migration.SQL
	section := func(name string) string {
		start := strings.Index(sql, "CREATE FUNCTION mesh_ops."+name+"(")
		if start < 0 {
			t.Fatalf("schema 162 missing %s", name)
		}
		end := strings.Index(sql[start:], "$function$;")
		if end < 0 {
			t.Fatalf("schema 162 %s is unterminated", name)
		}
		return sql[start : start+end]
	}
	for name, required := range map[string][]string{
		"logout_all_account_sessions_v1": {
			"ORDER BY session.id\n    FOR UPDATE;",
			"AND session.version >= p_session_version;",
			"FROM mesh_ops.resolve_account_session_v1(",
			"OR v_account.recovery_state <> 'verified' THEN",
			"SET session_generation = account.session_generation + 1, version = account.version + 1,",
			"SET state = 'revoked', ended_at = v_now, end_reason = 'logout_all',",
			"WHERE session.deployment_id = v_deployment AND session.principal_id = v_principal",
		},
		"revoke_workspace_member_sessions_v1": {
			"NOT mesh_ops.session_bound_to_workspace_v1(p_session_public_id, v_workspace)",
			"p_workspace_public_id, 'member.manage', v_now",
			"IF v_member = v_owner OR v_member = v_actor THEN",
			"NOT (role.assignable_by && mesh_ops.workspace_role_assigners_v1(v_workspace, v_actor, v_now))",
			"WHERE session.deployment_id = v_membership.deployment_id AND session.principal_id = v_member\n" +
				"      AND session.login_workspace_id = v_workspace",
		},
		"change_account_recovery_v1": {
			"SECURITY INVOKER",
			"IF p_action = 'release' AND v_account.recovery_state <> 'quarantined' THEN",
			"WHEN 'quarantine' THEN 'quarantined'",
			"+ CASE WHEN p_action = 'release' THEN 0 ELSE 1 END,",
		},
	} {
		body := section(name)
		for _, text := range required {
			if !strings.Contains(body, text) {
				t.Errorf("schema 162 %s missing %q", name, text)
			}
		}
	}
	// An administrator never moves the Account-wide generation.
	if strings.Contains(section("revoke_workspace_member_sessions_v1"), "UPDATE mesh.account ") {
		t.Error("schema 162 lets a Workspace administrator end sessions in other Workspaces")
	}
	for _, required := range []string{
		"GRANT EXECUTE ON FUNCTION mesh_ops.logout_all_account_sessions_v1(\n    UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, BIGINT, BIGINT, UUID\n) TO mesh_runtime;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.revoke_workspace_member_sessions_v1(\n    UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, BIGINT, BIGINT, UUID, UUID, UUID, TIMESTAMPTZ\n) TO mesh_runtime;",
		"REVOKE ALL ON FUNCTION mesh_ops.change_account_recovery_v1(UUID, TEXT, UUID)\n    FROM PUBLIC, mesh_runtime,",
	} {
		if !strings.Contains(sql, required) {
			t.Errorf("schema 162 missing %q", required)
		}
	}
	if strings.Contains(sql, "change_account_recovery_v1(UUID, TEXT, UUID) TO") {
		t.Error("schema 162 must not grant operator Account recovery to any role")
	}
}

// Schema 163 hands a consumer's transaction the provider's guardrails only
// for a share that scope is the consumer of, under the provider's Workspace
// lock, and only to the runtime role.
func TestShareProviderGuardrails(t *testing.T) {
	t.Parallel()
	migration := Catalog()[162]
	if migration.Version != 163 {
		t.Fatalf("migration 163 = %+v", migration)
	}
	for _, required := range []string{
		"WHERE locator.local_workspace_id = scoped_workspace_id",
		"IF v_provider IS NULL THEN",
		"IF v_provider = v_consumer THEN",
		"WHERE imported.workspace_id = scoped_workspace_id\n      AND imported.network_id = scoped_network_id",
		"AND imported.state IN ('activating', 'active')",
		"AND locator.state IN ('offered', 'accepted');",
		"PERFORM 1 FROM mesh.workspace_guardrail_state AS state WHERE state.workspace_id = v_provider FOR SHARE;",
		"AFTER INSERT OR UPDATE ON mesh.guardrail",
		"AFTER INSERT ON mesh.workspace",
		"GRANT EXECUTE ON FUNCTION mesh_ops.share_offer_provider_guardrails_v1(UUID) TO mesh_runtime;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.imported_resource_provider_guardrails_v1() TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 163 missing %q", required)
		}
	}
	// The replaced guardrail change is schema 119's, plus the state row lock
	// taken before the Workspace row.
	extract := func(sql string) string {
		start := strings.Index(sql, "FUNCTION mesh_ops.change_workspace_guardrail_v1(")
		end := strings.Index(sql[start:], "$function$;")
		if start < 0 || end < 0 {
			t.Fatal("schema 163 lost change_workspace_guardrail_v1")
		}
		return sql[start : start+end]
	}
	const stateLock = `    -- The guardrail state row first, then the Workspace row: share and
    -- publication transactions hold the state row FOR SHARE and may then need
    -- the Workspace row (schema 163).
    PERFORM 1 FROM mesh.workspace_guardrail_state AS state
    WHERE state.workspace_id = scoped_workspace_id FOR UPDATE;
`
	replaced := extract(migration.SQL)
	if !strings.Contains(replaced, stateLock+"    SELECT workspace.deployment_id INTO deployment_internal_id") ||
		strings.Replace(replaced, stateLock, "", 1) != extract(Catalog()[118].SQL) {
		t.Error("schema 163 must replace change_workspace_guardrail_v1 with only the state row lock added")
	}
	// The readers lock only the guardrail state row, never the Workspace row
	// other flows lock before Network revisions.
	if strings.Contains(migration.SQL, "FROM mesh.workspace AS workspace WHERE workspace.id = v_provider FOR SHARE") ||
		strings.Contains(migration.SQL, "ORDER BY workspace.id\n    FOR SHARE") {
		t.Error("schema 163 locks the Workspace row")
	}
}

// Schema 164 serves enforced guardrails to map transactions only for the
// Workspaces of their own shares, previews shares to guardrail.manage, and
// lets only a transaction that changed a guardrail advance the revisions of
// the shares it cuts or restores. The schema 163 readers take the guardrail
// state row with NOWAIT and are otherwise unchanged.
func TestRetroactiveShareGuardrails(t *testing.T) {
	t.Parallel()
	migration := Catalog()[163]
	if migration.Version != 164 {
		t.Fatalf("migration 164 = %+v", migration)
	}
	for _, required := range []string{
		"WHERE locator.local_workspace_id = scoped_workspace_id\n          AND locator.local_network_id = scoped_network_id\n          AND side.public_id = ANY (p_workspaces)",
		"AND guardrail.mode = 'enforce'",
		"RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'Workspace is unavailable to this Network';",
		"OR v_requested > 16384",
		"p_workspace_public_id, 'guardrail.manage', evaluated_at",
		"AND mutation.aggregate_kind = 'guardrail'\n              AND guardrail.workspace_id = scoped_workspace_id",
		"AND scoped_workspace_id IN (contract.provider_workspace_id, contract.consumer_workspace_id);",
		"ORDER BY revision.workspace_id, revision.network_id\n        FOR UPDATE",
		"ORDER BY stream.id\n        FOR UPDATE OF stream\n    ) AS head;",
		"PERFORM pg_catalog.set_config('mesh.guardrail_share_fanout', '', TRUE);",
		"GRANT EXECUTE ON FUNCTION mesh_ops.map_share_guardrails_v1(UUID[]) TO mesh_runtime;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.guardrail_change_share_contracts_v1(UUID) TO mesh_runtime;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.bump_guardrail_share_networks_v1(UUID[], UUID) TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 164 missing %q", required)
		}
	}
	// The internal helpers are never callable by a login role.
	for _, internal := range []string{
		"REVOKE ALL ON FUNCTION mesh_ops.guardrail_share_contracts_internal_v1(BIGINT)\n    FROM PUBLIC, mesh_runtime,",
		"REVOKE ALL ON FUNCTION mesh_ops.guardrail_change_workspace_internal_v1(UUID)\n    FROM PUBLIC, mesh_runtime,",
	} {
		if !strings.Contains(migration.SQL, internal) {
			t.Errorf("schema 164 exposes %q", internal)
		}
	}
	if strings.Contains(migration.SQL, "GRANT EXECUTE ON FUNCTION mesh_ops.guardrail_share_contracts_internal_v1") ||
		strings.Contains(migration.SQL, "GRANT EXECUTE ON FUNCTION mesh_ops.guardrail_change_workspace_internal_v1") ||
		strings.Contains(migration.SQL, "FROM mesh.workspace AS") {
		t.Error("schema 164 grants an internal helper or reads Workspace rows")
	}
	// The replaced schema 163 readers differ only by NOWAIT.
	extract := func(sql, name string) string {
		start := strings.Index(sql, "FUNCTION mesh_ops."+name+"(")
		if start < 0 {
			t.Fatalf("%s not found", name)
		}
		end := strings.Index(sql[start:], "$function$;")
		return sql[start : start+end]
	}
	for _, name := range []string{"share_offer_provider_guardrails_v1", "imported_resource_provider_guardrails_v1"} {
		replaced := extract(migration.SQL, name)
		if !strings.Contains(replaced, "FOR SHARE NOWAIT;") ||
			strings.ReplaceAll(replaced, "FOR SHARE NOWAIT;", "FOR SHARE;") != extract(Catalog()[162].SQL, name) {
			t.Errorf("schema 164 must replace %s with only NOWAIT added", name)
		}
	}
}

// Schema 167 keeps the schema 164 functions for the previous binary and
// adds versions that differ only where review required: the guardrail
// change takes the Workspace row FOR NO KEY UPDATE, the acting Workspace's
// guardrail reader locks its state row with NOWAIT, the share readers take
// their bound (at most 20000) from the caller, the preview also admits
// guardrail.weaken, the bump rechecks the evaluated shares after its
// revision locks, a change that only restores wakes at most 1024 Networks
// chosen in SQL, and the map reader looks Workspaces up through the
// accepted-offer indexes.
func TestGuardrailShareConsistency(t *testing.T) {
	t.Parallel()
	migration := migrationVersion(t, 167)
	extract := func(sql, name string) string {
		start := strings.Index(sql, "FUNCTION mesh_ops."+name+"(")
		if start < 0 {
			t.Fatalf("%s not found", name)
		}
		end := strings.Index(sql[start:], "$function$;")
		return sql[start : start+end]
	}
	change := extract(migration.SQL, "change_workspace_guardrail_v2")
	previous := strings.Replace(extract(Catalog()[162].SQL, "change_workspace_guardrail_v1"),
		"change_workspace_guardrail_v1(", "change_workspace_guardrail_v2(", 1)
	if strings.Replace(change, "scoped_workspace_id FOR NO KEY UPDATE;", "scoped_workspace_id FOR UPDATE;", 1) != previous {
		t.Error("change_workspace_guardrail_v2 must be v1 with only the Workspace row lock weakened")
	}
	active := extract(migration.SQL, "active_workspace_guardrails_v2")
	if !strings.Contains(active, "VOLATILE") ||
		!strings.Contains(active, "WHERE state.workspace_id = scoped_workspace_id FOR SHARE NOWAIT;") {
		t.Error("active_workspace_guardrails_v2 must lock the acting state row with NOWAIT")
	}
	bump := extract(migration.SQL, "bump_guardrail_share_networks_v2")
	locked := strings.Index(bump, "        FOR UPDATE\n        LOOP")
	recheck := strings.Index(bump, "RAISE EXCEPTION USING ERRCODE = 'MTG03', MESSAGE = 'a share changed during the guardrail change';")
	if locked < 0 || recheck < 0 || recheck < locked ||
		!strings.Contains(bump, "IF v_live <> v_inventory OR v_matched <> v_inventory THEN") {
		t.Error("the bump must recheck the evaluated shares after locking revisions")
	}
	listing := extract(migration.SQL, "list_guardrail_share_contracts_v2")
	if !strings.Contains(listing, "'guardrail.manage', evaluated_at))") ||
		!strings.Contains(listing, "'guardrail.weaken', evaluated_at)) THEN") {
		t.Error("the preview must admit guardrail.manage or guardrail.weaken")
	}
	internal := extract(migration.SQL, "guardrail_share_contracts_internal_v2")
	if !strings.Contains(internal, "LIMIT p_limit + 1") || !strings.Contains(internal, "p_limit > 20000 THEN") ||
		strings.Contains(internal, "20001") {
		t.Error("the share reader must take its bound from the caller")
	}
	wake := extract(migration.SQL, "wake_guardrail_share_networks_v1")
	for _, required := range []string{
		"OR p_limit IS NULL OR p_limit < 1 OR p_limit > 1024 THEN",
		"scoped_workspace_id := mesh_ops.guardrail_change_workspace_internal_v1(p_change);",
		"ORDER BY side.workspace_id, side.network_id\n        LIMIT p_limit + 1",
		"ORDER BY revision.workspace_id, revision.network_id\n        FOR UPDATE",
		"PERFORM pg_catalog.set_config('mesh.guardrail_share_fanout', '', TRUE);",
	} {
		if !strings.Contains(wake, required) {
			t.Errorf("wake_guardrail_share_networks_v1 missing %q", required)
		}
	}
	if strings.Contains(wake, "jsonb_agg(pg_catalog.jsonb_build_object(\n            'trust_contract_id'") {
		t.Error("the wakeup must not return a share list")
	}
	mapReader := extract(migration.SQL, "map_share_guardrails_v2")
	for _, required := range []string{
		"AND locator.provider_workspace_public_id = v_public_id\n              AND locator.state = 'accepted'",
		"AND locator.consumer_workspace_public_id = v_public_id\n              AND locator.state = 'accepted'",
		"RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'Workspace is unavailable to this Network';",
		"AND guardrail.mode = 'enforce'",
	} {
		if !strings.Contains(mapReader, required) {
			t.Errorf("map_share_guardrails_v2 missing %q", required)
		}
	}
	for _, required := range []string{
		"CREATE INDEX share_offer_locator_accepted_provider_idx",
		"CREATE INDEX share_offer_locator_accepted_consumer_idx",
		"GRANT EXECUTE ON FUNCTION mesh_ops.map_share_guardrails_v2(UUID[]) TO mesh_runtime;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.bump_guardrail_share_networks_v2(UUID[], UUID[], UUID) TO mesh_runtime;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.active_workspace_guardrails_v2() TO mesh_runtime;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.wake_guardrail_share_networks_v1(UUID, UUID[], INTEGER) TO mesh_runtime;",
		"REVOKE ALL ON FUNCTION mesh_ops.guardrail_share_contracts_internal_v2(BIGINT, INTEGER)\n    FROM PUBLIC, mesh_runtime,",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 167 missing %q", required)
		}
	}
	if strings.Contains(migration.SQL, "DROP FUNCTION") || strings.Contains(migration.SQL, "REVOKE EXECUTE") ||
		strings.Contains(migration.SQL, "CREATE OR REPLACE FUNCTION") {
		t.Error("schema 167 must keep every previous function for the previous binary")
	}
}

func TestWorkspaceMemberRemoval(t *testing.T) {
	t.Parallel()
	migration := Catalog()[129]
	if migration.Version != 130 {
		t.Fatalf("migration 130 = %+v", migration)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.remove_workspace_member_v1(",
		"CREATE FUNCTION mesh_ops.revoke_member_device_internal_v1(",
		"'member.manage'",
		"NOT (role.assignable_by && mesh_ops.workspace_role_assigners_v1(v_workspace, v_actor, v_now))",
		"v_action := COALESCE(v_item.choice ->> 'action', 'revoke');",
		"WHERE device.workspace_id = v_workspace AND device.handover_principal_id = v_member",
		"credential.issuer_principal_id = v_member",
		"DELETE FROM mesh.identity_group_member AS member",
		"AND session.login_workspace_id = v_workspace",
		") TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 130 missing %q", required)
		}
	}
	if strings.Contains(migration.SQL, "GRANT SELECT") {
		t.Error("schema 130 must not grant direct table access")
	}
}

func TestAccountSelfSignup(t *testing.T) {
	t.Parallel()
	migration := Catalog()[130]
	if migration.Version != 131 {
		t.Fatalf("migration 131 = %+v", migration)
	}
	for _, required := range []string{
		"CREATE TABLE mesh.account_signup (",
		"CREATE FUNCTION mesh_ops.sign_up_account_v1(",
		"AND auth.state = 'consuming' AND auth.version = p_transaction_version",
		"RETURN pg_catalog.jsonb_build_object('created', FALSE);",
		"v_deployment.profile <> 'cloud'",
		"ERRCODE = 'MTS02'",
		"ERRCODE = 'MTS03'",
		"v_workspace := mesh_ops.provision_workspace_v1(",
		") TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 131 missing %q", required)
		}
	}
	if strings.Contains(migration.SQL, "GRANT SELECT") {
		t.Error("schema 131 must not grant direct table access")
	}
}

func TestCloudLoginWithoutWorkspace(t *testing.T) {
	t.Parallel()
	migration := Catalog()[131]
	if migration.Version != 132 {
		t.Fatalf("migration 132 = %+v", migration)
	}
	for _, name := range []string{"admit_oidc_login_route_v2", "create_oidc_auth_transaction_v2",
		"load_oidc_pending_browser_v2", "claim_oidc_browser_v2"} {
		if !strings.Contains(migration.SQL, "CREATE OR REPLACE FUNCTION mesh_ops."+name+"(") {
			t.Errorf("schema 132 must replace %s", name)
		}
	}
	if strings.Count(migration.SQL, "AND ((deployment.profile = 'cloud' AND NOT EXISTS (") != 4 {
		t.Error("schema 132 must relax exactly the four route checks")
	}
	if strings.Contains(migration.SQL, "GRANT ") {
		t.Error("schema 132 keeps the existing grants")
	}
}

func TestDeviceDistributionRead(t *testing.T) {
	t.Parallel()
	migration := Catalog()[132]
	if migration.Version != 133 {
		t.Fatalf("migration 133 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.read_device_distribution_v1(",
		"SECURITY DEFINER",
		"'device.read'",
		"state IN ('active', 'suspended')",
		"'network_revision', current_network_revision",
		") TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 133 must contain %q", want)
		}
	}
	if strings.Contains(migration.SQL, "CREATE OR REPLACE") {
		t.Error("schema 133 only adds a new read function")
	}
}

func TestAccessEdgeLedger(t *testing.T) {
	t.Parallel()
	migration := Catalog()[133]
	if migration.Version != 134 {
		t.Fatalf("migration 134 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE TABLE mesh_ops.network_revision_history",
		"AFTER INSERT OR UPDATE OF network_revision ON mesh_ops.network_revision",
		"CREATE UNIQUE INDEX access_edge_history_open_uidx",
		"mesh_audit.capture_authority_mutation('access_edge_snapshot', 'public_id')",
		"pg_try_advisory_xact_lock",
		"source.state = 'active' AND source.expires_at > p_now",
		"contract.state = 'active' AND contract.expires_at > p_now",
		"'access_graph.recorded', 'system.reconcile'",
		"INTERVAL '13 months'",
		"'policy.read'",
		"'device.read'",
		"GRANT EXECUTE ON FUNCTION mesh_ops.record_access_edges_v1(UUID, UUID, UUID, UUID, UUID) TO mesh_worker;",
		") TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 134 must contain %q", want)
		}
	}
	for _, forbidden := range []string{"CREATE OR REPLACE", "BYPASSRLS", "DROP "} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 134 must not contain %q", forbidden)
		}
	}
}

func TestRelayRevocationsRead(t *testing.T) {
	t.Parallel()
	migration := Catalog()[134]
	if migration.Version != 135 {
		t.Fatalf("migration 135 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.relay_revocations_v1(p_since TIMESTAMPTZ)",
		"SECURITY DEFINER",
		"p_since < v_now - INTERVAL '1 hour'",
		"ended.state <> 'active'",
		"current_key.epoch = device.current_node_key_epoch",
		"device.state <> 'active'",
		"contract.ended_at >= p_since",
		"contract.expires_at <= v_now",
		"GRANT EXECUTE ON FUNCTION mesh_ops.relay_revocations_v1(TIMESTAMPTZ) TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 135 must contain %q", want)
		}
	}
	for _, forbidden := range []string{"CREATE OR REPLACE", "BYPASSRLS", "DROP ", "UPDATE ", "INSERT "} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 135 must not contain %q", forbidden)
		}
	}
}

func TestDeviceEnforcementLedger(t *testing.T) {
	t.Parallel()
	migration := Catalog()[135]
	if migration.Version != 136 {
		t.Fatalf("migration 136 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE TABLE mesh_ops.device_enforcement_history",
		"CREATE TABLE mesh_ops.device_enforcement_event",
		"WHERE valid_to IS NULL;",
		"(state = 'enforced') = (delivered_digest = enforced_digest)",
		"mesh_audit.capture_authority_mutation('device_enforcement_event', 'public_id')",
		"pg_try_advisory_xact_lock",
		"'device.enforcement_mismatch'",
		"'device.enforcement_restored'",
		"'system.reconcile'",
		"INTERVAL '13 months'",
		"'device.read', p_evaluated_at",
		") TO mesh_worker;",
		") TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 136 must contain %q", want)
		}
	}
	for _, forbidden := range []string{"CREATE OR REPLACE", "BYPASSRLS", "DROP "} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 136 must not contain %q", forbidden)
		}
	}
}

func TestMTCPMachineTimestamp(t *testing.T) {
	t.Parallel()
	migration := Catalog()[136]
	if migration.Version != 137 {
		t.Fatalf("migration 137 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE TABLE mesh_ops.mtcp_machine_timestamp",
		"mesh_ops.resolve_map_session_scope(p_machine_fingerprint, p_node_key)",
		"WHERE stored.last_timestamp_ms < EXCLUDED.last_timestamp_ms",
		"GRANT EXECUTE ON FUNCTION mesh_ops.accept_mtcp_timestamp_v1(BYTEA, BYTEA, BIGINT) TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 137 must contain %q", want)
		}
	}
	for _, forbidden := range []string{"CREATE OR REPLACE", "BYPASSRLS", "DROP "} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 137 must not contain %q", forbidden)
		}
	}
}

func TestPrivateInterchange(t *testing.T) {
	t.Parallel()
	migration := Catalog()[138]
	if migration.Version != 139 {
		t.Fatalf("migration 139 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE TABLE mesh.private_interchange (",
		"CREATE TABLE mesh.private_interchange_network (",
		"ALTER TABLE mesh.private_interchange FORCE ROW LEVEL SECURITY;",
		"CREATE UNIQUE INDEX private_interchange_active_key_idx",
		"mesh_audit.capture_authority_mutation('private_interchange', 'public_id')",
		"'interchange.manage', evaluated_at",
		"mesh_ops.advance_identity_networks_internal_v1(scoped_workspace_id, affected)",
		"GRANT EXECUTE ON FUNCTION mesh_ops.private_interchange_directory_v1() TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 139 must contain %q", want)
		}
	}
	// The control plane read must not reach mesh.network outside a scope.
	directory := migration.SQL[strings.Index(migration.SQL, "CREATE FUNCTION mesh_ops.private_interchange_directory_v1()"):]
	if strings.Contains(directory[:strings.Index(directory, "$function$;")], "mesh.network ") {
		t.Error("the directory function must not read mesh.network")
	}
	for _, forbidden := range []string{"CREATE OR REPLACE", "BYPASSRLS", "DROP ", "ON mesh.network\n"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 139 must not contain %q", forbidden)
		}
	}
}

func TestMapNetworkInventory(t *testing.T) {
	t.Parallel()
	migration := Catalog()[139]
	if migration.Version != 140 {
		t.Fatalf("migration 140 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.load_map_network_devices_v1(",
		"SECURITY DEFINER",
		"pg_catalog.current_setting('mesh.workspace_id', TRUE)",
		"candidate.workspace_id = scoped_workspace_id",
		"candidate.network_id = scoped_network_id",
		"candidate.expires_at > pg_catalog.transaction_timestamp()",
		"owner.state = 'active'",
		"deployment.recovery_state = 'verified'",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_map_network_devices_v1(INTEGER)\n    TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 140 must contain %q", want)
		}
	}
	for _, forbidden := range []string{"CREATE OR REPLACE", "BYPASSRLS", "DROP ", "INSERT ", "UPDATE ", "DELETE "} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 140 must not contain %q", forbidden)
		}
	}
}

func TestMapNetworkPolicy(t *testing.T) {
	t.Parallel()
	migration := Catalog()[140]
	if migration.Version != 141 {
		t.Fatalf("migration 141 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.load_map_network_policy_rules_v1(",
		"CREATE FUNCTION mesh_ops.load_map_network_selector_members_v1(",
		"CREATE FUNCTION mesh_ops.load_map_network_policy_devices_v1(",
		"policy_release.state = 'active'",
		"membership.expires_at > pg_catalog.transaction_timestamp()",
		"device.expires_at > pg_catalog.transaction_timestamp()",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_map_network_policy_rules_v1(BIGINT, INTEGER) TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 141 must contain %q", want)
		}
	}
	for _, forbidden := range []string{"CREATE OR REPLACE", "BYPASSRLS", "DROP ", "INSERT ", "UPDATE ", "DELETE "} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 141 must not contain %q", forbidden)
		}
	}
}

func TestMapNetworkHeader(t *testing.T) {
	t.Parallel()
	migration := Catalog()[141]
	if migration.Version != 142 {
		t.Fatalf("migration 142 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.load_map_network_header_v1()",
		"deployment.recovery_state = 'verified'",
		"network.state = 'active'",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_map_network_header_v1() TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 142 must contain %q", want)
		}
	}
	for _, forbidden := range []string{"CREATE OR REPLACE", "BYPASSRLS", "DROP ", "INSERT ", "UPDATE ", "DELETE "} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 142 must not contain %q", forbidden)
		}
	}
}

func TestNodeAddressQuarantine(t *testing.T) {
	t.Parallel()
	migration := Catalog()[142]
	if migration.Version != 143 {
		t.Fatalf("migration 143 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.node_address_quarantine_v1()",
		"SELECT INTERVAL '24 hours'",
		"CREATE FUNCTION mesh_ops.quarantine_device_leases_v1(",
		"SECURITY INVOKER",
		"WHERE device.id = p_device_id AND device.state = 'revoked'",
		"SET state = 'quarantined',",
		"GREATEST(p_now, lease.updated_at) + mesh_ops.node_address_quarantine_v1()",
		"CREATE OR REPLACE FUNCTION mesh_ops.revoke_member_device_internal_v1(",
		"PERFORM mesh_ops.quarantine_device_leases_v1(v_device.id, p_now);",
		"GRANT EXECUTE ON FUNCTION mesh_ops.quarantine_device_leases_v1(BIGINT, TIMESTAMPTZ) TO mesh_runtime;",
		"FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 143 must contain %q", want)
		}
	}
	for _, forbidden := range []string{"BYPASSRLS", "DROP ", "INSERT ", "DELETE ", "SECURITY DEFINER", "'released'"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 143 must not contain %q", forbidden)
		}
	}
}

func TestPolicyInactiveDeviceRules(t *testing.T) {
	t.Parallel()
	migration := Catalog()[143]
	if migration.Version != 144 {
		t.Fatalf("migration 144 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE OR REPLACE FUNCTION mesh_ops.publish_compiled_policy_local_v1(",
		"CREATE OR REPLACE FUNCTION mesh_ops.attach_policy_group_rules_v2(",
		"source.state IN ('active', 'expired', 'suspended')",
		"WHERE carried.policy_release_id = active_release_id",
		"WHERE carried.policy_release_id = v_previous_release",
		"ERRCODE = 'MTP05'",
		"MESSAGE = 'compiled policy rule count mismatch'",
		"GRANT EXECUTE ON FUNCTION mesh_ops.attach_policy_group_rules_v2(UUID, TIMESTAMPTZ, JSONB) TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 144 must contain %q", want)
		}
	}
	for _, forbidden := range []string{
		"BYPASSRLS", "DROP ", "DELETE ",
		"source_device.state = 'active'", "destination_device.state = 'active'",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 144 must not contain %q", forbidden)
		}
	}
}

func TestMapNetworkSharing(t *testing.T) {
	t.Parallel()
	migration := Catalog()[144]
	if migration.Version != 145 {
		t.Fatalf("migration 145 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.map_network_has_sharing_v1()",
		"SECURITY DEFINER",
		"contract.state IN ('activating', 'active')",
		"contract.expires_at > pg_catalog.transaction_timestamp()",
		"contract.provider_network_id = scoped_network_id",
		"contract.consumer_network_id = scoped_network_id",
		"GRANT EXECUTE ON FUNCTION mesh_ops.map_network_has_sharing_v1() TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 145 must contain %q", want)
		}
	}
	for _, forbidden := range []string{"CREATE OR REPLACE", "BYPASSRLS", "DROP ", "INSERT ", "UPDATE ", "DELETE "} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 145 must not contain %q", forbidden)
		}
	}
}

func TestMapSharingDevices(t *testing.T) {
	t.Parallel()
	migration := Catalog()[145]
	if migration.Version != 146 {
		t.Fatalf("migration 146 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE INDEX compiled_policy_imported_destination_release_source_idx",
		"CREATE FUNCTION mesh_ops.map_network_sharing_devices_v1(p_limit INTEGER)",
		"target.target_generation = contract.target_generation",
		"rule.policy_release_id = release.id",
		"GRANT EXECUTE ON FUNCTION mesh_ops.map_network_sharing_devices_v1(INTEGER) TO mesh_runtime;",
		"CREATE FUNCTION mesh_ops.load_device_sharing_dependencies_v2(",
		"rule.source_device_id=self_id",
		"loop_rule.source_device_id=self_id",
		"FROM PUBLIC,mesh_runtime,mesh_worker,mesh_observer,mesh_audit_writer,mesh_share_writer,mesh_direct_map_reader;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 146 must contain %q", want)
		}
	}
	for _, forbidden := range []string{"CREATE OR REPLACE", "BYPASSRLS", "DROP ", "INSERT ", "UPDATE ", "DELETE "} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 146 must not contain %q", forbidden)
		}
	}
	operator := DeviceSharingDependenciesV2OwnershipSQL()
	for _, want := range []string{
		"OWNER TO mesh_device_alias_map_reader",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_device_sharing_dependencies_v2(BYTEA,BYTEA,INTEGER) TO mesh_runtime;",
	} {
		if !strings.Contains(operator, want) {
			t.Errorf("operator step 146 must contain %q", want)
		}
	}
}

func TestShareMapReaderScale(t *testing.T) {
	t.Parallel()
	migration := Catalog()[146]
	if migration.Version != 147 {
		t.Fatalf("migration 147 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.load_device_alias_map_edges_v5(",
		"CREATE FUNCTION mesh_ops.load_device_sharing_dependencies_v3(",
		"p_limit > 10000 THEN",
		"ORDER BY endpoint.id LIMIT p_limit + 1",
		"LIMIT p_limit - edge_count + 1",
		`RETURN NEXT '{"limited":true}'::JSONB;`,
		"self_rule.source_device_id = self_id",
		"loop_rule.source_device_id=self_id",
		"remote_network IS DISTINCT FROM last_network",
		"CREATE FUNCTION mesh_ops.reserve_device_aliases_internal_v3(",
		"lease.alias_role = 'consumer_source') >= 10000 THEN",
		"CREATE FUNCTION mesh_ops.prepare_device_alias_change_v3(",
		"PERFORM mesh_ops.reserve_device_aliases_internal_v3(",
		"CREATE FUNCTION mesh_ops.load_device_alias_map_endpoint_edges_v1(",
		"WHERE endpoint.public_id = p_endpoint AND endpoint.provider_network_id <> endpoint.consumer_network_id",
		"mesh_ops.load_device_alias_map_endpoint_edges_v1(fingerprint,node_key,p_endpoint)",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_device_alias_map_endpoint_edges_v1(BYTEA,BYTEA,UUID) TO mesh_device_alias_writer;",
		"CREATE FUNCTION mesh_ops.share_limit_reached_v1(",
		"LIMIT 10001) AS live) > 10000 THEN 'consumer_network'",
		"LANGUAGE sql VOLATILE PARALLEL UNSAFE SECURITY DEFINER",
		"CREATE FUNCTION mesh_ops.decide_resource_share_offer_v5(",
		"RAISE EXCEPTION USING ERRCODE = 'MT012'",
		"RETURN QUERY SELECT * FROM mesh_ops.decide_resource_share_offer_v4(",
		"FROM PUBLIC,mesh_runtime,mesh_worker,mesh_observer,mesh_audit_writer,mesh_share_writer,mesh_direct_map_reader;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 147 must contain %q", want)
		}
	}
	for _, forbidden := range []string{
		"CREATE OR REPLACE", "BYPASSRLS", "DROP ",
		"ERRCODE = '54000'", "ERRCODE='54000'", "LIMIT 257", "seen_networks", "_v2(fingerprint,node_key,257)",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 147 must not contain %q", forbidden)
		}
	}
	// The map readers only read; the worker copies write as their v2 does.
	readers, _, found := strings.Cut(migration.SQL, "CREATE FUNCTION mesh_ops.reserve_device_aliases_internal_v3(")
	if !found {
		t.Fatal("schema 147 has no alias worker section")
	}
	for _, forbidden := range []string{"INSERT ", "UPDATE ", "DELETE "} {
		if strings.Contains(readers, forbidden) {
			t.Errorf("schema 147 map readers must not contain %q", forbidden)
		}
	}
	operator := ShareMapReaderScaleOwnershipSQL()
	for _, want := range []string{
		"load_device_alias_map_edges_v5(BYTEA,BYTEA,INTEGER) OWNER TO mesh_device_alias_map_reader",
		"load_device_sharing_dependencies_v3(BYTEA,BYTEA,INTEGER) OWNER TO mesh_device_alias_map_reader",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_device_alias_map_edges_v5(BYTEA,BYTEA,INTEGER) TO mesh_runtime;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_device_sharing_dependencies_v3(BYTEA,BYTEA,INTEGER) TO mesh_runtime;",
		"prepare_device_alias_change_v3(UUID,UUID,UUID,BIGINT,BIGINT,BIGINT,UUID[],UUID,UUID,TEXT) OWNER TO mesh_device_alias_writer;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.prepare_device_alias_change_v3(UUID,UUID,UUID,BIGINT,BIGINT,BIGINT,UUID[],UUID,UUID,TEXT) TO mesh_worker;",
		"load_device_alias_map_endpoint_edges_v1(BYTEA,BYTEA,UUID) OWNER TO mesh_device_alias_map_reader;",
		") OWNER TO mesh_share_writer;",
		"BIGINT, BIGINT, BIGINT, BIGINT, BIGINT, TIMESTAMPTZ\n) TO mesh_runtime;",
	} {
		if !strings.Contains(operator, want) {
			t.Errorf("operator step 147 must contain %q", want)
		}
	}
}

func TestPolicyImportedResourceScale(t *testing.T) {
	t.Parallel()
	migration := Catalog()[147]
	if migration.Version != 148 {
		t.Fatalf("migration 148 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.attach_policy_imported_resource_destinations_internal_v2(",
		"pg_catalog.jsonb_array_length(p_authority) > 10000 THEN",
		"CREATE FUNCTION mesh_ops.publish_compiled_policy_v2(",
		"mesh_ops.lock_and_resolve_policy_imported_resources_internal_v2(",
		"mesh_ops.attach_policy_imported_resource_destinations_internal_v2(",
		"CREATE FUNCTION mesh_ops.resolve_imported_policy_destinations_v2(",
		"OR requested_count NOT BETWEEN 1 AND 10000",
		"jsonb_array_length(p_groups) NOT BETWEEN 1 AND 10000",
		"FROM mesh_ops.publish_compiled_policy_local_v1(",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 148 must contain %q", want)
		}
	}
	for _, forbidden := range []string{
		"CREATE OR REPLACE", "BYPASSRLS", "DROP ", "AND 256", "> 256",
		"resolve_imported_policy_destinations_v1(", "lock_and_resolve_policy_imported_resources_internal_v1(",
		"attach_policy_imported_resource_destinations_internal_v1(", "mesh_ops.publish_compiled_policy(",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 148 must not contain %q", forbidden)
		}
	}
	operator := PolicyImportedResourceScaleOwnershipSQL()
	for _, want := range []string{
		") OWNER TO mesh_share_writer;",
		"UUID, UUID, UUID, UUID, UUID[], TIMESTAMPTZ\n) TO mesh_runtime;",
		"JSONB, TIMESTAMPTZ\n) TO mesh_migrator;",
	} {
		if !strings.Contains(operator, want) {
			t.Errorf("operator step 148 must contain %q", want)
		}
	}
}

func TestShareMapReaderSelection(t *testing.T) {
	t.Parallel()
	migration := Catalog()[148]
	if migration.Version != 149 {
		t.Fatalf("migration 149 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE INDEX compiled_policy_imported_destination_release_source_contract_idx",
		"workspace_id, network_id, policy_release_id, source_device_id, trust_contract_id",
		"CREATE FUNCTION mesh_ops.load_device_alias_map_edges_v6(",
		"CREATE FUNCTION mesh_ops.load_device_sharing_dependencies_v4(",
		"p_limit > 10000 THEN",
		"ORDER BY shared.id LIMIT p_limit + 1",
		"JOIN mesh.private_endpoint AS endpoint ON endpoint.trust_contract_id = contract.id",
		"CREATE INDEX private_endpoint_trust_contract_idx ON mesh.private_endpoint (trust_contract_id);",
		"SELECT DISTINCT self_rule.imported_resource_id",
		"SELECT DISTINCT loop_rule.trust_contract_id",
		"AND target.device_id = self_id AND target.state = 'active'",
		"AND target.device_id=self_id AND target.state='active'",
		"UNION ALL",
		`RETURN NEXT '{"limited":true}'::JSONB;`,
		"remote_network IS DISTINCT FROM last_network",
		"FROM PUBLIC,mesh_runtime,mesh_worker,mesh_observer,mesh_audit_writer,mesh_share_writer,mesh_direct_map_reader;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 149 must contain %q", want)
		}
	}
	// The readers only read; the superseded index is dropped by a later
	// contract step, not under this migration's locks.
	for _, forbidden := range []string{
		"CREATE OR REPLACE", "BYPASSRLS", "DROP ", "INSERT ", "UPDATE ", "DELETE ", "GRANT ",
		"edges_v5(", "dependencies_v3(", "ORDER BY endpoint.id LIMIT",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 149 must not contain %q", forbidden)
		}
	}
	operator := ShareMapReaderSelectionOwnershipSQL()
	for _, want := range []string{
		"load_device_alias_map_edges_v6(BYTEA,BYTEA,INTEGER) OWNER TO mesh_device_alias_map_reader",
		"load_device_sharing_dependencies_v4(BYTEA,BYTEA,INTEGER) OWNER TO mesh_device_alias_map_reader",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_device_alias_map_edges_v6(BYTEA,BYTEA,INTEGER) TO mesh_runtime;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_device_sharing_dependencies_v4(BYTEA,BYTEA,INTEGER) TO mesh_runtime;",
	} {
		if !strings.Contains(operator, want) {
			t.Errorf("operator step 149 must contain %q", want)
		}
	}
}

func TestPolicyAttachJoinOrder(t *testing.T) {
	t.Parallel()
	migration := Catalog()[149]
	if migration.Version != 150 {
		t.Fatalf("migration 150 = %+v", migration)
	}
	for _, version := range []string{"v1", "v2"} {
		want := "ALTER FUNCTION mesh_ops.attach_policy_imported_resource_destinations_internal_" + version +
			"(\n    UUID, TIMESTAMPTZ, JSONB, JSONB\n) SET join_collapse_limit = 1 SET from_collapse_limit = 1;"
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 150 must fix the join order of attach %s", version)
		}
	}
	for _, forbidden := range []string{"CREATE", "DROP ", "GRANT", "REVOKE", "OWNER", "SECURITY", "search_path", "INSERT", "UPDATE"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 150 must not contain %q", forbidden)
		}
	}
}

func TestDeviceSharedOnce(t *testing.T) {
	t.Parallel()
	migration := Catalog()[150]
	if migration.Version != 151 {
		t.Fatalf("migration 151 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.device_already_shared_v1(",
		"LANGUAGE sql VOLATILE PARALLEL UNSAFE SECURITY DEFINER",
		"AND contract.public_id IS DISTINCT FROM p_except_contract_public_id",
		"AND contract.state IN ('activating', 'active')",
		"TO mesh_share_writer;",
		"CREATE FUNCTION mesh_ops.decide_resource_share_offer_v6(",
		"RETURN QUERY SELECT * FROM mesh_ops.decide_resource_share_offer_v5(",
		"RAISE EXCEPTION USING ERRCODE = 'MT013'",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 151 must contain %q", want)
		}
	}
	for _, forbidden := range []string{"CREATE OR REPLACE", "BYPASSRLS", "DROP ", "decide_resource_share_offer_v4("} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 151 must not contain %q", forbidden)
		}
	}
	operator := DeviceSharedOnceOwnershipSQL()
	for _, want := range []string{") OWNER TO mesh_share_writer;", "BIGINT, BIGINT, BIGINT, BIGINT, BIGINT, TIMESTAMPTZ\n) TO mesh_runtime;"} {
		if !strings.Contains(operator, want) {
			t.Errorf("operator step 151 must contain %q", want)
		}
	}
}

func TestMapReaderIndexLookups(t *testing.T) {
	t.Parallel()
	migration := Catalog()[151]
	if migration.Version != 152 {
		t.Fatalf("migration 152 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE INDEX device_machine_key_epoch_device_active_key_idx",
		"CREATE INDEX device_node_key_epoch_device_active_key_idx",
		"CREATE INDEX node_address_lease_device_primary_address_idx",
		"CREATE OR REPLACE FUNCTION mesh_ops.load_map_network_devices_v1(\n    p_limit INTEGER\n)",
		"CREATE OR REPLACE FUNCTION mesh_ops.load_map_peer_candidates(\n    p_machine_key_fingerprint BYTEA,",
		"FROM mesh.device_node_key_epoch AS current_node_key\n    CROSS JOIN LATERAL (",
		"AND pg_catalog.cardinality(lease.addresses) > 0",
		"AND candidate.id <> authenticated_device_id",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 152 must contain %q", want)
		}
	}
	if got := strings.Count(migration.SQL, "SECURITY DEFINER\nSET search_path = pg_catalog, mesh, mesh_ops"); got != 2 {
		t.Errorf("schema 152 keeps both readers' definer and search_path: %d", got)
	}
	for _, forbidden := range []string{"GRANT", "REVOKE", "OWNER", "DROP ", "BYPASSRLS", "INSERT", "UPDATE", "DELETE"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 152 must not contain %q", forbidden)
		}
	}
}

func TestMapInventoryChanges(t *testing.T) {
	t.Parallel()
	migration := Catalog()[152]
	if migration.Version != 153 {
		t.Fatalf("migration 153 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE TABLE mesh_ops.map_inventory_change_head (",
		"CREATE TABLE mesh_ops.map_inventory_change (",
		"CREATE INDEX map_inventory_change_seq_idx\n    ON mesh_ops.map_inventory_change (workspace_id, network_id, change_seq, device_id);",
		"ALTER TABLE mesh_ops.map_inventory_change_head FORCE ROW LEVEL SECURITY;",
		"ALTER TABLE mesh_ops.map_inventory_change FORCE ROW LEVEL SECURITY;",
		"DO UPDATE SET change_seq = head.change_seq + 1",
		"CREATE CONSTRAINT TRIGGER device_map_inventory_change_write",
		"CREATE CONSTRAINT TRIGGER device_map_inventory_change_update",
		"CREATE CONSTRAINT TRIGGER device_machine_key_epoch_map_inventory_change_update",
		"CREATE CONSTRAINT TRIGGER device_node_key_epoch_map_inventory_change_update",
		"CREATE CONSTRAINT TRIGGER node_address_lease_map_inventory_change_update",
		"CREATE CONSTRAINT TRIGGER principal_map_inventory_change_update",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_map_inventory_change_head_v1() TO mesh_runtime;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_map_network_device_changes_v1(BIGINT, INTEGER) TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 153 must contain %q", want)
		}
	}
	if got := strings.Count(migration.SQL, "DEFERRABLE INITIALLY DEFERRED"); got != 9 {
		t.Errorf("schema 153 has %d deferred triggers, want 9", got)
	}
	for _, forbidden := range []string{"GRANT SELECT", "GRANT INSERT", "GRANT UPDATE", "TO mesh_worker", "BYPASSRLS",
		"DROP ", "CREATE OR REPLACE", "AFTER UPDATE OF", "mesh.map_inventory_seq_"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 153 must not contain %q", forbidden)
		}
	}
}

func TestMapNetworkDirectEndpoints(t *testing.T) {
	t.Parallel()
	migration := Catalog()[153]
	if migration.Version != 154 {
		t.Fatalf("migration 154 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.map_network_has_direct_endpoints_v1()",
		"LANGUAGE sql\nSTABLE\nSECURITY DEFINER\nSET search_path = pg_catalog, mesh, mesh_ops",
		"AND endpoint.provider_network_id = mesh_ops.current_network_id()",
		"AND endpoint.consumer_network_id = mesh_ops.current_network_id()",
		"GRANT EXECUTE ON FUNCTION mesh_ops.map_network_has_direct_endpoints_v1() TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 154 must contain %q", want)
		}
	}
	for _, forbidden := range []string{"CREATE OR REPLACE", "DROP ", "INSERT", "UPDATE", "DELETE", "TO mesh_worker"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 154 must not contain %q", forbidden)
		}
	}
}

func TestShareReaderKeyLookup(t *testing.T) {
	t.Parallel()
	migration := Catalog()[154]
	if migration.Version != 155 {
		t.Fatalf("migration 155 = %+v", migration)
	}
	selection := Catalog()[148].SQL
	for _, reader := range []struct{ previous, next string }{
		{"load_device_alias_map_edges_v6", "load_device_alias_map_edges_v7"},
		{"load_device_sharing_dependencies_v4", "load_device_sharing_dependencies_v5"},
	} {
		previous := functionDefinition(t, selection, reader.previous)
		next := functionDefinition(t, migration.SQL, reader.next)
		lookup := strings.Index(previous, "    SELECT device.id INTO self_id\n")
		end := strings.Index(previous, "AND owner.state = 'active' AND owner.deleted_at IS NULL;\n")
		if lookup < 0 || end < lookup {
			t.Fatalf("%s: self lookup not found", reader.previous)
		}
		end += len("AND owner.state = 'active' AND owner.deleted_at IS NULL;\n")
		want := strings.Replace(previous[:lookup], reader.previous, reader.next, 1) +
			"    self_id := mesh_ops.authenticate_map_share_device_v1(\n" +
			"        p_machine_key_fingerprint, p_node_key, self_workspace, self_network);\n" + previous[end:]
		if next != want {
			t.Errorf("%s must be %s with only the self lookup replaced", reader.next, reader.previous)
		}
	}
	for _, want := range []string{
		"LANGUAGE sql\nSTABLE\nSECURITY INVOKER\nSET search_path = pg_catalog, mesh, mesh_ops",
		"WHERE node_key.public_key = p_node_key",
		"GRANT EXECUTE ON FUNCTION mesh_ops.authenticate_map_share_device_v1(BYTEA, BYTEA, BIGINT, BIGINT)\n    TO mesh_device_alias_map_reader;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 155 must contain %q", want)
		}
	}
	for _, forbidden := range []string{"CREATE OR REPLACE", "DROP ", "GRANT EXECUTE ON FUNCTION mesh_ops.load_device", "OWNER TO"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 155 must not contain %q", forbidden)
		}
	}
	operator := ShareReaderKeyLookupOwnershipSQL()
	for _, want := range []string{
		"load_device_alias_map_edges_v7(BYTEA,BYTEA,INTEGER) OWNER TO mesh_device_alias_map_reader",
		"load_device_sharing_dependencies_v5(BYTEA,BYTEA,INTEGER) OWNER TO mesh_device_alias_map_reader",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_device_alias_map_edges_v7(BYTEA,BYTEA,INTEGER) TO mesh_runtime;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_device_sharing_dependencies_v5(BYTEA,BYTEA,INTEGER) TO mesh_runtime;",
	} {
		if !strings.Contains(operator, want) {
			t.Errorf("operator step 155 must contain %q", want)
		}
	}
}

// functionDefinition returns one CREATE FUNCTION statement of sql.
func functionDefinition(t *testing.T, sql, name string) string {
	t.Helper()
	start := strings.Index(sql, "CREATE FUNCTION mesh_ops."+name+"(")
	if start < 0 {
		t.Fatalf("%s not defined", name)
	}
	end := strings.Index(sql[start:], "$function$;")
	if end < 0 {
		t.Fatalf("%s not terminated", name)
	}
	return sql[start : start+end+len("$function$;")]
}

func TestDependencyReaderNetworkOnce(t *testing.T) {
	t.Parallel()
	migration := Catalog()[155]
	if migration.Version != 156 {
		t.Fatalf("migration 156 = %+v", migration)
	}
	previous := functionDefinition(t, Catalog()[154].SQL, "load_device_sharing_dependencies_v5")
	next := functionDefinition(t, migration.SQL, "load_device_sharing_dependencies_v6")
	skip := `      -- Contracts come ordered by the other side's Network: once one proved
      -- a dependency on that Network, the rest of its contracts add nothing.
      IF last_network_id = (CASE WHEN contract_row.provider_network_id=self_network
          THEN contract_row.consumer_network_id ELSE contract_row.provider_network_id END) THEN
        CONTINUE;
      END IF;
`
	remember := `        last_network_id:=CASE WHEN contract_row.provider_network_id=self_network
          THEN contract_row.consumer_network_id ELSE contract_row.provider_network_id END;
`
	want := strings.Replace(previous, "load_device_sharing_dependencies_v5(", "load_device_sharing_dependencies_v6(", 1)
	for _, insert := range []struct{ after, text string }{
		{"    last_network UUID;\n", "    last_network_id BIGINT;\n"},
		{"        RETURN NEXT '{\"limited\":true}'::JSONB;\n        EXIT;\n      END IF;\n", skip},
		{"        last_network:=remote_network;\n", remember},
	} {
		if strings.Count(want, insert.after) != 1 {
			t.Fatalf("v5 has %d of %q", strings.Count(want, insert.after), insert.after)
		}
		want = strings.Replace(want, insert.after, insert.after+insert.text, 1)
	}
	if next != want {
		t.Error("dependencies v6 must be v5 with only the per-Network skip added")
	}
	for _, forbidden := range []string{"CREATE OR REPLACE", "DROP ", "GRANT ", "OWNER TO"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 156 must not contain %q", forbidden)
		}
	}
	operator := DependencyReaderNetworkOnceOwnershipSQL()
	for _, want := range []string{
		"load_device_sharing_dependencies_v6(BYTEA,BYTEA,INTEGER) OWNER TO mesh_device_alias_map_reader",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_device_sharing_dependencies_v6(BYTEA,BYTEA,INTEGER) TO mesh_runtime;",
	} {
		if !strings.Contains(operator, want) {
			t.Errorf("operator step 156 must contain %q", want)
		}
	}
}

func TestRegistrationAddressFloor(t *testing.T) {
	t.Parallel()
	migration := Catalog()[156]
	if migration.Version != 157 {
		t.Fatalf("migration 157 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE TABLE mesh_ops.registration_address_floor (",
		"ALTER TABLE mesh_ops.registration_address_floor FORCE ROW LEVEL SECURITY;",
		"GRANT SELECT, INSERT, UPDATE ON mesh_ops.registration_address_floor TO mesh_runtime;",
		"AND network_prefix.prefix = registration_address_floor.prefix",
		"ON mesh.node_address_lease (network_prefix_id, address)\n    WHERE state IN ('active', 'quarantined');",
		"INCLUDE (quarantine_until)\n    WHERE state = 'quarantined';",
		"AFTER UPDATE ON mesh.node_address_lease\nFOR EACH ROW\nWHEN (OLD.state IN ('active', 'quarantined')",
		"AFTER DELETE ON mesh.node_address_lease\nFOR EACH ROW\nWHEN (OLD.state IN ('active', 'quarantined'))",
		"AND NOT (lease.state = 'active' AND device.id IS NOT NULL)",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 157 must contain %q", want)
		}
	}
	// The floor only goes down outside the allocator, and the triggers
	// cannot be reached as functions.
	for _, want := range []string{
		"AND address_floor.floor_address > OLD.address;",
		"REVOKE ALL ON FUNCTION mesh_ops.lower_registration_address_floor_v1() FROM PUBLIC;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 157 must contain %q", want)
		}
	}
	// Revocation must not read leases (a revocation commits while the lease
	// table is locked, see the peer candidate tests).
	for _, forbidden := range []string{"CREATE OR REPLACE", "DROP ", "OWNER TO", "GRANT EXECUTE", "DELETE ON mesh_ops",
		"ON mesh.device"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 157 must not contain %q", forbidden)
		}
	}
}

func TestRegistrationRecentDevices(t *testing.T) {
	t.Parallel()
	migration := Catalog()[157]
	if migration.Version != 158 {
		t.Fatalf("migration 158 = %+v", migration)
	}
	want := "CREATE INDEX device_registered_principal_recent_idx\n" +
		"    ON mesh.device (registered_by_principal_id, workspace_id, network_id, created_at)\n" +
		"    WHERE registered_by_kind = 'principal';"
	if !strings.Contains(migration.SQL, want) {
		t.Errorf("schema 158 must contain %q", want)
	}
	// An index alone: no function, grant or row change.
	for _, forbidden := range []string{"FUNCTION", "GRANT", "UPDATE ", "DELETE ", "DROP ", "ALTER "} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 158 must not contain %q", forbidden)
		}
	}
}

func TestNetworkAddressUsage(t *testing.T) {
	t.Parallel()
	migration := Catalog()[158]
	if migration.Version != 159 {
		t.Fatalf("migration 159 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.read_network_address_usage_v1(",
		"SECURITY DEFINER\nSET search_path = pg_catalog",
		"p_workspace_public_id, p_network_public_id, 'network.read', p_evaluated_at",
		"WHERE prefix.workspace_id = v_workspace AND prefix.network_id = v_network",
		") TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 159 must contain %q", want)
		}
	}
	// A read: nothing written, locked or granted beyond the runtime.
	for _, forbidden := range []string{"INSERT ", "UPDATE ", "DELETE ", "FOR UPDATE", "DROP ", "ALTER ",
		"TO mesh_worker", "OWNER TO"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 159 must not contain %q", forbidden)
		}
	}
}

// migrationVersion returns the catalog migration with version.
func migrationVersion(t *testing.T, version int64) Migration {
	t.Helper()
	for _, migration := range Catalog() {
		if migration.Version == version {
			return migration
		}
	}
	t.Fatalf("migration %d is not in the catalog", version)
	return Migration{}
}

// functionSignature returns the part of a function definition from its name
// to the start of its body: arguments, result, attributes and settings.
func functionSignature(t *testing.T, sql, name string) string {
	t.Helper()
	start := strings.Index(sql, "FUNCTION mesh_ops."+name+"(")
	if start < 0 {
		t.Fatalf("%s not defined", name)
	}
	end := strings.Index(sql[start:], "AS $function$")
	if end < 0 {
		t.Fatalf("%s has no body", name)
	}
	return sql[start : start+end]
}

// Schema 165 keeps rules to a Resource, a Resource Group member or an
// Imported Resource publishing after their Device leaves the active state,
// as schema 144 does for Device and group rules, and compares kept rules in
// full. Signatures, settings and grants stay the same.
func TestPolicyGoneDeviceDestinations(t *testing.T) {
	t.Parallel()
	migration := migrationVersion(t, 165)
	previous := map[string]string{
		"publish_compiled_policy_local_v1":                         migrationVersion(t, 144).SQL,
		"attach_policy_group_rules_v2":                             migrationVersion(t, 144).SQL,
		"attach_policy_resource_destinations":                      migrationVersion(t, 43).SQL,
		"attach_policy_resource_group_destinations":                migrationVersion(t, 44).SQL,
		"attach_policy_imported_resource_destinations_internal_v1": migrationVersion(t, 52).SQL,
		"attach_policy_imported_resource_destinations_internal_v2": migrationVersion(t, 148).SQL,
	}
	for name, sql := range previous {
		if !strings.Contains(migration.SQL, "CREATE OR REPLACE FUNCTION mesh_ops."+name+"(") {
			t.Errorf("schema 165 must replace %s", name)
			continue
		}
		want := functionSignature(t, sql, name)
		if strings.HasPrefix(name, "attach_policy_imported_resource_destinations_internal_") {
			// Schema 150 fixed their join order; a replacement must keep it.
			want = strings.Replace(want, "SET search_path = pg_catalog, mesh, mesh_ops\n",
				"SET search_path = pg_catalog, mesh, mesh_ops\nSET join_collapse_limit = 1\nSET from_collapse_limit = 1\n", 1)
		}
		if got := functionSignature(t, migration.SQL, name); got != want {
			t.Errorf("schema 165 changed the signature or settings of %s:\n%s\nwant\n%s", name, got, want)
		}
	}
	// The two Imported attach versions differ only in name and bound, as before.
	imported := func(version string) string {
		start := strings.Index(migration.SQL,
			"FUNCTION mesh_ops.attach_policy_imported_resource_destinations_internal_"+version+"(")
		end := strings.Index(migration.SQL[start:], "$function$;")
		return migration.SQL[start : start+end]
	}
	if strings.Replace(strings.Replace(imported("v1"), "internal_v1(", "internal_v2(", 1),
		"jsonb_array_length(p_authority) > 256", "jsonb_array_length(p_authority) > 10000", 1) != imported("v2") {
		t.Error("schema 165 Imported attach v1 and v2 must differ only in name and bound")
	}
	for _, want := range []struct {
		text  string
		count int
	}{
		// Live states as in schema 144; expires_at is not checked.
		{"WHERE destination.state IN ('active', 'expired', 'suspended')", 2},
		{"                source.state IN ('active', 'expired', 'suspended')\n                OR EXISTS (", 2},
		// Kept means unchanged in full.
		{"AND carried.protocol = rule.protocol\n                      AND carried.destination_ports = rule.destination_ports", 1},
		{"AND carried.source_device_group_id IS NOT DISTINCT FROM source_group.id", 1},
		{"AND carried.source_identity_group_id IS NOT DISTINCT FROM source_identity.id", 1},
		{"AND carried.destination_device_tag_id IS NOT DISTINCT FROM destination_tag.id", 1},
		{"AND carried.destination_ports = ports.destination_ports", 3},
		{"AND carried.destination_ports = compiled.destination_ports", 2},
		{"AND carried_destination.destination_resource_id = resource.id", 2},
		{"AND carried_destination.destination_resource_group_id = resource_group.id", 1},
		{"AND carried.imported_resource_id = imported.id", 2},
		{"AND previous.policy_revision = release_policy_revision - 1\n      AND previous.state = 'superseded';", 4},
		// A new or changed rule for a gone Device is MTP05 in every function.
		{"ERRCODE = 'MTP05'", 6},
		// Every function tells a left-out rule by its projection ID.
		{"WHERE attached.public_id = rule.projection_public_id", 6},
		{"GRANT EXECUTE ON FUNCTION mesh_ops.attach_policy_resource_destinations(UUID, TIMESTAMPTZ, JSONB) TO mesh_runtime;", 1},
		{"GRANT EXECUTE ON FUNCTION mesh_ops.attach_policy_group_rules_v2(UUID, TIMESTAMPTZ, JSONB) TO mesh_runtime;", 1},
	} {
		if got := strings.Count(migration.SQL, want.text); got != want.count {
			t.Errorf("schema 165 has %d of %q, want %d", got, want.text, want.count)
		}
	}
	for _, forbidden := range []string{
		"AND destination.state = 'active'", "AND source.state = 'active'", "source.expires_at",
		"source_device.state IN ('active', 'expired', 'suspended') OR EXISTS",
		"BYPASSRLS", "DROP ", "DELETE ", "OWNER TO", "TO mesh_worker", "TO mesh_share_writer",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 165 must not contain %q", forbidden)
		}
	}
}

// Schema 166 lets network.member.manage list, add and remove the members of
// one Network, removing a member's Devices there as schema 130 does for the
// Workspace.
func TestNetworkMemberManagement(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 166 {
		t.Fatalf("len(Catalog()) = %d, want schema 166", len(catalog))
	}
	migration := catalog[165]
	if migration.Version != 166 {
		t.Fatalf("migration 166 = %+v", migration)
	}
	for _, want := range []string{
		"('network.member.manage', 'Add and remove the members of a Network', 'privileged', ARRAY['network'], 1)",
		"('admin', 'network.member.manage'),\n    ('it_admin', 'network.member.manage')",
		"CREATE FUNCTION mesh_ops.list_network_members_v1(",
		"CREATE FUNCTION mesh_ops.add_network_members_v1(",
		"CREATE FUNCTION mesh_ops.remove_network_member_v1(",
		"p_workspace_public_id, p_network_public_id, 'network.read', p_evaluated_at",
		"p_workspace_public_id, p_network_public_id, 'network.member.manage', v_now",
		"pg_catalog.cardinality(p_member_public_ids) NOT BETWEEN 1 AND 150",
		"RAISE EXCEPTION USING ERRCODE = 'MTM01'",
		"RAISE EXCEPTION USING ERRCODE = 'MTM02'",
		"RAISE EXCEPTION USING ERRCODE = 'MTM03'",
		"RAISE EXCEPTION USING ERRCODE = 'MTM04'",
		"AND ((assignment.network_id IS NULL AND NOT (role.assignable_by && v_assigners))",
		"AND assignment.network_id = v_scope.network_id AND assignment.role_key IN ('admin', 'it_admin')",
		"OR (pg_catalog.cardinality(v_assigners) = 0 AND EXISTS (",
		"PERFORM mesh_ops.revoke_member_device_internal_v1(v_device.id, 'network member removed', v_now);",
		"mesh_ops.advance_member_networks_internal_v1(v_scope.workspace_id, ARRAY[v_scope.network_id])",
		"AND credential.issuer_principal_id = v_member AND credential.state = 'active'",
		") TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 166 must contain %q", want)
		}
	}
	// The Workspace row is locked before the Network revision in every write.
	for _, name := range []string{"add_network_members_v1(", "remove_network_member_v1("} {
		start := strings.Index(migration.SQL, "CREATE FUNCTION mesh_ops."+name)
		body := migration.SQL[start:]
		body = body[:strings.Index(body, "$function$;")]
		workspaceLock := strings.Index(body, "FROM mesh.workspace AS workspace")
		revision := strings.Index(body, "mesh_ops.network_revision")
		if workspaceLock < 0 || revision < 0 || workspaceLock > revision {
			t.Errorf("%s must lock the Workspace row before the Network revision", name)
		}
		if !strings.Contains(body, "SET join_collapse_limit = 1\nSET from_collapse_limit = 1\n"+
			"SET plan_cache_mode = force_generic_plan") {
			t.Errorf("%s must keep its written join order and a generic plan", name)
		}
	}
	// Sessions, Identity Groups and the Workspace membership stay as they are.
	for _, forbidden := range []string{"UPDATE mesh.account_session", "DELETE FROM mesh.identity_group_member",
		"UPDATE mesh.workspace_membership", "DELETE ", "DROP ", "OWNER TO", "TO mesh_worker", "GRANT SELECT"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 166 must not contain %q", forbidden)
		}
	}
}

// Schema 168 keeps the schema 55 and 56 publication functions for the
// previous binary. The candidate list v2 is v1 that also waits for the
// database clock to reach the endpoint's creation, and the snapshot read v3
// refuses a snapshot taken before it, as the confirmation does.
func TestPrivateEndpointPublicationClock(t *testing.T) {
	t.Parallel()
	migration := migrationVersion(t, 168)
	extract := func(sql, name string) string {
		start := strings.Index(sql, "FUNCTION mesh_ops."+name+"(")
		if start < 0 {
			t.Fatalf("%s not found", name)
		}
		end := strings.Index(sql[start:], "$function$;")
		return sql[start : start+end]
	}
	list := extract(migration.SQL, "list_private_endpoint_publication_candidates_v2")
	previous := strings.Replace(extract(migrationVersion(t, 55).SQL, "list_private_endpoint_publication_candidates_v1"),
		"list_private_endpoint_publication_candidates_v1(", "list_private_endpoint_publication_candidates_v2(", 1)
	if strings.Replace(list, "          AND endpoint.created_at <= decision_at\n", "", 1) != previous ||
		!strings.Contains(list, "AND endpoint.created_at <= decision_at") {
		t.Error("list_private_endpoint_publication_candidates_v2 must be v1 that also waits for the endpoint's creation")
	}
	read := extract(migration.SQL, "read_private_endpoint_publication_snapshot_v3")
	for _, required := range []string{
		"SECURITY DEFINER\nSET search_path = pg_catalog, mesh, mesh_ops\n",
		"snapshot := mesh_ops.read_private_endpoint_publication_snapshot_v2(",
		"IF (snapshot->>'snapshot_at')::TIMESTAMPTZ < endpoint_created_at THEN\n        RAISE EXCEPTION USING ERRCODE = '40001',",
	} {
		if !strings.Contains(read, required) {
			t.Errorf("read_private_endpoint_publication_snapshot_v3 missing %q", required)
		}
	}
	for _, name := range []string{
		"list_private_endpoint_publication_candidates_v2(UUID, INTEGER)",
		"read_private_endpoint_publication_snapshot_v3(UUID, UUID)",
	} {
		if !strings.Contains(migration.SQL, "REVOKE ALL ON FUNCTION mesh_ops."+name+"\nFROM PUBLIC, mesh_runtime, mesh_observer, mesh_audit_writer, mesh_share_writer;") ||
			!strings.Contains(migration.SQL, "GRANT EXECUTE ON FUNCTION mesh_ops."+name+"\nTO mesh_worker;") {
			t.Errorf("schema 168 must grant %s to mesh_worker only", name)
		}
	}
	if strings.Contains(migration.SQL, "DROP FUNCTION") || strings.Contains(migration.SQL, "REVOKE EXECUTE") ||
		strings.Contains(migration.SQL, "CREATE OR REPLACE FUNCTION") {
		t.Error("schema 168 must keep every previous function for the previous binary")
	}
}

// Schema 169 names every live Device of a Network with a unique DNS label
// kept beside the Device row, so neither the backfill nor a later label
// change versions the Device or needs audit evidence.
func TestDeviceDNSNames(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 169 {
		t.Fatalf("len(Catalog()) = %d, want schema 169", len(catalog))
	}
	migration := catalog[168]
	if migration.Version != 169 {
		t.Fatalf("migration 169 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE TABLE mesh.device_dns_label (",
		"dns_label TEXT COLLATE \"C\" NOT NULL",
		"CONSTRAINT device_dns_label_network_label_key UNIQUE (workspace_id, network_id, dns_label)",
		"AND dns_label ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'\n        AND dns_label !~ '^[0-9]+$'",
		"REFERENCES mesh.device (workspace_id, network_id, id) ON DELETE CASCADE",
		"ALTER TABLE mesh.device_dns_label FORCE ROW LEVEL SECURITY;",
		"CREATE POLICY device_dns_label_exact_scope_policy ON mesh.device_dns_label\n    FOR SELECT\n    TO mesh_runtime",
		"GRANT SELECT ON mesh.device_dns_label TO mesh_runtime;",
		"CREATE FUNCTION mesh_ops.derive_device_dns_label_v1(p_hostname TEXT)",
		"CREATE FUNCTION mesh_ops.assign_device_dns_label_internal_v1(",
		"WHEN ((OLD.hostname, OLD.state, OLD.deleted_at) IS DISTINCT FROM (NEW.hostname, NEW.state, NEW.deleted_at))",
		"IF NEW.state IN ('revoked', 'deleted') OR NEW.deleted_at IS NOT NULL THEN",
		"ORDER BY device.workspace_id, device.network_id, device.id",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_scope_display_codes_v1() TO mesh_runtime;",
		"CREATE FUNCTION mesh_ops.read_console_devices_v3(",
		"v_page := mesh_ops.read_console_devices_v2(",
		"CREATE OR REPLACE FUNCTION mesh_ops.change_device_lifecycle_v1(",
		"AND other.dns_label = mesh_ops.derive_device_dns_label_v1(v_hostname)",
		"RAISE EXCEPTION USING ERRCODE = 'MTL03', MESSAGE = 'another Device has this DNS name';",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 169 must contain %q", want)
		}
	}
	// Internal helpers stay with their owner; only the readers are granted.
	for _, name := range []string{"derive_device_dns_label_v1(TEXT)", "device_dns_label_variant_v1(TEXT, INTEGER)",
		"assign_device_dns_label_internal_v1(BIGINT, BIGINT, BIGINT, TEXT)", "maintain_device_dns_label_v1()"} {
		if !strings.Contains(migration.SQL, "REVOKE ALL ON FUNCTION mesh_ops."+name+"\n    FROM PUBLIC, mesh_runtime,") ||
			strings.Contains(migration.SQL, "GRANT EXECUTE ON FUNCTION mesh_ops."+name) {
			t.Errorf("schema 169 must keep mesh_ops.%s from the application roles", name)
		}
	}
	// The rename keeps schema 127's function otherwise: same signature,
	// configuration and every other action.
	previous := catalog[126].SQL
	start := strings.Index(previous, "CREATE OR REPLACE FUNCTION mesh_ops.change_device_lifecycle_v1(")
	end := strings.Index(previous[start:], "$function$;") + start
	current := migration.SQL[strings.Index(migration.SQL, "CREATE OR REPLACE FUNCTION mesh_ops.change_device_lifecycle_v1("):]
	current = current[:strings.Index(current, "$function$;")]
	labelCheck := `        IF EXISTS (
            SELECT 1 FROM mesh.device_dns_label AS other
            WHERE other.workspace_id = v_workspace AND other.network_id = v_network
              AND other.dns_label = mesh_ops.derive_device_dns_label_v1(v_hostname)
              AND other.device_id <> v_device.id
        ) THEN
            RAISE EXCEPTION USING ERRCODE = 'MTL03', MESSAGE = 'another Device has this DNS name';
        END IF;
`
	if strings.Replace(current, labelCheck, "", 1) != previous[start:end] {
		t.Error("schema 169 change_device_lifecycle_v1 must be schema 127's plus the label check")
	}
	// Device rows are neither altered nor written by the migration itself
	// (only by the unchanged actions of the lifecycle function).
	outside := strings.Replace(migration.SQL, current, "", 1)
	for _, forbidden := range []string{"ALTER TABLE mesh.device ", "UPDATE mesh.device",
		"DROP ", "OWNER TO", "TO mesh_worker", "BYPASSRLS", "GRANT INSERT", "GRANT UPDATE", "GRANT DELETE"} {
		if strings.Contains(outside, forbidden) {
			t.Errorf("schema 169 must not contain %q", forbidden)
		}
	}
}

// Schema 170 readmits a consumer Device whose share was withdrawn: each
// admission is new readiness and source lease rows, so the per-pair unique
// constraints become partial unique indexes over the live rows, and the
// worker copies differ from their previous version only where the
// readmission needs it.
func TestDeviceAliasConsumerReadmission(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 170 {
		t.Fatalf("len(Catalog()) = %d, want schema 170", len(catalog))
	}
	migration := catalog[169]
	if migration.Version != 170 {
		t.Fatalf("migration 170 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE UNIQUE INDEX device_alias_readiness_ready_uidx\n    ON mesh.device_alias_client_readiness (private_endpoint_id, consumer_device_id) WHERE state = 'ready';",
		"CREATE UNIQUE INDEX device_alias_lease_reserved_owner_uidx\n    ON mesh.device_alias_lease (private_endpoint_id, alias_role, owner_device_id, family) WHERE state = 'reserved';",
		"pg_catalog.pg_get_constraintdef(constraint_row.oid) = 'UNIQUE (private_endpoint_id, consumer_device_id)'",
		"pg_catalog.pg_get_constraintdef(constraint_row.oid) = 'UNIQUE (private_endpoint_id, alias_role, owner_device_id, family)'",
		"GRANT EXECUTE ON FUNCTION mesh_ops.reserve_device_aliases_internal_v4(UUID, UUID, BIGINT, BIGINT, BIGINT, UUID[])\n    TO mesh_device_alias_writer;",
		"REVOKE ALL ON FUNCTION mesh_ops.prepare_device_alias_change_v4(UUID,UUID,UUID,BIGINT,BIGINT,BIGINT,UUID[],UUID,UUID,TEXT) FROM PUBLIC,mesh_runtime,mesh_worker,",
		"REVOKE ALL ON FUNCTION mesh_ops.load_device_alias_work_v3(UUID,UUID,UUID,INTEGER) FROM PUBLIC,mesh_runtime,mesh_worker,",
		// Only the same Device's quarantined source alias of the same slot may
		// share the new lease's address.
		"AND NOT (NEW.alias_role = 'consumer_source' AND lease.state = 'quarantined'\n            AND lease.private_endpoint_id = NEW.private_endpoint_id AND lease.alias_role = 'consumer_source'\n            AND lease.owner_device_id = NEW.owner_device_id AND lease.family = NEW.family)",
		"DROP TRIGGER device_alias_network_uniqueness ON mesh.device_alias_lease;\nCREATE TRIGGER device_alias_network_uniqueness BEFORE INSERT ON mesh.device_alias_lease\n    FOR EACH ROW EXECUTE FUNCTION mesh_ops.enforce_device_alias_network_uniqueness_v2();",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 170 must contain %q", want)
		}
	}
	for _, forbidden := range []string{"CREATE OR REPLACE", "BYPASSRLS", "OWNER TO", "TO mesh_worker", "TO mesh_runtime",
		"DROP FUNCTION", "DROP INDEX", "DROP TABLE", "DROP POLICY"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 170 must not contain %q", forbidden)
		}
	}
	function := func(sql, name, end string) string {
		start := strings.Index(sql, "CREATE FUNCTION mesh_ops."+name+"(")
		if start < 0 {
			t.Fatalf("no %s", name)
		}
		stop := strings.Index(sql[start:], end)
		if stop < 0 {
			t.Fatalf("no end of %s", name)
		}
		return sql[start : start+stop+len(end)]
	}
	replace := func(text, previous, current string) string {
		if strings.Count(text, previous) != 1 {
			t.Fatalf("previous version must contain %q once", previous)
		}
		return strings.Replace(text, previous, current, 1)
	}
	revoke := "\nREVOKE ALL ON FUNCTION mesh_ops."
	reserve := strings.ReplaceAll(function(catalog[146].SQL, "reserve_device_aliases_internal_v3", "$function$;"), "_v3(", "_v4(")
	reserve = replace(reserve, "AND lease.owner_device_id = owner_device.id;\n            IF FOUND THEN",
		"AND lease.owner_device_id = owner_device.id\n              AND (role_value = 'resource' OR lease.state = 'reserved');\n            IF FOUND THEN")
	reserve = replace(reserve, `            ELSE
                candidate := mesh_ops.allocate_network_scoped_alias_v1(endpoint_row.deployment_id,
                    pool_row.id, endpoint_row.provider_network_id, endpoint_row.consumer_network_id);
            END IF;`, `            ELSE
                -- A readmitted consumer Device gets its own quarantined source
                -- alias back while its keys are unchanged; it is retained in
                -- both Networks, so no other Device can hold it.
                candidate := NULL;
                IF role_value = 'consumer_source' THEN
                    SELECT lease.address INTO candidate FROM mesh.device_alias_lease AS lease
                    WHERE lease.private_endpoint_id = endpoint_row.id AND lease.alias_role = role_value
                      AND lease.family = family_value AND lease.owner_device_id = owner_device.id
                      AND lease.state = 'quarantined' AND lease.address_pool_id = pool_row.id
                      AND lease.address << pool_row.prefix AND lease.node_public_key = node_key
                      AND lease.machine_key_epoch = owner_device.current_machine_key_epoch
                    ORDER BY lease.id DESC LIMIT 1;
                END IF;
                IF candidate IS NULL THEN
                    candidate := mesh_ops.allocate_network_scoped_alias_v1(endpoint_row.deployment_id,
                        pool_row.id, endpoint_row.provider_network_id, endpoint_row.consumer_network_id);
                END IF;
            END IF;`)
	if function(migration.SQL, "reserve_device_aliases_internal_v4", "$function$;") != reserve {
		t.Error("reserve v4 must be v3 that reuses only a reserved source lease and gives a readmitted Device its own alias back")
	}
	prepare := strings.ReplaceAll(function(catalog[146].SQL, "prepare_device_alias_change_v3", revoke), "_v3(", "_v4(")
	prepare = replace(prepare, "consumer_device_id=consumer.id) THEN", "consumer_device_id=consumer.id AND state='ready') THEN")
	if function(migration.SQL, "prepare_device_alias_change_v4", revoke) != prepare {
		t.Error("prepare v4 must be v3 that calls reserve v4 and inserts readiness without a ready row")
	}
	work := strings.ReplaceAll(function(catalog[91].SQL, "load_device_alias_work_v2", revoke), "_v2(", "_v3(")
	for _, change := range [][2]string{
		{"readiness_expiry TIMESTAMPTZ;", "readiness_expiry TIMESTAMPTZ; readiness_leases UUID[];"},
		{"SELECT state,expires_at INTO readiness_state,readiness_expiry FROM mesh.device_alias_client_readiness WHERE private_endpoint_id=endpoint.id AND consumer_device_id=consumer.id;",
			"SELECT state,expires_at,lease_public_ids INTO readiness_state,readiness_expiry,readiness_leases FROM mesh.device_alias_client_readiness\n    WHERE private_endpoint_id=endpoint.id AND consumer_device_id=consumer.id ORDER BY state='ready' DESC,id DESC LIMIT 1;"},
		{"OR readiness_state='withdrawn' OR readiness_expiry<=decision_at",
			"OR readiness_state='ready' AND (readiness_expiry<=decision_at\n     OR EXISTS(SELECT 1 FROM mesh.device_alias_lease WHERE private_endpoint_id=endpoint.id AND public_id=ANY(readiness_leases) AND state<>'reserved'))"},
		{"AND readiness_state IS NULL THEN", "AND readiness_state IS DISTINCT FROM 'ready' THEN"},
		{"IF source_count=0 AND", "IF source_reserved=0 AND"},
	} {
		work = replace(work, change[0], change[1])
	}
	if function(migration.SQL, "load_device_alias_work_v3", revoke) != work {
		t.Error("load work v3 must be v2 that readmits a Device with no live readiness or source lease")
	}
	operator := DeviceAliasConsumerReadmissionOwnershipSQL()
	for _, want := range []string{
		"load_device_alias_work_v3(UUID,UUID,UUID,INTEGER) OWNER TO mesh_device_alias_writer;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_device_alias_work_v3(UUID,UUID,UUID,INTEGER) TO mesh_worker;",
		"prepare_device_alias_change_v4(UUID,UUID,UUID,BIGINT,BIGINT,BIGINT,UUID[],UUID,UUID,TEXT) OWNER TO mesh_device_alias_writer;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.prepare_device_alias_change_v4(UUID,UUID,UUID,BIGINT,BIGINT,BIGINT,UUID[],UUID,UUID,TEXT) TO mesh_worker;",
	} {
		if !strings.Contains(operator, want) {
			t.Errorf("operator step 170 must contain %q", want)
		}
	}
	if strings.Contains(operator, "_v2(") || strings.Contains(operator, "_v3(UUID,UUID,UUID,BIGINT") {
		t.Error("operator step 170 must keep the previous versions for rollback")
	}
}

// Schema 171 gives a resumed provider Device the endpoint's own Resource
// aliases back: each admission is new Resource lease rows, so the unique
// index over every Resource lease of an endpoint and family becomes a partial
// one over the reserved lease, and the worker copies differ from their
// previous version only where the readmission needs it.
func TestDeviceAliasProviderReadmission(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 171 {
		t.Fatalf("len(Catalog()) = %d, want schema 171", len(catalog))
	}
	migration := catalog[170]
	if migration.Version != 171 {
		t.Fatalf("migration 171 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE UNIQUE INDEX device_alias_resource_reserved_uidx\n    ON mesh.device_alias_lease (private_endpoint_id, family) WHERE alias_role = 'resource' AND state = 'reserved';\nDROP INDEX mesh.device_alias_resource_owner_uidx;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.reserve_device_aliases_internal_v5(UUID, UUID, BIGINT, BIGINT, BIGINT, UUID[])\n    TO mesh_device_alias_writer;",
		"REVOKE ALL ON FUNCTION mesh_ops.reserve_device_aliases_internal_v5(UUID, UUID, BIGINT, BIGINT, BIGINT, UUID[])\n    FROM PUBLIC, mesh_runtime, mesh_worker,",
		"REVOKE ALL ON FUNCTION mesh_ops.prepare_device_alias_change_v5(UUID,UUID,UUID,BIGINT,BIGINT,BIGINT,UUID[],UUID,UUID,TEXT) FROM PUBLIC,mesh_runtime,mesh_worker,",
		"REVOKE ALL ON FUNCTION mesh_ops.load_device_alias_work_v4(UUID,UUID,UUID,INTEGER) FROM PUBLIC,mesh_runtime,mesh_worker,",
		"REVOKE ALL ON FUNCTION mesh_ops.enforce_device_alias_network_uniqueness_v3() FROM PUBLIC;",
		"DROP TRIGGER device_alias_network_uniqueness ON mesh.device_alias_lease;\nCREATE TRIGGER device_alias_network_uniqueness BEFORE INSERT ON mesh.device_alias_lease\n    FOR EACH ROW EXECUTE FUNCTION mesh_ops.enforce_device_alias_network_uniqueness_v3();",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 171 must contain %q", want)
		}
	}
	if strings.Count(migration.SQL, "DROP INDEX") != 1 {
		t.Error("schema 171 must drop only the Resource owner index")
	}
	for _, forbidden := range []string{"CREATE OR REPLACE", "BYPASSRLS", "OWNER TO", "TO mesh_worker", "TO mesh_runtime",
		"DROP FUNCTION", "DROP TABLE", "DROP POLICY", "DISABLE ROW LEVEL SECURITY", "NO FORCE ROW LEVEL SECURITY"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 171 must not contain %q", forbidden)
		}
	}
	function := func(sql, name, end string) string {
		start := strings.Index(sql, "CREATE FUNCTION mesh_ops."+name+"(")
		if start < 0 {
			t.Fatalf("no %s", name)
		}
		stop := strings.Index(sql[start:], end)
		if stop < 0 {
			t.Fatalf("no end of %s", name)
		}
		return sql[start : start+stop+len(end)]
	}
	replace := func(text, previous, current string) string {
		if strings.Count(text, previous) != 1 {
			t.Fatalf("previous version must contain %q once", previous)
		}
		return strings.Replace(text, previous, current, 1)
	}
	previous := catalog[169].SQL
	revoke := "\nREVOKE ALL ON FUNCTION mesh_ops."
	trigger := strings.ReplaceAll(function(previous, "enforce_device_alias_network_uniqueness_v2", "$function$;"), "_v2(", "_v3(")
	// Only the same endpoint, role, owner Device and family's quarantined
	// lease may share the new lease's address.
	trigger = replace(trigger, `          AND NOT (NEW.alias_role = 'consumer_source' AND lease.state = 'quarantined'
            AND lease.private_endpoint_id = NEW.private_endpoint_id AND lease.alias_role = 'consumer_source'
            AND lease.owner_device_id = NEW.owner_device_id AND lease.family = NEW.family)`, `          AND NOT (lease.state = 'quarantined'
            AND lease.private_endpoint_id = NEW.private_endpoint_id AND lease.alias_role = NEW.alias_role
            AND lease.owner_device_id = NEW.owner_device_id AND lease.family = NEW.family)`)
	if function(migration.SQL, "enforce_device_alias_network_uniqueness_v3", "$function$;") != trigger {
		t.Error("uniqueness v3 must be v2 that lets a Resource lease share only its own slot's quarantined address")
	}
	reserve := strings.ReplaceAll(function(previous, "reserve_device_aliases_internal_v4", "$function$;"), "_v4(", "_v5(")
	for _, change := range [][2]string{
		{"WHERE lease.private_endpoint_id = endpoint_row.id AND lease.alias_role = 'resource')\n        AND (SELECT count(*)",
			"WHERE lease.private_endpoint_id = endpoint_row.id AND lease.alias_role = 'resource' AND lease.state = 'reserved')\n        AND (SELECT count(*)"},
		{"WHERE lease.private_endpoint_id = endpoint_row.id AND lease.alias_role = 'resource')\n            <>",
			"WHERE lease.private_endpoint_id = endpoint_row.id AND lease.alias_role = 'resource' AND lease.state = 'reserved')\n            <>"},
		{"AND (role_value = 'resource' OR lease.state = 'reserved');", "AND lease.state = 'reserved';"},
		{`                      AND lease.machine_key_epoch = owner_device.current_machine_key_epoch
                    ORDER BY lease.id DESC LIMIT 1;
                END IF;`, `                      AND lease.machine_key_epoch = owner_device.current_machine_key_epoch
                    ORDER BY lease.id DESC LIMIT 1;
                ELSE
                    -- A resumed provider Device gets the endpoint's own
                    -- quarantined Resource alias back whatever its keys: the
                    -- share's name points at it. It is retained in both
                    -- Networks, so no other endpoint can hold it.
                    SELECT lease.address INTO candidate FROM mesh.device_alias_lease AS lease
                    WHERE lease.private_endpoint_id = endpoint_row.id AND lease.alias_role = role_value
                      AND lease.family = family_value AND lease.owner_device_id = owner_device.id
                      AND lease.state = 'quarantined' AND lease.address_pool_id = pool_row.id
                      AND lease.address << pool_row.prefix
                    ORDER BY lease.id DESC LIMIT 1;
                END IF;`},
	} {
		reserve = replace(reserve, change[0], change[1])
	}
	if function(migration.SQL, "reserve_device_aliases_internal_v5", "$function$;") != reserve {
		t.Error("reserve v5 must be v4 that reuses only a reserved Resource lease and gives a resumed provider its own Resource aliases back")
	}
	prepare := strings.ReplaceAll(function(previous, "prepare_device_alias_change_v4", revoke), "_v4(", "_v5(")
	if function(migration.SQL, "prepare_device_alias_change_v5", revoke) != prepare {
		t.Error("prepare v5 must be v4 that calls reserve v5")
	}
	work := strings.ReplaceAll(function(previous, "load_device_alias_work_v3", revoke), "_v3(", "_v4(")
	work = replace(work, `     IF source_reserved=0 AND NOT EXISTS(SELECT 1 FROM mesh.device_alias_lease WHERE private_endpoint_id=endpoint.id AND alias_role='resource' AND state<>'reserved') THEN mode:='reserve';
     ELSIF source_reserved>0 AND resource_reserved>0 THEN mode:='ready'; END IF;`, `     IF source_reserved=0 OR resource_reserved=0 THEN mode:='reserve';
     ELSE mode:='ready'; END IF;`)
	if function(migration.SQL, "load_device_alias_work_v4", revoke) != work {
		t.Error("load work v4 must be v3 that reserves when the pair lacks reserved source or Resource leases")
	}
	operator := DeviceAliasProviderReadmissionOwnershipSQL()
	for _, want := range []string{
		"load_device_alias_work_v4(UUID,UUID,UUID,INTEGER) OWNER TO mesh_device_alias_writer;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_device_alias_work_v4(UUID,UUID,UUID,INTEGER) TO mesh_worker;",
		"prepare_device_alias_change_v5(UUID,UUID,UUID,BIGINT,BIGINT,BIGINT,UUID[],UUID,UUID,TEXT) OWNER TO mesh_device_alias_writer;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.prepare_device_alias_change_v5(UUID,UUID,UUID,BIGINT,BIGINT,BIGINT,UUID[],UUID,UUID,TEXT) TO mesh_worker;",
	} {
		if !strings.Contains(operator, want) {
			t.Errorf("operator step 171 must contain %q", want)
		}
	}
	if strings.Contains(operator, "_v3(") || strings.Contains(operator, "_v4(UUID,UUID,UUID,BIGINT") {
		t.Error("operator step 171 must keep the previous versions for rollback")
	}
}

// Schema 172 keeps updated_at in order on the Resource sharing rows: one
// trigger function raises an older updated_at to the previous version's, and
// a trigger named to fire before every other BEFORE UPDATE trigger of each
// table calls it. It changes no table, constraint, grant or older function.
func TestSharingUpdatedAtOrder(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 172 {
		t.Fatalf("len(Catalog()) = %d, want schema 172", len(catalog))
	}
	migration := catalog[171]
	if migration.Version != 172 {
		t.Fatalf("migration 172 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.keep_updated_at_order_v1()\nRETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog",
		"    IF NEW.updated_at < OLD.updated_at THEN\n        NEW.updated_at := OLD.updated_at;\n    END IF;\n    RETURN NEW;",
		"REVOKE ALL ON FUNCTION mesh_ops.keep_updated_at_order_v1() FROM PUBLIC;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 172 must contain %q", want)
		}
	}
	tables := []string{
		"resource_export", "share_offer", "trust_contract", "imported_resource",
		"imported_resource_access_name", "imported_resource_dns_publication",
		"private_endpoint", "federation_alias_lease",
	}
	for _, table := range tables {
		trigger := table + "_clock_order"
		want := "CREATE TRIGGER " + trigger + " BEFORE UPDATE ON mesh." + table +
			"\n    FOR EACH ROW EXECUTE FUNCTION mesh_ops.keep_updated_at_order_v1();"
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 172 must contain %q", want)
		}
		// PostgreSQL fires triggers of one event in name order: the order
		// keeper must run before the table's transition and other checks.
		checks := []string{table + "_transition"}
		if table == "federation_alias_lease" {
			checks = append(checks, "federation_alias_network_uniqueness")
		}
		for _, other := range checks {
			if trigger >= other {
				t.Errorf("trigger %s does not fire before %s", trigger, other)
			}
		}
	}
	if count := strings.Count(migration.SQL, "CREATE TRIGGER "); count != len(tables) {
		t.Errorf("schema 172 creates %d triggers, want %d", count, len(tables))
	}
	for _, forbidden := range []string{"CREATE OR REPLACE", "BYPASSRLS", "OWNER TO", "GRANT ", "TO mesh_worker",
		"TO mesh_runtime", "DROP ", "ALTER TABLE", "DISABLE ROW LEVEL SECURITY", "NO FORCE ROW LEVEL SECURITY"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 172 must not contain %q", forbidden)
		}
	}
}

// Schema 173 is schema 172's order keeper that also logs each raise to the
// server log; the same triggers move to it and v1 stays.
func TestSharingUpdatedAtOrderLog(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 173 {
		t.Fatalf("len(Catalog()) = %d, want schema 173", len(catalog))
	}
	migration := catalog[172]
	if migration.Version != 173 {
		t.Fatalf("migration 173 = %+v", migration)
	}
	function := func(sql, name string) string {
		start := strings.Index(sql, "CREATE FUNCTION mesh_ops."+name+"(")
		if start < 0 {
			t.Fatalf("no %s", name)
		}
		stop := strings.Index(sql[start:], "$function$;")
		if stop < 0 {
			t.Fatalf("no end of %s", name)
		}
		return sql[start : start+stop+len("$function$;")]
	}
	previous := strings.ReplaceAll(function(catalog[171].SQL, "keep_updated_at_order_v1"), "_v1(", "_v2(")
	logLine := "        RAISE LOG 'kept updated_at in order on %: version % was % behind version %',\n" +
		"            TG_TABLE_NAME, NEW.version, OLD.updated_at - NEW.updated_at, OLD.version;\n"
	want := strings.Replace(previous, "    IF NEW.updated_at < OLD.updated_at THEN\n",
		"    IF NEW.updated_at < OLD.updated_at THEN\n"+logLine, 1)
	if function(migration.SQL, "keep_updated_at_order_v2") != want {
		t.Error("keep v2 must be v1 that logs the raise")
	}
	if !strings.Contains(migration.SQL, "REVOKE ALL ON FUNCTION mesh_ops.keep_updated_at_order_v2() FROM PUBLIC;") {
		t.Error("schema 173 must revoke v2 from PUBLIC")
	}
	tables := []string{
		"resource_export", "share_offer", "trust_contract", "imported_resource",
		"imported_resource_access_name", "imported_resource_dns_publication",
		"private_endpoint", "federation_alias_lease",
	}
	for _, table := range tables {
		trigger := table + "_clock_order"
		want := "\nCREATE OR REPLACE TRIGGER " + trigger +
			" BEFORE UPDATE ON mesh." + table + "\n    FOR EACH ROW EXECUTE FUNCTION mesh_ops.keep_updated_at_order_v2();"
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 173 must contain %q", want)
		}
	}
	if strings.Count(migration.SQL, "CREATE OR REPLACE TRIGGER ") != len(tables) ||
		strings.Count(migration.SQL, "CREATE TRIGGER ") != 0 || strings.Contains(migration.SQL, "DROP ") {
		t.Error("schema 173 must re-point exactly the schema 172 triggers")
	}
	for _, forbidden := range []string{"CREATE OR REPLACE FUNCTION", "BYPASSRLS", "OWNER TO", "GRANT ", "ALTER TABLE",
		"DROP FUNCTION", "DISABLE ROW LEVEL SECURITY", "NO FORCE ROW LEVEL SECURITY"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 173 must not contain %q", forbidden)
		}
	}
}

// Schema 174 stores one fingerprint row per Policy Release behind two
// definer functions that only the runtime role runs; the table stays closed
// to every application role and its rows never change.
func TestPolicyReleaseRuleFingerprints(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 174 {
		t.Fatalf("len(Catalog()) = %d, want schema 174", len(catalog))
	}
	migration := catalog[173]
	if migration.Version != 174 {
		t.Fatalf("migration 174 = %+v", migration)
	}
	for _, want := range []string{
		"ALTER TABLE mesh.policy_release_rule_fingerprint FORCE ROW LEVEL SECURITY;",
		"REVOKE ALL ON mesh.policy_release_rule_fingerprint\n    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer;",
		"BEFORE UPDATE OR DELETE ON mesh.policy_release_rule_fingerprint\nFOR EACH ROW EXECUTE FUNCTION mesh_audit.reject_immutable_change();",
		"GRANT EXECUTE ON FUNCTION mesh_ops.record_policy_release_rule_fingerprints_v1(UUID, BYTEA) TO mesh_runtime;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_policy_release_rule_fingerprints_v1(UUID) TO mesh_runtime;",
		"REVOKE ALL ON FUNCTION mesh_ops.record_policy_release_rule_fingerprints_v1(UUID, BYTEA)\n    FROM PUBLIC,",
		"REVOKE ALL ON FUNCTION mesh_ops.read_policy_release_rule_fingerprints_v1(UUID)\n    FROM PUBLIC,",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 174 lacks %q", want)
		}
	}
	if count := strings.Count(migration.SQL, "SECURITY DEFINER\nSET search_path = pg_catalog\n"); count != 2 {
		t.Errorf("schema 174 has %d definer functions pinned to pg_catalog, want 2", count)
	}
	if strings.Contains(migration.SQL, "clock_timestamp") || strings.Contains(migration.SQL, "TIMESTAMPTZ,") {
		t.Error("schema 174 must take no time from the caller and use the transaction clock")
	}
}

// Schema 179 adds the Network's Device lifetime to its interactive profile
// without rewriting any row, behind two definer functions only the runtime
// role runs.
func TestNetworkDeviceLifetime(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 179 {
		t.Fatalf("len(Catalog()) = %d, want schema 179", len(catalog))
	}
	migration := catalog[178]
	if migration.Version != 179 {
		t.Fatalf("migration 179 = %+v", migration)
	}
	for _, want := range []string{
		"ADD COLUMN device_lifetime_seconds BIGINT,",
		"ADD COLUMN device_never_expires BOOLEAN NOT NULL DEFAULT FALSE,",
		"device_lifetime_seconds BETWEEN 3600 AND 15552000",
		"NOT (device_never_expires AND device_lifetime_seconds IS NOT NULL)",
		"'network.read', p_evaluated_at",
		"'network.update', p_evaluated_at",
		"node_lifetime_seconds = v_mirror,",
		"updated_at = pg_catalog.transaction_timestamp()",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_network_device_lifetime_v1(",
		"GRANT EXECUTE ON FUNCTION mesh_ops.set_network_device_lifetime_v1(",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 179 lacks %q", want)
		}
	}
	if count := strings.Count(migration.SQL, "SECURITY DEFINER\nSET search_path = pg_catalog\n"); count != 2 {
		t.Errorf("schema 179 has %d definer functions pinned to pg_catalog, want 2", count)
	}
	// No row is rewritten, so no authority evidence is owed, and no time
	// other than the database's is used.
	for _, forbidden := range []string{"\nUPDATE ", "\nINSERT ", "clock_timestamp", "GREATEST", "OWNER TO", "BYPASSRLS",
		"TO mesh_worker", "TO mesh_observer", "DISABLE TRIGGER", "DROP "} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 179 must not contain %q", forbidden)
		}
	}
}

// Schema 180 lets device.manage extend an expired member Device within fixed
// bounds, on the database clock, through one definer function.
func TestDeviceExpiryExtension(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 180 {
		t.Fatalf("len(Catalog()) = %d, want schema 180", len(catalog))
	}
	migration := catalog[179]
	if migration.Version != 180 {
		t.Fatalf("migration 180 = %+v", migration)
	}
	for _, want := range []string{
		"p_extension_seconds NOT BETWEEN 3600 AND 604800",
		"'device.manage', p_evaluated_at",
		"v_device.ownership <> 'member'",
		"v_device.expires_at > v_now + INTERVAL '1 day'",
		"v_expires_at <= v_device.expires_at",
		"v_now TIMESTAMPTZ := pg_catalog.transaction_timestamp();",
		"inventory_revision = revision.inventory_revision + 1,",
		"GRANT EXECUTE ON FUNCTION mesh_ops.extend_device_v1(",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 180 lacks %q", want)
		}
	}
	if count := strings.Count(migration.SQL, "SECURITY DEFINER\nSET search_path = pg_catalog\n"); count != 1 {
		t.Errorf("schema 180 has %d definer functions pinned to pg_catalog, want 1", count)
	}
	for _, forbidden := range []string{"clock_timestamp", "GREATEST", "OWNER TO", "ALTER TABLE", "TO mesh_worker",
		"TO mesh_observer", "DROP "} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 180 must not contain %q", forbidden)
		}
	}
}

// Schema 181 replaces the 17 functions that took GREATEST(clock_timestamp(),
// p_evaluated_at) as now: each uses transaction_timestamp() for now and for
// its permission check, keeps its signature, and changes nothing else.
func TestDatabaseClockNow(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 181 {
		t.Fatalf("len(Catalog()) = %d, want schema 181", len(catalog))
	}
	migration := catalog[180]
	if migration.Version != 181 {
		t.Fatalf("migration 181 = %+v", migration)
	}
	functions := databaseClockNowFunctions
	if count := strings.Count(migration.SQL, "CREATE OR REPLACE FUNCTION mesh_ops."); count != len(functions) {
		t.Errorf("schema 181 replaces %d functions, want %d", count, len(functions))
	}
	for _, block := range strings.Split(migration.SQL, "CREATE OR REPLACE FUNCTION mesh_ops.")[1:] {
		name, _, _ := strings.Cut(block, "(")
		if !slices.Contains(functions, name) {
			t.Errorf("schema 181 replaces unexpected %s", name)
		}
		if !strings.Contains(block, "pg_catalog.transaction_timestamp()") ||
			!strings.Contains(block, "SET search_path TO 'pg_catalog'") || !strings.Contains(block, "SECURITY DEFINER") {
			t.Errorf("schema 181 %s is not a pinned definer on the transaction time", name)
		}
	}
	// A stamp on an existing row never goes below that row's own times.
	if count := strings.Count(migration.SQL, "ended_at = GREATEST(v_now, session.issued_at)"); count != 3 {
		t.Errorf("schema 181 clamps %d session ends to issued_at, want 3", count)
	}
	// The parameter remains only in each signature and its null check.
	for _, line := range strings.Split(migration.SQL, "\n") {
		if strings.Contains(line, "p_evaluated_at") && !strings.Contains(line, "p_evaluated_at timestamp with time zone") &&
			!strings.Contains(line, "p_evaluated_at IS NULL") && !strings.HasPrefix(line, "--") {
			t.Errorf("schema 181 still uses the caller's time: %q", strings.TrimSpace(line))
		}
	}
	for _, forbidden := range []string{"GREATEST(pg_catalog.clock_timestamp(), p_evaluated_at)", "OWNER TO",
		"ALTER TABLE", "DROP ", "GRANT ", "REVOKE "} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 181 must not contain %q", forbidden)
		}
	}
	if count := strings.Count(migration.SQL, "SET search_path TO 'pg_catalog'"); count != len(functions) {
		t.Errorf("schema 181 pins %d functions to pg_catalog, want %d", count, len(functions))
	}
}

// databaseClockNowFunctions are the functions schema 181 moves onto the
// transaction time.
var databaseClockNowFunctions = []string{
	"add_network_members_v1", "change_device_group_members_v1", "change_device_group_v1",
	"change_device_lifecycle_v1", "change_device_tag_v1", "change_device_tags_v1",
	"change_identity_group_members_v1", "change_identity_group_v1", "change_workspace_invitation_v1",
	"change_workspace_member_v1", "list_workspace_invitations_v1", "logout_device_v1",
	"preview_workspace_invitation_v1", "remove_network_member_v1", "remove_workspace_member_v1",
	"revoke_workspace_member_sessions_v1", "set_network_alias_ranges_v1",
}

// Schema 182 locks the Workspace row FOR NO KEY UPDATE in the 16 functions
// that locked it FOR UPDATE, and changes nothing else.
func TestWorkspaceNoKeyUpdate(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 182 {
		t.Fatalf("len(Catalog()) = %d, want schema 182", len(catalog))
	}
	migration := catalog[181]
	if migration.Version != 182 {
		t.Fatalf("migration 182 = %+v", migration)
	}
	functions := []string{
		"accept_workspace_invitation_v1", "add_network_members_v1", "assign_workspace_role_v1",
		"change_device_tag_v1", "change_identity_group_v1", "change_workspace_guardrail_v1",
		"change_workspace_invitation_v1", "change_workspace_member_v1", "change_workspace_private_interchange_v1",
		"create_network_v1", "create_network_v2", "remove_network_member_v1", "remove_workspace_member_v1",
		"rename_owned_workspace_v1", "revoke_workspace_member_sessions_v1", "revoke_workspace_role_v1",
	}
	workspaceLock := regexp.MustCompile(`FROM\s+mesh\.workspace\s+AS\s+\w+[^;]*?FOR\s+(NO KEY )?UPDATE`)
	blocks := strings.Split(migration.SQL, "CREATE OR REPLACE FUNCTION mesh_ops.")[1:]
	if len(blocks) != len(functions) {
		t.Fatalf("schema 182 replaces %d functions, want %d", len(blocks), len(functions))
	}
	for _, block := range blocks {
		name, _, _ := strings.Cut(block, "(")
		if !slices.Contains(functions, name) {
			t.Errorf("schema 182 replaces unexpected %s", name)
		}
		locks := workspaceLock.FindAllStringSubmatch(block, -1)
		if len(locks) != 1 || locks[0][1] != "NO KEY " {
			t.Errorf("schema 182 %s locks its Workspace %v, want once FOR NO KEY UPDATE", name, locks)
		}
		if !strings.Contains(block, "SECURITY DEFINER") || !strings.Contains(block, "SET search_path TO") {
			t.Errorf("schema 182 %s is not a pinned definer", name)
		}
	}
	for _, forbidden := range []string{"OWNER TO", "ALTER TABLE", "DROP ", "GRANT ", "REVOKE ", "GREATEST(pg_catalog.clock_timestamp(), p_evaluated_at)"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 182 must not contain %q", forbidden)
		}
	}
}

// Schema 183 makes the three Workspace changes that checked permission
// before locking their Workspace lock it first.
func TestWorkspaceLockBeforeAuthorize(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 183 {
		t.Fatalf("len(Catalog()) = %d, want schema 183", len(catalog))
	}
	migration := catalog[182]
	if migration.Version != 183 {
		t.Fatalf("migration 183 = %+v", migration)
	}
	blocks := strings.Split(migration.SQL, "CREATE OR REPLACE FUNCTION mesh_ops.")[1:]
	authorizers := map[string]string{
		"change_device_tag_v1":           "authorize_identity_catalog_internal_v1(",
		"change_identity_group_v1":       "authorize_identity_catalog_internal_v1(",
		"change_workspace_invitation_v1": "authorize_workspace_people_internal_v1(",
	}
	if len(blocks) != len(authorizers) {
		t.Fatalf("schema 183 replaces %d functions, want %d", len(blocks), len(authorizers))
	}
	const lock = "PERFORM 1 FROM mesh.workspace AS workspace WHERE workspace.id = v_locked FOR NO KEY UPDATE;"
	for _, block := range blocks {
		name, _, _ := strings.Cut(block, "(")
		authorizer, ok := authorizers[name]
		if !ok {
			t.Errorf("schema 183 replaces unexpected %s", name)
			continue
		}
		lockAt, authorizeAt := strings.Index(block, lock), strings.Index(block, authorizer)
		if strings.Count(block, "FOR NO KEY UPDATE") != 1 || lockAt < 0 || authorizeAt < 0 || lockAt > authorizeAt {
			t.Errorf("schema 183 %s does not lock its Workspace once, before %s", name, authorizer)
		}
		if !strings.Contains(block, "mesh_ops.session_bound_to_workspace_v1(p_session_public_id, v_locked)") {
			t.Errorf("schema 183 %s locks a Workspace its session is not bound to", name)
		}
		// A tag or group update or deletion still locks no Workspace row.
		createOnly := strings.Contains(block, "IF p_operation = 'create' THEN\n        v_locked :=")
		if (name != "change_workspace_invitation_v1") != createOnly {
			t.Errorf("schema 183 %s locks its Workspace for the wrong operations", name)
		}
	}
	for _, forbidden := range []string{"OWNER TO", "ALTER TABLE", "DROP ", "GRANT ", "REVOKE ",
		"GREATEST(pg_catalog.clock_timestamp(), p_evaluated_at)"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 183 must not contain %q", forbidden)
		}
	}
}

// Schema 184 makes the three permission resolvers lock the Workspace row
// before the statement that locks the caller's session.
func TestResolverWorkspaceFirst(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 184 {
		t.Fatalf("len(Catalog()) = %d, want schema 184", len(catalog))
	}
	migration := catalog[183]
	if migration.Version != 184 {
		t.Fatalf("migration 184 = %+v", migration)
	}
	resolvers := []string{"resolve_network_permission_v1", "resolve_network_permission_v2", "resolve_workspace_permission_v1"}
	blocks := strings.Split(migration.SQL, "CREATE OR REPLACE FUNCTION mesh_ops.")[1:]
	if len(blocks) != len(resolvers) {
		t.Fatalf("schema 184 replaces %d functions, want %d", len(blocks), len(resolvers))
	}
	const lock = "PERFORM 1 FROM mesh.workspace AS workspace\n    WHERE workspace.public_id = p_workspace_public_id\n    FOR SHARE;"
	for _, block := range blocks {
		name, _, _ := strings.Cut(block, "(")
		if !slices.Contains(resolvers, name) {
			t.Errorf("schema 184 replaces unexpected %s", name)
		}
		lockAt, sessionAt := strings.Index(block, lock), strings.Index(block, "FROM mesh.account_session AS session")
		if strings.Count(block, lock) != 1 || lockAt < 0 || sessionAt < 0 || lockAt > sessionAt {
			t.Errorf("schema 184 %s does not lock the Workspace once, before the session", name)
		}
	}
	for _, forbidden := range []string{"OWNER TO", "ALTER TABLE", "DROP ", "GRANT ", "REVOKE "} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 184 must not contain %q", forbidden)
		}
	}
}

// Schema 185 queues the Resource of a removed Device and lets only the
// worker role retire it once nothing uses it.
func TestResourceDeviceRemoval(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 185 {
		t.Fatalf("len(Catalog()) = %d, want schema 185", len(catalog))
	}
	migration := catalog[184]
	if migration.Version != 185 {
		t.Fatalf("migration 185 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE TABLE mesh_ops.resource_device_removal",
		"ALTER TABLE mesh_ops.resource_device_removal FORCE ROW LEVEL SECURITY;",
		"WHEN (NEW.state IN ('revoked', 'deleted') AND OLD.state NOT IN ('revoked', 'deleted'))",
		"FOR UPDATE SKIP LOCKED;",
		"IF mesh_ops.resource_retirement_blocked_internal_v1(v_resource.id) THEN",
		"AND release.state = 'active'",
		"AND resource_group.active_definition_version = definition.definition_version",
		"SET state = 'superseded'",
		"'resource.retired',",
		"'system.reconcile',",
		"GRANT EXECUTE ON FUNCTION mesh_ops.list_resource_device_removals_v1(UUID, TIMESTAMPTZ, UUID, INTEGER) TO mesh_worker;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.prepare_resource_device_removal_v1(UUID, UUID, UUID) TO mesh_worker;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.finalize_resource_device_removal_v1(UUID, UUID, UUID, JSONB) TO mesh_worker;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 185 lacks %q", want)
		}
	}
	for _, forbidden := range []string{"TO mesh_runtime", "OWNER TO", "DROP ", "clock_timestamp",
		"GREATEST(pg_catalog.clock_timestamp(), p_evaluated_at)"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 185 must not contain %q", forbidden)
		}
	}
}

// Schema 186 supersedes the Device target of a Resource deleted by hand and
// lets the retirement worker tell a Resource in use apart.
func TestResourceDeleteSupersedesTarget(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 186 {
		t.Fatalf("len(Catalog()) = %d, want schema 186", len(catalog))
	}
	migration := catalog[185]
	if migration.Version != 186 {
		t.Fatalf("migration 186 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE OR REPLACE FUNCTION mesh_ops.transition_resource_lifecycle_v1(",
		"IF p_target_state = 'deleted' THEN\n        UPDATE mesh.resource_device_target AS target\n        SET state = 'superseded'",
		"CREATE OR REPLACE FUNCTION mesh_ops.prepare_resource_device_removal_v1(",
		`v_blocked CONSTANT JSONB := '{"changed":false,"blocked":true,"events":[]}'::JSONB;`,
		"CREATE OR REPLACE FUNCTION mesh_ops.read_resource_v2(",
		"CREATE OR REPLACE FUNCTION mesh_ops.list_resources_v1(",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 186 lacks %q", want)
		}
	}
	if count := strings.Count(migration.SQL, "AND (target.state = 'active' OR resource.state = 'deleted')"); count != 2 {
		t.Errorf("schema 186 lets %d readers return deleted Resources, want 2", count)
	}
	if count := strings.Count(migration.SQL, "RETURN v_blocked;"); count != 2 {
		t.Errorf("schema 186 answers blocked %d times, want 2", count)
	}
	for _, forbidden := range []string{"OWNER TO", "DROP ", "GRANT ", "REVOKE ", "ALTER TABLE"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 186 must not contain %q", forbidden)
		}
	}
}

// Schema 187 keeps overlay and alias pools inside the client overlay frame.
func TestSchema187AddressPoolFrame(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 187 {
		t.Fatalf("len(Catalog()) = %d, want schema 187", len(catalog))
	}
	migration := catalog[186]
	if migration.Version != 187 {
		t.Fatalf("migration 187 = %+v", migration)
	}
	for _, want := range []string{
		"ADD CONSTRAINT address_pool_frame_check",
		"purpose = 'workspace_service'",
		"prefix <<= '100.64.0.0/10'::CIDR",
		"prefix <<= '198.18.0.0/15'::CIDR",
		"prefix <<= 'fd00::/8'::CIDR",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 187 lacks %q", want)
		}
	}
}

// Schema 188 adds Network Sites, their routers and route advertisements.
func TestSchema188NetworkSites(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 188 {
		t.Fatalf("len(Catalog()) = %d, want schema 188", len(catalog))
	}
	migration := catalog[187]
	if migration.Version != 188 {
		t.Fatalf("migration 188 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE TABLE mesh.network_site (",
		"CREATE TABLE mesh.network_site_router (",
		"CREATE TABLE mesh.device_route_advertisement (",
		"p_permission NOT IN ('route.read', 'route.approve', 'route.withdraw')",
		"CREATE FUNCTION mesh_ops.list_sites_v1(",
		"CREATE FUNCTION mesh_ops.change_site_v1(",
		"CREATE FUNCTION mesh_ops.change_site_router_v1(",
		"capture_authority_mutation('network_site', 'public_id')",
		"ERRCODE = 'MTS05'",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 188 lacks %q", want)
		}
	}
}

// Schema 189 stores Access Rules whose destination is a Site.
func TestSchema189SiteRouteRules(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 189 {
		t.Fatalf("len(Catalog()) = %d, want schema 189", len(catalog))
	}
	migration := catalog[188]
	if migration.Version != 189 {
		t.Fatalf("migration 189 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE TABLE mesh.compiled_policy_route_rule (",
		"CREATE FUNCTION mesh_ops.attach_policy_route_rules_v1(",
		"CREATE FUNCTION mesh_ops.release_route_overlap_internal_v1(",
		"CREATE FUNCTION mesh_ops.read_policy_sites_v1(",
		"CREATE OR REPLACE FUNCTION mesh_ops.change_site_v1(",
		"ERRCODE = 'MTS06'", "ERRCODE = 'MTS07'",
		"capture_authority_mutation('compiled_policy_route_rule', 'public_id')",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 189 lacks %q", want)
		}
	}
}

// Schema 190 stores the subnets a Device offers to forward.
func TestSchema190DeviceRouteOffer(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 190 {
		t.Fatalf("len(Catalog()) = %d, want schema 190", len(catalog))
	}
	migration := catalog[189]
	if migration.Version != 190 {
		t.Fatalf("migration 190 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.report_device_route_offer_v1(",
		"mesh_ops.advertised_prefixes_valid_internal_v1(p_prefixes)",
		"mesh_ops.advance_site_revisions_internal_v1(v_workspace, v_network)",
		"GRANT EXECUTE ON FUNCTION mesh_ops.report_device_route_offer_v1(BYTEA, BYTEA, CIDR[], UUID) TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 190 lacks %q", want)
		}
	}
}

// Schema 191 lets maps read a Network's subnet routes.
func TestSchema191MapNetworkRoutes(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 191 {
		t.Fatalf("len(Catalog()) = %d, want schema 191", len(catalog))
	}
	migration := catalog[190]
	if migration.Version != 191 {
		t.Fatalf("migration 191 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.load_map_network_sites_v1(p_limit INTEGER)",
		"CREATE FUNCTION mesh_ops.load_map_network_site_routers_v1(p_limit INTEGER)",
		"CREATE FUNCTION mesh_ops.load_map_network_route_rules_v1(p_policy_revision BIGINT, p_limit INTEGER)",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_map_network_route_rules_v1(BIGINT, INTEGER) TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 191 lacks %q", want)
		}
	}
}

// Schema 192 lets the Console read what each Device offers to forward.
func TestSchema192ConsoleDeviceOffers(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 192 {
		t.Fatalf("len(Catalog()) = %d, want schema 192", len(catalog))
	}
	migration := catalog[191]
	if migration.Version != 192 {
		t.Fatalf("migration 192 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.console_device_item_internal_v2(p_device mesh.device, p_offer_limit INTEGER)",
		"mesh_ops.console_device_item_internal_v2(page, 16)",
		"mesh_ops.console_device_item_internal_v2(v_device, 256)",
		"mesh_ops.authorize_console_device_read_internal_v1(",
		"FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer;",
		") TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 192 lacks %q", want)
		}
	}
	for _, forbidden := range []string{"INSERT ", "UPDATE ", "DELETE ", "ALTER TABLE", "DROP "} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 192 is read-only but contains %q", forbidden)
		}
	}
}

// Schema 193 lets the worker elect each Site's primary router.
func TestSchema193SitePrimaryElection(t *testing.T) {
	t.Parallel()
	migration := Catalog()[192]
	if migration.Version != 193 {
		t.Fatalf("migration 193 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE TABLE mesh.site_primary (",
		"capture_authority_mutation('site_primary', 'public_id')",
		"GRANT EXECUTE ON FUNCTION mesh_ops.list_site_elections_v1(UUID, UUID, INTEGER) TO mesh_worker;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.prepare_site_primary_v1(UUID, UUID, BIGINT, UUID, TEXT, UUID) TO mesh_worker;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.finalize_site_primary_v1(UUID, UUID, UUID, TEXT, JSONB) TO mesh_worker;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_map_network_sites_v2(INTEGER) TO mesh_runtime;",
		"'site.primary_changed',",
		"'system.reconcile',",
		"'network.revision.advanced',",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 193 lacks %q", want)
		}
	}
	if strings.Contains(migration.SQL, "GRANT EXECUTE ON FUNCTION mesh_ops.prepare_site_primary_v1(UUID, UUID, BIGINT, UUID, TEXT, UUID) TO mesh_runtime") {
		t.Error("the runtime role may elect primaries")
	}
}

// Schema 194 lets a Site's readers see its elected primary and history.
func TestSchema194SitePrimaryReads(t *testing.T) {
	t.Parallel()
	migration := Catalog()[193]
	if migration.Version != 194 {
		t.Fatalf("migration 194 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.read_site_v2(",
		"CREATE FUNCTION mesh_ops.list_site_primary_changes_v1(",
		"p_workspace_public_id, p_network_public_id, 'route.read'",
		"AND event.target_kind = 'site_primary' AND event.action = 'site.primary_changed'",
		"p_limit NOT BETWEEN 1 AND 50",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 194 lacks %q", want)
		}
	}
	if strings.Count(migration.SQL, ") TO mesh_runtime;") != 2 || strings.Contains(migration.SQL, "TO mesh_worker") {
		t.Error("schema 194 grants other than the runtime role")
	}
}

func TestMigration195NamesMapSites(t *testing.T) {
	t.Parallel()
	migration := Catalog()[194]
	if migration.Version != 195 {
		t.Fatalf("migration 195 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.load_map_network_sites_v3(p_limit INTEGER)",
		"FROM mesh_ops.load_map_network_sites_v2(p_limit) AS sites",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_map_network_sites_v3(INTEGER) TO mesh_runtime;",
		"FROM PUBLIC, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 195 lacks %q", want)
		}
	}
}

func TestMigration196AllowsUniqueLocalSites(t *testing.T) {
	t.Parallel()
	migration := Catalog()[195]
	if migration.Version != 196 {
		t.Fatalf("migration 196 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE OR REPLACE FUNCTION mesh_ops.site_prefixes_valid_internal_v1(p_prefixes CIDR[])",
		"CREATE OR REPLACE FUNCTION mesh_ops.advertised_prefixes_valid_internal_v1(p_prefixes CIDR[])",
		"OR prefix && 'fd00::/48'::CIDR)",
		"ERRCODE = 'MTS09'",
		"BEFORE INSERT OR UPDATE OF prefixes ON mesh.network_site",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 196 lacks %q", want)
		}
	}
	if strings.Contains(migration.SQL, "'fd00::/8'") {
		t.Error("schema 196 still refuses all of fd00::/8")
	}
}

func TestMigration197ExplainsSiteAddresses(t *testing.T) {
	t.Parallel()
	migration := Catalog()[196]
	if migration.Version != 197 {
		t.Fatalf("migration 197 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.explain_site_access_v1(",
		"'policy.explain', p_evaluated_at",
		"CREATE FUNCTION mesh_ops.explain_site_rules_internal_v1(",
		"WHERE router.site_id = p_site_id AND router.device_id = p_source_id",
		"'route.read', p_evaluated_at",
		"AND prefix >>= p_destination_address",
		"'selector_kind', 'site'",
		") TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 197 lacks %q", want)
		}
	}
}

func TestMigration198ListsSiteEdges(t *testing.T) {
	t.Parallel()
	migration := Catalog()[197]
	if migration.Version != 198 {
		t.Fatalf("migration 198 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.site_graph_edges_internal_v1(",
		"CREATE FUNCTION mesh_ops.read_access_graph_v3(",
		"FROM mesh_ops.read_access_graph_v2(",
		"ERRCODE = 'MTA01'",
		"'route.read', p_evaluated_at",
		"WHERE router.site_id = edge.destination_site_id AND router.device_id = edge.source_device_id",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 198 lacks %q", want)
		}
	}
}

func TestMigration199RecordsSiteEdges(t *testing.T) {
	t.Parallel()
	migration := Catalog()[198]
	if migration.Version != 199 {
		t.Fatalf("migration 199 = %+v", migration)
	}
	for _, want := range []string{
		"ADD COLUMN destination_site_public_id UUID",
		"CREATE FUNCTION mesh_ops.access_edges_internal_v2(",
		"CREATE OR REPLACE FUNCTION mesh_ops.record_access_edges_v1(",
		"FROM mesh_ops.access_edges_internal_v2(v_workspace_id, v_network_id, v_policy_revision, v_now)",
		"AND (p_include_sites OR edge.selector_kind <> 'site')",
		"p_protocol, p_after_edge_key, p_limit, FALSE)",
		"CREATE FUNCTION mesh_ops.read_access_graph_history_v2(",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 199 lacks %q", want)
		}
	}
}

func TestMigration200StoresOffersInOneStatement(t *testing.T) {
	t.Parallel()
	migration := Catalog()[199]
	if migration.Version != 200 {
		t.Fatalf("migration 200 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.report_device_route_offer_v2(",
		"FROM mesh_ops.resolve_map_session_scope(p_machine_fingerprint, p_node_key)",
		"CREATE TRIGGER device_drop_route_offer",
		"NEW.state NOT IN ('active', 'suspended')",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 200 lacks %q", want)
		}
	}
}

func TestMigration201AddsExitPools(t *testing.T) {
	t.Parallel()
	migration := Catalog()[200]
	if migration.Version != 201 {
		t.Fatalf("migration 201 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE TABLE mesh.network_exit_pool (",
		"CREATE TABLE mesh.network_exit_node (",
		"CONSTRAINT network_exit_node_device_key UNIQUE (device_id)",
		"CREATE TABLE mesh.device_exit_offer (",
		"CREATE TRIGGER device_drop_exit_offer",
		"'168.63.129.16/32'",
		"p_address <<= '2000::/3'::INET",
		"CREATE FUNCTION mesh_ops.change_exit_pool_v1(",
		"CREATE FUNCTION mesh_ops.change_exit_node_v1(",
		"ERRCODE = 'MTX05'",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 201 lacks %q", want)
		}
	}
	if strings.Contains(migration.SQL, "network_site (") {
		t.Error("schema 201 changes Site tables")
	}
	// The SQL guard holds the same set as Go's shared/internet.
	for _, prefix := range internet.Excluded() {
		if !strings.Contains(migration.SQL, "'"+prefix.String()+"'") {
			t.Errorf("schema 201's Internet guard lacks %s", prefix)
		}
	}
}

func TestMigration202StoresExitRules(t *testing.T) {
	t.Parallel()
	migration := Catalog()[201]
	if migration.Version != 202 {
		t.Fatalf("migration 202 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE TABLE mesh.compiled_policy_exit_rule (",
		"CREATE FUNCTION mesh_ops.attach_policy_exit_rules_v1(",
		"FROM mesh.compiled_policy_route_rule AS route_rule",
		"CREATE FUNCTION mesh_ops.read_policy_exit_pools_v1(",
		"ERRCODE = 'MTX06'",
		"CREATE FUNCTION mesh_ops.read_policy_simulation_baseline_v6(",
		"CREATE FUNCTION mesh_ops.read_active_policy_v4(",
		"'exit_pool'::TEXT AS selector_kind",
		"FROM mesh.compiled_policy_exit_rule AS rule",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 202 lacks %q", want)
		}
	}
	// The three rule counts, change_exit_pool_v1 and the Identity Group
	// member change: nothing else is replaced.
	if strings.Count(migration.SQL, "CREATE OR REPLACE FUNCTION mesh_ops.") != 5 ||
		!strings.Contains(migration.SQL, "CREATE OR REPLACE FUNCTION mesh_ops.change_identity_group_members_v1") ||
		strings.Count(migration.SQL, "AND rule.source_identity_group_id = v_group.id") != 3 {
		t.Error("schema 202 replaces unexpected functions, or the member change misses a rule kind")
	}
}

func TestMigration203ReportsExitOffers(t *testing.T) {
	t.Parallel()
	migration := Catalog()[202]
	if migration.Version != 203 {
		t.Fatalf("migration 203 = %+v", migration)
	}
	for _, want := range []string{
		"ADD COLUMN public_id UUID NOT NULL",
		"CREATE TRIGGER device_exit_offer_authority_mutation",
		"CREATE FUNCTION mesh_ops.report_device_exit_offer_v1(",
		"CREATE FUNCTION mesh_ops.report_device_exit_offer_v2(",
		"FROM mesh_ops.resolve_map_session_scope(p_machine_fingerprint, p_node_key)",
		"FROM mesh.network_exit_node AS exit_node",
		"GRANT EXECUTE ON FUNCTION mesh_ops.report_device_exit_offer_v2(BYTEA, BYTEA, BOOLEAN, UUID) TO mesh_runtime",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 203 lacks %q", want)
		}
	}
	if strings.Contains(migration.SQL, "report_device_exit_offer_v1(BYTEA, BYTEA, BOOLEAN, UUID) TO mesh_runtime") {
		t.Error("schema 203 grants the scope-bound v1 to the runtime role")
	}
}

func TestMigration204ElectsExitPoolPrimaries(t *testing.T) {
	t.Parallel()
	migration := Catalog()[203]
	if migration.Version != 204 {
		t.Fatalf("migration 204 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE TABLE mesh.exit_pool_primary (",
		"CREATE FUNCTION mesh_ops.list_exit_pool_elections_v1(",
		"CREATE FUNCTION mesh_ops.prepare_exit_pool_primary_v1(",
		"CREATE FUNCTION mesh_ops.finalize_exit_pool_primary_v1(",
		"JOIN mesh.device_exit_offer AS offer ON offer.device_id = exit_node.device_id AND offer.offered",
		"'exit_pool.primary_changed'",
		"CREATE FUNCTION mesh_ops.read_exit_pool_v2(",
		"CREATE FUNCTION mesh_ops.list_exit_pool_primary_changes_v1(",
		"GRANT EXECUTE ON FUNCTION mesh_ops.prepare_exit_pool_primary_v1(UUID, UUID, BIGINT, UUID, TEXT, UUID) TO mesh_worker",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 204 lacks %q", want)
		}
	}
	for _, refused := range []string{"network_site_router", "site_primary AS", "TO mesh_runtime;\n-- Only"} {
		if strings.Contains(migration.SQL, refused) {
			t.Errorf("schema 204 holds %q", refused)
		}
	}
}

func TestMigration205ReadsNetworkExitsForMaps(t *testing.T) {
	t.Parallel()
	migration := Catalog()[204]
	if migration.Version != 205 {
		t.Fatalf("migration 205 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.load_map_network_exit_pools_v1(p_limit INTEGER)",
		"CREATE FUNCTION mesh_ops.load_map_network_exit_nodes_v1(p_limit INTEGER)",
		"CREATE FUNCTION mesh_ops.load_map_network_exit_rules_v1(p_policy_revision BIGINT, p_limit INTEGER)",
		"LEFT JOIN mesh.exit_pool_primary AS elected",
		"LEFT JOIN mesh.device_exit_offer AS offer ON offer.device_id = exit_node.device_id",
		"JOIN mesh.compiled_policy_exit_rule AS rule ON rule.policy_release_id = release.id",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_map_network_exit_rules_v1(BIGINT, INTEGER) TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 205 lacks %q", want)
		}
	}
	if strings.Contains(migration.SQL, "TO mesh_worker") {
		t.Error("schema 205 grants a map reader to the worker role")
	}
}

func TestMigration206ExplainsExitAccess(t *testing.T) {
	t.Parallel()
	migration := Catalog()[205]
	if migration.Version != 206 {
		t.Fatalf("migration 206 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.explain_exit_rules_internal_v1(",
		"CREATE FUNCTION mesh_ops.explain_address_access_v1(",
		"IF v_site_id IS NULL AND mesh_ops.internet_address_internal_v1(p_destination_address) THEN",
		"WHERE exit_node.pool_id = p_pool_id AND exit_node.device_id = p_source_id",
		"'selector_kind', 'exit_pool',",
		"'policy.explain', p_evaluated_at",
		"'route.read', p_evaluated_at",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 206 lacks %q", want)
		}
	}
	if strings.Contains(migration.SQL, "TO mesh_worker") ||
		!strings.Contains(migration.SQL, "FROM PUBLIC, mesh_runtime, mesh_worker") {
		t.Error("schema 206 grants the rule reader or the explanation to the wrong roles")
	}
}

func TestMigration207ListsExitEdges(t *testing.T) {
	t.Parallel()
	migration := Catalog()[206]
	if migration.Version != 207 {
		t.Fatalf("migration 207 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.exit_graph_edges_internal_v1(",
		"CREATE FUNCTION mesh_ops.read_access_graph_v4(",
		"FROM mesh_ops.read_access_graph_v3(",
		"WHERE exit_node.pool_id = edge.destination_exit_pool_id AND exit_node.device_id = edge.source_device_id",
		"'exit:' || rule.public_id::TEXT || ':' || source.public_id::TEXT",
		"'selector_kind', 'exit_pool',",
		"'kind', 'exit_pool', 'id', exit_pool.public_id,",
		"ERRCODE = 'MTA01'",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 207 lacks %q", want)
		}
	}
	if strings.Contains(migration.SQL, "network_site") || strings.Contains(migration.SQL, "TO mesh_worker") {
		t.Error("schema 207 reads Sites again or grants the worker role")
	}
}

func TestMigration208RecordsExitEdges(t *testing.T) {
	t.Parallel()
	migration := Catalog()[207]
	if migration.Version != 208 {
		t.Fatalf("migration 208 = %+v", migration)
	}
	for _, want := range []string{
		"ADD COLUMN destination_exit_pool_public_id UUID;",
		"CREATE FUNCTION mesh_ops.access_edges_internal_v3(",
		"FROM mesh_ops.access_edges_internal_v2(p_workspace_id, p_network_id, p_policy_revision, p_now) AS edge;",
		"SELECT * FROM mesh_ops.access_edges_internal_v3(v_workspace_id, v_network_id, v_policy_revision, v_now)",
		"'access-edge/v1', 'exit_pool', exit_edge.rule_id::TEXT",
		"CREATE OR REPLACE FUNCTION mesh_ops.record_access_edges_v1(",
		"CREATE FUNCTION mesh_ops.read_access_graph_history_internal_v2(",
		"AND (p_include_exits OR edge.selector_kind <> 'exit_pool')",
		"p_protocol, p_after_edge_key, p_limit, TRUE, FALSE)",
		"CREATE FUNCTION mesh_ops.read_access_graph_history_v3(",
		"DROP FUNCTION mesh_ops.read_access_graph_history_internal_v1(",
		"VALIDATE CONSTRAINT access_edge_history_kind_check",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 208 lacks %q", want)
		}
	}
	if strings.Contains(migration.SQL, "TO mesh_worker") {
		t.Error("schema 208 grants the worker role")
	}
}

func TestMigration209ReadsConsoleDeviceAddresses(t *testing.T) {
	t.Parallel()
	migration := Catalog()[208]
	if migration.Version != 209 {
		t.Fatalf("migration 209 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.read_console_device_v3(",
		"v_result := mesh_ops.read_console_device_v2(",
		"IF v_result IS NULL OR NOT v_result ? 'device' THEN",
		"JOIN mesh.node_address_lease AS lease",
		"lease.state = 'active' AND lease.lease_role = 'primary'",
		"AND device.state IN ('active', 'suspended') AND device.deleted_at IS NULL",
		"AND device.expires_at > p_evaluated_at",
		") TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 209 lacks %q", want)
		}
	}
	if strings.Contains(migration.SQL, "TO mesh_worker") {
		t.Error("schema 209 grants the Console read to the worker role")
	}
}

func TestMigration210SpreadsExitPools(t *testing.T) {
	t.Parallel()
	migration := Catalog()[209]
	if migration.Version != 210 {
		t.Fatalf("migration 210 = %+v", migration)
	}
	for _, want := range []string{
		"ADD COLUMN mode TEXT NOT NULL DEFAULT 'failover'",
		"(mode <> 'spread' OR spread_salt IS NOT NULL)",
		"CREATE TABLE mesh.exit_pool_serving (",
		"capture_authority_mutation('exit_pool_serving', 'public_id')",
		"CREATE FUNCTION mesh_ops.change_exit_pool_v2(",
		"COALESCE(spread_salt, p_spread_salt)",
		"SET previous_device_ids = device_ids, device_ids = '{}'::BIGINT[], generation = generation + 1,",
		"'serving_previous', CASE WHEN v_pool.previous_device_ids IS NULL",
		"IF mesh_ops.exit_pool_rule_count_internal_v1(v_pool.id) > 0 THEN",
		"CREATE FUNCTION mesh_ops.read_exit_pool_v3(",
		"CREATE FUNCTION mesh_ops.list_exit_pool_elections_v2(",
		"CREATE FUNCTION mesh_ops.prepare_exit_pool_serving_v1(",
		"IF v_pool.state <> 'active' OR v_pool.mode <> 'spread' THEN",
		"'exit_pool.serving_changed',",
		"CREATE FUNCTION mesh_ops.load_map_network_exit_pools_v2(",
		"GRANT EXECUTE ON FUNCTION mesh_ops.prepare_exit_pool_serving_v1(UUID, UUID, BIGINT, UUID[], TEXT, UUID)\n    TO mesh_worker;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 210 lacks %q", want)
		}
	}
	// The salt never leaves for the Console: only the map loader returns it.
	if strings.Count(migration.SQL, "exit_pool.spread_salt") != 1 ||
		!strings.Contains(migration.SQL, "CASE WHEN exit_pool.mode = 'spread' THEN exit_pool.spread_salt END") {
		t.Error("schema 210 returns the salt outside the map loader")
	}
}

func TestMigration211TurnsCaptiveWindowsOff(t *testing.T) {
	t.Parallel()
	migration := Catalog()[210]
	if migration.Version != 211 {
		t.Fatalf("migration 211 = %+v", migration)
	}
	for _, want := range []string{
		"ADD COLUMN captive_windows TEXT NOT NULL DEFAULT 'allowed'",
		"CHECK (captive_windows IN ('allowed', 'off'))",
		"CREATE FUNCTION mesh_ops.change_exit_pool_v3(",
		"v_captive := COALESCE(p_captive_windows, v_pool.captive_windows);",
		"AND v_pool.captive_windows = v_captive THEN",
		"'captive_windows', v_pool.captive_windows, 'previous_captive_windows', v_previous_captive,",
		"CREATE FUNCTION mesh_ops.change_exit_node_v3(",
		"CREATE FUNCTION mesh_ops.list_exit_pools_v3(",
		"CREATE FUNCTION mesh_ops.read_exit_pool_v4(",
		"CREATE FUNCTION mesh_ops.load_map_network_exit_pool_captive_v1(p_limit INTEGER)",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_map_network_exit_pool_captive_v1(INTEGER) TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 211 lacks %q", want)
		}
	}
	// A rollback Core's change_exit_pool_v2 keeps the stored setting.
	if strings.Contains(migration.SQL, "CREATE OR REPLACE FUNCTION mesh_ops.change_exit_pool_v2") {
		t.Error("schema 211 replaces change_exit_pool_v2")
	}
}

func TestMigration212AuditsCaptiveWindows(t *testing.T) {
	t.Parallel()
	migration := Catalog()[211]
	if migration.Version != 212 {
		t.Fatalf("migration 212 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE TABLE mesh_ops.device_captive_window (",
		"CONSTRAINT device_captive_window_once_uidx UNIQUE (workspace_id, network_id, device_public_id, window_id)",
		"capture_authority_mutation('device_captive_window', 'public_id')",
		"'format', 'device-captive-window/v1',",
		"AND captive.recorded_at > v_now - INTERVAL '1 day') >= 48 THEN",
		"'device.captive_window', 'system.reconcile', NULL::UUID, NULL::BYTEA,",
		"GRANT EXECUTE ON FUNCTION mesh_ops.prune_device_captive_windows_v1(UUID, INTEGER) TO mesh_worker;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 212 lacks %q", want)
		}
	}
	// The portal's address never reaches Core.
	for _, never := range []string{"portal", "host_name", "location"} {
		if strings.Contains(strings.SplitN(migration.SQL, "CREATE TABLE", 2)[1], "'"+never) {
			t.Errorf("schema 212 records %q", never)
		}
	}
}

func TestMigration213AddsNetworkDNSZones(t *testing.T) {
	t.Parallel()
	migration := Catalog()[212]
	if migration.Version != 213 {
		t.Fatalf("migration 213 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE TABLE mesh.network_dns_zone (",
		"ON mesh.network_dns_zone (workspace_id, network_id, domain)\n    WHERE state = 'active';",
		"capture_authority_mutation('network_dns_zone', 'public_id')",
		"p_permission NOT IN ('network.read', 'dns.manage')",
		"CREATE TRIGGER device_group_not_used_by_dns_zone",
		"AND device.public_id = (v_item ->> 'device_id')::UUID AND device.deleted_at IS NULL",
		"CREATE TRIGGER network_exit_node_not_dns_resolver",
		"RAISE EXCEPTION USING ERRCODE = 'MTZ06',",
		"SET network_revision = revision.network_revision + 1, dns_revision = revision.dns_revision + 1,",
		"GRANT EXECUTE ON FUNCTION mesh_ops.change_dns_zone_v1(",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 213 lacks %q", want)
		}
	}
	// DNS zones never count as rules of a Device Group.
	if strings.Contains(migration.SQL, "device_group_rule_count_internal_v1") {
		t.Error("schema 213 changes the Device Group rule count")
	}
	// Only the runtime role reads and changes zones.
	if strings.Contains(migration.SQL, "TO mesh_worker") || strings.Contains(migration.SQL, "TO mesh_observer") {
		t.Error("schema 213 grants DNS zones beyond mesh_runtime")
	}
}

func TestMigration214AddsMapDNSZoneReaders(t *testing.T) {
	t.Parallel()
	migration := Catalog()[213]
	if migration.Version != 214 {
		t.Fatalf("migration 214 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.load_map_network_dns_zones_v1(p_limit INTEGER)",
		"CREATE FUNCTION mesh_ops.load_map_network_dns_resolvers_v1(p_limit INTEGER)",
		"scoped_network_id BIGINT := mesh_ops.current_network_id();",
		"COALESCE(device.state = 'active' AND device.ownership = 'workspace', FALSE)",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_map_network_dns_zones_v1(INTEGER) TO mesh_runtime;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_map_network_dns_resolvers_v1(INTEGER) TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 214 lacks %q", want)
		}
	}
	if strings.Count(migration.SQL, "SECURITY DEFINER") != 2 ||
		strings.Count(migration.SQL, "SET search_path = pg_catalog, mesh, mesh_ops") != 2 {
		t.Error("schema 214 readers are not pinned SECURITY DEFINER functions")
	}
}

func TestMigration215AddsNetworkDNSNames(t *testing.T) {
	t.Parallel()
	migration := Catalog()[214]
	if migration.Version != 215 {
		t.Fatalf("migration 215 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE TABLE mesh.network_dns_name (",
		"ON mesh.network_dns_name (workspace_id, network_id, fqdn)\n    WHERE state = 'active';",
		"capture_authority_mutation('network_dns_name', 'public_id')",
		"(other_names = 'forward' AND mesh_ops.dns_zone_resolvers_valid_internal_v1(resolvers))",
		"AND domain <> '.' AND (other_names = 'host' OR public_class = 'private'))",
		"CREATE CONSTRAINT TRIGGER network_dns_name_placed",
		"CREATE CONSTRAINT TRIGGER network_dns_zone_names_placed",
		"DEFERRABLE INITIALLY DEFERRED",
		"'100.64.0.0/10', '198.18.0.0/15',",
		// Schema 213's change sees forward zones only and moves no name.
		"CREATE OR REPLACE FUNCTION mesh_ops.change_dns_zone_v1(",
		"RAISE EXCEPTION USING ERRCODE = CASE WHEN p_legacy THEN 'MTZ01' ELSE 'MTZ07' END,",
		"AND (NOT p_legacy OR zone.other_names = 'forward')",
		// Schema 214's map readers keep to forward zones.
		"CREATE OR REPLACE FUNCTION mesh_ops.load_map_network_dns_zones_v1(p_limit INTEGER)",
		"CREATE OR REPLACE FUNCTION mesh_ops.load_map_network_dns_resolvers_v1(p_limit INTEGER)",
		"GRANT EXECUTE ON FUNCTION mesh_ops.change_dns_zone_v2(",
		"GRANT EXECUTE ON FUNCTION mesh_ops.change_dns_names_v1(",
		"GRANT EXECUTE ON FUNCTION mesh_ops.list_dns_names_v1(",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_dns_name_v1(",
		"RAISE EXCEPTION USING ERRCODE = 'MTZ0D',",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 215 lacks %q", want)
		}
	}
	if strings.Count(migration.SQL, "AND zone.other_names = 'forward'") != 2 {
		t.Error("schema 215 does not keep both map readers to forward zones")
	}
	// Only the runtime role reads and changes names.
	if strings.Contains(migration.SQL, "TO mesh_worker") || strings.Contains(migration.SQL, "TO mesh_observer") {
		t.Error("schema 215 grants DNS names beyond mesh_runtime")
	}
}

func TestMigration216AddsMapDNSNameReaders(t *testing.T) {
	t.Parallel()
	migration := Catalog()[215]
	if migration.Version != 216 {
		t.Fatalf("migration 216 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.load_map_network_dns_zones_v2(p_limit INTEGER)",
		"CREATE FUNCTION mesh_ops.load_map_network_dns_names_v1(p_limit INTEGER)",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_map_network_dns_zones_v2(INTEGER) TO mesh_runtime;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_map_network_dns_names_v1(INTEGER) TO mesh_runtime;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.defer_dns_change_wakeup_v1(UUID) TO mesh_runtime;",
		"AND event.aggregate_kind IN ('network_dns_zone', 'network_dns_name')",
		"v_due := LEAST(COALESCE(v_due, v_now + INTERVAL '30 seconds'), v_now + INTERVAL '30 seconds');",
		"AND event.completed_at IS NULL AND event.state = 'pending' AND event.attempt_count = 0",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 216 lacks %q", want)
		}
	}
	if strings.Count(migration.SQL, "SET search_path = pg_catalog, mesh, mesh_ops") != 2 ||
		strings.Count(migration.SQL, "SECURITY DEFINER") != 3 {
		t.Error("schema 216 functions are not pinned SECURITY DEFINER functions")
	}
	if strings.Contains(migration.SQL, "TO mesh_worker") || strings.Contains(migration.SQL, "TO mesh_observer") {
		t.Error("schema 216 grants beyond mesh_runtime")
	}
}

func TestMigration217LetsDNSNamesPointAtShares(t *testing.T) {
	t.Parallel()
	migration := Catalog()[216]
	if migration.Version != 217 {
		t.Fatalf("migration 217 = %+v", migration)
	}
	for _, want := range []string{
		"ALTER TABLE mesh.network_dns_name ADD COLUMN share_public_id UUID;",
		"OR (device_public_id IS NULL AND addresses IS NULL AND share_public_id IS NOT NULL)))",
		"CREATE FUNCTION mesh_ops.change_dns_names_internal_v2(",
		"CREATE OR REPLACE FUNCTION mesh_ops.change_dns_names_v1(",
		"CREATE FUNCTION mesh_ops.change_dns_names_v2(",
		"CREATE OR REPLACE FUNCTION mesh_ops.list_dns_names_v1(",
		"CREATE FUNCTION mesh_ops.list_dns_names_v2(",
		"CREATE OR REPLACE FUNCTION mesh_ops.read_dns_name_v1(",
		"CREATE FUNCTION mesh_ops.read_dns_name_v2(",
		"CREATE OR REPLACE FUNCTION mesh_ops.load_map_network_dns_names_v1(p_limit INTEGER)",
		"      AND name.share_public_id IS NULL\n    ORDER BY name.fqdn",
		"AND (p_share_aware OR name.share_public_id IS NULL)",
		"RAISE EXCEPTION USING ERRCODE = 'MTZ10', MESSAGE = 'Share cannot be a DNS name target',",
		") NOT VALID;\nALTER TABLE mesh.network_dns_name VALIDATE CONSTRAINT network_dns_name_target_check;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 217 lacks %q", want)
		}
	}
	if strings.Contains(migration.SQL, "TO mesh_worker") || strings.Contains(migration.SQL, "TO mesh_observer") {
		t.Error("schema 217 grants beyond mesh_runtime")
	}
}

func TestMigration218AddsShareOfferServiceNames(t *testing.T) {
	t.Parallel()
	migration := Catalog()[217]
	if migration.Version != 218 {
		t.Fatalf("migration 218 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE TABLE mesh.share_offer_service_name (",
		"CONSTRAINT share_offer_service_name_ordinal_check CHECK (ordinal BETWEEN 1 AND 8),",
		"BEFORE UPDATE OR DELETE ON mesh.share_offer_service_name",
		"ALTER TABLE mesh.share_offer_service_name FORCE ROW LEVEL SECURITY;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.add_share_offer_service_names_v1(UUID, TEXT[]) TO mesh_runtime;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.list_share_offer_service_names_v1(UUID) TO mesh_runtime;",
		"WHERE zone.id = mesh_ops.dns_longest_zone_internal_v1(v_scope.workspace_id, v_scope.network_id, p_fqdn)",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 218 lacks %q", want)
		}
	}
	if strings.Count(migration.SQL, "SECURITY DEFINER") != 3 ||
		strings.Count(migration.SQL, "SET search_path = pg_catalog") != 4 {
		t.Error("schema 218 functions are not pinned")
	}
	if strings.Contains(migration.SQL, "TO mesh_worker") || strings.Contains(migration.SQL, "TO mesh_observer") {
		t.Error("schema 218 grants beyond mesh_runtime")
	}
}

func TestMigration219LetsMapsReadShareNames(t *testing.T) {
	t.Parallel()
	migration := Catalog()[218]
	if migration.Version != 219 {
		t.Fatalf("migration 219 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.load_map_network_dns_names_v2(p_limit INTEGER)",
		"           COALESCE(name.share_public_id::TEXT, '')\n    FROM mesh.network_dns_name AS name",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_map_network_dns_names_v2(INTEGER) TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 219 lacks %q", want)
		}
	}
	if strings.Contains(migration.SQL, "share_public_id IS NULL") {
		t.Error("schema 219 leaves share names out")
	}
	if strings.Count(migration.SQL, "SECURITY DEFINER") != 1 ||
		strings.Count(migration.SQL, "SET search_path = pg_catalog, mesh, mesh_ops") != 1 {
		t.Error("schema 219 function is not pinned")
	}
	if strings.Contains(migration.SQL, "TO mesh_worker") || strings.Contains(migration.SQL, "TO mesh_observer") {
		t.Error("schema 219 grants beyond mesh_runtime")
	}
}

func TestMigration220KeepsContractServiceNames(t *testing.T) {
	t.Parallel()
	migration := Catalog()[219]
	if migration.Version != 220 {
		t.Fatalf("migration 220 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE TABLE mesh.trust_contract_service_name_set (",
		"CONSTRAINT trust_contract_service_name_set_contract_uidx UNIQUE (trust_contract_id)",
		"FOR EACH ROW EXECUTE FUNCTION mesh_audit.capture_authority_mutation('trust_contract_service_name_set', 'public_id');",
		"ALTER TABLE mesh.trust_contract_service_name_set FORCE ROW LEVEL SECURITY;",
		"OR p_permission NOT IN ('share.read', 'share.offer') THEN",
		"    END IF;\n    SELECT * INTO STRICT v_contract FROM mesh.trust_contract AS contract\n    WHERE contract.id = v_scope.contract_id\n    FOR UPDATE;",
		"IF v_scope.side <> 'provider' THEN",
		"RAISE EXCEPTION USING ERRCODE = 'MTZ20', MESSAGE = 'contract service names changed';",
		"RAISE EXCEPTION USING ERRCODE = 'MTZ21', MESSAGE = 'trust contract has ended';",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_contract_service_names_v1(",
		"GRANT EXECUTE ON FUNCTION mesh_ops.replace_contract_service_names_v1(",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 220 lacks %q", want)
		}
	}
	if strings.Count(migration.SQL, "SECURITY DEFINER") != 2 {
		t.Error("schema 220 has other than two definer functions")
	}
	if strings.Contains(migration.SQL, "network_revision = revision.network_revision + 1") {
		t.Error("schema 220 advances a revision: suggestions are no part of a map")
	}
	if strings.Contains(migration.SQL, "TO mesh_worker") || strings.Contains(migration.SQL, "TO mesh_observer") {
		t.Error("schema 220 grants beyond mesh_runtime")
	}
}

func TestMigration221KeepsUnmanagedDNSGroups(t *testing.T) {
	t.Parallel()
	migration := Catalog()[220]
	if migration.Version != 221 {
		t.Fatalf("migration 221 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE TABLE mesh.network_dns_setting (",
		"CONSTRAINT network_dns_setting_network_uidx UNIQUE (workspace_id, network_id)",
		"FOR EACH ROW EXECUTE FUNCTION mesh_audit.capture_authority_mutation('network_dns_setting', 'public_id');",
		"ALTER TABLE mesh.network_dns_setting FORCE ROW LEVEL SECURITY;",
		"p_workspace_public_id, p_network_public_id, 'dns.manage'",
		"p_workspace_public_id, p_network_public_id, 'network.read'",
		"SET network_revision = revision.network_revision + 1, dns_revision = revision.dns_revision + 1,",
		"RAISE EXCEPTION USING ERRCODE = 'MTD07', MESSAGE = 'Device Group is used by DNS settings';",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_map_network_dns_unmanaged_v1() TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 221 lacks %q", want)
		}
	}
	for _, forbidden := range []string{"TO mesh_worker", "TO mesh_observer", "BYPASSRLS", "DROP "} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 221 contains %q", forbidden)
		}
	}
}

func TestMigration222SerializesDeviceDNSLabels(t *testing.T) {
	t.Parallel()
	migration := Catalog()[221]
	if migration.Version != 222 {
		t.Fatalf("migration 222 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE OR REPLACE FUNCTION mesh_ops.assign_device_dns_label_internal_v1(",
		"PERFORM pg_catalog.pg_advisory_xact_lock(",
		"'meshtransit:device_dns_label:' || p_workspace_id::TEXT || ':' || p_network_id::TEXT, 0));",
		"FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer;",
		"CREATE OR REPLACE FUNCTION mesh_ops.dns_resolver_consumers_internal_v1(",
		"FROM mesh.network_dns_setting AS setting",
		"AND unmanaged.device_group_id = ANY (v_unmanaged))));",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 222 lacks %q", want)
		}
	}
	for _, forbidden := range []string{"GRANT ", "BYPASSRLS", "DROP "} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 222 contains %q", forbidden)
		}
	}
}

func TestMigration223CountsOnlyZoneReceivers(t *testing.T) {
	t.Parallel()
	migration := Catalog()[222]
	if migration.Version != 223 {
		t.Fatalf("migration 223 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.dns_zone_receivers_v1(",
		fmt.Sprintf("OR pg_catalog.cardinality(p_device_ids) > %d THEN", distribution.DNSZoneReceiversBatch),
		"p_workspace_public_id, p_network_public_id, 'network.read'",
		"AND device.deleted_at IS NULL AND device.state = 'active'",
		"AND member.device_group_id = ANY (v_zone.distribution_group_ids)))",
		"AND unmanaged.device_group_id = ANY (v_unmanaged)));",
		") FROM PUBLIC, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer;",
		") TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 223 lacks %q", want)
		}
	}
	for _, forbidden := range []string{"BYPASSRLS", "DROP ", "ALTER TABLE"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 223 contains %q", forbidden)
		}
	}
}

// Schema 224 keeps join keys out of ordinary registration, lets only its
// own functions create gateway Devices, and keeps every reference to a
// gateway out of groups, tags, sharing, routes, exits, Sites and DNS labels.
func TestMigration224KubernetesClusters(t *testing.T) {
	t.Parallel()
	migration := Catalog()[223]
	if migration.Version != 224 {
		t.Fatalf("migration 224 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE OR REPLACE FUNCTION mesh_ops.resolve_registration_intake_scope(",
		"CREATE OR REPLACE FUNCTION mesh_ops.lock_registration_credential(",
		"CREATE OR REPLACE FUNCTION mesh_ops.lock_registration_credential_v2(",
		"AND gateway_profile.device_kind <> 'standard'",
		"IF v_gateway AND CURRENT_USER <> 'mesh_migrator' THEN",
		"LANGUAGE plpgsql\nSECURITY INVOKER\nSET search_path = pg_catalog\nAS $function$\nDECLARE\n    v_gateway BOOLEAN;",
		"v_gateway := COALESCE(mesh_ops.enrollment_profile_is_gateway_internal_v1(NEW.enrollment_profile_id), TRUE);",
		"IF NOT v_row ? v_column THEN",
		"IF p_code IS DISTINCT FROM (",
		"|| pg_catalog.decode('00', 'hex') || v_before.machine_key",
		"CREATE TRIGGER enrollment_credential_kubernetes_writer\nBEFORE INSERT OR UPDATE ON mesh.enrollment_credential",
		"CREATE UNIQUE INDEX kubernetes_replica_request_approved_ordinal_uidx",
		"WHEN (OLD.kind = 'kubernetes_gateway' OR NEW.kind = 'kubernetes_gateway')",
		"ALTER TABLE mesh.kubernetes_cluster FORCE ROW LEVEL SECURITY;",
		"ALTER TABLE mesh.kubernetes_replica_request FORCE ROW LEVEL SECURITY;",
		"OR p_key_lifetime_seconds IS NULL OR p_key_lifetime_seconds NOT BETWEEN 300 AND 3600",
		"OR p_uses IS NULL OR p_uses NOT BETWEEN 1 AND 8 THEN",
		"IF v_waiting >= 2 * v_credential.max_uses THEN",
		"completion_deadline = v_now + INTERVAL '15 minutes'",
		"state = CASE WHEN request.failed_code_attempts + 1 >= 5 THEN 'cancelled' ELSE request.state END,",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 224 lacks %q", want)
		}
	}
	for _, table := range []string{
		"device_alias_client_readiness", "network_dns_name", "exit_pool_serving", "device_alias_lease", "device_dns_label",
		"device_exit_offer", "device_group_member", "device_route_advertisement", "device_tag_assignment",
		"direct_device_endpoint", "exit_pool_primary", "network_exit_node", "network_site_router",
		"private_endpoint_route_intent", "private_endpoint_readiness", "resource_device_target", "site_primary",
	} {
		want := "CREATE TRIGGER " + table + "_kubernetes_gateway\nBEFORE INSERT OR UPDATE ON "
		if !regexp.MustCompile(want).MatchString(migration.SQL) {
			t.Errorf("schema 224 does not guard %s", table)
		}
	}
	for _, forbidden := range []string{"BYPASSRLS", "DROP TABLE", "DROP FUNCTION", "DROP COLUMN", "DROP INDEX",
		"GRANT EXECUTE ON FUNCTION mesh_ops.kubernetes_cluster_grant_internal_v1"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 224 contains %q", forbidden)
		}
	}
}

// Schema 225 writes gateway Devices only through a migrator-owned function,
// completes only an approved request within its deadline whose key is not
// revoked, and never counts the key's use twice.
func TestMigration225KubernetesReplicaCompletion(t *testing.T) {
	t.Parallel()
	migration := Catalog()[224]
	if migration.Version != 225 {
		t.Fatalf("migration 225 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE OR REPLACE FUNCTION mesh_ops.open_kubernetes_replica_request_v1(",
		"AND request.state IN ('pending', 'approved', 'completed')",
		"CREATE FUNCTION mesh_ops.insert_kubernetes_gateway_device_v1(",
		"'credential', v_request.enrollment_credential_id, p_hostname, p_hostname, FALSE,",
		"mesh_ops.device_never_expires_v1(), 'active', 'workspace', TRUE, 'kubernetes_gateway',",
		"WHERE credential.id = v_request.enrollment_credential_id AND credential.state = 'active';",
		"v_request.id, p_device_internal_id, v_request.machine_key_fingerprint, 'created', p_occurred_at,",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 225 lacks %q", want)
		}
	}
	for _, forbidden := range []string{"BYPASSRLS", "DROP TABLE", "DROP FUNCTION", "DROP COLUMN", "used_count + 1"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 225 contains %q", forbidden)
		}
	}
	for _, required := range []string{"the Device does not hold the approved machine key",
		"the Device does not hold the approved node key", "the gateway Device is no longer active",
		"gateway Device name is not the reserved one", "v_request.state := 'expired';"} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 225 lacks %q", required)
		}
	}
	if strings.Count(migration.SQL, "DROP TRIGGER") != 1 ||
		!strings.Contains(migration.SQL, "DROP TRIGGER device_dns_label_kubernetes_gateway ON mesh.device_dns_label;") {
		t.Error("schema 225 drops another trigger than the gateway DNS label guard")
	}
}

// Schema 226 closes every path that resolves a session to a gateway Device
// unless new Core marked the node key proven, refuses a gateway's logout,
// and keeps gateway machine keys in a history.
func TestMigration226KubernetesGatewaySessionProof(t *testing.T) {
	t.Parallel()
	migration := Catalog()[225]
	if migration.Version != 226 {
		t.Fatalf("migration 226 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE OR REPLACE FUNCTION mesh_ops.resolve_map_session_scope(",
		"CREATE OR REPLACE FUNCTION mesh_ops.resolve_node_key_rotation_scope(",
		"CREATE OR REPLACE FUNCTION mesh_ops.logout_device_v1(",
		"CREATE OR REPLACE FUNCTION mesh_ops.complete_kubernetes_replica_request_v1(",
		"OR mesh_ops.session_proven_node_key_matches_v1(p_machine_key_fingerprint, p_node_key));",
		"OR mesh_ops.session_proven_node_key_matches_v1(p_machine_key_fingerprint, node_key.public_key));",
		"RAISE EXCEPTION USING ERRCODE = 'MTK11', MESSAGE = 'a Kubernetes gateway cannot log out';",
		"ALTER TABLE mesh_ops.kubernetes_gateway_machine_key_history FORCE ROW LEVEL SECURITY;",
		"pg_catalog.current_setting('mesh.session_proven_node_key', TRUE) IS NOT DISTINCT FROM",
		"CREATE FUNCTION mesh_ops.accept_mtcp_timestamp_v2(",
		"CREATE FUNCTION mesh_ops.commit_mtcp_gateway_timestamp_v1(",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 226 lacks %q", want)
		}
	}
	// The GUC is only ever set transaction-locally.
	if strings.Count(migration.SQL, "'mesh.session_proven_node_key',") != 2 ||
		strings.Contains(migration.SQL, "set_config('mesh.session_proven_node_key', $") {
		t.Error("schema 226 sets the proven node key outside mark_session_proven_v1")
	}
	for _, forbidden := range []string{"BYPASSRLS", "DROP ", "set_config('mesh.session_proven_node_key', pg_catalog.encode(p_node_key, 'hex'), FALSE"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 226 contains %q", forbidden)
		}
	}
}

// Schema 227 rotates a gateway's machine key only for a proven session,
// within a budget, to a key never used, and forgets the former key's
// timestamp.
func TestMigration227KubernetesGatewayMachineKeyRotation(t *testing.T) {
	t.Parallel()
	migration := Catalog()[226]
	if migration.Version != 227 {
		t.Fatalf("migration 227 = %+v", migration)
	}
	for _, want := range []string{
		"IF NOT mesh_ops.session_proven_node_key_matches_v1(p_machine_fingerprint, p_node_key) THEN",
		"FOR UPDATE OF device, machine;",
		"IF v_recent >= 30 THEN",
		"RAISE EXCEPTION USING ERRCODE = 'MTK13', MESSAGE = 'the new machine key was used before';",
		"DELETE FROM mesh_ops.mtcp_machine_timestamp AS stored",
		"SET current_machine_key_epoch = v_epoch.epoch + 1, session_generation = device.session_generation + 1,",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 227 lacks %q", want)
		}
	}
	for _, forbidden := range []string{"BYPASSRLS", "DROP ", "CREATE OR REPLACE"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 227 contains %q", forbidden)
		}
	}
}

// Schema 228 moves user groups and tags into one Network: Network-scoped
// permissions, a member trigger that holds the Network membership, rules
// and tags bound to their Network, every group resolver checking Network
// membership, and the Workspace entry points retired.
func TestMigration228NetworkScopedGroupsTags(t *testing.T) {
	t.Parallel()
	migration := Catalog()[227]
	if migration.Version != 228 {
		t.Fatalf("migration 228 = %+v", migration)
	}
	for _, want := range []string{
		"SET allowed_scope_kinds = ARRAY['network']",
		"WHERE permission.id = grant_row.permission_id AND grant_row.role_key = 'it_admin'",
		"SELECT 'network_admin', permission.id",
		"MESSAGE = 'schema 228: active rules select Workspace user groups or tags',",
		"MESSAGE = 'schema 228: Devices carry Workspace tags',",
		"OR NEW.workspace_id <> OLD.workspace_id OR NEW.network_id IS DISTINCT FROM OLD.network_id",
		"ON mesh.identity_group (network_id, name_key) WHERE state = 'active'",
		"FOR SHARE OF network_member;",
		"CREATE TRIGGER identity_group_member_network",
		"CREATE TRIGGER device_tag_owner_network",
		"REFERENCES mesh.device_tag (workspace_id, network_id, id) ON DELETE RESTRICT;",
		"ON source_identity.workspace_id = v_workspace AND source_identity.network_id = v_network",
		"LEAST(membership.expires_at, network_member.expires_at)",
		"-- Schema 228: the member leaves the Network's user groups with it.",
		"CREATE FUNCTION mesh_ops.change_identity_group_members_v2(",
		"CREATE FUNCTION mesh_ops.change_device_tags_v2(",
		"MESSAGE = 'user groups and tags belong to a Network since schema 228';",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 228 lacks %q", want)
		}
	}
	// Every resolver that expands a group checks the Network membership.
	if got := strings.Count(migration.SQL, "JOIN mesh.network_membership AS network_member"); got < 7 {
		t.Errorf("schema 228 joins the Network membership %d times, want at least 7", got)
	}
	// No catalog row is rewritten, so no authority evidence is owed.
	for _, forbidden := range []string{
		"BYPASSRLS", "DROP FUNCTION", "TEMPORARY", "SET network_id", "mesh.change_public_id', '01",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 228 contains %q", forbidden)
		}
	}
}

// Schema 229 records a Kubernetes gateway's stale or contested keys as
// sealed Network audit events: found as the handshake gate finds the
// gateway, bounded per key, Device and Network, and readable as a summary
// only by those who manage or approve the cluster.
func TestMigration229KubernetesGatewayKeyEvents(t *testing.T) {
	t.Parallel()
	migration := Catalog()[228]
	if migration.Version != 229 {
		t.Fatalf("migration 229 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE TABLE mesh_ops.kubernetes_gateway_key_event (",
		"FOR EACH ROW EXECUTE FUNCTION mesh_audit.capture_authority_mutation('kubernetes_gateway_key_event', 'public_id');",
		"FROM mesh_ops.kubernetes_gateway_machine_key_history AS history",
		"ORDER BY machine.valid_from DESC, machine.id DESC",
		"RETURN pg_catalog.jsonb_build_object('outcome', 'unknown');",
		"EXCEPTION WHEN lock_not_available THEN",
		"AND event.action = v_action\n    ) >= 144",
		"AND event.action = v_action AND event.recorded_at > v_now - INTERVAL '1 day'\n    ) >= 2000",
		"CREATE FUNCTION mesh_ops.read_kubernetes_cluster_v2(",
		"RETURN v_read || pg_catalog.jsonb_build_object('key_warnings', NULL::JSONB);",
		"TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 229 lacks %q", want)
		}
	}
	for _, forbidden := range []string{"BYPASSRLS", "DROP FUNCTION", "TEMPORARY", "CREATE OR REPLACE", "remote_addr"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 229 contains %q", forbidden)
		}
	}
}

// Schema 230 grants access to a Kubernetes cluster as a whole: each cluster
// gets one system Device Group, made on first use with evidence, whose
// members are exactly its active gateways. Rules reach it on TCP 443 only,
// never name a gateway or the group otherwise, and the ordinary group
// functions neither list nor change it. Nothing is backfilled.
func TestMigration230KubernetesClusterPolicyGroups(t *testing.T) {
	t.Parallel()
	migration := Catalog()[229]
	if migration.Version != 230 {
		t.Fatalf("migration 230 = %+v", migration)
	}
	for _, want := range []string{
		"ADD COLUMN kind TEXT NOT NULL DEFAULT 'user'",
		"CONSTRAINT device_group_kubernetes_cluster_key UNIQUE (kubernetes_cluster_id)",
		"WHERE state = 'active' AND kind = 'user';",
		"CREATE FUNCTION mesh_ops.ensure_kubernetes_cluster_policy_group_v1(",
		"CREATE FUNCTION mesh_ops.read_kubernetes_cluster_policy_groups_v1(",
		"CREATE FUNCTION mesh_ops.kubernetes_cluster_policy_group_evidence_v1(",
		"CREATE FUNCTION mesh_ops.enforce_kubernetes_group_member_v1()",
		"CREATE FUNCTION mesh_ops.refuse_kubernetes_policy_rule_v1()",
		"CREATE FUNCTION mesh_ops.refuse_kubernetes_dns_reference_v1()",
		"CREATE TRIGGER device_kubernetes_group_release",
		"CREATE TRIGGER kubernetes_replica_request_edge_budget",
		"ERRCODE = 'MTP06'",
		"ERRCODE = 'MTK11'",
		"AND device.kind = 'standard'",
		"AND device_group.kind = 'user'",
		"TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 230 lacks %q", want)
		}
	}
	for _, forbidden := range []string{"BYPASSRLS", "DROP FUNCTION", "TEMPORARY"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 230 contains %q", forbidden)
		}
	}
}

func TestMigration231MapKubernetesGateways(t *testing.T) {
	t.Parallel()
	migration := Catalog()[230]
	if migration.Version != 231 {
		t.Fatalf("migration 231 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.load_map_network_kubernetes_gateways_v1()",
		"RETURNS TABLE (numeric_node_id BIGINT, cluster_name TEXT)",
		"SECURITY DEFINER",
		"ERRCODE = '42501'",
		"AND cluster.state = 'active'",
		"AND device.kind = 'kubernetes_gateway'",
		"AND device.kubernetes_cluster_id IS NOT NULL",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_map_network_kubernetes_gateways_v1() TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 231 lacks %q", want)
		}
	}
	for _, forbidden := range []string{"BYPASSRLS", "DROP ", "TEMPORARY", "ALTER TABLE"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 231 contains %q", forbidden)
		}
	}
}

func TestMigration232GatewayRotationTokens(t *testing.T) {
	t.Parallel()
	migration := Catalog()[231]
	if migration.Version != 232 {
		t.Fatalf("migration 232 = %+v", migration)
	}
	for _, want := range []string{
		// The cluster's signing trust, apart from the cluster row.
		"CREATE TABLE mesh.kubernetes_cluster_signing_trust (",
		"mode TEXT NOT NULL DEFAULT 'pinned' CHECK (mode = 'pinned')",
		"source TEXT NOT NULL CHECK (source IN ('replica_approval', 'admin_paste'))",
		"ALTER TABLE mesh.kubernetes_cluster_signing_trust FORCE ROW LEVEL SECURITY;",
		// One use of a token per cluster, jti, purpose and replaced key.
		"CREATE TABLE mesh_ops.kubernetes_gateway_token_use (",
		"PRIMARY KEY (kubernetes_cluster_id, jti, purpose, replaced_key)",
		"xact_id XID8 NOT NULL",
		"ALTER TABLE mesh_ops.kubernetes_gateway_token_use FORCE ROW LEVEL SECURITY;",
		// The trigger every key epoch insert passes (K11-I1).
		"CREATE FUNCTION mesh_ops.require_kubernetes_gateway_rotation_token_v1()",
		"IF NEW.epoch = 1 THEN",
		"use.xact_id = pg_catalog.pg_current_xact_id()",
		"ERRCODE = 'MTK19'",
		"BEFORE INSERT ON mesh.device_machine_key_epoch",
		"EXECUTE FUNCTION mesh_ops.require_kubernetes_gateway_rotation_token_v1('machine_key');",
		"BEFORE INSERT ON mesh.device_node_key_epoch",
		"EXECUTE FUNCTION mesh_ops.require_kubernetes_gateway_rotation_token_v1('node_key');",
		// Reading the trust, consuming a token, rotating with one.
		"CREATE FUNCTION mesh_ops.read_kubernetes_gateway_rotation_trust_v1(",
		"CREATE FUNCTION mesh_ops.consume_kubernetes_gateway_rotation_token_v1(",
		"FOR SHARE OF trust",
		"ERRCODE = 'MTK17'",
		"ERRCODE = 'MTK18'",
		"ERRCODE = 'MTK20'",
		"INTERVAL '15 minutes 30 seconds'",
		"CREATE FUNCTION mesh_ops.rotate_kubernetes_gateway_machine_key_v2(",
		"CREATE FUNCTION mesh_ops.prune_kubernetes_gateway_token_uses_v1(",
		"INTERVAL '5 minutes'",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_kubernetes_gateway_rotation_trust_v1(BYTEA, BYTEA) TO mesh_runtime;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.consume_kubernetes_gateway_rotation_token_v1(",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 232 lacks %q", want)
		}
	}
	for _, forbidden := range []string{"BYPASSRLS", "DROP FUNCTION", "TEMPORARY", "session_replication_role"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 232 contains %q", forbidden)
		}
	}
}

func TestMigration233GatewayTokenAuditAndSigningRead(t *testing.T) {
	t.Parallel()
	migration := Catalog()[232]
	if migration.Version != 233 {
		t.Fatalf("migration 233 = %+v", migration)
	}
	for _, want := range []string{
		// The reason CHECK swapped without a long lock: added NOT VALID,
		// validated, then the old one dropped.
		"ADD CONSTRAINT kubernetes_gateway_key_event_reason_v2_check CHECK (",
		"action = 'kubernetes_gateway.rotation_token_refused'",
		"'token_missing', 'token_malformed', 'token_unknown_key', 'token_signature', 'token_expired',",
		"'token_audience', 'token_identity', 'trust_missing', 'trust_unavailable'",
		") NOT VALID;",
		"VALIDATE CONSTRAINT kubernetes_gateway_key_event_reason_v2_check;",
		"DROP CONSTRAINT kubernetes_gateway_key_event_reason_check;",
		// v2 records the new action; v1 keeps the old reasons.
		"CREATE FUNCTION mesh_ops.record_kubernetes_gateway_key_event_v2(",
		"CREATE OR REPLACE FUNCTION mesh_ops.record_kubernetes_gateway_key_event_v1(",
		"RETURN mesh_ops.record_kubernetes_gateway_key_event_v2(",
		// The cluster's v2 read sums only the old actions.
		"CREATE OR REPLACE FUNCTION mesh_ops.read_kubernetes_cluster_v2(",
		"AND event.action IN ('kubernetes_gateway.stale_key_presented', 'kubernetes_gateway.keys_contested')",
		// The signing read, for the Console only.
		"CREATE FUNCTION mesh_ops.read_kubernetes_cluster_signing_v1(",
		"'kubernetes_cluster.manage'",
		"AND event.action = 'kubernetes_gateway.rotation_token_refused'",
		"GRANT EXECUTE ON FUNCTION mesh_ops.record_kubernetes_gateway_key_event_v2(BYTEA, TEXT, INTEGER, UUID, UUID)",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_kubernetes_cluster_signing_v1(",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 233 lacks %q", want)
		}
	}
	for _, forbidden := range []string{"BYPASSRLS", "DROP FUNCTION", "TEMPORARY", "session_replication_role"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 233 contains %q", forbidden)
		}
	}
}

func TestMigration234RevokedGatewaysReleaseTheirPods(t *testing.T) {
	t.Parallel()
	migration := Catalog()[233]
	if migration.Version != 234 {
		t.Fatalf("migration 234 = %+v", migration)
	}
	for _, want := range []string{
		// Only an active gateway Device holds its pod, at approval and at
		// completion.
		"CREATE OR REPLACE FUNCTION mesh_ops.approve_kubernetes_replica_request_v2(",
		"CREATE OR REPLACE FUNCTION mesh_ops.complete_kubernetes_replica_request_v1(",
		"AND other.sa_pod_name = v_before.sa_pod_name AND device.state = 'active' AND device.deleted_at IS NULL)",
		"AND other.sa_pod_name = v_trusted.sa_pod_name AND device.state = 'active' AND device.deleted_at IS NULL)",
		// The signing read lists active replicas and says when it cut the
		// waiting requests.
		"CREATE OR REPLACE FUNCTION mesh_ops.read_kubernetes_cluster_signing_v1(",
		"AND device.state = 'active'",
		"'requests_truncated', v_truncated",
		"LIMIT 65",
		"CREATE INDEX kubernetes_replica_request_waiting_idx",
		"WHERE state IN ('pending', 'approved')",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 234 lacks %q", want)
		}
	}
	if strings.Contains(migration.SQL, "AND other.sa_pod_name = v_before.sa_pod_name AND device.deleted_at IS NULL)") {
		t.Error("schema 234 keeps a revoked Device holding its pod")
	}
	for _, forbidden := range []string{"BYPASSRLS", "DROP FUNCTION", "TEMPORARY", "session_replication_role"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 234 contains %q", forbidden)
		}
	}
}

func TestMigration235AdminPastesSigningTrust(t *testing.T) {
	t.Parallel()
	migration := Catalog()[234]
	if migration.Version != 235 {
		t.Fatalf("migration 235 = %+v", migration)
	}
	for _, want := range []string{
		// The kid of a token signed by a key the trust lacks.
		"ADD COLUMN token_kid TEXT",
		"CREATE FUNCTION mesh_ops.record_kubernetes_gateway_key_event_v3(",
		"CREATE OR REPLACE FUNCTION mesh_ops.record_kubernetes_gateway_key_event_v2(",
		"RETURN mesh_ops.record_kubernetes_gateway_key_event_v3(",
		"CREATE OR REPLACE FUNCTION mesh_ops.kubernetes_gateway_key_event_payload_internal_v1(",
		// An administrator replaces the trust: the cluster locked first,
		// manage and approve both, identity bound while replicas run.
		"CREATE FUNCTION mesh_ops.replace_kubernetes_cluster_signing_trust_v1(",
		"'kubernetes_cluster.manage'",
		"'kubernetes_cluster.approve'",
		"FOR UPDATE OF cluster",
		"ERRCODE = 'MTK21'",
		"ERRCODE = 'MTK22'",
		"source = 'admin_paste'",
		"source_request_id = NULL",
		// A signing read for Core 235; v1 stays for Core 234.
		"CREATE FUNCTION mesh_ops.read_kubernetes_cluster_signing_v2(",
		"'can_replace_trust'",
		"'unknown_kids'",
		"event.recorded_at > v_trust_set_at",
		"GRANT EXECUTE ON FUNCTION mesh_ops.replace_kubernetes_cluster_signing_trust_v1(",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_kubernetes_cluster_signing_v2(",
		"GRANT EXECUTE ON FUNCTION mesh_ops.record_kubernetes_gateway_key_event_v3(",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("schema 235 lacks %q", want)
		}
	}
	for _, forbidden := range []string{"BYPASSRLS", "DROP FUNCTION", "TEMPORARY", "session_replication_role",
		"CREATE OR REPLACE FUNCTION mesh_ops.read_kubernetes_cluster_signing_v1("} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 235 contains %q", forbidden)
		}
	}
}

// A rule to a Kubernetes cluster names its Kubernetes groups (K1a3a). Core
// attaches them through _v3, which marks them hashed; a Core before K1a3,
// through _v2, gets the groups of an unchanged rule carried and a changed
// one refused; _v1 is no longer the runtime's.
func TestMigration236KubernetesRuleGroups(t *testing.T) {
	t.Parallel()
	migration := Catalog()[235]
	if migration.Version != 236 {
		t.Fatalf("migration 236 = %+v", migration)
	}
	for _, want := range []string{
		"ADD COLUMN kubernetes_groups TEXT[]",
		"ADD COLUMN kubernetes_groups_hashed BOOLEAN NOT NULL DEFAULT FALSE",
		`COLLATE "C" < p_groups[position.index] COLLATE "C"`,
		"BETWEEN 1 AND 16",
		") NOT VALID,",
		"VALIDATE CONSTRAINT compiled_policy_group_rule_kubernetes_groups_check",
		"CREATE TRIGGER compiled_policy_group_rule_kubernetes_groups\nBEFORE INSERT ON mesh.compiled_policy_group_rule",
		"NEW.kubernetes_groups := v_previous.kubernetes_groups",
		"would lose its Kubernetes groups",
		"CREATE FUNCTION mesh_ops.attach_policy_group_rules_v3(",
		"pg_catalog.set_config('mesh.kubernetes_groups_aware', 'on', TRUE)",
		"HAVING pg_catalog.count(DISTINCT kubernetes_group.name) > 64",
		"REVOKE EXECUTE ON FUNCTION mesh_ops.attach_policy_group_rules_v1(UUID, TIMESTAMPTZ, JSONB) FROM mesh_runtime",
		"CREATE FUNCTION mesh_ops.read_policy_kubernetes_groups_v1(",
		"ARRAY['policy.read', 'policy.validate', 'policy.publish']",
		"GRANT EXECUTE ON FUNCTION mesh_ops.attach_policy_group_rules_v3(UUID, TIMESTAMPTZ, JSONB) TO mesh_runtime",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 236 lacks %q", want)
		}
	}
	// Old Cores keep their functions: nothing they call is replaced.
	for _, unwanted := range []string{
		"CREATE OR REPLACE FUNCTION mesh_ops.attach_policy_group_rules_v2(",
		"CREATE OR REPLACE FUNCTION mesh_ops.read_active_policy_v4(",
		"CREATE OR REPLACE FUNCTION mesh_ops.read_policy_simulation_baseline_v6(",
	} {
		if strings.Contains(migration.SQL, unwanted) {
			t.Errorf("migration 236 replaces %q", unwanted)
		}
	}
	// _v3 differs from _v2 only by the groups.
	if strings.Count(migration.SQL, "kubernetes_groups_aware") != 3 {
		t.Errorf("kubernetes_groups_aware appears %d times", strings.Count(migration.SQL, "kubernetes_groups_aware"))
	}
}

// A gateway's map learns who owns the Devices that reach it (K1a3b): owner
// changes kept by a trigger only, read only for Networks with a cluster.
func TestMigration237KubernetesGatewaySources(t *testing.T) {
	t.Parallel()
	migration := Catalog()[236]
	if migration.Version != 237 {
		t.Fatalf("migration 237 = %+v", migration)
	}
	for _, want := range []string{
		"CREATE TABLE mesh.device_owner_change (",
		"ALTER TABLE mesh.device_owner_change FORCE ROW LEVEL SECURITY",
		"AFTER UPDATE OF owner_principal_id, ownership ON mesh.device",
		"WHEN (OLD.owner_principal_id IS DISTINCT FROM NEW.owner_principal_id OR OLD.ownership IS DISTINCT FROM NEW.ownership)",
		"SELECT device.id, pg_catalog.transaction_timestamp()",
		"device.ownership = 'member',\n           device.ownership = 'member' AND principal.state = 'active'",
		"ORDER BY tag.public_id::TEXT COLLATE \"C\"",
		"CREATE FUNCTION mesh_ops.load_map_network_kubernetes_rule_groups_v1(p_policy_revision BIGINT)",
		"CREATE FUNCTION mesh_ops.load_map_network_kubernetes_sources_v1(p_limit INTEGER)",
		"FROM mesh.network_site_router AS router",
		"FROM mesh.network_exit_node AS exit_node",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_map_network_kubernetes_sources_v1(INTEGER) TO mesh_runtime",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 237 lacks %q", want)
		}
	}
	// The backfill scans no audit trail while it holds mesh.device locked.
	if strings.Contains(migration.SQL, "mesh_audit.") {
		t.Error("migration 237 reads the audit trail")
	}
	// Device rows are never rewritten to backfill.
	if strings.Contains(migration.SQL, "UPDATE mesh.device ") || strings.Contains(migration.SQL, "UPDATE mesh.device\n") {
		t.Error("migration 237 rewrites Device rows")
	}
}

func TestMigration238KubernetesClusterCAs(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 238 || catalog[237].Version != 238 {
		t.Fatalf("the catalog has no migration 238 (%d migrations)", len(catalog))
	}
	migration := catalog[237]
	for _, want := range []string{
		"CREATE TABLE mesh.kubernetes_ca_data_key (",
		"CREATE TABLE mesh.kubernetes_cluster_ca (",
		"CREATE TABLE mesh_ops.kubernetes_cluster_ca_schedule (",
		"CREATE TABLE mesh_ops.kubernetes_ca_worker_heartbeat (",
		"ALTER TABLE mesh.kubernetes_cluster_ca FORCE ROW LEVEL SECURITY",
		"ALTER TABLE mesh.kubernetes_ca_data_key FORCE ROW LEVEL SECURITY",
		"fingerprint BYTEA NOT NULL UNIQUE CHECK (fingerprint = pg_catalog.sha256(certificate))",
		"ON mesh.kubernetes_cluster_ca (kubernetes_cluster_id) WHERE state = 'active'",
		"ON mesh.kubernetes_cluster_ca (kubernetes_cluster_id) WHERE state = 'next'",
		"ON mesh.kubernetes_cluster_ca (kubernetes_cluster_id) WHERE state = 'retiring'",
		"mesh_audit.capture_authority_mutation('kubernetes_cluster_ca', 'public_id')",
		"AFTER INSERT ON mesh.kubernetes_cluster",
		"AFTER UPDATE OF state ON mesh.kubernetes_cluster",
		"pg_catalog.pg_try_advisory_xact_lock(",
		"'kubernetes_cluster_ca', v_ca.public_id, v_ca.version, v_revision, NULL::UUID",
		"GRANT EXECUTE ON FUNCTION mesh_ops.lock_kubernetes_ca_network_v1(UUID, UUID, UUID) TO mesh_worker",
		"GRANT EXECUTE ON FUNCTION mesh_ops.beat_kubernetes_ca_worker_v1(UUID, UUID, BOOLEAN, TEXT, TEXT) TO mesh_worker",
		"GRANT EXECUTE ON FUNCTION mesh_ops.postpone_kubernetes_ca_network_v1(UUID, UUID, UUID, TIMESTAMPTZ)",
		"IF p_network_revision IS DISTINCT FROM v_revision THEN",
		"activated_at IS NOT NULL AND activated_at >= created_at",
		"pg_catalog.set_config('mesh.access_ledger_scan', COALESCE(v_scan, ''), TRUE)",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 238 lacks %q", want)
		}
	}
	// The scan setting is restored, never cleared.
	if strings.Contains(migration.SQL, "set_config('mesh.access_ledger_scan', '', TRUE)") {
		t.Error("migration 238 clears mesh.access_ledger_scan")
	}
	// Only the worker keeps CAs: the control plane gets no function here.
	if strings.Contains(migration.SQL, "TO mesh_runtime") {
		t.Error("migration 238 grants the runtime")
	}
	// The audit payload never carries key material.
	payload := migration.SQL[strings.Index(migration.SQL, "kubernetes_cluster_ca_payload_internal_v1(p_ca_id BIGINT)"):]
	payload = payload[:strings.Index(payload, "$function$;")]
	for _, secret := range []string{"private_key_ciphertext", "ciphertext", "certificate,"} {
		if strings.Contains(payload, secret) {
			t.Errorf("the CA audit payload reads %s", secret)
		}
	}
}

func TestMigration239KubernetesClusterCATwoTier(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 239 || catalog[238].Version != 239 {
		t.Fatalf("the catalog has no migration 239 (%d migrations)", len(catalog))
	}
	migration := catalog[238]
	for _, want := range []string{
		// 238's CA tables are rebuilt only while empty.
		"IF EXISTS (SELECT 1 FROM mesh.kubernetes_cluster_ca) OR EXISTS (SELECT 1 FROM mesh.kubernetes_ca_data_key)",
		"DROP TABLE mesh.kubernetes_cluster_ca;",
		"CREATE TABLE mesh_ops.kubernetes_ca_dns_suffix (",
		"CREATE TABLE mesh.kubernetes_ca_data_key_wrapping (",
		"kind TEXT NOT NULL CHECK (kind IN ('root', 'intermediate'))",
		"ON mesh.kubernetes_cluster_ca (kubernetes_cluster_id) WHERE kind = 'intermediate' AND state = 'active'",
		"ON mesh.kubernetes_cluster_ca (kubernetes_cluster_id) WHERE kind = 'root' AND state = 'active'",
		"CONSTRAINT kubernetes_cluster_ca_issuer_fk FOREIGN KEY",
		"mesh_audit.capture_authority_mutation('kubernetes_ca_data_key', 'public_id')",
		"mesh_audit.capture_authority_mutation('kubernetes_cluster_ca', 'public_id')",
		"ALTER TABLE mesh.kubernetes_ca_data_key_wrapping FORCE ROW LEVEL SECURITY",
		"ALTER TABLE mesh_ops.kubernetes_ca_dns_suffix FORCE ROW LEVEL SECURITY",
		"IF p_network_revision IS DISTINCT FROM v_revision THEN",
		"CASE WHEN v_row.changed_by IS NULL THEN 'system.reconcile' ELSE 'system.operator' END",
		"GRANT EXECUTE ON FUNCTION mesh_ops.rewrap_kubernetes_ca_data_key_v1(",
		"GRANT EXECUTE ON FUNCTION mesh_ops.claim_kubernetes_ca_dns_suffix_v1(UUID, TEXT) TO mesh_worker",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 239 lacks %q", want)
		}
	}
	if strings.Contains(migration.SQL, "TO mesh_runtime") {
		t.Error("migration 239 grants the runtime")
	}
	if strings.Contains(migration.SQL, "set_config('mesh.access_ledger_scan', '', TRUE)") {
		t.Error("migration 239 clears mesh.access_ledger_scan")
	}
	// The audit payloads never carry key material.
	payload := migration.SQL[strings.Index(migration.SQL, "kubernetes_ca_payload_internal_v1(p_aggregate TEXT, p_row_id BIGINT)"):]
	payload = payload[:strings.Index(payload, "$function$;")]
	for _, secret := range []string{"private_key_ciphertext", "ciphertext", "certificate,", "sealed"} {
		if strings.Contains(payload, secret) {
			t.Errorf("the CA audit payload reads %s", secret)
		}
	}
}

func TestMigration240KubernetesGatewayCertificates(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 240 || catalog[239].Version != 240 {
		t.Fatalf("the catalog has no migration 240 (%d migrations)", len(catalog))
	}
	migration := catalog[239]
	for _, want := range []string{
		"CHECK (purpose IN ('machine_key', 'node_key', 'cert')) NOT VALID",
		"CREATE TABLE mesh.kubernetes_gateway_certificate (",
		"CREATE TABLE mesh_ops.kubernetes_gateway_certificate_request (",
		"CREATE TABLE mesh_ops.kubernetes_ca_guard (",
		"UNIQUE (device_id, request_id)",
		"FOR UPDATE SKIP LOCKED",
		"AFTER INSERT ON mesh.kubernetes_gateway_certificate",
		"mesh_audit.capture_authority_mutation('kubernetes_gateway_certificate', 'public_id')",
		"ALTER TABLE mesh_ops.kubernetes_gateway_certificate_request FORCE ROW LEVEL SECURITY",
		"ALTER TABLE mesh.kubernetes_gateway_certificate FORCE ROW LEVEL SECURITY",
		"ALTER TABLE mesh_ops.kubernetes_ca_guard FORCE ROW LEVEL SECURITY",
		// One revision per transaction of CA changes (a3 §3).
		"WHERE mutation.transaction_id = v_transaction::BIGINT AND mutation.aggregate_kind = 'kubernetes_cluster_ca'",
		// Issue takes the Network's CA lock shared before any row lock.
		"pg_catalog.pg_advisory_xact_lock_shared(pg_catalog.hashtextextended(",
		// While a restore is suspected the worker changes no CA.
		"BEFORE INSERT OR UPDATE ON mesh.kubernetes_cluster_ca",
		// The token is used once per key, by the database's clock.
		"v_request.kubernetes_cluster_id, p_jti, 'cert', pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex'),",
		"p_token_expires_at > v_now + INTERVAL '15 minutes 30 seconds'",
		// Q31 limits.
		"issued.issued_at > v_now - INTERVAL '1 hour';\n    IF v_count >= 12 THEN",
		"AND request.state IN ('pending', 'claimed', 'abandoned')) >= 20 THEN",
		"WHERE request.deployment_id = v_deployment_id AND request.state IN ('pending', 'claimed', 'abandoned'))",
		"GRANT EXECUTE ON FUNCTION mesh_ops.enqueue_kubernetes_gateway_certificate_v1(",
		"GRANT EXECUTE ON FUNCTION mesh_ops.claim_kubernetes_gateway_certificates_v1(UUID, INTEGER, INTEGER) TO mesh_worker",
		"GRANT EXECUTE ON FUNCTION mesh_ops.mark_kubernetes_ca_restored_v1(UUID, TEXT, TEXT) TO mesh_worker",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 240 lacks %q", want)
		}
	}
	// Control queues and reads; it never claims, signs or issues.
	for _, statement := range strings.Split(migration.SQL, ";") {
		if strings.Contains(statement, "TO mesh_runtime") && !strings.Contains(statement, "enqueue_kubernetes_gateway") &&
			!strings.Contains(statement, "read_kubernetes_gateway_certificate_v1") &&
			!strings.Contains(statement, "abandon_kubernetes_gateway") {
			t.Errorf("migration 240 grants the runtime: %s", strings.TrimSpace(statement))
		}
	}
	if strings.Contains(migration.SQL, "set_config('mesh.access_ledger_scan', '', TRUE)") {
		t.Error("migration 240 clears mesh.access_ledger_scan")
	}
	// The certificate audit payload carries no key or certificate.
	payload := migration.SQL[strings.Index(migration.SQL, "kubernetes_gateway_certificate_payload_internal_v1(p_certificate_id BIGINT)"):]
	payload = payload[:strings.Index(payload, "$function$;")]
	for _, secret := range []string{"issued.public_key,", "issued.certificate,", "token", "private_key"} {
		if strings.Contains(payload, secret) {
			t.Errorf("the certificate audit payload reads %s", secret)
		}
	}
}

func TestMigration241KubernetesGatewayCertificateQueue(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 241 || catalog[240].Version != 241 {
		t.Fatalf("the catalog has no migration 241 (%d migrations)", len(catalog))
	}
	migration := catalog[240]
	for _, want := range []string{
		// R-M1: the token leaves at the first claim; issue takes the claims.
		"SET token = NULL, token_jti = p_jti, token_expires_at = p_token_expires_at",
		"MESSAGE = 'the token claims are not the ones recorded'",
		// R-M2: superseded, and abandoned requests hold room 30 seconds.
		"SET state = 'refused', reason = 'superseded'",
		"p_updated_at OPERATOR(pg_catalog.>) (p_now OPERATOR(pg_catalog.-) INTERVAL '30 seconds'))",
		// R-M3: a Workspace limit and Workspaces in turn.
		">= 200 THEN",
		"PARTITION BY request.workspace_id ORDER BY request.created_at, request.id) AS turn",
		"FOR UPDATE OF request SKIP LOCKED",
		// R-M9: no claim without a recent tripwire check.
		"v_checked_at <= v_now - INTERVAL '10 minutes'",
		// R-M6: the result names its revision.
		"'network_revision', request.network_revision",
		// R-L5: a claimed request is pruned only a minute past its lease.
		"AND (request.state <> 'claimed' OR request.claim_expires_at < v_now - INTERVAL '1 minute')",
		// Review a3b SQL M1, M3: leases end first, in id order, skipping held rows.
		"ORDER BY request.id\n        FOR UPDATE SKIP LOCKED",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_kubernetes_ca_signing_state_v1() TO mesh_runtime",
		"GRANT EXECUTE ON FUNCTION mesh_ops.stamp_kubernetes_ca_guard_v1(UUID, BIGINT) TO mesh_worker",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 241 lacks %q", want)
		}
	}
	for _, statement := range strings.Split(migration.SQL, ";") {
		if strings.Contains(statement, "TO mesh_runtime") &&
			!strings.Contains(statement, "read_kubernetes_ca_signing_state_v1") {
			t.Errorf("migration 241 grants the runtime: %s", strings.TrimSpace(statement))
		}
	}
	if strings.Contains(migration.SQL, "set_config('mesh.access_ledger_scan', '', TRUE)") {
		t.Error("migration 241 clears mesh.access_ledger_scan")
	}
}

func TestMigration242MapKubernetesClusterCAs(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 242 || catalog[241].Version != 242 {
		t.Fatalf("the catalog has no migration 242 (%d migrations)", len(catalog))
	}
	migration := catalog[241]
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.load_map_network_kubernetes_cas_v1(p_limit INTEGER)",
		"mesh_ops.current_workspace_id()",
		// Withheld while a restore is suspected.
		"WHERE guard.restore_suspected) THEN\n        RETURN pg_catalog.jsonb_build_object('withheld', TRUE",
		"ca.kind = 'root' AND ca.state = 'active'",
		"ca.kind = 'intermediate' AND ca.state = 'active'",
		// The root named is the signing intermediate's issuer.
		"LEFT JOIN mesh.kubernetes_cluster_ca AS issuer ON issuer.id = signing.issuer_ca_id",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_map_network_kubernetes_cas_v1(INTEGER) TO mesh_runtime",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 242 lacks %q", want)
		}
	}
	if strings.Contains(migration.SQL, "certificate,") || strings.Contains(migration.SQL, "private_key") {
		t.Error("migration 242 reads more than fingerprints")
	}
}

func TestMigration243KubernetesGatewayCertificateFleet(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 243 || catalog[242].Version != 243 {
		t.Fatalf("the catalog has no migration 243 (%d migrations)", len(catalog))
	}
	migration := catalog[242]
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.read_kubernetes_gateway_certificate_fleet_v1(",
		"p_limit NOT BETWEEN 1 AND 1000",
		"device.kind = 'kubernetes_gateway' AND device.state = 'active' AND device.expires_at > v_now",
		"cluster.state = 'active' AND workspace.deployment_id = v_deployment_id",
		"ORDER BY device.kubernetes_cluster_id, device.kubernetes_ordinal",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_kubernetes_gateway_certificate_fleet_v1(UUID, BIGINT, INTEGER, INTEGER)\n    TO mesh_worker",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 243 lacks %q", want)
		}
	}
	// Times and counts only: no certificate, key, token or name.
	for _, forbidden := range []string{"issued.certificate", "public_key", "token", "device.name", "hostname"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("migration 243 reads %q", forbidden)
		}
	}
}

func TestMigration244KubernetesClientCAs(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 244 || catalog[243].Version != 244 {
		t.Fatalf("the catalog has no migration 244 (%d migrations)", len(catalog))
	}
	migration := catalog[243]
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.load_map_network_kubernetes_cas_v2(p_limit INTEGER)",
		"CREATE FUNCTION mesh_ops.load_map_kubernetes_ca_roots_v1(p_fingerprints BYTEA[])",
		"ca.state IN ('next', 'active', 'retiring')",
		"WHERE ca.workspace_id = v_workspace_id AND ca.network_id = v_network_id\n               AND ca.kubernetes_cluster_id = cluster.id",
		"pg_catalog.cardinality(p_fingerprints) NOT BETWEEN 1 AND 1024",
		"ca.kind = 'root' AND ca.state <> 'retired'",
		"ca.workspace_id = v_workspace_id AND ca.network_id = v_network_id",
		"WHERE guard.restore_suspected",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_map_network_kubernetes_cas_v2(INTEGER) TO mesh_runtime",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_map_kubernetes_ca_roots_v1(BYTEA[]) TO mesh_runtime",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 244 lacks %q", want)
		}
	}
	// Public CA material only: never a private key, its wrapping or a data key.
	for _, forbidden := range []string{"private_key", "wrapped", "data_key", "nonce"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("migration 244 reads %q", forbidden)
		}
	}
}

func TestMigration245KubernetesOperationEvents(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 245 || catalog[244].Version != 245 {
		t.Fatalf("the catalog has no migration 245 (%d migrations)", len(catalog))
	}
	migration := catalog[244]
	for _, want := range []string{
		"CREATE TABLE mesh_audit.kubernetes_operation (",
		") PARTITION BY RANGE (received_at);",
		"received_at = pg_catalog.uuid_extract_timestamp(audit_id)",
		"ON mesh_audit.kubernetes_operation (gateway_device_id, intent_id, received_at)",
		"BEFORE UPDATE ON mesh_audit.kubernetes_operation",
		"SELECT mesh_ops.ensure_kubernetes_operation_partitions_v1(3);",
		"PERFORM pg_catalog.pg_advisory_xact_lock(v_lock);",
		"WHERE operation.received_at > v_now - INTERVAL '10 minutes'",
		"GRANT EXECUTE ON FUNCTION mesh_ops.record_kubernetes_operations_v1(JSONB) TO mesh_runtime",
		"GRANT EXECUTE ON FUNCTION mesh_ops.record_kubernetes_operation_outcomes_v1(JSONB, JSONB) TO mesh_runtime",
		"GRANT EXECUTE ON FUNCTION mesh_ops.maintain_kubernetes_operation_partitions_v1(INTEGER) TO mesh_worker",
		"GRANT EXECUTE ON FUNCTION mesh_ops.erase_kubernetes_operations_v1(UUID, TEXT, TEXT, INTEGER) TO mesh_worker",
		"pg_catalog.current_setting('transaction_isolation') <> 'read committed'",
		"'ALTER TABLE mesh_audit.%I ATTACH PARTITION mesh_audit.%I FOR VALUES FROM (%L) TO (%L)'",
		"SET lock_timeout = '200ms'",
		"mesh_ops.kubernetes_operation_intent_valid_internal_v1(element.value) AS valid",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 245 lacks %q", want)
		}
	}
	// No DEFAULT partition: a row outside the months fails, and is alerted
	// on before (design §4).
	if strings.Contains(migration.SQL, "DEFAULT;") || strings.Contains(migration.SQL, "PARTITION OF mesh_audit.kubernetes_operation DEFAULT") {
		t.Error("migration 245 creates a DEFAULT partition")
	}
}

func TestMigration246KubernetesGatewaySessionTokens(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 246 || catalog[245].Version != 246 {
		t.Fatalf("the catalog has no migration 246 (%d migrations)", len(catalog))
	}
	migration := catalog[245]
	for _, want := range []string{
		"CREATE TABLE mesh_ops.kubernetes_gateway_token_proof (",
		"REFERENCES mesh.device (workspace_id, network_id, id) ON DELETE CASCADE",
		"ALTER TABLE mesh_ops.kubernetes_gateway_token_proof FORCE ROW LEVEL SECURITY;",
		"'meshtransit/gateway-token-proof/' || v_device.public_id::TEXT",
		"-- Read after the lock: a ratchet another replica committed is seen.",
		"IF NOT p_token_proven AND (p_mode = 'required' OR (v_ratcheted AND p_mode = 'ratchet')) THEN",
		"GRANT EXECUTE ON FUNCTION mesh_ops.accept_mtcp_timestamp_v3(BYTEA, BYTEA, BIGINT) TO mesh_runtime",
		"GRANT EXECUTE ON FUNCTION mesh_ops.commit_mtcp_gateway_timestamp_v2(BYTEA, BYTEA, BIGINT, BOOLEAN, TEXT)",
		"GRANT EXECUTE ON FUNCTION mesh_ops.ratchet_kubernetes_gateway_token_v1(BYTEA, BYTEA) TO mesh_runtime",
		"THEN 'kubernetes_gateway.session_token_refused'",
		"ADD CONSTRAINT kubernetes_gateway_key_event_reason_v3_check CHECK (",
		"DROP CONSTRAINT kubernetes_gateway_key_event_reason_v2_check",
		"p_reason NOT IN ('token_unknown_key', 'session_token_unknown_key')",
		"CREATE OR REPLACE FUNCTION mesh_ops.record_kubernetes_gateway_key_event_v3(",
		"SET lock_timeout = '2s'",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 246 lacks %q", want)
		}
	}
	// The lock helper returns a whole Device row: never callable at runtime.
	if strings.Contains(migration.SQL, "GRANT EXECUTE ON FUNCTION mesh_ops.lock_current_kubernetes_gateway_internal_v1") {
		t.Error("migration 246 grants the internal lock helper")
	}
}

func TestMigration247KubernetesClusterPages(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 247 || catalog[246].Version != 247 {
		t.Fatalf("the catalog has no migration 247 (%d migrations)", len(catalog))
	}
	migration := catalog[246]
	for _, want := range []string{
		"ON mesh.enrollment_credential (enrollment_profile_id, valid_from DESC, public_id DESC);",
		"(credential.valid_from, credential.public_id) < (p_after_at, p_after_id)",
		"(request.created_at, request.public_id) < (p_after_at, p_after_id)",
		"LIMIT p_limit + 1",
		"RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'Kubernetes cluster permission required';",
		"GRANT EXECUTE ON FUNCTION mesh_ops.list_kubernetes_join_keys_v1(",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_kubernetes_replica_request_v1(",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 247 lacks %q", want)
		}
	}
	// The scope helper is internal: only the functions above call it.
	if strings.Contains(migration.SQL, "GRANT EXECUTE ON FUNCTION mesh_ops.kubernetes_cluster_manager_read_internal_v1") {
		t.Error("migration 247 grants the internal scope helper")
	}
}

func TestMigration248KubernetesClusterReplicaCAReads(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 248 || catalog[247].Version != 248 {
		t.Fatalf("the catalog has no migration 248 (%d migrations)", len(catalog))
	}
	migration := catalog[247]
	for _, want := range []string{
		"ON mesh.kubernetes_cluster_ca (kubernetes_cluster_id, created_at DESC, public_id DESC);",
		"(device.created_at, device.public_id) < (p_after_at, p_after_id)",
		"(ca.created_at, ca.public_id) < (p_after_at, p_after_id)",
		"'network.read');",
		"'token_first_proven_at', (",
		"GRANT EXECUTE ON FUNCTION mesh_ops.list_kubernetes_cluster_cas_v1(",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_kubernetes_cluster_replica_v1(",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 248 lacks %q", want)
		}
	}
	// A CA's private key never leaves the worker; the helpers stay internal.
	for _, never := range []string{
		"private_key_ciphertext",
		"'changed_by', p_ca",
		"'change_ref'",
		"GRANT EXECUTE ON FUNCTION mesh_ops.kubernetes_cluster_reader_internal_v1",
		"GRANT EXECUTE ON FUNCTION mesh_ops.kubernetes_cluster_ca_document_internal_v1",
	} {
		if strings.Contains(migration.SQL, never) {
			t.Errorf("migration 248 has %q", never)
		}
	}
}

func TestMigration249KubernetesOperationReads(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 249 || catalog[248].Version != 249 {
		t.Fatalf("the catalog has no migration 249 (%d migrations)", len(catalog))
	}
	migration := catalog[248]
	for _, want := range []string{
		"ON mesh_audit.kubernetes_operation_denial (kubernetes_cluster_id, recorded_at DESC);",
		"p_workspace_public_id, 'audit.read', v_now);",
		"v_longest INTERVAL := CASE WHEN v_filtered THEN INTERVAL '1 day' ELSE INTERVAL '31 days' END;",
		"OR p_to - p_from > v_longest",
		"OR p_scan_budget IS NULL OR p_scan_budget NOT BETWEEN 1 AND 50000",
		"LIMIT p_scan_budget",
		"(operation.received_at, operation.audit_id) < (p_after_at, p_after_id)",
		"WHERE operation.received_at = pg_catalog.uuid_extract_timestamp(p_audit_id)",
		"AND result.recorded_at < p_operation.received_at + INTERVAL '1 day'",
		"GRANT EXECUTE ON FUNCTION mesh_ops.list_kubernetes_operations_v1(",
		"GRANT EXECUTE ON FUNCTION mesh_ops.kubernetes_operation_denial_counts_v1(",
		"AND operation.received_at <= COALESCE(p_after_at, 'infinity'::TIMESTAMPTZ)",
		"LIMIT 50001",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 249 lacks %q", want)
		}
	}
	// Token and intent bytes stay inside Core; the helpers stay internal.
	for _, never := range []string{
		"'token_id'", "'intent_id'", "'intent_digest'",
		"GRANT EXECUTE ON FUNCTION mesh_ops.kubernetes_operation_reader_internal_v1",
		"GRANT EXECUTE ON FUNCTION mesh_ops.kubernetes_operation_document_internal_v1",
	} {
		if strings.Contains(migration.SQL, never) {
			t.Errorf("migration 249 has %q", never)
		}
	}
}

func TestMigration250KubernetesAuditSettings(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 250 || catalog[249].Version != 250 {
		t.Fatalf("the catalog has no migration 250 (%d migrations)", len(catalog))
	}
	migration := catalog[249]
	for _, want := range []string{
		"CREATE TABLE mesh.kubernetes_cluster_audit_settings (",
		"REFERENCES mesh.kubernetes_cluster (workspace_id, network_id, id) ON DELETE CASCADE",
		"ALTER TABLE mesh.kubernetes_cluster_audit_settings FORCE ROW LEVEL SECURITY;",
		"capture_authority_mutation('kubernetes_cluster_audit_settings', 'public_id');",
		"CHECK (mesh_ops.kubernetes_privileged_groups_are_valid_v1(privileged_groups))",
		"'export_authority', mesh_ops.enrollment_key_authority_internal_v1(",
		"OR pg_catalog.array_ndims(p_groups) = 1 AND pg_catalog.array_lower(p_groups, 1) = 1)",
		"p_secret_resources, 1, v_now, v_grant.actor_id)",
		"'kubernetes_cluster.manage');",
		"p_workspace_public_id, 'audit.export', v_now) AS granted",
		"RAISE EXCEPTION USING ERRCODE = '40001', MESSAGE = 'Kubernetes audit settings version changed';",
		"GRANT EXECUTE ON FUNCTION mesh_ops.replace_kubernetes_audit_settings_v1(",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_kubernetes_audit_settings_v1(",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 250 lacks %q", want)
		}
	}
	for _, never := range []string{
		"GRANT EXECUTE ON FUNCTION mesh_ops.kubernetes_audit_settings_document_internal_v1",
		"GRANT EXECUTE ON FUNCTION mesh_ops.kubernetes_secret_resources_are_valid_v1",
		"GRANT EXECUTE ON FUNCTION mesh_ops.kubernetes_privileged_groups_are_valid_v1",
		"mesh_ops.kubernetes_groups_are_valid_v1(",
		"WHERE principal.public_id = p_principal_public_id",
		"GRANT SELECT ON mesh.kubernetes_cluster_audit_settings",
	} {
		if strings.Contains(migration.SQL, never) {
			t.Errorf("migration 250 has %q", never)
		}
	}
}

func TestMigration251KubernetesOperationExports(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 251 || catalog[250].Version != 251 {
		t.Fatalf("the catalog has no migration 251 (%d migrations)", len(catalog))
	}
	migration := catalog[250]
	for _, want := range []string{
		"p_workspace_public_id, 'audit.export', v_now);",
		"LIMIT 200001) AS counted)",
		"OR p_records_to - p_records_from > INTERVAL '1 day 10 minutes'",
		"p_limit NOT BETWEEN 1 AND 1000",
		"(operation.received_at, operation.audit_id) > (p_after_at, p_after_id)",
		"AND operation.received_at >= GREATEST(p_records_from, COALESCE(p_after_at, p_records_from))",
		"AND result.recorded_at < listed.received_at + INTERVAL '1 day'",
		"GRANT EXECUTE ON FUNCTION mesh_ops.begin_kubernetes_operation_export_v1(",
		"GRANT EXECUTE ON FUNCTION mesh_ops.list_kubernetes_operation_export_v1(",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 251 lacks %q", want)
		}
	}
	for _, never := range []string{
		"'token_id'", "'intent_id'", "'owner_ref'",
		"GRANT EXECUTE ON FUNCTION mesh_ops.kubernetes_operation_exporter_internal_v1",
	} {
		if strings.Contains(migration.SQL, never) {
			t.Errorf("migration 251 has %q", never)
		}
	}
}

func TestMigration252KubernetesCARetireRequests(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 252 || catalog[251].Version != 252 {
		t.Fatalf("the catalog has no migration 252 (%d migrations)", len(catalog))
	}
	migration := catalog[251]
	for _, want := range []string{
		"'kubernetes_cluster.approve');",
		"WHERE state = 'pending';",
		"CHECK (expires_at = created_at + INTERVAL '1 hour')",
		"LIMIT 5) AS counted;",
		"ERRCODE = 'MTK40'", "ERRCODE = 'MTK41'", "ERRCODE = 'MTK42'",
		"AFTER INSERT ON mesh.kubernetes_ca_retire_request",
		"ALTER TABLE mesh.kubernetes_ca_retire_request FORCE ROW LEVEL SECURITY;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.request_kubernetes_ca_retire_v1(",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_kubernetes_ca_retire_work_v1(UUID, INTEGER) TO mesh_worker;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.complete_kubernetes_ca_retire_request_v1(UUID, UUID, UUID, UUID) TO mesh_worker;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 252 lacks %q", want)
		}
	}
	for _, never := range []string{
		// The API never touches the CA rows; only the worker retires.
		"UPDATE mesh.kubernetes_cluster_ca",
		"GRANT EXECUTE ON FUNCTION mesh_ops.kubernetes_ca_retire_request_waiting_internal_v1",
		"read_kubernetes_ca_retire_work_v1(UUID, INTEGER) TO mesh_runtime",
		"complete_kubernetes_ca_retire_request_v1(UUID, UUID, UUID, UUID) TO mesh_runtime",
	} {
		if strings.Contains(migration.SQL, never) {
			t.Errorf("migration 252 has %q", never)
		}
	}
}

func TestMigration253KubernetesGatewayRatchetSuspension(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 253 || catalog[252].Version != 253 {
		t.Fatalf("the catalog has no migration 253 (%d migrations)", len(catalog))
	}
	migration := catalog[252]
	for _, want := range []string{
		"ratchet_suspended_until <= ratchet_suspended_at + INTERVAL '1 day'",
		"(v_ratcheted AND p_mode = 'ratchet' AND NOT v_suspended)",
		// Three-valued logic: a NULL end must not read as suspended.
		"COALESCE(v_proof.ratchet_suspended_until > pg_catalog.clock_timestamp(), FALSE)",
		"ON CONFLICT (device_id) DO UPDATE SET ratchet_suspended_until = NULL",
		"'meshtransit/gateway-token-proof/' || o_device.public_id::TEXT",
		"p_seconds NOT BETWEEN 300 AND 86400",
		"'kubernetes_cluster.approve');",
		"ERRCODE = 'MTK43'", "ERRCODE = 'MTK44'",
		"GRANT EXECUTE ON FUNCTION mesh_ops.commit_mtcp_gateway_timestamp_v3(",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_kubernetes_gateway_ratchet_suspension_v1(BYTEA, BYTEA) TO mesh_runtime;",
		// Each change carries its audit event's change ID.
		"capture_authority_mutation('kubernetes_gateway_ratchet_change', 'public_id')",
		"set_config('mesh.change_public_id', p_change_public_id::TEXT, TRUE)",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 253 lacks %q", want)
		}
	}
	for _, never := range []string{
		// The ratchet's proof stays: a suspension never deletes it.
		"DELETE FROM mesh_ops.kubernetes_gateway_token_proof",
		"DROP FUNCTION mesh_ops.commit_mtcp_gateway_timestamp_v2",
		"GRANT EXECUTE ON FUNCTION mesh_ops.kubernetes_gateway_ratchet_target_internal_v1",
	} {
		if strings.Contains(migration.SQL, never) {
			t.Errorf("migration 253 has %q", never)
		}
	}
}

func TestMigration254KubernetesGatewayGroupReports(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 254 || catalog[253].Version != 254 {
		t.Fatalf("the catalog has no migration 254 (%d migrations)", len(catalog))
	}
	migration := catalog[253]
	for _, want := range []string{
		"REFERENCES mesh.device (workspace_id, network_id, id) ON DELETE CASCADE",
		"mesh_ops.lock_current_kubernetes_gateway_internal_v1(p_machine_fingerprint, p_node_key)",
		"ON CONFLICT (kubernetes_cluster_id, group_name, day) DO UPDATE SET alerts = alert.alerts + 1",
		"WHERE alert.alerts < 4",
		"capture_authority_mutation('kubernetes_gateway_group_event', 'public_id')",
		"set_config('mesh.change_public_id', p_change_public_id::TEXT, TRUE)",
		"'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'",
		"INTERVAL '20 minutes' THEN 'stale'",
		"GRANT EXECUTE ON FUNCTION mesh_ops.record_kubernetes_gateway_group_report_v1(",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 254 lacks %q", want)
		}
	}
	for _, never := range []string{
		// The runtime reads and writes reports only through the functions.
		"GRANT SELECT ON mesh_ops.kubernetes_gateway_group_report",
		"GRANT EXECUTE ON FUNCTION mesh_ops.kubernetes_cluster_replica_document_internal_v3",
		"GRANT EXECUTE ON FUNCTION mesh_ops.kubernetes_gateway_group_event_payload_internal_v1",
	} {
		if strings.Contains(migration.SQL, never) {
			t.Errorf("migration 254 has %q", never)
		}
	}
}

func TestMigration255KubernetesClusterApproverAdditions(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 255 || catalog[254].Version != 255 {
		t.Fatalf("the catalog has no migration 255 (%d migrations)", len(catalog))
	}
	migration := catalog[254]
	for _, want := range []string{
		"mesh_ops.kubernetes_cluster_reader_internal_v1(",
		"permission.permission_key = 'kubernetes_cluster.approve'",
		"(assignment.network_id IS NULL OR assignment.network_id = v_cluster.network_id)",
		"(binding.network_id IS NULL OR binding.network_id = v_cluster.network_id)",
		"INTERVAL '24 hours'",
		"TO mesh_runtime;",
		// The newest ten of each kind, and people rather than grants.
		"ORDER BY at DESC\n         LIMIT 10)",
		"pg_catalog.count(DISTINCT granted.principal_id)",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 255 lacks %q", want)
		}
	}
	// Never names who was given the right.
	for _, never := range []string{"principal_id', ", "'principal"} {
		if strings.Contains(migration.SQL, never) {
			t.Errorf("migration 255 has %q", never)
		}
	}
}

func TestMigration256KubernetesClusterExplainReplica(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 256 || catalog[255].Version != 256 {
		t.Fatalf("the catalog has no migration 256 (%d migrations)", len(catalog))
	}
	migration := catalog[255]
	for _, want := range []string{
		"mesh_ops.kubernetes_cluster_reader_internal_v1(",
		"device.kubernetes_cluster_id = v_cluster.id AND device.deleted_at IS NULL",
		"AND device.state = 'active'",
		"ORDER BY device.kubernetes_ordinal\n    LIMIT 1;",
		"TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, strings.ReplaceAll(want, "\\n", "\n")) {
			t.Errorf("migration 256 lacks %q", want)
		}
	}
}

func TestMigration257KubernetesClusterDeleteRevokedReplicas(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 257 || catalog[256].Version != 257 {
		t.Fatalf("the catalog has no migration 257 (%d migrations)", len(catalog))
	}
	migration := catalog[256]
	for _, want := range []string{
		"CREATE OR REPLACE FUNCTION mesh_ops.delete_kubernetes_cluster_v1(",
		"AND device.kubernetes_cluster_id = v_before.id AND device.deleted_at IS NULL\n          AND device.state <> 'revoked'",
		"request.state IN ('pending', 'approved')",
		"'kubernetes_cluster.manage'",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 257 lacks %q", want)
		}
	}
}

func TestMigration258KubernetesAccessProfiles(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 258 || catalog[257].Version != 258 {
		t.Fatalf("the catalog has no migration 258 (%d migrations)", len(catalog))
	}
	migration := catalog[257]
	for _, want := range []string{
		"CREATE TABLE mesh.kubernetes_access_profile_content (",
		"CREATE TABLE mesh.policy_release_kubernetes_profile (",
		"kubernetes_access_profile_content_immutable",
		"policy_release_kubernetes_profile_immutable",
		"ALTER TABLE mesh.kubernetes_access_profile_content FORCE ROW LEVEL SECURITY;",
		"ALTER TABLE mesh.policy_release_kubernetes_profile FORCE ROW LEVEL SECURITY;",
		"compiled_policy_group_rule_kubernetes_profile_check",
		"compiled_policy_group_rule_kubernetes_profile_fk",
		"kubernetes_report_until <= created_at + INTERVAL '14 days'",
		"mesh.kubernetes_profiles_aware",
		"would lose its access profile",
		"ON CONFLICT (policy_release_id, profile_public_id) DO NOTHING",
		"CREATE TRIGGER compiled_policy_group_rule_kubernetes_groups",
		"CREATE OR REPLACE FUNCTION mesh_ops.load_map_network_kubernetes_rule_groups_v1(",
		"AND rule.kubernetes_groups IS NOT NULL AND rule.kubernetes_profile_public_id IS NULL",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 258 lacks %q", want)
		}
	}
}

func TestMigration259KubernetesAccessProfileWriter(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 259 || catalog[258].Version != 259 {
		t.Fatalf("the catalog has no migration 259 (%d migrations)", len(catalog))
	}
	migration := catalog[258]
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.attach_policy_kubernetes_profiles_v1(",
		"CREATE FUNCTION mesh_ops.attach_policy_group_rules_v4(",
		"CREATE FUNCTION mesh_ops.read_policy_kubernetes_access_v1(",
		"PERFORM pg_catalog.set_config('mesh.kubernetes_profiles_aware', 'on', TRUE);",
		"PERFORM pg_catalog.set_config('mesh.kubernetes_profiles_aware', 'off', TRUE);",
		"a Kubernetes access profile hash names other content",
		"ON CONFLICT (workspace_id, network_id, content_hash) DO NOTHING",
		"'profiles_hashed', COALESCE(pg_catalog.bool_or(rule.kubernetes_profile_hashed), FALSE)",
		"GRANT EXECUTE ON FUNCTION mesh_ops.attach_policy_group_rules_v4(UUID, TIMESTAMPTZ, JSONB) TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 259 lacks %q", want)
		}
	}
	if strings.Contains(migration.SQL, "FUNCTION mesh_ops.attach_policy_group_rules_v3(") {
		t.Error("migration 259 changes attach_policy_group_rules_v3")
	}
}

func TestMigration260KubernetesMapRuleAccess(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 260 || catalog[259].Version != 260 {
		t.Fatalf("the catalog has no migration 260 (%d migrations)", len(catalog))
	}
	migration := catalog[259]
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.load_map_network_kubernetes_rule_access_v1(",
		"CREATE FUNCTION mesh_ops.load_map_network_kubernetes_profiles_v1(",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_map_network_kubernetes_rule_access_v1(BIGINT) TO mesh_runtime;",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_map_network_kubernetes_profiles_v1(BIGINT) TO mesh_runtime;",
		"AND release.policy_revision = p_policy_revision AND release.state = 'active'",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 260 lacks %q", want)
		}
	}
	if strings.Contains(migration.SQL, "FUNCTION mesh_ops.load_map_network_kubernetes_rule_groups_v1(") {
		t.Error("migration 260 changes the map reader of a Core before d3")
	}
}

func TestMigration261KubernetesOperationProfiles(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 261 || catalog[260].Version != 261 {
		t.Fatalf("the catalog has no migration 261 (%d migrations)", len(catalog))
	}
	migration := catalog[260]
	for _, want := range []string{
		"ADD COLUMN profile_hash BYTEA,",
		"CONSTRAINT kubernetes_operation_profile_check",
		"'profile_denied',",
		"CONSTRAINT kubernetes_operation_denial_sample_check",
		"CREATE FUNCTION mesh_ops.record_kubernetes_operations_v2(",
		"CREATE FUNCTION mesh_ops.record_kubernetes_operation_outcomes_v2(",
		"mesh_ops.kubernetes_operation_intent_valid_internal_v2(element.value) AS valid",
		"GRANT EXECUTE ON FUNCTION mesh_ops.record_kubernetes_operations_v2(JSONB) TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 261 lacks %q", want)
		}
	}
	if strings.Count(migration.SQL, ") NOT VALID") != 3 {
		t.Error("migration 261 validates a constraint over existing partitions")
	}
}

func TestMigration262KubernetesAccessSettings(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 262 || catalog[261].Version != 262 {
		t.Fatalf("the catalog has no migration 262 (%d migrations)", len(catalog))
	}
	migration := catalog[261]
	for _, want := range []string{
		"CREATE TABLE mesh.kubernetes_cluster_access_settings (",
		"ALTER TABLE mesh.kubernetes_cluster_access_settings FORCE ROW LEVEL SECURITY;",
		"capture_authority_mutation('kubernetes_cluster_access_settings', 'public_id')",
		"CREATE FUNCTION mesh_ops.replace_kubernetes_access_settings_v1(",
		"SET network_revision = revision.network_revision + 1",
		"'kubernetes_cluster.manage'",
		"GRANT EXECUTE ON FUNCTION mesh_ops.load_map_network_kubernetes_contacts_v1() TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 262 lacks %q", want)
		}
	}
}

func TestMigration263KubernetesProfileDenials(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 263 || catalog[262].Version != 263 {
		t.Fatalf("the catalog has no migration 263 (%d migrations)", len(catalog))
	}
	migration := catalog[262]
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.kubernetes_profile_denials_v1(",
		"CREATE INDEX kubernetes_operation_denial_profile_idx",
		"WHERE reason IN ('profile_denied', 'profile_would_deny') AND sample_scope IS NOT NULL;",
		"AND denial.sample_scope IS NOT NULL",
		"ORDER BY denial.recorded_at DESC, denial.first_at DESC, denial.peer_device_id",
		"mesh_ops.kubernetes_operation_reader_internal_v1(",
		"denial.reason IN ('profile_denied', 'profile_would_deny')",
		"LIMIT 50",
		"INTERVAL '31 days'",
		"TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 263 lacks %q", want)
		}
	}
}

func TestMigration264KubernetesProfileClusters(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 264 || catalog[263].Version != 264 {
		t.Fatalf("the catalog has no migration 264 (%d migrations)", len(catalog))
	}
	migration := catalog[263]
	for _, want := range []string{
		"ADD COLUMN kubernetes_cluster_id BIGINT",
		"CREATE TABLE mesh.kubernetes_profile_binding (",
		"FOR EACH ROW EXECUTE FUNCTION mesh_audit.reject_immutable_change();",
		"ALTER TABLE mesh.kubernetes_profile_binding FORCE ROW LEVEL SECURITY;",
		"'mesh.kubernetes_profiles_clustered_aware'",
		"ERRCODE = 'MTP10'",
		"ERRCODE = 'MTP09'",
		"CREATE OR REPLACE FUNCTION mesh_ops.carry_kubernetes_rule_access_v1()",
		"CREATE FUNCTION mesh_ops.attach_policy_kubernetes_profiles_v2(",
		"NOT BETWEEN 1 AND 1024",
		"CREATE FUNCTION mesh_ops.read_policy_kubernetes_access_v2(",
		"CREATE OR REPLACE FUNCTION mesh_ops.load_map_network_kubernetes_rule_access_v1(",
		"SELECT DISTINCT ON (held.content_hash)",
		"ORDER BY held.content_hash, held.profile_public_id;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 264 lacks %q", want)
		}
	}
}

func TestMigration265KubernetesGatewayCeilings(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 265 || catalog[264].Version != 265 {
		t.Fatalf("the catalog has no migration 265 (%d migrations)", len(catalog))
	}
	migration := catalog[264]
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.kubernetes_gateway_ceiling_body_is_valid_v1(p_body JSONB)",
		"CREATE TABLE mesh_ops.kubernetes_gateway_ceiling (",
		"ALTER TABLE mesh_ops.kubernetes_gateway_ceiling FORCE ROW LEVEL SECURITY;",
		"REFERENCES mesh.device (workspace_id, network_id, id) ON DELETE CASCADE",
		"CREATE FUNCTION mesh_ops.record_kubernetes_gateway_ceiling_v1(",
		"WHERE kept.received_at <= EXCLUDED.received_at;",
		"CREATE FUNCTION mesh_ops.list_kubernetes_cluster_ceilings_v1(",
		"CREATE FUNCTION mesh_ops.read_kubernetes_cluster_ceiling_v1(",
		"mesh_ops.kubernetes_cluster_reader_internal_v1(",
		"AND replica.state = 'active' AND replica.deleted_at IS NULL",
		"LIMIT 4",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 265 lacks %q", want)
		}
	}
	if strings.Contains(migration.SQL, "pg_advisory_xact_lock") {
		t.Error("a ceiling write takes a handshake lock")
	}
}

func TestMigration266ConnectionLogs(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 266 || catalog[265].Version != 266 {
		t.Fatalf("the catalog has no migration 266 (%d migrations)", len(catalog))
	}
	sql := catalog[265].SQL
	for _, want := range []string{
		"'storage_credential.manage'", "'connection_log.manage'",
		"CREATE TABLE mesh.workspace_feature", "CREATE TABLE mesh.storage_credential (",
		"CREATE TABLE mesh.network_connection_log", "FORCE ROW LEVEL SECURITY",
		"mesh_audit.capture_authority_mutation('storage_credential', 'public_id')",
		"mesh_audit.capture_authority_mutation('network_connection_log', 'public_id')",
		"mesh_audit.capture_authority_mutation('workspace_feature', 'public_id')",
		"'the Workspace does not have connection logs'",
		"network_revision = revision.network_revision + 1",
		"GRANT EXECUTE ON FUNCTION mesh_ops.put_storage_credential_v1(",
		"GRANT EXECUTE ON FUNCTION mesh_ops.replace_network_connection_log_v1(",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("migration 266 lacks %q", want)
		}
	}
	// The sealed secret is never part of a document the API returns.
	if strings.Contains(sql, "'sealed', ") {
		t.Error("a document returns the sealed secret")
	}
	// Runtime never writes the feature table directly.
	if strings.Contains(sql, "GRANT INSERT") || strings.Contains(sql, "TO mesh_runtime;\nGRANT") {
		t.Error("runtime gets table writes")
	}
}

func TestMigration267ConnectionLogTickets(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 267 || catalog[266].Version != 267 {
		t.Fatalf("the catalog has no migration 267 (%d migrations)", len(catalog))
	}
	sql := catalog[266].SQL
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.read_connection_log_ticket_v1()",
		"mesh_ops.workspace_has_feature_internal_v1(settings.workspace_id, 'connection_logs')",
		"settings.workspace_id = mesh_ops.current_workspace_id()",
		"settings.network_id = mesh_ops.current_network_id()",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_connection_log_ticket_v1() TO mesh_runtime",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("migration 267 lacks %q", want)
		}
	}
}

func TestMigration268FlowlogInternalReads(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 268 || catalog[267].Version != 268 {
		t.Fatalf("the catalog has no migration 268 (%d migrations)", len(catalog))
	}
	sql := catalog[267].SQL
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.flowlog_networks_v1(p_after UUID, p_limit INTEGER)",
		"CREATE FUNCTION mesh_ops.flowlog_destination_v1(p_workspace_public_id UUID, p_network_public_id UUID)",
		"CREATE FUNCTION mesh_ops.flowlog_revocations_v1(p_since TIMESTAMPTZ)",
		"FOR SELECT TO mesh_flowlog_reader",
		"LIMIT 100001",
		"directory_revision BIGINT",
		"CREATE POLICY network_revision_flowlog_read ON mesh_ops.network_revision",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("migration 268 lacks %q", want)
		}
	}
	// The reader never writes; only the operator step lets runtime execute;
	// no policy guards by an EXISTS whose names could bind to the
	// sub-select (review s4c1b H1, H3).
	for _, banned := range []string{
		"GRANT INSERT", "GRANT UPDATE", "GRANT DELETE", "FOR ALL TO mesh_flowlog_reader",
		"TO mesh_runtime", "USING (EXISTS",
	} {
		if strings.Contains(sql, banned) {
			t.Errorf("migration 268 has %q", banned)
		}
	}
}

func TestMigration269FlowlogDirectory(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 269 || catalog[268].Version != 269 {
		t.Fatalf("the catalog has no migration 269 (%d migrations)", len(catalog))
	}
	sql := catalog[268].SQL
	for _, want := range []string{
		"CREATE TABLE mesh.connection_log_owner_pseudonym",
		"AFTER INSERT OR UPDATE OF state ON mesh.workspace_membership",
		"CREATE FUNCTION mesh_ops.flowlog_directory_network_v1(p_workspace_public_id UUID, p_network_public_id UUID)",
		"CREATE FUNCTION mesh_ops.flowlog_directory_devices_v1(p_workspace_public_id UUID, p_network_public_id UUID,",
		"INTERVAL '25 hours'",
		"LIMIT 64",
		"CREATE FUNCTION mesh_ops.flowlog_contract_aliases_internal_v1(",
		"USING ((consumer_workspace_id, consumer_network_id) IN (SELECT logged.workspace_id, logged.network_id",
		"jsonb_array_length(v_aliases) > 100000 THEN NULL",
		"SELECT DISTINCT contract.public_id, lease.address",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("migration 269 lacks %q", want)
		}
	}
	// As in 268: the reader never writes, only the operator step lets runtime
	// execute, and no policy guards by an EXISTS.
	for _, banned := range []string{
		"GRANT INSERT", "GRANT UPDATE", "GRANT DELETE", "FOR ALL TO mesh_flowlog_reader",
		"TO mesh_runtime", "USING (EXISTS",
	} {
		if strings.Contains(sql, banned) {
			t.Errorf("migration 269 has %q", banned)
		}
	}
}

func TestMigration270FlowlogReceiverStatus(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 270 || catalog[269].Version != 270 {
		t.Fatalf("the catalog has no migration 270 (%d migrations)", len(catalog))
	}
	sql := catalog[269].SQL
	for _, want := range []string{
		"CREATE TABLE mesh.connection_log_receiver",
		"CREATE TABLE mesh.network_connection_log_status",
		"CREATE FUNCTION mesh_ops.flowlog_report_status_v1(p_instance_id BYTEA,",
		"CREATE FUNCTION mesh_ops.flowlog_receiver_gate_v1(p_version INTEGER, p_fingerprint BYTEA)",
		"p_reported_at > v_now + INTERVAL '2 minutes'",
		"v_fresh >= 64",
		"pg_advisory_xact_lock",
		"status.received_at <= v_now - INTERVAL '55 seconds'",
		"ON DELETE CASCADE",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("migration 270 lacks %q", want)
		}
	}
	// Status is operational data: it never moves a revision or captures an
	// authority mutation (C69), and only the operator step lets runtime run
	// the functions.
	for _, banned := range []string{
		"network_revision", "capture_authority_mutation", "TO mesh_runtime", "USING (EXISTS",
	} {
		if strings.Contains(sql, banned) {
			t.Errorf("migration 270 has %q", banned)
		}
	}
}

func TestMigration271ConnectionLogConsoleStatus(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 271 || catalog[270].Version != 271 {
		t.Fatalf("the catalog has no migration 271 (%d migrations)", len(catalog))
	}
	sql := catalog[270].SQL
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.network_connection_log_status_internal_v1(",
		"CREATE OR REPLACE FUNCTION mesh_ops.read_network_connection_log_v1(",
		"'network.read'",
		"'sealed_version', v_credential.sealed_version",
		"REVOKE ALL ON FUNCTION mesh_ops.network_connection_log_status_internal_v1(BIGINT, BIGINT, INTEGER)\n" +
			"    FROM PUBLIC, mesh_runtime,",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("migration 271 lacks %q", want)
		}
	}
	// The status read never hands the runtime a status row directly, nor a
	// sealed secret, a receiver instance or fingerprint.
	for _, banned := range []string{
		"TO mesh_runtime", "sealed_secret", "instance_id", "noise_fingerprints", "network_revision",
	} {
		if strings.Contains(sql, banned) {
			t.Errorf("migration 271 has %q", banned)
		}
	}
	// The SQL asks for the receiver protocol Core signs tickets for.
	if !strings.Contains(sql, "network_connection_log_status_internal_v1(v_grant.workspace_id, v_grant.network_id, "+
		strconv.Itoa(connectionlog.ReceiverProtocolVersion)+")") {
		t.Errorf("migration 271 asks for another receiver protocol than %d", connectionlog.ReceiverProtocolVersion)
	}
	ownership := ConnectionLogConsoleStatusOwnershipSQL()
	if !strings.Contains(ownership, "OWNER TO mesh_flowlog_status_writer") ||
		!strings.Contains(ownership, "TO mesh_migrator;") || strings.Contains(ownership, "TO mesh_runtime") {
		t.Errorf("operator step 271: %s", ownership)
	}
}

// Migration 272 adds push destinations beside v1, never in its place:
// Core pods of schema 271 keep their functions through the rollout, and a
// push credential changes its endpoint only with a new secret.
func TestMigration272ConnectionLogPushDestinations(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 272 || catalog[271].Version != 272 {
		t.Fatalf("the catalog has no migration 272 (%d migrations)", len(catalog))
	}
	sql := catalog[271].SQL
	for _, want := range []string{
		"CHECK (provider IN ('aws_s3', 'cloudflare_r2', 'elasticsearch', 'datadog', 'kinesis'))",
		"CHECK (mesh_ops.storage_credential_config_is_valid_v1(provider, config))",
		"CREATE FUNCTION mesh_ops.put_storage_credential_v2(",
		"changes its endpoint only with its secret",
		"CREATE FUNCTION mesh_ops.replace_network_connection_log_v2(",
		"CREATE FUNCTION mesh_ops.read_network_connection_log_v2(",
		"CREATE FUNCTION mesh_ops.list_storage_credentials_v2(",
		"p_credential.config - 'ca_pem'",
		"'storage_credential.manage'",
		"'connection_log.manage'",
		"'network.read'",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("migration 272 lacks %q", want)
		}
	}
	for _, banned := range []string{
		"OR REPLACE FUNCTION", "DROP FUNCTION", "'sealed'", "sealed_secret", "GRANT EXECUTE ON FUNCTION mesh_ops.storage_credential_document",
	} {
		if strings.Contains(sql, banned) {
			t.Errorf("migration 272 has %q", banned)
		}
	}
	if strings.Count(sql, "GRANT EXECUTE ON FUNCTION") != 4 || strings.Count(sql, "TO mesh_runtime;") != 4 {
		t.Error("migration 272 grants the runtime other than its four v2 functions")
	}
}

// Migration 273 gates tickets by the destination types receivers write
// to, serves the receiver its push destination and keeps the v1 functions
// for schema 272 pods; step 273 hands the new functions to their owners.
func TestMigration273ConnectionLogPushReceiver(t *testing.T) {
	t.Parallel()
	catalog := Catalog()
	if len(catalog) < 273 || catalog[272].Version != 273 {
		t.Fatalf("the catalog has no migration 273 (%d migrations)", len(catalog))
	}
	sql := catalog[272].SQL
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.flowlog_report_status_v2(",
		"CREATE FUNCTION mesh_ops.flowlog_receiver_gate_v2(",
		"CREATE FUNCTION mesh_ops.flowlog_destination_v2(",
		"CREATE FUNCTION mesh_ops.read_connection_log_ticket_v2(",
		"CREATE FUNCTION mesh_ops.network_connection_log_status_internal_v2(",
		"DEFAULT ARRAY['aws_s3', 'cloudflare_r2']::TEXT[]",
		"'event_rejected'",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("migration 273 lacks %q", want)
		}
	}
	for _, banned := range []string{
		"DROP FUNCTION", "OR REPLACE FUNCTION", "_v1(p_workspace_id, p_network_id",
	} {
		if strings.Contains(sql, banned) {
			t.Errorf("migration 273 has %q", banned)
		}
	}
	// The status writer has no USAGE on mesh_ops: its function calls none.
	status := sql[strings.Index(sql, "CREATE FUNCTION mesh_ops.network_connection_log_status_internal_v2("):]
	status = status[:strings.Index(status, "$function$;")]
	if strings.Contains(status[strings.Index(status, "AS $function$"):], "mesh_ops.") {
		t.Error("the status writer's function calls into mesh_ops")
	}
	ownership := ConnectionLogPushOwnershipSQL()
	for _, want := range []string{
		"flowlog_destination_v2(UUID,UUID) OWNER TO mesh_flowlog_reader",
		"flowlog_receiver_gate_v2(INTEGER,BYTEA) OWNER TO mesh_flowlog_reader",
		"OWNER TO mesh_flowlog_status_writer",
	} {
		if !strings.Contains(ownership, want) {
			t.Errorf("operator step 273 lacks %q", want)
		}
	}
}

// Migration 274 lets only mesh_retention delete evidence: the immutable
// trigger v2 (an invoker function) admits a DELETE from that role with the
// purge mark and nothing else; the row functions are the worker's alone,
// bound their inputs and pass on a lock held by another worker; each
// removing pass records itself; old months leave as whole partitions.
func TestMigration274Retention(t *testing.T) {
	t.Parallel()
	sql := migrationVersion(t, 274).SQL
	for _, want := range []string{
		"CREATE TABLE mesh_audit.retention_run (",
		"CREATE TABLE mesh_audit.audit_retention_checkpoint (",
		"CREATE TRIGGER retention_run_immutable",
		"CREATE FUNCTION mesh_audit.reject_immutable_change_v2()",
		"AND current_user = 'mesh_retention'",
		"pg_catalog.current_setting('mesh.retention_purge', TRUE) = 'on'",
		"CREATE FUNCTION mesh_ops.prune_idempotency_records_v1(",
		"CREATE FUNCTION mesh_ops.prune_outbox_events_v1(",
		"CREATE FUNCTION mesh_ops.drop_audit_event_partitions_v1(",
		"CREATE FUNCTION mesh_ops.prune_audit_rows_v1(",
		"WHERE record.outbox_public_id = event.public_id",
		"INSERT INTO mesh_audit.retention_run",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("migration 274 lacks %q", want)
		}
	}
	// The strongest lock comes first, before any index or policy (a lock
	// upgraded under live writers deadlocks).
	if lock, index := strings.Index(sql, "IN ACCESS EXCLUSIVE MODE;"), strings.Index(sql, "CREATE INDEX"); lock < 0 ||
		lock > index {
		t.Error("migration 274 changes its tables before locking them")
	}
	// The four evidence tables move to v2; nothing else loses immutability.
	if got := strings.Count(sql, "EXECUTE FUNCTION mesh_audit.reject_immutable_change_v2()"); got != 4 {
		t.Errorf("migration 274 puts %d tables on the v2 trigger, want 4", got)
	}
	trigger := sql[strings.Index(sql, "CREATE FUNCTION mesh_audit.reject_immutable_change_v2()"):]
	trigger = trigger[:strings.Index(trigger, "$function$;")]
	if strings.Contains(trigger, "SECURITY DEFINER") {
		t.Error("the v2 trigger runs as its owner: current_user would always match")
	}
	for _, banned := range []string{"OR REPLACE FUNCTION", "DROP FUNCTION", "TO mesh_runtime", "DISABLE TRIGGER",
		"SET mesh.retention_purge", "OWNER TO", "GRANT UPDATE ON", "WITH GRANT OPTION", "GRANT mesh_"} {
		if strings.Contains(sql, banned) {
			t.Errorf("migration 274 has %q", banned)
		}
	}
	for _, name := range []string{"prune_idempotency_records_v1", "prune_outbox_events_v1",
		"drop_audit_event_partitions_v1", "prune_audit_rows_v1"} {
		signature := functionSignature(t, sql, name)
		for _, want := range []string{"SECURITY DEFINER", "SET search_path = pg_catalog", "SET lock_timeout = '200ms'"} {
			if !strings.Contains(signature, want) {
				t.Errorf("%s lacks %q", name, want)
			}
		}
		if !strings.Contains(sql, "GRANT EXECUTE ON FUNCTION mesh_ops."+name+"(") {
			t.Errorf("%s is granted to no one", name)
		}
	}
	// Two row functions set the purge mark and set it off again; the
	// partition function never does: DROP removes no row one by one.
	if on, off := strings.Count(sql, "'mesh.retention_purge', 'on', TRUE"),
		strings.Count(sql, "'mesh.retention_purge', 'off', TRUE"); on != 2 || off != 2 {
		t.Errorf("purge marks on %d, off %d, want 2 and 2", on, off)
	}
	if got := strings.Count(sql, "pg_try_advisory_xact_lock("); got != 4 {
		t.Errorf("%d functions pass on a busy lock, want 4", got)
	}
}

func TestMigration275WorkspaceAuditHead(t *testing.T) {
	t.Parallel()
	sql := migrationVersion(t, 275).SQL
	// Workspace management no longer queues on the Deployment stream.
	if strings.Contains(sql, "lock_deployment_stream_head") {
		t.Error("migration 275 still locks the Deployment stream")
	}
	for _, name := range []string{"rename_owned_workspace_v1", "assign_workspace_role_v1", "revoke_workspace_role_v1"} {
		start := strings.Index(sql, "CREATE OR REPLACE FUNCTION mesh_ops."+name+"(")
		if start < 0 {
			t.Errorf("migration 275 lacks %s", name)
			continue
		}
		body := sql[start:]
		body = body[:strings.Index(body, "$function$\n;")]
		lock := strings.Index(body, "FROM mesh_audit.lock_workspace_stream_head(p_deployment_public_id, p_workspace_public_id)")
		// The head is locked before the final expiry decision.
		decision := strings.Index(strings.ReplaceAll(body, " := ", ":="), "evaluated_at:=pg_catalog.clock_timestamp()")
		if lock < 0 || decision < 0 || strings.Index(strings.ReplaceAll(body, " := ", ":="), "lock_workspace_stream_head") > decision {
			t.Errorf("%s does not lock its Workspace head before deciding", name)
		}
	}
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.deployment_audit_events_v1()",
		"WHERE stream.scope_kind = 'deployment'",
		"GRANT EXECUTE ON FUNCTION mesh_ops.deployment_audit_events_v1() TO mesh_worker;",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("migration 275 lacks %q", want)
		}
	}
}

// Schema 276: load v5 is load v4 plus one early skip of ended endpoints that
// hold no reserved lease and no ready readiness, checked after the
// endpoint's scope is set; nothing else in the body changes.
func TestMigration276DeviceAliasPendingWork(t *testing.T) {
	t.Parallel()
	v4 := migrationVersion(t, 171).SQL
	start := strings.Index(v4, "CREATE FUNCTION mesh_ops.load_device_alias_work_v4(")
	end := strings.Index(v4[start:], "$function$;") + start
	v5 := migrationVersion(t, 276).SQL
	start5 := strings.Index(v5, "CREATE FUNCTION mesh_ops.load_device_alias_work_v5(")
	if start < 0 || start5 < 0 {
		t.Fatal("load v4 or v5 not found")
	}
	end5 := strings.Index(v5[start5:], "$function$;") + start5
	skipStart := strings.Index(v5, "  -- Schema 276: an ended endpoint")
	skipEnd := strings.Index(v5, "   CONTINUE;\n  END IF;\n")
	if skipStart < 0 || skipEnd < skipStart {
		t.Fatal("the ended-endpoint skip is not found")
	}
	skip := v5[skipStart : skipEnd+len("   CONTINUE;\n  END IF;\n")]
	got := strings.Replace(v5[start5:end5], skip, "", 1)
	want := strings.Replace(v4[start:end], "load_device_alias_work_v4(", "load_device_alias_work_v5(", 1)
	if got != want {
		t.Error("load v5 differs from load v4 beyond the ended-endpoint skip")
	}
	scope := strings.Index(v5, "endpoint:=mesh_ops.derive_device_alias_worker_scope_v1(p_deployment,selected.public_id);")
	if scope < 0 || scope > strings.Index(v5, skip) {
		t.Error("the skip runs before the endpoint's scope is set")
	}
	for _, want := range []string{
		"IF endpoint.state<>'provisioning'",
		"held.private_endpoint_id=endpoint.id AND held.state='reserved'",
		"shown.private_endpoint_id=endpoint.id AND shown.state='ready'",
		"REVOKE ALL ON FUNCTION mesh_ops.load_device_alias_work_v5(UUID,UUID,UUID,INTEGER) FROM PUBLIC,mesh_runtime,mesh_worker,",
	} {
		if !strings.Contains(v5, want) {
			t.Errorf("migration 276 lacks %q", want)
		}
	}
	if strings.Contains(v5, "GRANT ") {
		t.Error("migration 276 grants: operator step 276 does")
	}
}

// Only schema 274's retention functions delete from the immutable evidence
// tables; a later migration that does needs a reviewed change here.
func TestOnlyRetentionDeletesEvidence(t *testing.T) {
	t.Parallel()
	evidence := regexp.MustCompile(`(?i)(DELETE\s+FROM|TRUNCATE(\s+TABLE)?)\s+mesh_(audit\.(audit_event\w*|` +
		`authority_mutation|retention_run|audit_retention_checkpoint)|ops\.outbox_attempt)\b`)
	// The trigger is the gate: a later migration that replaces it, drops or
	// disables an immutable trigger needs a reviewed change here.
	gate := regexp.MustCompile(`(?i)reject_immutable_change_v2|DROP\s+TRIGGER\s+\w*_immutable|DISABLE\s+TRIGGER`)
	for _, migration := range Catalog() {
		sql := stripSQLComments(migration.SQL)
		if migration.Version == 313 {
			// Reviewed: schema 313 restates three retention functions of 274
			// and 245 with only the retention floor raised (TD-SEC-94).
			assertRetentionFloorRestatement(t, migration.SQL)
		} else if migration.Version != 274 {
			if match := evidence.FindString(sql); match != "" {
				t.Errorf("migration %d deletes evidence: %q", migration.Version, match)
			}
		}
		if migration.Version == 295 {
			// Reviewed: schema 295 moves one built-in grant, as 228 did.
			sql = strings.Replace(sql,
				"ALTER TABLE mesh.builtin_role_permission DISABLE TRIGGER builtin_role_permission_immutable;", "", 1)
		}
		if migration.Version == 294 {
			// Reviewed: schema 294 changes the built-in role catalog as 228
			// did, through the catalog's own triggers, not evidence.
			for _, allowed := range []string{
				"ALTER TABLE mesh.builtin_role DISABLE TRIGGER builtin_role_immutable;",
				"ALTER TABLE mesh.builtin_role_permission DISABLE TRIGGER builtin_role_permission_immutable;",
			} {
				sql = strings.Replace(sql, allowed, "", 1)
			}
		}
		if migration.Version > 274 {
			if match := gate.FindString(sql); match != "" {
				t.Errorf("migration %d touches the evidence trigger: %q", migration.Version, match)
			}
		}
	}
}

// Schema 278: the summaries' authority is read_console_management_scopes_v1
// (000095) with only the listed changes, so the summaries list exactly the
// Networks and permissions the Console's projection gives (TD-CON-48 C4).
func TestMigration278AuthorityIsTheProjection(t *testing.T) {
	t.Parallel()
	extract := func(sql, name string) string {
		start := strings.Index(sql, name)
		if start < 0 {
			t.Fatalf("%s not found", name)
		}
		end := strings.Index(sql[start:], "$function$;") + start
		return sql[start:end]
	}
	projection := extract(migrationVersion(t, 95).SQL, "FUNCTION mesh_ops.read_console_management_scopes_v1(")
	authority := extract(migrationVersion(t, 278).SQL, "FUNCTION mesh_ops.console_summary_authority_internal_v1(")
	keys := "'device.read', 'network.read', 'policy.approve', 'policy.read', 'policy.publish', 'policy.validate',\n" +
		"                     'share.accept', 'share.offer', 'share.read', 'share.revoke'"
	if strings.Count(projection, keys) != 3 {
		t.Fatal("the projection's permission lists moved")
	}
	want := strings.NewReplacer(
		"FUNCTION mesh_ops.read_console_management_scopes_v1(", "FUNCTION mesh_ops.console_summary_authority_internal_v1(",
		"p_after_network_public_id UUID,", "p_after_network_public_id UUID,\n    p_network_public_id UUID,",
		"OR p_limit IS NULL OR p_limit < 1 OR p_limit > 101 THEN", "OR p_limit IS NULL OR p_limit < 1 OR p_limit > 5001 THEN",
		keys, strings.Replace(keys, "'share.accept'", "'route.read', 'share.accept'", 1),
		"SET search_path = pg_catalog, mesh\n", "SET search_path = pg_catalog, mesh, mesh_ops\n",
	).Replace(projection)
	// The additions: keys and display codes in the answer, route.read kept
	// apart, and readable exactly as the projection decides.
	for _, addition := range []string{
		"            network.workspace_id AS workspace_key,\n            network.id AS network_key,\n",
		"        -- Readable exactly as the projection: route.read alone is not.\n",
		"\n        OR (\n            p_network_public_id IS NOT NULL\n            AND pg_catalog.get_byte(pg_catalog.uuid_send(p_network_public_id), 6) >> 4 <> 7\n        )",
		"\n          AND (p_network_public_id IS NULL OR network.public_id = p_network_public_id)",
		"        'workspace_display_code', (SELECT identity.display_code FROM mesh_ops.tenant_display_identity AS identity\n            WHERE identity.workspace_public_id = authority.workspace_public_id),\n",
		"                        'network_display_code', (SELECT identity.display_code FROM mesh_ops.tenant_display_identity AS identity\n                            WHERE identity.network_public_id = scopes.public_id),\n                        'workspace_key', scopes.workspace_key,\n                        'network_key', scopes.network_key,\n                        'route_read', 'route.read' = ANY(scopes.permissions),\n",
	} {
		if !strings.Contains(authority, addition) {
			t.Fatalf("addition missing: %q", addition)
		}
		authority = strings.Replace(authority, addition, "", 1)
	}
	authority = strings.Replace(authority,
		"WHERE pg_catalog.cardinality(pg_catalog.array_remove(scope_permissions.permissions, 'route.read')) > 0",
		"WHERE pg_catalog.cardinality(scope_permissions.permissions) > 0", 1)
	authority = strings.Replace(authority,
		"'permissions', pg_catalog.to_jsonb(pg_catalog.array_remove(scopes.permissions, 'route.read'))",
		"'permissions', pg_catalog.to_jsonb(scopes.permissions)", 1)
	if authority != want {
		t.Error("the summaries' authority differs from the projection beyond the listed changes")
	}
}

// Schema 287 (S4b §3.2): the account names come through readers bound to
// the session's own scope and keys; mesh.account stays revoked from the
// runtime role, and only it may run them.
func TestMapSelfIdentityMigrationKeepsAccountsRevoked(t *testing.T) {
	t.Parallel()
	migration := Catalog()[286]
	if migration.Version != 287 {
		t.Fatalf("Catalog()[286].Version = %d, want 287", migration.Version)
	}
	for _, required := range []string{
		"SECURITY DEFINER",
		"mesh_ops.current_workspace_id()",
		"mesh_ops.current_network_id()",
		"machine.fingerprint = p_machine_fingerprint",
		"node_key.public_key = p_node_key",
		"CASE WHEN device.ownership = 'member' THEN account.display_name END",
		"TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 287 SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"ON mesh.account TO",
		"GRANT SELECT",
		"TO mesh_worker",
		"TO mesh_observer",
		"BYPASSRLS",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 287 SQL contains %q", forbidden)
		}
	}
}

func TestAccountVerifiedEmailMigrationKeepsEmailsPrivate(t *testing.T) {
	t.Parallel()
	migration := Catalog()[287]
	if migration.Version != 288 {
		t.Fatalf("Catalog()[287].Version = %d, want 288", migration.Version)
	}
	for _, required := range []string{
		"CREATE TABLE mesh.account_email",
		"FORCE ROW LEVEL SECURITY",
		"FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer;",
		"capture_authority_mutation('account_email', 'public_id')",
		"auth.state = 'consuming' AND auth.version = p_transaction_version",
		"auth.binding_semantic_hash = p_binding_hash",
		"auth.consumed_at = p_consumed_at",
		"membership.workspace_id = v_auth.workspace_id",
		"ON CONFLICT (account_id) DO NOTHING",
		"IF v_row.email = p_email THEN",
		"deployment.recovery_state = 'verified'",
		"provider.state = 'active' AND provider.recovery_state = 'verified'",
		"workspace_provider.identity_provider_client_id = v_auth.identity_provider_client_id",
		"CASE WHEN device.ownership = 'member' THEN account_email.email END",
		"machine.fingerprint = p_machine_fingerprint",
		"node_key.public_key = p_node_key",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 288 SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"ON mesh.account TO",
		"ON mesh.account_email TO",
		"GRANT SELECT",
		"TO mesh_worker",
		"TO mesh_observer",
		"BYPASSRLS",
		"UPDATE mesh.account AS",
		"DROP FUNCTION mesh_ops.read_map_self_identity_v1",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 288 SQL contains %q", forbidden)
		}
	}
	// The function's email rule and the table CHECK are the same rule.
	for _, rule := range []string{"'^[!#-;=?-~]+$'", "'^[^@]+@[^@]+$'"} {
		if strings.Count(migration.SQL, rule) != 2 {
			t.Errorf("email rule %s must appear in the CHECK and the function", rule)
		}
	}
}

// Schema 289 (TD-CORE-150): a new sign-in ends an approval for another Network
// than the one where the machine key holds an active Device, with its
// authorized registration, under the new intent's change; nothing else moves.
func TestBrowserIntentIssueEndsApprovalHeldElsewhere(t *testing.T) {
	t.Parallel()
	migration := Catalog()[288]
	if migration.Version != 289 {
		t.Fatalf("Catalog()[288].Version = %d, want 289", migration.Version)
	}
	for _, required := range []string{
		"CREATE OR REPLACE FUNCTION mesh_ops.issue_browser_registration_intent_v1(",
		"SECURITY DEFINER",
		"intent_found := FOUND;",
		"current_intent.state = 'approved'",
		"ON machine.public_key = current_intent.machine_key",
		"AND machine.state = 'active'",
		"IS DISTINCT FROM (registration.workspace_id, registration.network_id)",
		"OR held_elsewhere",
		"AND registration.state = 'authorized'",
		"AND registration.device_id IS NULL;",
		"PERFORM pg_catalog.set_config('mesh.change_public_id', p_intent_public_id::TEXT, TRUE);",
		"current_intent.machine_key <> p_machine_key",
		"FROM PUBLIC, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer;",
		") TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 289 SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"mesh.network AS",
		"DROP FUNCTION",
		"TO mesh_worker",
		"BYPASSRLS",
		"state = 'completed'",
	} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 289 SQL contains %q", forbidden)
		}
	}
}

// Schema 290: the move is bound to the person's confirmation and their own
// member Device, borrows scope only, and keeps evidence for the source stream.
func TestBrowserSignInMovesMachineMigration(t *testing.T) {
	t.Parallel()
	migration := Catalog()[289]
	if migration.Version != 290 {
		t.Fatalf("Catalog()[289].Version = %d, want 290", migration.Version)
	}
	for _, required := range []string{
		"CREATE TABLE mesh_ops.browser_move_acknowledgement",
		"CREATE TABLE mesh_ops.browser_move_proof",
		"device.ownership = 'member'",
		"device.kind = 'standard'",
		"device.state = 'active'",
		"device.custodian_principal_id = p_principal",
		"ORDER BY scope.workspace_id, scope.network_id",
		"revoke_member_device_internal_v1(v_device.id, 'moved', v_now)",
		"advance_member_networks_internal_v1(v_source.workspace_id",
		"ERRCODE = 'MTL05', MESSAGE = 'the source Network is being deleted'",
		"'moved_by_owner', TRUE",
		"PERFORM pg_catalog.set_config('mesh.change_public_id', COALESCE(v_saved_change, ''), TRUE);",
		"SET plan_cache_mode = force_generic_plan",
		"current_intent.requested_node_key <> p_requested_node_key)",
		"GRANT EXECUTE ON FUNCTION mesh_ops.move_out_browser_device_v1(UUID, UUID, BIGINT, BYTEA, BYTEA, BYTEA, UUID)\n    TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 290 SQL missing %q", required)
		}
	}
	for _, forbidden := range []string{"TO mesh_worker", "BYPASSRLS", "DROP FUNCTION", "set_network_scope"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 290 SQL contains %q", forbidden)
		}
	}
}

func TestEntitlementRenewalReadsTheCurrentGenerationUnderTheDeploymentLock(t *testing.T) {
	t.Parallel()
	migration := Catalog()[291]
	if migration.Version != 292 {
		t.Fatalf("migration 292 = %d", migration.Version)
	}
	for _, want := range []string{
		"SECURITY DEFINER", "SET search_path = pg_catalog, mesh", "FOR UPDATE",
		"ORDER BY entitlement.generation DESC",
		"GRANT EXECUTE ON FUNCTION mesh_ops.read_current_deployment_entitlement_v1(UUID) TO mesh_runtime;",
		"FROM PUBLIC, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 292 lacks %q", want)
		}
	}
	if strings.Contains(migration.SQL, "TO mesh_worker") || strings.Contains(migration.SQL, "INSERT") {
		t.Error("migration 292 grants the worker or writes: it only reads")
	}
}

func TestSecurityReviewMigrationChecksCeilingAndRoute(t *testing.T) {
	t.Parallel()
	migration := Catalog()[292]
	if migration.Version != 293 {
		t.Fatalf("migration 293 = %d", migration.Version)
	}
	if strings.Count(migration.SQL, "JOIN mesh.workspace_identity_provider AS route") != 4 {
		t.Error("every resolver branch must join the sign-in route")
	}
	if strings.Count(migration.SQL, "routing.minimum_assurance = (") != 2 {
		t.Error("switching and listing Workspaces must compare the route's assurance")
	}
	for _, want := range []string{
		"IF p_action IN ('resend', 'revoke') AND v_invitation.role_key IS NOT NULL THEN",
		"(route.minimum_assurance IS NULL OR route.minimum_assurance = session.acr)",
		"CREATE OR REPLACE FUNCTION mesh_ops.resolve_network_permission_v1(",
		"CREATE OR REPLACE FUNCTION mesh_ops.resolve_network_permission_v2(",
		"CREATE OR REPLACE FUNCTION mesh_ops.resolve_workspace_permission_v1(",
		"CREATE OR REPLACE FUNCTION mesh_ops.switch_account_session_workspace_v1(",
		"CREATE OR REPLACE FUNCTION mesh_ops.list_session_workspaces_v1(",
		"SET join_collapse_limit = 1 SET from_collapse_limit = 1 SET plan_cache_mode = force_generic_plan;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 293 lacks %q", want)
		}
	}
}

func TestRoleCeilingMigrationNarrowsITAdmin(t *testing.T) {
	t.Parallel()
	migration := Catalog()[293]
	if migration.Version != 294 {
		t.Fatalf("migration 294 = %d", migration.Version)
	}
	for _, want := range []string{
		"UPDATE mesh.builtin_role SET assignable_by = ARRAY['owner', 'admin']",
		"WHERE role_key IN ('network_admin', 'billing_admin', 'auditor');",
		"'device_group.manage', 'device_group.members.manage', 'device_group.delegation.manage');",
		"ALTER TABLE mesh.builtin_role ENABLE TRIGGER builtin_role_immutable;",
		"ALTER TABLE mesh.builtin_role_permission ENABLE TRIGGER builtin_role_permission_immutable;",
		"CREATE OR REPLACE FUNCTION mesh_ops.accept_workspace_invitation_v1(",
		"IF NOT mesh_ops.workspace_inviter_authorized_v1(",
		"IF v_invitation.role_key IS NOT NULL AND v_membership.id IS NOT NULL THEN",
		"REVOKE ALL ON FUNCTION mesh_ops.workspace_inviter_authorized_v1(BIGINT, BIGINT, TEXT, TIMESTAMPTZ)\n" +
			"    FROM PUBLIC, mesh_runtime, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 294 lacks %q", want)
		}
	}
	// The inviter check runs before an Account can be created.
	if strings.Index(migration.SQL, "workspace_inviter_authorized_v1(\n            v_workspace.id") >
		strings.Index(migration.SQL, "INSERT INTO mesh.principal") {
		t.Error("the inviter must be checked before anything is created")
	}
}

func TestDeviceOwnerCeilingMigration(t *testing.T) {
	t.Parallel()
	migration := Catalog()[294]
	if migration.Version != 295 {
		t.Fatalf("migration 295 = %d", migration.Version)
	}
	for _, want := range []string{
		"AND permission.permission_key = 'interchange.manage';",
		"SELECT 'network_admin', permission.id",
		"ALTER TABLE mesh.builtin_role_permission ENABLE TRIGGER builtin_role_permission_immutable;",
		"CREATE OR REPLACE FUNCTION mesh_ops.change_device_lifecycle_v1(",
		"IF NOT mesh_ops.device_actor_within_ceiling_v1(\n            v_workspace, v_network, v_device.id",
		"CREATE OR REPLACE FUNCTION mesh_ops.remove_network_member_v1(",
		"    v_network_assigners := v_assigners;\n",
		"GRANT EXECUTE ON FUNCTION mesh_ops.device_actor_within_ceiling_v1(BIGINT, BIGINT, BIGINT, UUID, TIMESTAMPTZ)\n" +
			"    TO mesh_runtime;",
	} {
		if !strings.Contains(migration.SQL, want) {
			t.Errorf("migration 295 lacks %q", want)
		}
	}
	if strings.Contains(migration.SQL, "AND assignment.network_id = v_scope.network_id AND assignment.role_key IN") {
		t.Error("migration 295 must not take assigners from roles bound to the Network")
	}
}

// Schema 296 (role isolation S3): Device revocation writes only through a
// definer that checks the permission and the owner's ceiling itself, locks
// the exact rows the caller resolved, and only ever revokes.
func TestRevokeDeviceFunctionChecksItsOwnAuthority(t *testing.T) {
	t.Parallel()
	migration := Catalog()[295]
	if migration.Version != 296 {
		t.Fatalf("migration 296 version = %d", migration.Version)
	}
	sql := migration.SQL
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.revoke_device_v2(",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog",
		"mesh_ops.current_workspace_id()",
		"mesh_ops.resolve_network_permission_v2(",
		"'device.manage', p_evaluated_at",
		"mesh_ops.device_actor_within_ceiling_v1(",
		"v_device.version <> p_expected_device_version",
		"v_device.session_generation <> p_expected_session_generation",
		"v_machine.version <> p_expected_machine_key_version",
		"v_node.version <> p_expected_node_key_version",
		"v_machine.epoch <> p_expected_machine_key_epoch",
		"v_node.epoch <> p_expected_node_key_epoch",
		"p_evaluated_at <> pg_catalog.transaction_timestamp()",
		"workspace.public_id = p_workspace_public_id AND network.public_id = p_network_public_id",
		"SET state = 'revoked', suspended_reason = NULL, handover_principal_id = NULL",
		"mesh_ops.quarantine_device_leases_v1(v_device.id, p_evaluated_at)",
		"FROM PUBLIC, mesh_worker, mesh_observer, mesh_audit_writer, mesh_share_writer",
		"TIMESTAMPTZ) TO mesh_runtime;",
	} {
		if !strings.Contains(sql, required) {
			t.Errorf("schema 296 lacks %q", required)
		}
	}
	// It never sets an owner, an expiry or a key.
	for _, forbidden := range []string{"owner_principal_id =", "expires_at =", "public_key =", "current_node_key_epoch =",
		"current_machine_key_epoch =", "DELETE FROM", "SECURITY INVOKER"} {
		if strings.Contains(sql, forbidden) {
			t.Errorf("schema 296 contains %q", forbidden)
		}
	}
	// The authority checks come before any write.
	if strings.Index(sql, "resolve_network_permission_v2(") > strings.Index(sql, "UPDATE mesh.device AS device") ||
		strings.Index(sql, "device_actor_within_ceiling_v1(") > strings.Index(sql, "UPDATE mesh.device AS device") {
		t.Error("schema 296 writes before it checks its authority")
	}
}

// Schema 297 (role isolation S2.2): the revocation's row lock moves into a
// definer bound to the transaction's own scope; it changes nothing and only
// the api's group may call it.
func TestLockDeviceRevocationTargetStaysInScope(t *testing.T) {
	t.Parallel()
	migration := Catalog()[296]
	if migration.Version != 297 {
		t.Fatalf("migration 297 version = %d", migration.Version)
	}
	sql := migration.SQL
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.lock_device_revocation_target_v1(",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog",
		"v_workspace BIGINT := mesh_ops.current_workspace_id()",
		"v_network BIGINT := mesh_ops.current_network_id()",
		"p_workspace_id IS DISTINCT FROM v_workspace OR p_network_id IS DISTINCT FROM v_network",
		"WHERE device.workspace_id = v_workspace",
		"FOR UPDATE OF device, machine_key, node_key",
		"TO mesh_api_rights;",
	} {
		if !strings.Contains(sql, required) {
			t.Errorf("schema 297 lacks %q", required)
		}
	}
	for _, forbidden := range []string{"UPDATE mesh.", "INSERT INTO", "DELETE FROM", "SECURITY INVOKER",
		"TO mesh_runtime", "TO mesh_control_rights"} {
		if strings.Contains(sql, forbidden) {
			t.Errorf("schema 297 contains %q", forbidden)
		}
	}
}

// Schema 301 (TD-SEC-95): the api's group gets what it called through
// PUBLIC before PUBLIC loses it, and no new function is open to PUBLIC.
func TestClosePublicFunctionsGrantsBeforeRevoking(t *testing.T) {
	t.Parallel()
	migration := Catalog()[300]
	if migration.Version != 301 {
		t.Fatalf("migration 301 version = %d", migration.Version)
	}
	sql := migration.SQL
	for _, function := range []string{"preview_resource_authority_change_v1", "lock_resource_authority_change_v1",
		"preview_resource_group_authority_change_v1", "lock_resource_group_authority_change_v1"} {
		grant := strings.Index(sql, "GRANT EXECUTE ON FUNCTION mesh_ops."+function+"(UUID, TEXT, UUID) TO mesh_api_rights;")
		revoke := strings.Index(sql, "REVOKE EXECUTE ON FUNCTION mesh_ops."+function+"(UUID, TEXT, UUID) FROM PUBLIC;")
		if grant < 0 || revoke < 0 || grant > revoke {
			t.Errorf("schema 301 does not grant %s to the api's group before revoking it from PUBLIC", function)
		}
	}
	// CHECK constraints call device_never_expires_v1 as the writing role.
	for _, required := range []string{
		"GRANT EXECUTE ON FUNCTION mesh_ops.device_never_expires_v1() TO mesh_api_rights, mesh_control_rights, mesh_worker;",
		"ALTER DEFAULT PRIVILEGES FOR ROLE mesh_migrator REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;",
		"'a MeshTransit function is still executable by PUBLIC'",
	} {
		if !strings.Contains(sql, required) {
			t.Errorf("schema 301 lacks %q", required)
		}
	}
}

// Schema 302 (TD-SEC-90, design §3.3): no group changes a credential's state
// or a profile's content; the profile lock keeps UPDATE on updated_at only.
func TestNarrowEnrollmentWrites(t *testing.T) {
	t.Parallel()
	migration := Catalog()[301]
	if migration.Version != 302 {
		t.Fatalf("migration 302 version = %d", migration.Version)
	}
	for _, required := range []string{
		"REVOKE UPDATE (state, revoked_at, deleted_at) ON mesh.enrollment_credential FROM mesh_control_rights, mesh_api_rights;",
		"GRANT UPDATE (updated_at) ON mesh.enrollment_profile TO mesh_api_rights, mesh_control_rights;",
		"REVOKE UPDATE (authorized_principal_id) ON mesh.pending_registration FROM mesh_api_rights, mesh_control_rights;",
		"REVOKE UPDATE (device_id, completed_hostname, completed_disposition, completed_network_revision)\n    ON mesh.pending_registration FROM mesh_api_rights;",
		"'a role can still change enrollment credentials, profiles or registration authorization'",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 302 lacks %q", required)
		}
	}
	for _, line := range strings.Split(migration.SQL, "\n") {
		if strings.HasPrefix(line, "REVOKE") && strings.Contains(line, "used_count") {
			t.Error("schema 302 must leave control's used_count, which registration counts")
		}
		if strings.HasPrefix(line, "REVOKE") && strings.Contains(line, "pending_registration") &&
			strings.Contains(line, "mesh_control_rights") && strings.Contains(line, "device_id") {
			t.Error("schema 302 must leave control's completion columns, which registration writes")
		}
	}
}

// Schema 303 (TD-CORE-150 M1): ending a refused sign-in is control's, needs a
// change, and never touches a registration that made a Device.
func TestEndRefusedBrowserIntent(t *testing.T) {
	t.Parallel()
	migration := Catalog()[302]
	if migration.Version != 303 {
		t.Fatalf("migration 303 version = %d", migration.Version)
	}
	for _, required := range []string{
		"SECURITY DEFINER",
		"SET search_path = pg_catalog, mesh, mesh_ops",
		"'ending a refused browser intent needs a change'",
		"AND registration.device_id IS NULL",
		"AND registration.network_id = mesh_ops.current_network_id()",
		"REVOKE ALL ON FUNCTION mesh_ops.end_refused_browser_intent_v1(UUID, UUID, BYTEA, BYTEA, BYTEA) FROM PUBLIC;",
		"TO mesh_control_rights;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 303 lacks %q", required)
		}
	}
	if strings.Contains(migration.SQL, "mesh_runtime") || strings.Contains(migration.SQL, "mesh_api_rights") {
		t.Error("schema 303 must grant only control's group")
	}
}

// Schema 304: the member directory adds the verified email and the join time,
// behind the same member.read check as v1, and only api's group runs it.
func TestMemberDirectoryEmail(t *testing.T) {
	t.Parallel()
	migration := Catalog()[303]
	if migration.Version != 304 {
		t.Fatalf("migration 304 version = %d", migration.Version)
	}
	for _, required := range []string{
		"CREATE FUNCTION mesh_ops.list_workspace_members_v2(",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog, mesh, mesh_ops",
		"p_workspace_public_id, 'member.read', evaluated_at",
		"'email', account_email.email,",
		"'joined_at', membership.created_at,",
		"LEFT JOIN mesh.account_email AS account_email",
		"AND account_email.account_id = account.id",
		") FROM PUBLIC;",
		") TO mesh_api_rights;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 304 lacks %q", required)
		}
	}
	if strings.Contains(migration.SQL, "mesh_runtime") || strings.Contains(migration.SQL, "DROP FUNCTION") {
		t.Error("schema 304 must grant only api's group and keep v1 for rollback")
	}
}

// Schema 305: self sign-up names the new Account's Workspace "Default" and
// keeps everything else of sign_up_account_v1 (schema 131), owner and grants
// included.
func TestSignupWorkspaceDefault(t *testing.T) {
	t.Parallel()
	migration := Catalog()[304]
	if migration.Version != 305 {
		t.Fatalf("migration 305 version = %d", migration.Version)
	}
	for _, required := range []string{
		"CREATE OR REPLACE FUNCTION mesh_ops.sign_up_account_v1(",
		"SECURITY DEFINER",
		"v_deployment.id, v_principal, p_workspace_public_id, 'Default',",
		"VALUES (v_account_public, v_deployment.id, v_principal, p_display_name, 'verified');",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("schema 305 lacks %q", required)
		}
	}
	for _, forbidden := range []string{"GRANT ", "REVOKE ", "DROP FUNCTION", "p_workspace_public_id, p_display_name,"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("schema 305 must only rename the Workspace: has %q", forbidden)
		}
	}
	// The body is schema 131's, byte for byte, but for the name.
	signupBody := func(sql, create string) string {
		start := strings.Index(sql, create)
		end := strings.Index(sql, "$function$;")
		if start < 0 || end < start {
			t.Fatalf("no %q ... $function$; in the migration", create)
		}
		return sql[start+len(create) : end]
	}
	original := signupBody(Catalog()[130].SQL, "CREATE FUNCTION mesh_ops.sign_up_account_v1(")
	want := strings.Replace(original, "p_workspace_public_id, p_display_name,", "p_workspace_public_id, 'Default',", 1)
	if got := signupBody(migration.SQL, "CREATE OR REPLACE FUNCTION mesh_ops.sign_up_account_v1("); got != want {
		t.Error("schema 305 changes sign_up_account_v1 beyond the Workspace name")
	}
}

// assertRetentionFloorRestatement checks that schema 313's functions are
// schema 274's and 245's bodies with only "p_keep_months < 1" raised to 12.
func assertRetentionFloorRestatement(t *testing.T, sql313 string) {
	t.Helper()
	body := func(sql, name string) string {
		start := strings.Index(sql, "FUNCTION mesh_ops."+name+"(")
		if start < 0 {
			t.Fatalf("%s not found", name)
		}
		end := strings.Index(sql[start:], "$function$;") + start
		return sql[start:end]
	}
	for _, function := range []struct {
		name, previous string
		version        int64
	}{
		{"drop_audit_event_partitions_v1", "drop_audit_event_partitions_v1", 274},
		// v1 belongs to mesh_retention: v2 is its copy under a new name.
		{"prune_audit_rows_v2", "prune_audit_rows_v1", 274},
		{"maintain_kubernetes_operation_partitions_v1", "maintain_kubernetes_operation_partitions_v1", 245},
	} {
		restated := strings.Replace(body(sql313, function.name), "p_keep_months < 12 OR", "p_keep_months < 1 OR", 1)
		restated = strings.Replace(restated, function.name+"(", function.previous+"(", 1)
		if restated != body(migrationVersion(t, function.version).SQL, function.previous) {
			t.Errorf("schema 313 changes %s beyond its retention floor", function.name)
		}
	}
	if strings.Count(sql313, "CREATE OR REPLACE FUNCTION") != 2 || strings.Count(sql313, "CREATE FUNCTION") != 1 ||
		strings.Contains(sql313, "GRANT ") {
		t.Error("schema 313 does more than restate two functions, copy one and revoke grants")
	}
}

// Schema 314 restates extend_device_v1 and set_network_device_lifetime_v1
// with only their permission check moved from the caller's p_evaluated_at onto
// the transaction's time (TD-SEC-98).
func TestMigration314OnlyPinsTheDecisionTime(t *testing.T) {
	t.Parallel()
	sql314 := migrationVersion(t, 314).SQL
	body := func(sql, name string) string {
		start := strings.Index(sql, "FUNCTION mesh_ops."+name+"(")
		if start < 0 {
			t.Fatalf("%s not found", name)
		}
		end := strings.Index(sql[start:], "$function$;") + start
		return sql[start:end]
	}
	for _, function := range []struct {
		name, permission string
		version          int64
	}{{"extend_device_v1", "device.manage", 283}, {"set_network_device_lifetime_v1", "network.update", 179}} {
		caller := "'" + function.permission + "', p_evaluated_at\n"
		database := "'" + function.permission + "', pg_catalog.transaction_timestamp()\n"
		restated := body(sql314, function.name)
		if strings.Count(restated, database) != 1 ||
			strings.Replace(restated, database, caller, 1) != body(migrationVersion(t, function.version).SQL, function.name) {
			t.Errorf("schema 314 changes %s beyond its decision time", function.name)
		}
	}
	if strings.Count(sql314, "CREATE OR REPLACE FUNCTION") != 2 ||
		strings.Count(sql314, "CREATE ") != 2 || strings.Count(sql314, "$function$;") != 2 {
		t.Error("schema 314 does more than restate two functions")
	}
	for _, statement := range []string{"GRANT ", "REVOKE ", "ALTER ", "DROP ", "DO ", "INSERT ", "UPDATE mesh", "DELETE "} {
		if outside := strings.Split(sql314, "$function$"); len(outside) == 5 {
			for i := 0; i < len(outside); i += 2 {
				if strings.Contains(outside[i], statement) {
					t.Errorf("schema 314 has %q outside the function bodies", statement)
				}
			}
		}
	}
	// No later restatement than the ones it copies.
	for version := int64(180); version < 314; version++ {
		sql := migrationVersion(t, version).SQL
		if strings.Contains(sql, "FUNCTION mesh_ops.extend_device_v1(") && version > 283 ||
			strings.Contains(sql, "FUNCTION mesh_ops.set_network_device_lifetime_v1(") && version > 179 {
			t.Errorf("schema %d restates a function after the version 314 copies", version)
		}
	}
}

// Schema 315 restates the Policy publication gate with only the caller's
// times replaced by the transaction's, outside their NULL checks
// (TD-SEC-105), and gives the lock function back schema 107's planner settings.
func TestMigration315OnlyPinsTheDecisionTime(t *testing.T) {
	t.Parallel()
	sql315 := migrationVersion(t, 315).SQL
	sql048 := migrationVersion(t, 48).SQL
	body := func(sql, name string) string {
		start := strings.Index(sql, "FUNCTION mesh_ops."+name+"(")
		if start < 0 {
			t.Fatalf("%s not found", name)
		}
		end := strings.Index(sql[start:], "$function$;") + start
		return sql[start:end]
	}
	const database = "pg_catalog.transaction_timestamp()"
	for _, function := range []struct{ name, parameter string }{
		{"lock_policy_approval_for_publication_v1", "p_evaluated_at"},
		{"consume_policy_approval_for_publication_v1", "p_occurred_at"},
	} {
		restated := body(sql315, function.name)
		original := body(sql048, function.name)
		head, rest, _ := strings.Cut(original, "AS $function$")
		want := head + "AS $function$" + strings.ReplaceAll(
			strings.ReplaceAll(strings.ReplaceAll(rest, function.parameter+" IS NULL", "\x00"),
				function.parameter, database), "\x00", function.parameter+" IS NULL")
		if restated != want {
			t.Errorf("schema 315 changes %s beyond its decision time", function.name)
		}
		_, restatedBody, _ := strings.Cut(restated, "AS $function$")
		if strings.Count(restatedBody, function.parameter) != 1 ||
			strings.Count(restatedBody, function.parameter+" IS NULL") != 1 {
			t.Errorf("%s still reads %s beyond its NULL check", function.name, function.parameter)
		}
	}
	if strings.Count(sql315, "CREATE OR REPLACE FUNCTION") != 2 || strings.Count(sql315, "CREATE ") != 2 ||
		strings.Contains(sql315, "GRANT ") || strings.Contains(sql315, "REVOKE ") || strings.Contains(sql315, "DROP ") ||
		strings.Count(sql315, "ALTER FUNCTION") != 1 ||
		!strings.Contains(sql315, "ALTER FUNCTION mesh_ops.lock_policy_approval_for_publication_v1(uuid, timestamp with time zone)\n"+
			"    SET join_collapse_limit = 1 SET from_collapse_limit = 1 SET plan_cache_mode = force_generic_plan;") {
		t.Error("schema 315 does more than restate the gate and its planner settings")
	}
	for version := int64(49); version < 315; version++ {
		sql := migrationVersion(t, version).SQL
		if strings.Contains(sql, "CREATE OR REPLACE FUNCTION mesh_ops.lock_policy_approval_for_publication_v1(") ||
			strings.Contains(sql, "CREATE OR REPLACE FUNCTION mesh_ops.consume_policy_approval_for_publication_v1(") {
			t.Errorf("schema %d restates the gate after the version 315 copies", version)
		}
	}
}

// Schema 316 restates ten runtime write functions with only the caller's
// p_occurred_at replaced by the transaction's time outside its NULL check
// (TD-SEC-105), and gives back schema 107's planner settings.
func TestMigration316OnlyPinsTheDecisionTime(t *testing.T) {
	t.Parallel()
	sql316 := migrationVersion(t, 316).SQL
	body := func(sql, name string) string {
		start := strings.Index(sql, "FUNCTION mesh_ops."+name+"(")
		if start < 0 {
			t.Fatalf("%s not found", name)
		}
		end := strings.Index(sql[start:], "$function$;") + start
		return sql[start:end]
	}
	const parameter, database = "p_occurred_at", "pg_catalog.transaction_timestamp()"
	functions := []struct {
		name    string
		version int64
	}{
		{"create_policy_approval_request_v1", 47}, {"approve_policy_approval_request_v1", 47},
		{"request_resource_authority_change_v1", 42}, {"confirm_resource_authority_change_v1", 42},
		{"create_device_resource_v1", 37}, {"create_resource_group_v1", 37},
		{"transition_resource_lifecycle_v1", 186}, {"transition_resource_group_lifecycle_v1", 39},
		{"rebind_device_resource_v1", 40}, {"replace_resource_group_definition_v1", 41},
	}
	for _, function := range functions {
		restated := body(sql316, function.name)
		original := body(migrationVersion(t, function.version).SQL, function.name)
		head, rest, _ := strings.Cut(original, "AS $function$")
		want := head + "AS $function$" + strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(rest,
			parameter+" IS NULL", "\x00"), parameter, database), "\x00", parameter+" IS NULL")
		if restated != want {
			t.Errorf("schema 316 changes %s beyond its decision time", function.name)
		}
		_, restatedBody, _ := strings.Cut(restated, "AS $function$")
		if strings.Count(restatedBody, parameter) != strings.Count(restatedBody, parameter+" IS NULL") {
			t.Errorf("%s still reads %s beyond its NULL check", function.name, parameter)
		}
		for version := function.version + 1; version < 316; version++ {
			sql := migrationVersion(t, version).SQL
			if strings.Contains(sql, "CREATE FUNCTION mesh_ops."+function.name+"(") ||
				strings.Contains(sql, "CREATE OR REPLACE FUNCTION mesh_ops."+function.name+"(") {
				t.Errorf("schema %d restates %s after the version 316 copies", version, function.name)
			}
		}
	}
	// Exactly schema 107's two ALTER statements, again.
	sql107 := migrationVersion(t, 107).SQL
	for _, name := range []string{"approve_policy_approval_request_v1", "create_policy_approval_request_v1"} {
		start := strings.Index(sql107, "ALTER FUNCTION mesh_ops."+name+"(")
		if start < 0 {
			t.Fatalf("schema 107 does not alter %s", name)
		}
		statement := sql107[start : strings.Index(sql107[start:], ";")+start+1]
		if strings.Count(sql316, statement) != 1 {
			t.Errorf("schema 316 does not set %s's planner settings as schema 107 did", name)
		}
		for version := int64(108); version < 316; version++ {
			if strings.Contains(migrationVersion(t, version).SQL, "ALTER FUNCTION mesh_ops."+name+"(") {
				t.Errorf("schema %d alters %s after schema 107", version, name)
			}
		}
	}
	if strings.Count(sql316, "CREATE OR REPLACE FUNCTION") != len(functions) ||
		strings.Count(sql316, "CREATE ") != len(functions) || strings.Count(sql316, "ALTER FUNCTION") != 2 ||
		strings.Contains(sql316, "GRANT ") ||
		strings.Contains(sql316, "REVOKE ") || strings.Contains(sql316, "DROP ") {
		t.Error("schema 316 does more than restate the functions and their planner settings")
	}
}

// Schema 317 (TD-SEC-97) restates the Device owner ceiling and
// change_device_tags_v2 with only the stated changes.
func TestMigration317OnlyChangesTheCeiling(t *testing.T) {
	t.Parallel()
	sql317 := migrationVersion(t, 317).SQL
	body := func(sql, name string) string {
		start := strings.Index(sql, "FUNCTION mesh_ops."+name+"(")
		if start < 0 {
			t.Fatalf("%s not found", name)
		}
		end := strings.Index(sql[start:], "$function$;") + start
		return sql[start:end]
	}
	// The ceiling: schema 295's body, VOLATILE, at the transaction's time, the
	// actor looked up first and the Workspace branch checking infrastructure.
	ceiling := body(sql317, "device_actor_within_ceiling_v1")
	const oldWorkspace = `    IF v_ownership = 'workspace' THEN
        RETURN TRUE;
    END IF;
    SELECT principal.id INTO v_actor FROM mesh.principal AS principal WHERE principal.public_id = p_actor_public_id;
    IF v_actor IS NULL THEN
        RETURN FALSE;
    END IF;
`
	const newWorkspace = `    SELECT principal.id INTO v_actor FROM mesh.principal AS principal WHERE principal.public_id = p_actor_public_id;
    IF v_actor IS NULL THEN
        RETURN FALSE;
    END IF;
    IF v_ownership = 'workspace' THEN
        -- A site router or exit node carries the Network's routes: only one
        -- who may withdraw routes takes it out (TD-SEC-97).
        IF (EXISTS (SELECT 1 FROM mesh.network_site_router AS router
                    WHERE router.device_id = p_device_id AND router.network_id = p_network_id)
            OR EXISTS (SELECT 1 FROM mesh.network_exit_node AS node
                       WHERE node.device_id = p_device_id AND node.network_id = p_network_id))
            AND NOT mesh_ops.kubernetes_principal_holds_permission_internal_v1(
                v_actor, p_workspace_id, p_network_id, 'route.withdraw', pg_catalog.transaction_timestamp()) THEN
            RETURN FALSE;
        END IF;
        -- A DNS zone's resolver answers the Network's names: only one who
        -- may change DNS takes it out.
        IF mesh_ops.device_is_dns_resolver_internal_v1(p_device_id)
            AND NOT mesh_ops.kubernetes_principal_holds_permission_internal_v1(
                v_actor, p_workspace_id, p_network_id, 'dns.manage', pg_catalog.transaction_timestamp()) THEN
            RETURN FALSE;
        END IF;
        RETURN TRUE;
    END IF;
`
	original := body(migrationVersion(t, 295).SQL, "device_actor_within_ceiling_v1")
	head, rest, _ := strings.Cut(original, "AS $function$")
	rest = strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(rest, "p_evaluated_at IS NULL", "\x00"),
		"p_evaluated_at", "pg_catalog.transaction_timestamp()"), "\x00", "p_evaluated_at IS NULL")
	if strings.Count(rest, oldWorkspace) != 1 {
		t.Fatal("schema 295's Workspace branch not found")
	}
	want := strings.Replace(head, "STABLE\n", "VOLATILE\n", 1) + "AS $function$" +
		strings.Replace(rest, oldWorkspace, newWorkspace, 1)
	if ceiling != want {
		t.Error("schema 317 changes the ceiling beyond its infrastructure branch")
	}
	for _, permission := range []string{"'route.withdraw'", "'dns.manage'"} {
		if !strings.Contains(newWorkspace, permission) {
			t.Errorf("the infrastructure branch does not ask for %s", permission)
		}
	}
	tags := body(sql317, "change_device_tags_v2")
	const added = `
        -- Schema 317 (TD-SEC-97): within the owner's ceiling, as the Device's
        -- lifecycle and revocation are.
        OR (v_device.owner_principal_id IS DISTINCT FROM v_principal AND NOT mesh_ops.device_actor_within_ceiling_v1(
            v_workspace, v_network, v_device.id, p_principal_public_id, v_now))`
	if strings.Count(tags, added) != 1 || strings.Replace(tags, added, "", 1) != body(migrationVersion(t, 228).SQL, "change_device_tags_v2") {
		t.Error("schema 317 changes change_device_tags_v2 beyond the ceiling check")
	}
	if strings.Count(sql317, "CREATE OR REPLACE FUNCTION") != 2 || strings.Count(sql317, "CREATE ") != 2 ||
		strings.Contains(sql317, "GRANT ") || strings.Contains(sql317, "REVOKE ") || strings.Contains(sql317, "ALTER ") ||
		strings.Contains(sql317, "DROP ") {
		t.Error("schema 317 does more than restate two functions")
	}
	for version := int64(229); version < 317; version++ {
		sql := migrationVersion(t, version).SQL
		if strings.Contains(sql, "CREATE OR REPLACE FUNCTION mesh_ops.change_device_tags_v2(") ||
			(version > 295 && strings.Contains(sql, "FUNCTION mesh_ops.device_actor_within_ceiling_v1(") &&
				strings.Contains(sql, "CREATE OR REPLACE FUNCTION mesh_ops.device_actor_within_ceiling_v1(")) {
			t.Errorf("schema %d restates a function schema 317 copies", version)
		}
	}
}

// Schema 318 restates both Policy publication functions with the caller's
// p_activated_at replaced by the transaction's time (TD-SEC-105).
func TestMigration318OnlyPinsTheActivationTime(t *testing.T) {
	t.Parallel()
	sql318 := migrationVersion(t, 318).SQL
	// From the CREATE: schema 052 first renames the older function.
	body := func(sql, name string) string {
		start := strings.Index(sql, "CREATE FUNCTION mesh_ops."+name+"(")
		if start < 0 {
			start = strings.Index(sql, "CREATE OR REPLACE FUNCTION mesh_ops."+name+"(")
		}
		if start < 0 {
			t.Fatalf("%s not found", name)
		}
		start = strings.Index(sql[start:], "FUNCTION") + start
		end := strings.Index(sql[start:], "$function$;") + start
		return sql[start:end]
	}
	for _, function := range []struct {
		name    string
		version int64
	}{{"publish_compiled_policy", 52}, {"publish_compiled_policy_v2", 148}} {
		original := body(migrationVersion(t, function.version).SQL, function.name)
		head, rest, _ := strings.Cut(original, "AS $function$")
		want := head + "AS $function$" + strings.ReplaceAll(rest, "p_activated_at", "pg_catalog.transaction_timestamp()")
		if body(sql318, function.name) != want {
			t.Errorf("schema 318 changes %s beyond its activation time", function.name)
		}
		for version := function.version + 1; version < 318; version++ {
			sql := migrationVersion(t, version).SQL
			if strings.Contains(sql, "CREATE FUNCTION mesh_ops."+function.name+"(") ||
				strings.Contains(sql, "CREATE OR REPLACE FUNCTION mesh_ops."+function.name+"(") ||
				strings.Contains(sql, "ALTER FUNCTION mesh_ops."+function.name+"(") {
				t.Errorf("schema %d changes %s after the version 318 copies", version, function.name)
			}
		}
	}
	if strings.Count(sql318, "CREATE OR REPLACE FUNCTION") != 2 || strings.Count(sql318, "CREATE ") != 2 ||
		strings.Contains(sql318, "GRANT ") || strings.Contains(sql318, "REVOKE ") ||
		strings.Contains(sql318, "ALTER ") || strings.Contains(sql318, "DROP ") {
		t.Error("schema 318 does more than restate two functions")
	}
}

// Schema 319 (TD-SEC-103) restates the email recorder and the member
// directory with only the provider source added.
func TestMigration319OnlyAddsTheEmailProvider(t *testing.T) {
	t.Parallel()
	sql319 := migrationVersion(t, 319).SQL
	body := func(sql, name string) string {
		start := strings.Index(sql, "FUNCTION mesh_ops."+name+"(")
		if start < 0 {
			t.Fatalf("%s not found", name)
		}
		end := strings.Index(sql[start:], "$function$;") + start
		return sql[start:end]
	}
	for _, function := range []struct {
		name    string
		version int64
		edits   [][2]string
	}{
		{"record_account_verified_email_v1", 288, [][2]string{
			{"public_id, deployment_id, account_id, email, verified_at, version, created_at, updated_at\n" +
				"    ) VALUES (p_row_public_id, v_auth.deployment_id, v_account, p_email, v_now, 1, v_now, v_now)",
				"public_id, deployment_id, account_id, email, identity_provider_id, verified_at, version, created_at,\n" +
					"        updated_at\n" +
					"    ) VALUES (p_row_public_id, v_auth.deployment_id, v_account, p_email, v_auth.identity_provider_id, v_now, 1,\n" +
					"        v_now, v_now)"},
			{"IF v_row.email = p_email THEN",
				"IF v_row.email = p_email AND v_row.identity_provider_id IS NOT DISTINCT FROM v_auth.identity_provider_id THEN"},
			{"SET email = p_email, verified_at = v_now, version = stored.version + 1,",
				"SET email = p_email, identity_provider_id = v_auth.identity_provider_id, verified_at = v_now,\n" +
					"        version = stored.version + 1,"},
		}},
		{"list_workspace_members_v2", 304, [][2]string{{"'email', account_email.email,",
			"-- Only an email the provider this Workspace routes verified (TD-SEC-103).\n" +
				"                        'email', CASE WHEN EXISTS (\n" +
				"                            SELECT 1 FROM mesh.workspace_identity_provider AS route\n" +
				"                            WHERE route.deployment_id = workspace.deployment_id\n" +
				"                              AND route.workspace_id = workspace.id\n" +
				"                              -- A row from before schema 319: the Account's one provider (an\n" +
				"                              -- Account's subjects are all on one; 288 recorded only from it).\n" +
				"                              AND route.identity_provider_id = COALESCE(account_email.identity_provider_id, (\n" +
				"                                  SELECT CASE WHEN pg_catalog.count(DISTINCT subject.identity_provider_id) = 1\n" +
				"                                      THEN pg_catalog.min(subject.identity_provider_id) END\n" +
				"                                  FROM mesh.identity_subject AS subject\n" +
				"                                  WHERE subject.deployment_id = account.deployment_id\n" +
				"                                    AND subject.principal_id = principal.id))\n" +
				"                              AND route.state = 'active' AND route.deleted_at IS NULL\n" +
				"                        ) THEN account_email.email END,"}}},
	} {
		want := body(migrationVersion(t, function.version).SQL, function.name)
		for _, edit := range function.edits {
			if strings.Count(want, edit[0]) != 1 {
				t.Fatalf("%s: %q not found once", function.name, edit[0])
			}
			want = strings.Replace(want, edit[0], edit[1], 1)
		}
		if body(sql319, function.name) != want {
			t.Errorf("schema 319 changes %s beyond its email provider", function.name)
		}
		for version := function.version + 1; version < 319; version++ {
			sql := migrationVersion(t, version).SQL
			if strings.Contains(sql, "CREATE OR REPLACE FUNCTION mesh_ops."+function.name+"(") ||
				strings.Contains(sql, "ALTER FUNCTION mesh_ops."+function.name+"(") {
				t.Errorf("schema %d changes %s after the version 319 copies", version, function.name)
			}
		}
	}
	if strings.Count(sql319, "CREATE OR REPLACE FUNCTION") != 2 || strings.Contains(sql319, "GRANT ") ||
		strings.Contains(sql319, "REVOKE ") || strings.Contains(sql319, "DROP ") {
		t.Error("schema 319 does more than add the provider and restate two functions")
	}
}

// Schema 320 (V1-80 A1) lays the API key foundation: a key's Session row is
// never 'active', so every Session check stays closed to it, and the three
// permission resolvers admit it only in its own Workspace.
func TestMigration320BindsKeysToTheirWorkspace(t *testing.T) {
	t.Parallel()
	sql320 := migrationVersion(t, 320).SQL
	predicate := "(session.state = 'active' OR (session.state = 'api_key'\n" +
		"          AND session.login_workspace_id = workspace.id\n" +
		"          AND EXISTS (SELECT 1 FROM mesh.api_key_permission AS key_permission\n" +
		"                      WHERE key_permission.permission_id = permission.id)))"
	if got := strings.Count(sql320, predicate); got != 4 {
		t.Errorf("Workspace- and allowlist-bound key predicate appears %d times, want 4 (v1, v2 twice, workspace v1)", got)
	}
	if strings.Contains(sql320, "      AND session.state = 'active'\n") {
		t.Error("a resolver still admits only active Sessions without the key branch")
	}
	for _, name := range []string{"resolve_network_permission_v1", "resolve_network_permission_v2",
		"resolve_workspace_permission_v1", "resolve_oidc_login_subject_v2", "enforce_human_auth_state_transition"} {
		if !strings.Contains(sql320, "FUNCTION mesh_ops."+name+"(") {
			t.Errorf("%s not restated", name)
		}
	}
	if got := strings.Count(sql320, "CREATE OR REPLACE FUNCTION"); got != 5 {
		t.Errorf("schema 320 restates %d functions, want 5", got)
	}
	for _, want := range []string{"account_session_kind_check", "account_session_kind_shape_check",
		"CHECK (state IN ('active', 'revoked', 'expired', 'api_key'))",
		"(state IN ('active', 'api_key') AND ended_at IS NULL AND end_reason IS NULL)", "'api_key_revoked'",
		"end_reason IS DISTINCT FROM 'api_key_revoked'",
		"CREATE TABLE mesh.api_key_permission", "WHERE permission.risk_class = 'read'",
		"REVOKE ALL ON TABLE mesh.api_key_permission FROM PUBLIC",
		"AND session.kind = 'interactive'",
		"OR (OLD.state = 'api_key' AND NEW.state IN ('revoked', 'expired')"} {
		if !strings.Contains(sql320, want) {
			t.Errorf("schema 320 lacks %q", want)
		}
	}
	// One ALTER TABLE: one lock and one validation pass on a hot table.
	if strings.Count(sql320, "ALTER TABLE mesh.account_session") != 1 || strings.Contains(sql320, "NOT VALID") {
		t.Error("schema 320 alters account_session in more than one statement")
	}
	if strings.Contains(sql320, "OR (TG_TABLE_NAME = 'account_session' AND NEW.state <> 'active')") {
		t.Error("the trigger keeps the unreachable account_session insert clause")
	}
}

// Schema 321 (V1-80 A2) ends key rows wherever a person's Sessions end: the
// five Session-ending functions lock and update 'active' and 'api_key' rows,
// and nothing else in them changes.
func TestMigration321EndsKeysWithSessions(t *testing.T) {
	t.Parallel()
	sql321 := migrationVersion(t, 321).SQL
	functions := []string{
		"change_account_recovery_v1", "logout_all_account_sessions_v1", "revoke_workspace_member_sessions_v1",
		"change_workspace_member_v1", "remove_workspace_member_v1",
	}
	if got := strings.Count(sql321, "CREATE OR REPLACE FUNCTION"); got != len(functions) {
		t.Errorf("schema 321 restates %d functions, want %d", got, len(functions))
	}
	for _, name := range functions {
		if !strings.Contains(sql321, "FUNCTION mesh_ops."+name+"(") {
			t.Errorf("schema 321 does not restate %s", name)
		}
	}
	// All five functions pre-lock the rows in id order first, then update them.
	if got := strings.Count(sql321, "session.state IN ('active', 'api_key')"); got != 10 {
		t.Errorf("schema 321 covers key rows in %d places, want 10", got)
	}
	preLocks := regexp.MustCompile(`ORDER BY session\.id\s+FOR UPDATE;`).FindAllString(sql321, -1)
	if len(preLocks) != len(functions) {
		t.Errorf("schema 321 pre-locks sessions in id order in %d functions, want %d", len(preLocks), len(functions))
	}
	// What stays 'active' only is the caller's own Session (logout-all) and
	// unrelated rows; no UPDATE of mesh.account_session keeps the old filter.
	for _, statement := range strings.Split(sql321, "UPDATE mesh.account_session")[1:] {
		end := strings.Index(statement, ";")
		if end < 0 || !strings.Contains(statement[:end], "session.state IN ('active', 'api_key')") {
			t.Errorf("an UPDATE of mesh.account_session in schema 321 skips key rows: %.120q", statement)
		}
	}
	for _, unchanged := range []string{
		"WHERE session.public_id = p_session_public_id AND session.state = 'active'",
	} {
		if !strings.Contains(sql321, unchanged) {
			t.Errorf("schema 321 changed the caller's own check %q", unchanged)
		}
	}
}

// Schema 322 (V1-80 A2, part 2) adds mesh.api_key, mesh.api_key_usage, and
// their six mesh_api_rights entry points, plus GREATEST(v_now, issued_at) on
// the two account-wide Session-ending functions.
func TestMigration322APIKeyTablesAndOperations(t *testing.T) {
	t.Parallel()
	sql322 := migrationVersion(t, 322).SQL
	for _, want := range []string{
		"CREATE TABLE mesh.api_key",
		"CREATE TABLE mesh.api_key_usage",
		"ALTER TABLE mesh.api_key ENABLE ROW LEVEL SECURITY",
		"ALTER TABLE mesh.api_key FORCE ROW LEVEL SECURITY",
		"ALTER TABLE mesh.api_key_usage ENABLE ROW LEVEL SECURITY",
		"ALTER TABLE mesh.api_key_usage FORCE ROW LEVEL SECURITY",
		"account_session_workspace_live_api_key_idx",
		"api_key_workspace_principal_page_idx",
		"mesh_audit.capture_authority_mutation('api_key', 'public_id')",
		"BEFORE UPDATE OR DELETE ON mesh.api_key",
		"BEFORE INSERT ON mesh.api_key",
		"pg_catalog.hashtextextended('mesh.api_key.quota', v_workspace)",
		"SET join_collapse_limit = 1",
		"SET from_collapse_limit = 1",
		"SET plan_cache_mode = force_generic_plan",
		"CREATE OR REPLACE FUNCTION mesh_ops.change_account_recovery_v1",
		"CREATE OR REPLACE FUNCTION mesh_ops.logout_all_account_sessions_v1",
		"ended_at = GREATEST(v_now, session.issued_at)",
	} {
		if !strings.Contains(sql322, want) {
			t.Errorf("schema 322 lacks %q", want)
		}
	}
	for _, fn := range []string{
		"create_api_key_v1", "revoke_api_key_v1", "list_api_keys_v1",
		"read_api_key_v1", "resolve_api_key_v1", "touch_api_key_usage_v1",
	} {
		if !strings.Contains(sql322, "CREATE FUNCTION mesh_ops."+fn+"(") {
			t.Errorf("schema 322 does not create mesh_ops.%s", fn)
		}
		if !strings.Contains(sql322, "GRANT EXECUTE ON FUNCTION mesh_ops."+fn+"(") {
			t.Errorf("schema 322 does not grant mesh_ops.%s to mesh_api_rights", fn)
		}
	}
	if got := strings.Count(sql322, "TO mesh_api_rights;"); got != 6 {
		t.Errorf("schema 322 grants TO mesh_api_rights %d times, want 6", got)
	}
	if strings.Contains(sql322, "TO mesh_runtime") {
		t.Error("schema 322 must grant new functions to mesh_api_rights, never mesh_runtime")
	}
}

// Schema 323 (V1-80 A2) expands mesh_audit.audit_event with nullable
// actor_credential_kind and actor_credential_public_id, populated in
// append_authority_evidence from transaction GUCs after verifying ownership.
func TestMigration323AuditActorCredentialColumns(t *testing.T) {
	t.Parallel()
	sql323 := migrationVersion(t, 323).SQL
	for _, want := range []string{
		"ALTER TABLE mesh_audit.audit_event",
		"ADD COLUMN actor_credential_kind TEXT",
		"ADD COLUMN actor_credential_public_id UUID",
		"audit_event_actor_credential_check",
		"NOT VALID;",
		"VALIDATE CONSTRAINT audit_event_actor_credential_check;",
		"CREATE OR REPLACE FUNCTION mesh_audit.append_authority_evidence",
		"SECURITY DEFINER",
		"SET search_path = pg_catalog, mesh_audit, mesh_ops, mesh",
		"mesh.actor_credential_kind",
		"mesh.actor_credential_public_id",
		"stream_workspace_id IS NULL",
		"FROM mesh.api_key AS key_row",
		"key_row.workspace_id = stream_workspace_id",
	} {
		if !strings.Contains(sql323, want) {
			t.Errorf("schema 323 lacks %q", want)
		}
	}
	if strings.Count(sql323, "ALTER TABLE mesh_audit.audit_event") != 2 {
		t.Error("schema 323 must alter mesh_audit.audit_event with NOT VALID then VALIDATE CONSTRAINT")
	}
	if strings.Contains(sql323, "TO mesh_runtime") {
		t.Error("schema 323 must not grant new privileges to mesh_runtime")
	}
}

// Schema 324 (V1-80 A4) adds single-use step_up_grant, OIDC step-up lifecycle
// functions and create_api_key_v2 (mesh_api_rights only), and extends worker
// abandoned-browser expiry (list, expire, append evidence) to step_up rows.
func TestMigration324APIKeyStepUpReauth(t *testing.T) {
	t.Parallel()
	sql324 := migrationVersion(t, 324).SQL
	for _, want := range []string{
		"CREATE TABLE mesh.step_up_grant",
		"step_up_grant_session_auth_time_unique",
		"ALTER TABLE mesh.step_up_grant FORCE ROW LEVEL SECURITY",
		"REVOKE ALL ON SEQUENCE mesh.step_up_grant_id_seq",
		"pg_catalog.sha256(",
		"mesh_ops.step_up_grant_guard",
		"mesh_audit.capture_authority_mutation('step_up_grant', 'public_id')",
		"CREATE FUNCTION mesh_ops.create_step_up_auth_transaction_v1",
		"CREATE FUNCTION mesh_ops.load_oidc_step_up_pending_v1",
		"CREATE FUNCTION mesh_ops.claim_oidc_step_up_v1",
		"CREATE FUNCTION mesh_ops.fail_oidc_step_up_v1",
		"CREATE FUNCTION mesh_ops.complete_oidc_step_up_v1",
		"CREATE FUNCTION mesh_ops.create_api_key_v2",
		"CREATE OR REPLACE FUNCTION mesh_ops.list_due_oidc_browser_v1",
		"CREATE OR REPLACE FUNCTION mesh_ops.expire_oidc_browser_v1",
		"CREATE OR REPLACE FUNCTION mesh_ops.append_oidc_expiry_evidence_v1",
		"GREATEST(v_grant_now, v_grant.issued_at)",
	} {
		if !strings.Contains(sql324, want) {
			t.Errorf("schema 324 lacks %q", want)
		}
	}
	if strings.Contains(sql324, "LOCK TABLE") {
		t.Error("schema 324 must never acquire table-level locks")
	}
	if strings.Contains(sql324, "TO mesh_runtime;") {
		t.Error("schema 324 must grant to mesh_api_rights group role, never mesh_runtime login")
	}
	if got := strings.Count(sql324, "TO mesh_api_rights;"); got != 6 {
		t.Errorf("schema 324 grants TO mesh_api_rights %d times, want 6", got)
	}
}

// Schema 325 (V1-80 A5) opens the first, read-only operations to API keys:
// Network summaries that admit a key in its own Workspace, audit pages naming
// the key, a replay read for creation, and the live key count.
func TestMigration325APIKeyFirstOperations(t *testing.T) {
	t.Parallel()
	sql325 := migrationVersion(t, 325).SQL
	for _, want := range []string{
		"CREATE FUNCTION mesh_ops.console_summary_authority_internal_v2(",
		"CREATE FUNCTION mesh_ops.read_console_network_summaries_v2(",
		"CREATE FUNCTION mesh_ops.read_console_network_summary_v2(",
		"CREATE FUNCTION mesh_ops.list_workspace_audit_events_v2(",
		"CREATE FUNCTION mesh_ops.read_api_key_by_step_up_v1(",
		"CREATE FUNCTION mesh_ops.count_live_api_keys_v1(",
		"OR (session.kind = 'api_key' AND session.state = 'api_key'))",
		"SELECT 1 FROM mesh.api_key_permission AS key_permission",
		"GRANT EXECUTE ON FUNCTION mesh_ops.count_live_api_keys_v1(UUID) TO mesh_worker;",
	} {
		if !strings.Contains(sql325, want) {
			t.Errorf("schema 325 lacks %q", want)
		}
	}
	// The helper is internal: revoked from everyone, granted to no one.
	if strings.Contains(sql325, "GRANT EXECUTE ON FUNCTION mesh_ops.console_summary_authority_internal_v2") {
		t.Error("schema 325 grants the internal summary authority helper")
	}
	if got := strings.Count(sql325, "TO mesh_api_rights;"); got != 4 {
		t.Errorf("schema 325 grants TO mesh_api_rights %d times, want 4", got)
	}
	if strings.Contains(sql325, "LOCK TABLE") || strings.Contains(sql325, "CREATE OR REPLACE FUNCTION") {
		t.Error("schema 325 must add new functions only and never lock tables")
	}
	if strings.Contains(sql325, "AND session.state = 'active'\n") {
		t.Error("schema 325 still filters a key-admitting function on session.state = 'active' alone")
	}
	if strings.Contains(sql325, "INSERT INTO mesh.api_key_permission") {
		t.Error("schema 325 opens a permission to keys; the first key operations only read")
	}
	if got := strings.Count(sql325, "SET search_path TO 'pg_catalog'\n"); got != 3 {
		t.Errorf("schema 325 pins the search path of %d restated functions, want 3", got)
	}
}

// Schema 326 makes the creation replay read enter its Workspace scope before
// it reads mesh.workspace, which has forced row security.
func TestMigration326ReplayReadEntersItsScope(t *testing.T) {
	t.Parallel()
	sql326 := migrationVersion(t, 326).SQL
	for _, want := range []string{
		"CREATE OR REPLACE FUNCTION mesh_ops.read_api_key_by_step_up_v1(",
		"v_workspace := mesh_ops.enter_workspace_management_scope_v1(p_workspace_public_id);",
		"IF v_workspace IS NULL OR v_workspace <> v_actor.login_workspace_id THEN",
		"SET plan_cache_mode = force_generic_plan",
	} {
		if !strings.Contains(sql326, want) {
			t.Errorf("schema 326 lacks %q", want)
		}
	}
	if strings.Contains(sql326, "FROM mesh.workspace AS workspace") || strings.Contains(sql326, "GRANT") {
		t.Error("schema 326 still reads mesh.workspace unscoped, or changes grants")
	}
}

// Schema 327 lets API keys issue Enrollment keys that end with them: the
// issuing key is recorded, its Enrollment keys and Devices are capped to its
// own life, and an ended key's Enrollment keys read as revoked when used.
func TestMigration327APIKeyEnrollmentKeys(t *testing.T) {
	t.Parallel()
	sql327 := migrationVersion(t, 327).SQL
	for _, want := range []string{
		"ADD COLUMN created_by_api_key_id BIGINT;",
		"CHECK (created_by_api_key_id IS NULL OR NOT device_never_expires) NOT VALID;",
		"WHERE permission.permission_key IN ('enrollment_credential.issue', 'enrollment_credential.revoke')",
		"CREATE OR REPLACE FUNCTION mesh_ops.issue_enrollment_key_v1(",
		"CREATE OR REPLACE FUNCTION mesh_ops.lock_registration_credential_v2(",
		"AND NOT mesh_ops.api_key_live_internal_v1(credential.created_by_api_key_id, v_now)",
		"v_device_lifetime := LEAST(p_device_lifetime_seconds, v_remaining - 300);",
		"v_key_lifetime := LEAST(p_key_lifetime_seconds, v_remaining - v_device_lifetime);",
		"CREATE OR REPLACE FUNCTION mesh_ops.lock_registration_credential(",
	} {
		if !strings.Contains(sql327, want) {
			t.Errorf("schema 327 lacks %q", want)
		}
	}
	// The helpers are internal; the restated functions keep their grants.
	if strings.Contains(sql327, "GRANT EXECUTE") || strings.Contains(sql327, "LOCK TABLE") {
		t.Error("schema 327 grants a function or locks a table")
	}
	if strings.Count(sql327, "mesh.account_session AS session") != 2 {
		t.Error("only the two SQL helpers may read Account Sessions")
	}
}

// Schema 328 takes create_api_key_v1 away from the API role: it checked only
// a recent sign-in, never a step-up grant, so with it a session could make a
// key without signing in again. The function stays for the tests that seed
// keys as the migrator; Core calls only create_api_key_v2.
func TestMigration328CreateAPIKeyNeedsTheStepUpGrant(t *testing.T) {
	t.Parallel()
	sql328 := migrationVersion(t, 328).SQL
	want := "REVOKE EXECUTE ON FUNCTION mesh_ops.create_api_key_v1(\n" +
		"    UUID, UUID, UUID, UUID, BIGINT, BIGINT, BIGINT, BIGINT, BIGINT,\n" +
		"    UUID, UUID, UUID, TEXT, TIMESTAMPTZ, TEXT, TEXT, BYTEA, UUID\n" +
		") FROM mesh_api_rights;"
	if !strings.Contains(sql328, want) {
		t.Errorf("schema 328 lacks %q", want)
	}
	if strings.Contains(sql328, "GRANT EXECUTE") || strings.Contains(sql328, "DROP FUNCTION") ||
		strings.Contains(sql328, "create_api_key_v2") {
		t.Error("schema 328 must only take create_api_key_v1 away from mesh_api_rights")
	}
}

// Schema 329 (V1-80 debt T1a): access levels, the database clock, a person's
// limit across Workspaces, and the audit credential bound in SQL.
func TestMigration329APIKeyAccessAndCredential(t *testing.T) {
	t.Parallel()
	sql := migrationVersion(t, 329).SQL
	for _, want := range []string{
		"ADD COLUMN key_access TEXT NOT NULL DEFAULT 'read'",
		"ALTER TABLE mesh.api_key_permission ALTER COLUMN key_access DROP DEFAULT;",
		"ADD COLUMN access TEXT NOT NULL DEFAULT 'read_write'",
		"ALTER TABLE mesh.api_key ALTER COLUMN access DROP DEFAULT;",
		"permission.permission_key IN ('enrollment_credential.issue', 'enrollment_credential.revoke')",
		"CREATE OR REPLACE FUNCTION mesh_ops.create_api_key_v3(",
		"hashtextextended('mesh.api_key.principal_quota', v_actor_session.principal_id)",
		"mesh_ops.count_principal_live_api_keys_internal_v1(\n        v_actor_session.deployment_id, v_actor_session.principal_id, v_now)",
		"v_expires_at := LEAST(v_expires_at, v_key_limit);",
		"p_workspace_public_id uuid, p_key_public_id uuid, p_key_session_public_id uuid",
		"AND (key_row.created_at, key_row.public_id) < (p_after_created_at, p_after_public_id)",
	} {
		if !strings.Contains(sql, strings.ReplaceAll(want, `\n`, "\n")) {
			t.Errorf("schema 329 lacks %q", want)
		}
	}
	// Every resolver gates a key's permission by its access, and compares
	// time with the database clock.
	for _, name := range []string{"resolve_network_permission_v1", "resolve_network_permission_v2",
		"resolve_workspace_permission_v1", "console_summary_authority_internal_v2"} {
		body := functionBody(t, sql, "mesh_ops."+name+"(")
		if !strings.Contains(body, "mesh_ops.api_key_access_internal_v1(p_session_public_id) = 'read_write'") {
			t.Errorf("%s does not gate keys by their access", name)
		}
		if regexp.MustCompile(`(<=|<|>=|>) p_evaluated_at\b`).MatchString(body) {
			t.Errorf("%s still compares with the caller's time alone", name)
		}
	}
	// Writes a key can call bind the audit credential first.
	for _, name := range []string{"issue_enrollment_key_v1", "revoke_enrollment_key_v1", "revoke_api_key_v1"} {
		body := functionBody(t, sql, "mesh_ops."+name+"(")
		if !strings.Contains(body, "\nBEGIN\n    PERFORM mesh_ops.bind_actor_credential_internal_v1(p_session_public_id);\n") {
			t.Errorf("%s does not bind the audit credential first", name)
		}
	}
	// Every insert of a key names its access.
	if got := strings.Count(sql, "created_at, expires_at, access"); got != 3 {
		t.Errorf("key inserts naming access = %d, want 3 (v1, v2, v3)", got)
	}
	for _, name := range []string{"list_api_keys_v2", "read_api_key_v2", "revoke_api_key_v2",
		"resolve_api_key_v2", "create_api_key_v3"} {
		if !strings.Contains(sql, "GRANT EXECUTE ON FUNCTION mesh_ops."+name+"(") {
			t.Errorf("schema 329 does not grant %s", name)
		}
	}
	// A signed-in person makes a key at once (owner, 2026-11-29): v3 spends no
	// step-up grant.
	if body := functionBody(t, sql, "mesh_ops.create_api_key_v3("); strings.Contains(body, "step_up") {
		t.Error("create_api_key_v3 still needs a step-up grant")
	}
	if strings.Contains(sql, "TO mesh_runtime") || strings.Contains(sql, "LOCK TABLE") {
		t.Error("schema 329 grants to a login or locks a table")
	}
}

// Schema 330 (V1-80 debt T1b): the worker ends expired and lapsed keys, one
// a step, under the key's row lock, with system evidence.
func TestMigration330APIKeySweep(t *testing.T) {
	t.Parallel()
	sql := migrationVersion(t, 330).SQL
	step := functionBody(t, sql, "mesh_ops.api_key_sweep_step_internal_v1(")
	for _, want := range []string{"FOR UPDATE SKIP LOCKED", "mesh_ops.api_key_end_reason_internal_v1(v_session.id, v_now)",
		"mesh_audit.lock_workspace_stream_head(v_deployment, v_workspace)"} {
		if !strings.Contains(step, want) {
			t.Errorf("the sweep step lacks %q", want)
		}
	}
	// The re-check and the lock come before the update; the audit head after.
	if strings.Index(step, "FOR UPDATE SKIP LOCKED") > strings.Index(step, "UPDATE mesh.account_session") ||
		strings.Index(step, "UPDATE mesh.account_session") > strings.Index(step, "lock_workspace_stream_head") {
		t.Error("the sweep step does not lock the key, then end it, then lock the audit head")
	}
	reason := functionBody(t, sql, "mesh_ops.api_key_end_reason_internal_v1(")
	for _, want := range []string{"'absolute_expired'", "'deployment_recovery'", "'identity_unlinked'",
		"'privilege_changed'", "'provider_recovery'", "'membership_removed'"} {
		if !strings.Contains(reason, want) {
			t.Errorf("the end reason lacks %s", want)
		}
	}
	// A disabled route, provider or client only stops a key while it lasts.
	for _, temporary := range []string{"workspace_identity_provider", "identity_provider_client", "minimum_assurance"} {
		if strings.Contains(reason, temporary) {
			t.Errorf("a key ends for good on %s", temporary)
		}
	}
	assertWorkerOnlyGrants(t, sql, "330", []string{"prepare_api_key_sweep_step_v1", "finalize_api_key_sweep_step_v1",
		"api_key_sweep_lag_v1"})
}

// Schema 331 (V1-80 debt T1c): Devices of keys revoked on purpose are removed.
func TestMigration331APIKeyDeviceRevocation(t *testing.T) {
	t.Parallel()
	sql := migrationVersion(t, 331).SQL
	enrolled := functionBody(t, sql, "mesh_ops.api_key_enrolled_devices_internal_v1(")
	for _, want := range []string{"device.ownership = 'member'", "device.owner_principal_id = key_row.principal_id",
		"credential.created_by_api_key_id = key_row.id"} {
		if !strings.Contains(enrolled, want) {
			t.Errorf("the enrolled Devices lack %q", want)
		}
	}
	step := functionBody(t, sql, "mesh_ops.api_key_device_revocation_step_internal_v1(")
	// Only a revocation on purpose removes Devices: never sign out everywhere.
	if !strings.Contains(step, "session.end_reason = 'api_key_revoked'") ||
		strings.Index(step, "mesh_ops.network_revision") > strings.Index(step, "FROM mesh.device AS device") {
		t.Error("the Device step does not check the revocation, or locks the Device before its Network")
	}
	if !strings.Contains(sql, "BIGINT, UUID, UUID, UUID, UUID)\nTO mesh_api_rights;") {
		t.Error("schema 331 does not grant revoke_api_key_v3 to the api group")
	}
	assertWorkerOnlyGrants(t, sql, "331", []string{"prepare_api_key_device_revocation_step_v1",
		"finalize_api_key_device_revocation_step_v1", "api_key_device_revocation_lag_v1"})
}

// Schema 332 (V1-80 debt T3): seal v3 covers the credential; v2 events stay
// byte for byte; list and export say which.
func TestMigration332AuditSealV3(t *testing.T) {
	t.Parallel()
	sql := migrationVersion(t, 332).SQL
	seal := functionBody(t, sql, "mesh_audit.seal_audit_event(")
	for _, want := range []string{"CASE WHEN NEW.actor_credential_kind IS NULL THEN 2 ELSE 3 END",
		"'meshtransit/audit-event/v' || v_version::TEXT",
		"mesh_audit.audit_seal_field(pg_catalog.uuid_send(NEW.actor_credential_public_id))",
		"NEW.hash_version := v_version;"} {
		if !strings.Contains(seal, want) {
			t.Errorf("the seal lacks %q", want)
		}
	}
	for _, name := range []string{"list_workspace_audit_events_v1", "export_workspace_audit_events_v1"} {
		body := functionBody(t, sql, "mesh_ops."+name+"(")
		if !strings.Contains(body, "'record_version', CASE WHEN shown.hash_version = 3 THEN 3 ELSE 2 END") ||
			!strings.Contains(body, "'actor_credential_id', shown.actor_credential_public_id") {
			t.Errorf("%s does not record seal v3", name)
		}
	}
	if !strings.Contains(sql, "WHERE permission.permission_key = 'audit.export'") ||
		strings.Contains(sql, "LOCK TABLE") || strings.Contains(sql, "GRANT") {
		t.Error("schema 332 does not open audit.export to keys, or grants or locks")
	}
}

func assertWorkerOnlyGrants(t *testing.T, sql, version string, names []string) {
	t.Helper()
	grant := sql[strings.Index(sql, "GRANT EXECUTE ON FUNCTION"):]
	for _, name := range names {
		if !strings.Contains(grant, "mesh_ops."+name+"(") {
			t.Errorf("schema %s does not grant %s", version, name)
		}
	}
	if !strings.Contains(grant, "TO mesh_worker;") || strings.Contains(sql, "TO mesh_runtime") ||
		strings.Contains(sql, "LOCK TABLE") {
		t.Errorf("schema %s grants to a login, not the worker group, or locks a table", version)
	}
}

// functionBody returns one CREATE FUNCTION statement of a migration.
func functionBody(t *testing.T, sql, signature string) string {
	t.Helper()
	start := strings.Index(sql, "FUNCTION "+signature)
	if start < 0 {
		t.Fatalf("no function %s", signature)
	}
	end := strings.Index(sql[start:], "$function$;")
	if end < 0 {
		t.Fatalf("function %s does not end", signature)
	}
	return sql[start : start+end]
}

func TestIdentityConnectorProvidersMigration(t *testing.T) {
	t.Parallel()
	migration := Catalog()[336]
	if migration.Version != 337 {
		t.Fatalf("migration 337 = %d", migration.Version)
	}
	for _, required := range []string{
		"UNIQUE NULLS NOT DISTINCT (deployment_id, issuer, connector_id)",
		"ERRCODE = 'MTI01'",
		"identity_link_request_no_approved_recovery_check",
		"sign_in_methods_customized BOOLEAN NOT NULL DEFAULT FALSE",
		"TO mesh_api_rights, mesh_control_rights, mesh_worker;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("migration 337 missing %q", required)
		}
	}
	for _, forbidden := range []string{"LOCK TABLE", "TO mesh_runtime", "GRANT ALL"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("migration 337 contains %q", forbidden)
		}
	}
}

func TestIdentityCredentialChangesMigration(t *testing.T) {
	t.Parallel()
	migration := Catalog()[337]
	if migration.Version != 338 {
		t.Fatalf("migration 338 = %d", migration.Version)
	}
	for _, required := range []string{
		"CREATE TABLE mesh.identity_credential_marker",
		"CREATE TABLE mesh.identity_credential_event_receipt",
		"'credentials_changed'))",
		"FOR EACH ROW WHEN (NEW.state = 'active')",
		"ERRCODE = 'MTC10'",
		"WHERE marker.changed_at < EXCLUDED.changed_at",
		"provider.public_id = p_provider_public_id",
		"TO mesh_api_rights, mesh_control_rights, mesh_worker;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("migration 338 missing %q", required)
		}
	}
	for _, forbidden := range []string{"LOCK TABLE", "TO mesh_runtime", "GRANT ALL", "RESET lock_timeout",
		"session_generation = account.session_generation + 1"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("migration 338 contains %q", forbidden)
		}
	}
}

func TestAccountConsentSignupIntentMigration(t *testing.T) {
	t.Parallel()
	migration := Catalog()[338]
	if migration.Version != 339 {
		t.Fatalf("migration 339 = %d", migration.Version)
	}
	for _, required := range []string{
		"CREATE TABLE mesh.account_consent",
		"ALTER TABLE mesh.account_consent FORCE ROW LEVEL SECURITY;",
		"IF v_matched = 0 AND NOT p_create THEN",
		"pg_catalog.jsonb_build_object('created', FALSE, 'known', FALSE)",
		"v_result := mesh_ops.sign_up_account_v1(",
		"v_result := mesh_ops.accept_workspace_invitation_v2(",
		"provider.public_id = p_provider_public_id",
		") TO mesh_api_rights;",
	} {
		if !strings.Contains(migration.SQL, required) {
			t.Errorf("migration 339 missing %q", required)
		}
	}
	for _, forbidden := range []string{"LOCK TABLE", "TO mesh_runtime", "GRANT ALL", "TO mesh_control_rights",
		"TO mesh_worker", "record_account_consent_internal_v1(UUID, TEXT, BOOLEAN, TEXT, TEXT) TO"} {
		if strings.Contains(migration.SQL, forbidden) {
			t.Errorf("migration 339 contains %q", forbidden)
		}
	}
}
