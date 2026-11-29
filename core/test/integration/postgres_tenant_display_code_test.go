//go:build integration

package integration

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
)

// assertTenantDisplayCodeLookup drives schema 334: every assigned 12-digit
// Workspace and Network ID resolves to its tenant, and nothing else does.
func assertTenantDisplayCodeLookup(ctx context.Context, t *testing.T, admin *pgx.Conn) {
	t.Helper()
	var wrong, checked int
	if err := admin.QueryRow(ctx, `SELECT
    pg_catalog.count(*) FILTER (WHERE mesh_ops.resolve_tenant_display_code_v1(
        CASE WHEN identity.workspace_public_id IS NULL THEN 'network' ELSE 'workspace' END,
        identity.display_code) IS DISTINCT FROM COALESCE(identity.workspace_public_id, identity.network_public_id)),
    pg_catalog.count(*)
FROM mesh_ops.tenant_display_identity AS identity`).Scan(&wrong, &checked); err != nil {
		t.Fatal(err)
	}
	if checked == 0 || wrong != 0 {
		t.Fatalf("display codes resolved wrongly: %d of %d", wrong, checked)
	}
	var none, swapped, malformed *string
	if err := admin.QueryRow(ctx, `SELECT mesh_ops.resolve_tenant_display_code_v1('workspace', '000000000000')::TEXT,
    mesh_ops.resolve_tenant_display_code_v1('network', (SELECT display_code FROM mesh_ops.tenant_display_identity
        WHERE workspace_public_id IS NOT NULL LIMIT 1))::TEXT,
    mesh_ops.resolve_tenant_display_code_v1('workspace', '0734-3854-92')::TEXT`).Scan(&none, &swapped,
		&malformed); err != nil {
		t.Fatal(err)
	}
	if none != nil || swapped != nil || malformed != nil {
		t.Fatalf("unknown %v, Workspace code as a Network %v, malformed %v: want none", none, swapped, malformed)
	}
}
