//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"meshtransit.net/core/internal/domain/identity/accountsession"
)

// assertPostgreSQLAPIKeyOperations covers schema 325: the first operations
// open to API keys read as the key's person, in the key's Workspace only.
func assertPostgreSQLAPIKeyOperations(ctx context.Context, t *testing.T, admin *pgx.Conn, owner accountsession.Session) {
	t.Helper()
	f := loadLifecycleFixture(ctx, t, admin, owner.ID().String())
	assertKeyAllowlistAdditions(ctx, t, admin)
	assertKeyNetworkSummaries(ctx, t, admin, owner.ID().String(), f)
	assertKeyNetworkSummariesFollowLiveRole(ctx, t, admin, owner.ID().String(), f)
	assertKeyNetworkSummariesNeedRoute(ctx, t, admin, owner.ID().String(), f)
	assertKeyAuditCredentials(ctx, t, admin, owner.ID().String(), f)
	assertLiveAPIKeyCount(ctx, t, admin, owner.ID().String(), f)
}

func assertKeyAllowlistAdditions(ctx context.Context, t *testing.T, admin *pgx.Conn) {
	t.Helper()
	var keys []string
	if err := admin.QueryRow(ctx, `SELECT COALESCE(pg_catalog.array_agg(permission.permission_key ORDER BY 1), '{}')
FROM mesh.api_key_permission AS allowed JOIN mesh.permission AS permission ON permission.id = allowed.permission_id
WHERE permission.risk_class <> 'read'`).Scan(&keys); err != nil {
		t.Fatalf("read key allowlist: %v", err)
	}
	// Beside the reads, only Enrollment keys (schema 327, with their own
	// fences) and audit export, once seal v3 names the key (schema 332).
	slices.Sort(keys)
	if want := []string{"audit.export", "enrollment_credential.issue", "enrollment_credential.revoke"}; !slices.Equal(keys, want) {
		t.Fatalf("non-read permissions open to keys = %v, want %v", keys, want)
	}
	var reads int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM mesh.api_key_permission AS allowed
JOIN mesh.permission AS permission ON permission.id = allowed.permission_id
WHERE permission.permission_key IN ('device.read', 'network.read', 'member.read', 'audit.read', 'policy.read',
    'policy.explain')`).Scan(&reads); err != nil || reads != 6 {
		t.Fatalf("read permissions of the first key operations open = %d (%v), want 6", reads, err)
	}
}

type networkSummaryPageFixture struct {
	SearchedAll bool `json:"searched_all"`
	Items       []struct {
		NetworkID   string   `json:"network_id"`
		Permissions []string `json:"permissions"`
	} `json:"items"`
}

func readNetworkSummariesRawTx(ctx context.Context, t *testing.T, tx pgx.Tx,
	version, sessionID, workspaceID string, query any,
) []byte {
	t.Helper()
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT mesh_ops.read_console_network_summaries_`+version+`(`+memberActorArgsSQL+`,
    $2::UUID, pg_catalog.transaction_timestamp(), NULL, 50, $3::TEXT)`+memberActorFromSQL+
		`WHERE session.public_id = $1::UUID`, sessionID, workspaceID, query).Scan(&raw); err != nil {
		t.Fatalf("read_console_network_summaries_%s(%s): %v", version, sessionID, err)
	}
	return raw
}

func readNetworkSummariesTx(ctx context.Context, t *testing.T, tx pgx.Tx, version, sessionID, workspaceID string) *networkSummaryPageFixture {
	t.Helper()
	raw := readNetworkSummariesRawTx(ctx, t, tx, version, sessionID, workspaceID, nil)
	if raw == nil {
		return nil
	}
	var page networkSummaryPageFixture
	if err := json.Unmarshal(raw, &page); err != nil {
		t.Fatalf("decode summaries: %v (%s)", err, string(raw))
	}
	return &page
}

func assertKeyNetworkSummaries(ctx context.Context, t *testing.T, admin *pgx.Conn, ownerSession string, f apiKeyMemberFixture) {
	t.Helper()
	tx := beginSeededAPIKeyMemberTx(ctx, t, admin, ownerSession, f, "network summaries")
	defer func() { _ = tx.Rollback(ctx) }()

	human := readNetworkSummariesTx(ctx, t, tx, "v2", f.human, f.workspace)
	if human == nil || len(human.Items) == 0 || !slices.Contains(human.Items[0].Permissions, "policy.publish") {
		t.Fatalf("baseline: person sees no Network with policy.publish: %+v", human)
	}
	key := readNetworkSummariesTx(ctx, t, tx, "v2", f.keyHere, f.workspace)
	if key == nil || len(key.Items) != len(human.Items) {
		t.Fatalf("key summaries = %+v, want the person's %d Networks", key, len(human.Items))
	}
	for _, item := range key.Items {
		if !slices.Contains(item.Permissions, "device.read") {
			t.Errorf("key Network %s lacks device.read: %v", item.NetworkID, item.Permissions)
		}
		for _, denied := range []string{"policy.publish", "policy.approve", "share.offer", "share.accept", "share.revoke"} {
			if slices.Contains(item.Permissions, denied) {
				t.Errorf("key Network %s shows %s, which keys cannot use", item.NetworkID, denied)
			}
		}
	}
	if got := readNetworkSummariesTx(ctx, t, tx, "v2", f.keyOut, f.workspace); got != nil {
		t.Errorf("key of another Workspace read the summaries: %+v", got)
	}
	if got := readNetworkSummariesTx(ctx, t, tx, "v1", f.keyHere, f.workspace); got != nil {
		t.Errorf("v1 summaries admitted a key: %+v", got)
	}
	for _, person := range []string{f.human, f.manager} {
		assertSameJSON(t, "v1 and v2 summaries of "+person,
			readNetworkSummariesRawTx(ctx, t, tx, "v1", person, f.workspace, nil),
			readNetworkSummariesRawTx(ctx, t, tx, "v2", person, f.workspace, nil))
	}
	network := key.Items[0].NetworkID
	assertSingleSummary(ctx, t, tx, f.keyHere, f.workspace, network, "")
	assertSingleSummary(ctx, t, tx, f.keyOut, f.workspace, network, "42501")
	assertOwnerKeySummaries(ctx, t, tx, f)
	assertKeySummarySearch(ctx, t, tx, f, network)
}

func assertSameJSON(t *testing.T, name string, left, right []byte) {
	t.Helper()
	var leftValue, rightValue any
	if left == nil || right == nil || json.Unmarshal(left, &leftValue) != nil || json.Unmarshal(right, &rightValue) != nil {
		t.Fatalf("%s: undecodable or NULL (%s | %s)", name, string(left), string(right))
	}
	if !reflect.DeepEqual(leftValue, rightValue) {
		t.Errorf("%s differ:\n%s\n%s", name, string(left), string(right))
	}
}

// assertOwnerKeySummaries covers the owner branch, which builds its own
// permission array: an owner's key still shows only what keys may use.
func assertOwnerKeySummaries(ctx context.Context, t *testing.T, tx pgx.Tx, f apiKeyMemberFixture) {
	t.Helper()
	ownerKey := "01890f00-0000-7000-8000-00000000e201"
	execReplicaTx(ctx, t, tx, `INSERT INTO mesh.account_session (`+sessionRowColumns+`)
SELECT $1::UUID, deployment_id, principal_id, identity_provider_id, identity_subject_id, identity_provider_client_id,
    login_workspace_id, token_digest_algorithm, token_digest_key_id, pg_catalog.sha256(pg_catalog.convert_to($1::TEXT, 'UTF8')),
    provider_generation, authentication_time, acr, amr, principal_authority_generation, account_session_generation,
    deployment_recovery_epoch, issued_at, last_used_at, absolute_expires_at, absolute_expires_at, 'api_key', 'api_key',
    created_at, updated_at
FROM mesh.account_session WHERE public_id = $2::UUID`, ownerKey, f.manager)
	owner := readNetworkSummariesTx(ctx, t, tx, "v2", f.manager, f.workspace)
	if owner == nil || len(owner.Items) == 0 || !slices.Contains(owner.Items[0].Permissions, "policy.approve") {
		t.Fatalf("baseline: owner sees no Network with policy.approve: %+v", owner)
	}
	key := readNetworkSummariesTx(ctx, t, tx, "v2", ownerKey, f.workspace)
	if key == nil || len(key.Items) != len(owner.Items) {
		t.Fatalf("owner key summaries = %+v, want the owner's %d Networks", key, len(owner.Items))
	}
	for _, item := range key.Items {
		for _, denied := range []string{"policy.publish", "policy.approve", "share.offer", "share.accept", "share.revoke"} {
			if slices.Contains(item.Permissions, denied) {
				t.Errorf("owner key Network %s shows %s", item.NetworkID, denied)
			}
		}
		if !slices.Contains(item.Permissions, "network.read") {
			t.Errorf("owner key Network %s lacks network.read: %v", item.NetworkID, item.Permissions)
		}
	}
}

func assertKeySummarySearch(ctx context.Context, t *testing.T, tx pgx.Tx, f apiKeyMemberFixture, network string) {
	t.Helper()
	var name string
	if err := tx.QueryRow(ctx, `SELECT display_name FROM mesh.network WHERE public_id = $1::UUID`, network).Scan(&name); err != nil {
		t.Fatalf("Network name: %v", err)
	}
	for _, reader := range []string{f.human, f.keyHere} {
		var hit, miss networkSummaryPageFixture
		hitRaw := readNetworkSummariesRawTx(ctx, t, tx, "v2", reader, f.workspace, name)
		missRaw := readNetworkSummariesRawTx(ctx, t, tx, "v2", reader, f.workspace, "zz-no-such-network")
		if json.Unmarshal(hitRaw, &hit) != nil || json.Unmarshal(missRaw, &miss) != nil {
			t.Fatalf("%s: search pages undecodable: %s | %s", reader, string(hitRaw), string(missRaw))
		}
		found := false
		for _, item := range hit.Items {
			found = found || item.NetworkID == network
		}
		if !found || !hit.SearchedAll || len(miss.Items) != 0 || !miss.SearchedAll {
			t.Errorf("%s: search %q = %+v, miss = %+v", reader, name, hit, miss)
		}
	}
}

func assertSingleSummary(ctx context.Context, t *testing.T, tx pgx.Tx, sessionID, workspaceID, networkID, wantCode string) {
	t.Helper()
	err := inSavepointTx(ctx, t, tx, func() error {
		var raw []byte
		return tx.QueryRow(ctx, `SELECT mesh_ops.read_console_network_summary_v2(`+memberActorArgsSQL+`,
    $2::UUID, $3::UUID, pg_catalog.transaction_timestamp())`+memberActorFromSQL+
			`WHERE session.public_id = $1::UUID`, sessionID, workspaceID, networkID).Scan(&raw)
	})
	if wantCode == "" {
		if err != nil {
			t.Errorf("read_console_network_summary_v2(%s): %v", sessionID, err)
		}
		return
	}
	assertPGError(t, "summary of another Workspace's key", err, wantCode, "Network summary is not authorized")
}

func assertKeyNetworkSummariesFollowLiveRole(ctx context.Context, t *testing.T, admin *pgx.Conn,
	ownerSession string, f apiKeyMemberFixture,
) {
	t.Helper()
	tx := beginSeededAPIKeyMemberTx(ctx, t, admin, ownerSession, f, "live role")
	defer func() { _ = tx.Rollback(ctx) }()
	if got := readNetworkSummariesTx(ctx, t, tx, "v2", f.keyHere, f.workspace); got == nil || len(got.Items) == 0 {
		t.Fatalf("baseline: key sees no Network before the role change: %+v", got)
	}
	execReplicaTx(ctx, t, tx, `UPDATE mesh.workspace_role_assignment SET state = 'revoked', revoked_at = pg_catalog.transaction_timestamp()
WHERE principal_id = 970321 AND workspace_id = (SELECT id FROM mesh.workspace WHERE public_id = $1::UUID)`, f.workspace)
	if got := readNetworkSummariesTx(ctx, t, tx, "v2", f.keyHere, f.workspace); got == nil || len(got.Items) != 0 {
		t.Errorf("key still sees Networks after its person lost the role: %+v", got)
	}
}

type auditCredentialPageFixture struct {
	Records []struct {
		EventID string `json:"event_id"`
	} `json:"records"`
	Credentials map[string]struct {
		Kind string `json:"kind"`
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"credentials"`
}

func listAuditV2RawTx(ctx context.Context, t *testing.T, tx pgx.Tx, sessionID, workspaceID string, action any) []byte {
	t.Helper()
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT mesh_ops.list_workspace_audit_events_v2(`+memberActorArgsSQL+`,
    $2::UUID, NULL, pg_catalog.transaction_timestamp() - interval '1 hour', pg_catalog.transaction_timestamp() + interval '1 hour',
    NULL, NULL, NULL, NULL, $3::TEXT, NULL, NULL, NULL, NULL, NULL, 100)`+memberActorFromSQL+
		`WHERE session.public_id = $1::UUID`, sessionID, workspaceID, action).Scan(&raw); err != nil {
		t.Fatalf("list_workspace_audit_events_v2(%s): %v", sessionID, err)
	}
	return raw
}

func listAuditV2Tx(ctx context.Context, t *testing.T, tx pgx.Tx, sessionID, workspaceID string) *auditCredentialPageFixture {
	t.Helper()
	raw := listAuditV2RawTx(ctx, t, tx, sessionID, workspaceID, nil)
	if raw == nil {
		return nil
	}
	var page auditCredentialPageFixture
	if err := json.Unmarshal(raw, &page); err != nil {
		t.Fatalf("decode audit page: %v (%s)", err, string(raw))
	}
	return &page
}

func assertKeyAuditCredentials(ctx context.Context, t *testing.T, admin *pgx.Conn, ownerSession string, f apiKeyMemberFixture) {
	t.Helper()
	tx := beginSeededAPIKeyMemberTx(ctx, t, admin, ownerSession, f, "audit credentials")
	defer func() { _ = tx.Rollback(ctx) }()
	keyID := "01890f00-0000-7000-8000-00000000e101"
	sessID := "01890f00-0000-7000-8000-00000000e102"
	_ = mustCreateKeyTx(ctx, t, tx, f.human, f.workspace, keyID, sessID, "ci-audit", 30*24*time.Hour, "e101")
	byPerson := "01890f00-0000-7000-8000-00000000e110"
	if err := appendWorkspaceAuditFixtureTx(ctx, tx, f.workspace, byPerson, f.memberPrincipal, keyID, "api_key.created"); err != nil {
		t.Fatalf("person audit append: %v", err)
	}
	setActorCredentialGUCsTx(ctx, t, tx, "api_key", keyID)
	byKey := "01890f00-0000-7000-8000-00000000e111"
	if err := appendWorkspaceAuditFixtureTx(ctx, tx, f.workspace, byKey, f.memberPrincipal, keyID, "api_key.revoked"); err != nil {
		t.Fatalf("key audit append: %v", err)
	}
	setActorCredentialGUCsTx(ctx, t, tx, "", "")

	for _, reader := range []string{f.manager, sessID} {
		page := listAuditV2Tx(ctx, t, tx, reader, f.workspace)
		if page == nil || !auditPageHas(page, byPerson) || !auditPageHas(page, byKey) {
			t.Fatalf("baseline: %s does not see both events: %+v", reader, page)
		}
		credential, found := page.Credentials[byKey]
		if !found || credential.Kind != "api_key" || credential.ID != keyID || credential.Name != "ci-audit" {
			t.Errorf("%s: key event credential = %+v (found %v)", reader, credential, found)
		}
		if _, found := page.Credentials[byPerson]; found {
			t.Errorf("%s: the person's own event names a credential", reader)
		}
	}
	if got := listAuditV2Tx(ctx, t, tx, f.keyOut, f.workspace); got != nil {
		t.Errorf("key of another Workspace read the audit history: %d records", len(got.Records))
	}
	assertEmptyCredentialsShape(ctx, t, tx, f.manager, f.workspace, byPerson)
	execReplicaTx(ctx, t, tx, `UPDATE mesh.workspace_role_assignment
SET state = 'revoked', revoked_at = pg_catalog.transaction_timestamp()
WHERE principal_id = 970321 AND workspace_id = (SELECT id FROM mesh.workspace WHERE public_id = $1::UUID)`, f.workspace)
	if got := listAuditV2Tx(ctx, t, tx, sessID, f.workspace); got != nil {
		t.Errorf("key still reads the audit history after its person lost audit.read: %d records", len(got.Records))
	}
}

// assertEmptyCredentialsShape: a page without key events still carries an
// empty "credentials" object, as the strict Go decoder needs.
func assertEmptyCredentialsShape(ctx context.Context, t *testing.T, tx pgx.Tx, reader, workspaceID, personEvent string) {
	t.Helper()
	raw := listAuditV2RawTx(ctx, t, tx, reader, workspaceID, "api_key.created")
	var page map[string]json.RawMessage
	if err := json.Unmarshal(raw, &page); err != nil {
		t.Fatalf("decode person-only page: %v (%s)", err, string(raw))
	}
	if !bytes.Contains(page["records"], []byte(personEvent)) {
		t.Fatalf("baseline: person-only page lacks event %s: %s", personEvent, string(raw))
	}
	credentials, found := page["credentials"]
	if !found || string(credentials) != "{}" {
		t.Errorf("person-only page credentials = %q (present %v), want {}", string(credentials), found)
	}
}

func auditPageHas(page *auditCredentialPageFixture, eventID string) bool {
	for _, record := range page.Records {
		if record.EventID == eventID {
			return true
		}
	}
	return false
}

func assertLiveAPIKeyCount(ctx context.Context, t *testing.T, admin *pgx.Conn, ownerSession string, f apiKeyMemberFixture) {
	t.Helper()
	tx := beginSeededAPIKeyMemberTx(ctx, t, admin, ownerSession, f, "live count")
	defer func() { _ = tx.Rollback(ctx) }()
	count := func() int64 {
		var n int64
		if err := tx.QueryRow(ctx, `SELECT mesh_ops.count_live_api_keys_v1(deployment.installation_public_id)
FROM mesh.account_session AS session JOIN mesh.deployment AS deployment ON deployment.id = session.deployment_id
WHERE session.public_id = $1::UUID`, ownerSession).Scan(&n); err != nil {
			t.Fatalf("count_live_api_keys_v1: %v", err)
		}
		return n
	}
	before := count()
	if before < 2 {
		t.Fatalf("baseline: seeded keys not counted: %d", before)
	}
	execReplicaTx(ctx, t, tx, `UPDATE mesh.account_session SET absolute_expires_at = pg_catalog.transaction_timestamp() - interval '1 second',
    idle_expires_at = pg_catalog.transaction_timestamp() - interval '1 second' WHERE public_id = $1::UUID`, f.keyOut)
	if after := count(); after != before-1 {
		t.Errorf("expired key still counted: before %d, after %d", before, after)
	}
}

// assertKeyNetworkSummariesNeedRoute: a key, like every key resolver, needs
// its Workspace's active sign-in route; a person's Session does not here.
func assertKeyNetworkSummariesNeedRoute(ctx context.Context, t *testing.T, admin *pgx.Conn,
	ownerSession string, f apiKeyMemberFixture,
) {
	t.Helper()
	tx := beginSeededAPIKeyMemberTx(ctx, t, admin, ownerSession, f, "sign-in route")
	defer func() { _ = tx.Rollback(ctx) }()
	if got := readNetworkSummariesTx(ctx, t, tx, "v2", f.keyHere, f.workspace); got == nil || len(got.Items) == 0 {
		t.Fatalf("baseline: key sees no Network before the route change: %+v", got)
	}
	execReplicaTx(ctx, t, tx, `UPDATE mesh.workspace_identity_provider SET state = 'suspended'
WHERE workspace_id = (SELECT id FROM mesh.workspace WHERE public_id = $1::UUID) AND state = 'active'`, f.workspace)
	if got := readNetworkSummariesTx(ctx, t, tx, "v2", f.keyHere, f.workspace); got != nil {
		t.Errorf("key read Network summaries with its sign-in route suspended: %+v", got)
	}
	if got := readNetworkSummariesTx(ctx, t, tx, "v2", f.human, f.workspace); got == nil || len(got.Items) == 0 {
		t.Errorf("person lost Network summaries with the route suspended (v1 behavior): %+v", got)
	}
}
