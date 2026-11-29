//go:build integration

package integration

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"meshtransit.net/core/internal/domain/identity/accountsession"
)

// assertPostgreSQLAPIKeyAccess drives schema 329 (V1-80 debt T1a): a key that
// may only read is refused writes its person may do, the audit credential is
// bound from the calling Session in SQL, and a Device enrolled through a key
// is limited by the key's life.
func assertPostgreSQLAPIKeyAccess(ctx context.Context, t *testing.T, admin *pgx.Conn, owner accountsession.Session) {
	t.Helper()
	assertKeyAccessLiterals(ctx, t, admin)
	f := loadLifecycleFixture(ctx, t, admin, owner.ID().String())
	tx := beginSeededAPIKeyMemberTx(ctx, t, admin, owner.ID().String(), f, "key access")
	defer func() { _ = tx.Rollback(ctx) }()
	network := enterKeyNetworkTx(ctx, t, tx, f)

	writerID, writer := "01890f00-0000-7000-8000-00000000c201", "01890f00-0000-7000-8000-00000000c202"
	readerID, reader := "01890f00-0000-7000-8000-00000000c203", "01890f00-0000-7000-8000-00000000c204"
	_ = mustCreateKeyTx(ctx, t, tx, f.manager, f.workspace, writerID, writer, "writer", 10*24*time.Hour, "c201")
	_ = mustCreateKeyTx(ctx, t, tx, f.manager, f.workspace, readerID, reader, "reader", 10*24*time.Hour, "c203")
	execReplicaTx(ctx, t, tx, `UPDATE mesh.api_key SET access = 'read' WHERE public_id = $1::UUID`, readerID)

	device := int64(7200)
	// The person may issue; the key that may only read may not.
	err := inSavepointTx(ctx, t, tx, func() error {
		return issueEnrollmentKeyTx(ctx, tx, reader, f.workspace, network,
			"01890f00-0000-7000-8000-00000000c210", 3600, &device, "c210")
	})
	assertPGError(t, "a read key issuing an Enrollment key", err, "42501",
		"enrollment key issue is not authorized: permission")

	// The key that may write issues, and its credential is bound in SQL.
	byWriter := "01890f00-0000-7000-8000-00000000c211"
	if err := issueEnrollmentKeyTx(ctx, tx, writer, f.workspace, network, byWriter, 3600, &device, "c211"); err != nil {
		t.Fatalf("a read-write key could not issue: %v", err)
	}
	assertBoundCredential(ctx, t, tx, "api_key", writerID)

	// A person's write in the same transaction replaces what the key's call bound.
	if err := issueEnrollmentKeyTx(ctx, tx, f.manager, f.workspace, network,
		"01890f00-0000-7000-8000-00000000c212", 3600, &device, "c212"); err != nil {
		t.Fatalf("the person could not issue: %v", err)
	}
	assertBoundCredential(ctx, t, tx, "", "")

	// A credential the Go caller set (no source mark) for another key is refused.
	if _, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('mesh.actor_credential_kind', 'api_key', TRUE),
    pg_catalog.set_config('mesh.actor_credential_public_id', $1, TRUE),
    pg_catalog.set_config('mesh.actor_credential_source', '', TRUE)`, readerID); err != nil {
		t.Fatal(err)
	}
	err = inSavepointTx(ctx, t, tx, func() error {
		return issueEnrollmentKeyTx(ctx, tx, writer, f.workspace, network,
			"01890f00-0000-7000-8000-00000000c213", 3600, &device, "c213")
	})
	assertPGError(t, "a credential of another key", err, "MTA23", "actor credential does not match the Session")
	if _, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('mesh.actor_credential_kind', '', TRUE),
    pg_catalog.set_config('mesh.actor_credential_public_id', '', TRUE)`); err != nil {
		t.Fatal(err)
	}

	assertDeviceLimit(ctx, t, tx, f, byWriter, writerID)
	assertPrincipalKeyCount(ctx, t, tx, f, reader)
}

// assertKeyAccessLiterals pins which permissions open to keys may write.
func assertKeyAccessLiterals(ctx context.Context, t *testing.T, admin *pgx.Conn) {
	t.Helper()
	rows, err := admin.Query(ctx, `SELECT permission.permission_key FROM mesh.api_key_permission AS key_permission
JOIN mesh.permission AS permission ON permission.id = key_permission.permission_id
WHERE key_permission.key_access = 'write' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	writes, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if len(writes) != 2 || writes[0] != "enrollment_credential.issue" || writes[1] != "enrollment_credential.revoke" {
		t.Fatalf("permissions open to keys that write = %v", writes)
	}
	var reads int
	if err := admin.QueryRow(ctx, `SELECT pg_catalog.count(*) FROM mesh.api_key_permission AS key_permission
JOIN mesh.permission AS permission ON permission.id = key_permission.permission_id
WHERE key_permission.key_access = 'read' AND permission.risk_class <> 'read'
  -- Exporting audit only reads it, so a read-only key may (schema 332).
  AND permission.permission_key <> 'audit.export'`).Scan(&reads); err != nil || reads != 0 {
		t.Fatalf("read-only key permissions outside the read class: %d, %v", reads, err)
	}
}

func assertBoundCredential(ctx context.Context, t *testing.T, tx pgx.Tx, wantKind, wantID string) {
	t.Helper()
	var kind, id string
	if err := tx.QueryRow(ctx, `SELECT COALESCE(pg_catalog.current_setting('mesh.actor_credential_kind', TRUE), ''),
    COALESCE(pg_catalog.current_setting('mesh.actor_credential_public_id', TRUE), '')`).Scan(&kind, &id); err != nil {
		t.Fatal(err)
	}
	if kind != wantKind || id != wantID {
		t.Fatalf("bound credential = (%q, %q), want (%q, %q)", kind, id, wantKind, wantID)
	}
}

// assertDeviceLimit: a Device enrolled through a key's Enrollment key may live
// to the key's end, not past it, and not at all once the key has ended. The
// use row is written in replica mode, without the whole registration.
func assertDeviceLimit(ctx context.Context, t *testing.T, tx pgx.Tx, f apiKeyMemberFixture, credential, keyID string) {
	t.Helper()
	const device = 1 << 40
	execReplicaTx(ctx, t, tx, `INSERT INTO mesh.enrollment_credential_use (public_id, workspace_id, network_id,
    enrollment_credential_id, pending_registration_id, device_id, machine_key_fingerprint, result, used_at)
SELECT pg_catalog.uuidv7(), credential.workspace_id, credential.network_id, credential.id, $2::BIGINT, $2::BIGINT,
    pg_catalog.sha256('\x00'::BYTEA), 'created', pg_catalog.transaction_timestamp()
FROM mesh.enrollment_credential AS credential WHERE credential.public_id = $1::UUID`, credential, int64(device))
	limit := func() (*time.Time, bool) {
		var at *time.Time
		var ended bool
		if err := tx.QueryRow(ctx, `SELECT NULLIF(limit_at, '-infinity'::TIMESTAMPTZ), limit_at = '-infinity'::TIMESTAMPTZ
FROM mesh_ops.api_key_device_limit_internal_v1($1::BIGINT) AS limit_at`, int64(device)).Scan(&at, &ended); err != nil {
			t.Fatalf("Device limit: %v", err)
		}
		return at, ended
	}
	var keyEnd time.Time
	if err := tx.QueryRow(ctx, `SELECT session.absolute_expires_at FROM mesh.api_key AS key_row
JOIN mesh.account_session AS session ON session.id = key_row.account_session_id
WHERE key_row.public_id = $1::UUID`, keyID).Scan(&keyEnd); err != nil {
		t.Fatal(err)
	}
	if at, ended := limit(); at == nil || ended || !at.Equal(keyEnd) {
		t.Fatalf("live key's Device limit = %v (ended %v), want %v", at, ended, keyEnd)
	}
	var none *time.Time
	if err := tx.QueryRow(ctx, `SELECT mesh_ops.api_key_device_limit_internal_v1($1::BIGINT)`,
		int64(device+1)).Scan(&none); err != nil || none != nil {
		t.Fatalf("a Device of no key has a limit: %v, %v", none, err)
	}
	_ = mustRevokeKeyTx(ctx, t, tx, f.manager, f.workspace, "", keyID)
	if _, ended := limit(); !ended {
		t.Fatal("an ended key's Device may still be extended")
	}
}

// assertPrincipalKeyCount: a person's live keys count in every Workspace, and
// only those that have not run out.
func assertPrincipalKeyCount(ctx context.Context, t *testing.T, tx pgx.Tx, f apiKeyMemberFixture, keySession string) {
	t.Helper()
	count := func() (got, direct int64) {
		if err := tx.QueryRow(ctx, `SELECT mesh_ops.count_principal_live_api_keys_internal_v1(session.deployment_id, session.principal_id,
    pg_catalog.transaction_timestamp()),
    (SELECT pg_catalog.count(*) FROM mesh.account_session AS other
     WHERE other.principal_id = session.principal_id AND other.kind = 'api_key' AND other.state = 'api_key'
       AND other.absolute_expires_at > pg_catalog.transaction_timestamp())
FROM mesh.account_session AS session WHERE session.public_id = $1::UUID`, f.manager).Scan(&got, &direct); err != nil {
			t.Fatal(err)
		}
		return got, direct
	}
	before, direct := count()
	if before < 1 || before != direct {
		t.Fatalf("live keys of the person = %d, direct count %d", before, direct)
	}
	// Move the whole row back in time: it ran out a second ago.
	execReplicaTx(ctx, t, tx, `UPDATE mesh.account_session
SET issued_at = issued_at - interval '11 days', last_used_at = last_used_at - interval '11 days',
    created_at = created_at - interval '11 days', updated_at = updated_at - interval '11 days',
    authentication_time = authentication_time - interval '11 days',
    absolute_expires_at = pg_catalog.transaction_timestamp() - interval '1 second',
    idle_expires_at = pg_catalog.transaction_timestamp() - interval '1 second'
WHERE public_id = $1::UUID`, keySession)
	if after, _ := count(); after != before-1 {
		t.Fatalf("a key that ran out still counts: %d, then %d", before, after)
	}
}

// enterKeyNetworkTx makes the fixture's manager a member of a Network of the
// Workspace and enters that Network's scope; it returns the Network.
func enterKeyNetworkTx(ctx context.Context, t *testing.T, tx pgx.Tx, f apiKeyMemberFixture) string {
	t.Helper()
	var network string
	if err := tx.QueryRow(ctx, `SELECT network.public_id::TEXT FROM mesh.network AS network
JOIN mesh.workspace AS workspace ON workspace.id = network.workspace_id
WHERE workspace.public_id = $1::UUID AND network.state = 'active' ORDER BY 1 LIMIT 1`, f.workspace).Scan(&network); err != nil {
		t.Fatalf("a Network of the Workspace: %v", err)
	}
	execReplicaTx(ctx, t, tx, `INSERT INTO mesh.network_membership (public_id, deployment_id, workspace_id,
    network_id, principal_id, workspace_membership_id, state, valid_from)
SELECT pg_catalog.uuidv7(), workspace.deployment_id, workspace.id, network.id, session.principal_id, membership.id,
    'active', pg_catalog.transaction_timestamp() - interval '1 minute'
FROM mesh.account_session AS session
JOIN mesh.workspace AS workspace ON workspace.public_id = $2::UUID
JOIN mesh.network AS network ON network.workspace_id = workspace.id AND network.public_id = $3::UUID
JOIN mesh.workspace_membership AS membership ON membership.workspace_id = workspace.id
 AND membership.principal_id = session.principal_id AND membership.state = 'active'
WHERE session.public_id = $1::UUID
  AND NOT mesh_ops.network_member_active_internal_v1(workspace.id, network.id, session.principal_id,
      pg_catalog.transaction_timestamp())`, f.manager, f.workspace, network)
	if _, err := tx.Exec(ctx, `SELECT * FROM mesh_ops.set_network_scope($1::UUID, $2::UUID)`, f.workspace,
		network); err != nil {
		t.Fatalf("enter the Network scope: %v", err)
	}
	return network
}
