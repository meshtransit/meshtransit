//go:build integration

package integration

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"meshtransit.net/core/internal/domain/identity/accountsession"
)

// assertPostgreSQLAPIKeyEnrollment covers schema 327: an API key issues
// Enrollment keys that end with it, and never a Device that never expires.
func assertPostgreSQLAPIKeyEnrollment(ctx context.Context, t *testing.T, admin *pgx.Conn, owner accountsession.Session) {
	t.Helper()
	assertEnrollmentPermissionLiterals(ctx, t, admin)
	f := loadLifecycleFixture(ctx, t, admin, owner.ID().String())
	tx := beginSeededAPIKeyMemberTx(ctx, t, admin, owner.ID().String(), f, "enrollment keys")
	defer func() { _ = tx.Rollback(ctx) }()
	var network string
	if err := tx.QueryRow(ctx, `SELECT network.public_id::TEXT FROM mesh.network AS network
JOIN mesh.workspace AS workspace ON workspace.id = network.workspace_id
WHERE workspace.public_id = $1::UUID AND network.state = 'active' ORDER BY 1 LIMIT 1`, f.workspace).Scan(&network); err != nil {
		t.Fatalf("a Network of the Workspace: %v", err)
	}
	// Enrollment keys need their issuer to be a member of the Network.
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
	keyID := "01890f00-0000-7000-8000-00000000c101"
	keySession := "01890f00-0000-7000-8000-00000000c102"
	_ = mustCreateKeyTx(ctx, t, tx, f.manager, f.workspace, keyID, keySession, "enroller", 10*24*time.Hour, "c101")

	// The person: a Device that never expires, no API key recorded.
	byPerson := "01890f00-0000-7000-8000-00000000c110"
	if err := issueEnrollmentKeyTx(ctx, tx, f.manager, f.workspace, network, byPerson, 86400, nil, "c110"); err != nil {
		t.Fatalf("baseline: the person could not issue an Enrollment key: %v", err)
	}
	// The key: never-expiring Devices are refused; lifetimes are capped.
	err := inSavepointTx(ctx, t, tx, func() error {
		return issueEnrollmentKeyTx(ctx, tx, keySession, f.workspace, network,
			"01890f00-0000-7000-8000-00000000c111", 3600, nil, "c111")
	})
	assertPGError(t, "never-expiring Device from an API key", err, "22023",
		"an API key issues only Enrollment keys and Devices that end with it")
	byKey := "01890f00-0000-7000-8000-00000000c112"
	device := int64(15552000)
	if err := issueEnrollmentKeyTx(ctx, tx, keySession, f.workspace, network, byKey, 2592000, &device, "c112"); err != nil {
		t.Fatalf("the key could not issue an Enrollment key: %v", err)
	}
	assertKeyIssuedCredential(ctx, t, tx, byPerson, byKey, keyID)
	assertNearlyEndedKeyIssuesNothing(ctx, t, tx, f, network)

	assertRegistrationStates(t, "baseline", registrationStates(ctx, t, tx, byPerson, byKey), "active", "active")
	_ = mustRevokeKeyTx(ctx, t, tx, f.manager, f.workspace, "", keyID)
	assertRegistrationStates(t, "revoked API key", registrationStates(ctx, t, tx, byPerson, byKey), "active", "revoked")
	assertExpiredKeyEnrollsNothing(ctx, t, tx, f, network, byPerson)
}

// assertExpiredKeyEnrollsNothing: an API key that simply runs out ends its
// Enrollment keys too, at both registration locks.
func assertExpiredKeyEnrollsNothing(ctx context.Context, t *testing.T, tx pgx.Tx, f apiKeyMemberFixture,
	network, byPerson string) {
	t.Helper()
	keyID := "01890f00-0000-7000-8000-00000000c121"
	keySession := "01890f00-0000-7000-8000-00000000c122"
	_ = mustCreateKeyTx(ctx, t, tx, f.manager, f.workspace, keyID, keySession, "short", 7*24*time.Hour, "c121")
	byKey := "01890f00-0000-7000-8000-00000000c123"
	device := int64(7200)
	if err := issueEnrollmentKeyTx(ctx, tx, keySession, f.workspace, network, byKey, 3600, &device, "c123"); err != nil {
		t.Fatalf("second key could not issue: %v", err)
	}
	assertRegistrationStates(t, "live second key", registrationStates(ctx, t, tx, byPerson, byKey), "active", "active")
	// Move the whole row back in time: it ran out a second ago.
	execReplicaTx(ctx, t, tx, `UPDATE mesh.account_session
SET issued_at = issued_at - interval '8 days', last_used_at = last_used_at - interval '8 days',
    created_at = created_at - interval '8 days', updated_at = updated_at - interval '8 days',
    authentication_time = authentication_time - interval '8 days',
    absolute_expires_at = pg_catalog.transaction_timestamp() - interval '1 second',
    idle_expires_at = pg_catalog.transaction_timestamp() - interval '1 second'
WHERE public_id = $1::UUID`, keySession)
	assertRegistrationStates(t, "expired API key", registrationStates(ctx, t, tx, byPerson, byKey), "active", "revoked")
}

// assertNearlyEndedKeyIssuesNothing: a key with less than 3900 s left cannot
// fit an Enrollment key and a Device in its life.
func assertNearlyEndedKeyIssuesNothing(ctx context.Context, t *testing.T, tx pgx.Tx, f apiKeyMemberFixture, network string) {
	t.Helper()
	keySession := "01890f00-0000-7000-8000-00000000c132"
	_ = mustCreateKeyTx(ctx, t, tx, f.manager, f.workspace, "01890f00-0000-7000-8000-00000000c131", keySession,
		"ending", 7*24*time.Hour, "c131")
	execReplicaTx(ctx, t, tx, `UPDATE mesh.account_session
SET absolute_expires_at = pg_catalog.transaction_timestamp() + interval '3800 seconds',
    idle_expires_at = pg_catalog.transaction_timestamp() + interval '3800 seconds'
WHERE public_id = $1::UUID`, keySession)
	device := int64(3600)
	err := inSavepointTx(ctx, t, tx, func() error {
		return issueEnrollmentKeyTx(ctx, tx, keySession, f.workspace, network,
			"01890f00-0000-7000-8000-00000000c133", 300, &device, "c133")
	})
	assertPGError(t, "nearly ended API key", err, "22023",
		"an API key issues only Enrollment keys and Devices that end with it")
}

// registrationStates reads both credentials through both registration locks
// (prepare uses v1, commit v2); the two must agree.
func registrationStates(ctx context.Context, t *testing.T, tx pgx.Tx, ids ...string) []string {
	t.Helper()
	states := make([]string, 0, len(ids))
	for _, id := range ids {
		var v1, v2 string
		if err := tx.QueryRow(ctx, `SELECT credential_state FROM mesh_ops.lock_registration_credential($1::UUID)`,
			id).Scan(&v1); err != nil {
			t.Fatalf("lock registration credential (v1) %s: %v", id, err)
		}
		v2 = registrationState(ctx, t, tx, id)
		if v1 != v2 {
			t.Fatalf("registration locks disagree for %s: v1 %s, v2 %s", id, v1, v2)
		}
		states = append(states, v2)
	}
	return states
}

func assertRegistrationStates(t *testing.T, name string, got []string, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: states %v, want %v", name, got, want)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("%s: states %v, want %v", name, got, want)
		}
	}
}

func assertKeyIssuedCredential(ctx context.Context, t *testing.T, tx pgx.Tx, byPerson, byKey, keyID string) {
	t.Helper()
	var personKey *string
	if err := tx.QueryRow(ctx, `SELECT key_row.public_id::TEXT FROM mesh.enrollment_credential AS credential
LEFT JOIN mesh.api_key AS key_row ON key_row.id = credential.created_by_api_key_id
WHERE credential.public_id = $1::UUID`, byPerson).Scan(&personKey); err != nil || personKey != nil {
		t.Fatalf("the person's Enrollment key names an API key: %v, %v", personKey, err)
	}
	var issuer string
	var withinKey, deviceWithinKey, neverExpires bool
	var keyLifetime int64
	// A Device enrolled at the Enrollment key's last moment lives its whole
	// lifetime from then: both together must fit the API key's life.
	if err := tx.QueryRow(ctx, `SELECT key_row.public_id::TEXT,
    credential.expires_at <= session.absolute_expires_at,
    credential.expires_at + pg_catalog.make_interval(secs => credential.device_lifetime_seconds)
        <= session.absolute_expires_at,
    credential.device_never_expires,
    pg_catalog.date_part('epoch', credential.expires_at - credential.valid_from)::BIGINT
FROM mesh.enrollment_credential AS credential
JOIN mesh.api_key AS key_row ON key_row.id = credential.created_by_api_key_id
JOIN mesh.account_session AS session ON session.id = key_row.account_session_id
WHERE credential.public_id = $1::UUID`, byKey).Scan(&issuer, &withinKey, &deviceWithinKey, &neverExpires,
		&keyLifetime); err != nil {
		t.Fatalf("read the key's Enrollment key: %v", err)
	}
	// Asked for 30 days of key and 180 of Device with 10 days left: the
	// Device keeps all but five minutes, the Enrollment key gets those.
	if issuer != keyID || !withinKey || !deviceWithinKey || neverExpires || keyLifetime != 300 {
		t.Fatalf("key's Enrollment key = (issuer %s, within key %v, Device within key %v, never expires %v, "+
			"key lifetime %d)", issuer, withinKey, deviceWithinKey, neverExpires, keyLifetime)
	}
}

// issueEnrollmentKeyTx issues one Enrollment key as sessionID; a nil Device
// lifetime asks for a Device that never expires.
func issueEnrollmentKeyTx(ctx context.Context, tx pgx.Tx, sessionID, workspaceID, networkID, keyID string,
	keyLifetime int64, deviceLifetime *int64, seed string) error {
	var raw []byte
	return tx.QueryRow(ctx, `SELECT mesh_ops.issue_enrollment_key_v1(`+memberActorArgsSQL+`,
    $2::UUID, $3::UUID, $4::UUID, 'enrollment-v1', pg_catalog.sha256(pg_catalog.convert_to($5, 'UTF8')),
    pg_catalog.substring(pg_catalog.sha256(pg_catalog.convert_to($5 || 'f', 'UTF8')), 1, 16),
    $6::BIGINT, $7::BIGINT, $8::BOOLEAN, NULL, pg_catalog.uuidv7())`+memberActorFromSQL+
		`WHERE session.public_id = $1::UUID`, sessionID, workspaceID, networkID, keyID, seed, keyLifetime,
		deviceLifetime, deviceLifetime == nil).Scan(&raw)
}

func registrationState(ctx context.Context, t *testing.T, tx pgx.Tx, credentialID string) string {
	t.Helper()
	var state string
	if err := tx.QueryRow(ctx, `SELECT credential_state FROM mesh_ops.lock_registration_credential_v2($1::UUID)`,
		credentialID).Scan(&state); err != nil {
		t.Fatalf("lock registration credential %s: %v", credentialID, err)
	}
	return state
}

// assertEnrollmentPermissionLiterals pins which functions name the Enrollment
// key permissions opened to API keys: any new one must be reviewed for keys.
func assertEnrollmentPermissionLiterals(ctx context.Context, t *testing.T, admin *pgx.Conn) {
	t.Helper()
	var names []string
	if err := admin.QueryRow(ctx, `SELECT COALESCE(pg_catalog.array_agg(DISTINCT procedure.proname ORDER BY procedure.proname), '{}')
FROM pg_catalog.pg_proc AS procedure
JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
WHERE namespace.nspname IN ('mesh_ops', 'mesh_audit', 'mesh')
  AND procedure.prosrc ~ 'enrollment_credential\.(issue|revoke)'`).Scan(&names); err != nil {
		t.Fatalf("functions naming the Enrollment key permissions: %v", err)
	}
	want := []string{"issue_enrollment_key_v1", "list_enrollment_keys_v1", "revoke_enrollment_key_v1"}
	if len(names) != len(want) {
		t.Fatalf("functions naming the Enrollment key permissions = %v, want %v", names, want)
	}
	for index := range want {
		if names[index] != want[index] {
			t.Fatalf("functions naming the Enrollment key permissions = %v, want %v", names, want)
		}
	}
}
