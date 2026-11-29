//go:build integration

package integration

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	postgresadapter "meshtransit.net/core/internal/adapter/postgres"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/publicid"
)

// assertPostgreSQLAPIKeyWorkers drives schemas 330 and 331 (V1-80 debt T1b,
// T1c) in one rollback-only transaction: the sweep ends expired keys and
// keys whose membership ended, never keys only paused by a disabled route;
// the Device step removes the Devices of a key revoked on purpose, never a
// Workspace Device, nor the Devices of a key that ended by signing out.
func assertPostgreSQLAPIKeyWorkers(ctx context.Context, t *testing.T, admin *pgx.Conn, owner accountsession.Session) {
	t.Helper()
	f := loadLifecycleFixture(ctx, t, admin, owner.ID().String())
	tx := beginSeededAPIKeyMemberTx(ctx, t, admin, owner.ID().String(), f, "API key workers")
	defer func() { _ = tx.Rollback(ctx) }()
	network := enterKeyNetworkTx(ctx, t, tx, f)
	var installation string
	if err := tx.QueryRow(ctx, `SELECT deployment.installation_public_id::TEXT FROM mesh.account_session AS session
JOIN mesh.deployment AS deployment ON deployment.id = session.deployment_id
WHERE session.public_id = $1::UUID`, f.manager).Scan(&installation); err != nil {
		t.Fatal(err)
	}
	assertKeyDevicesRevokedOnPurpose(ctx, t, tx, f, network, installation)
	assertKeySweep(ctx, t, tx, f, installation)
}

func assertKeySweep(ctx context.Context, t *testing.T, tx pgx.Tx, f apiKeyMemberFixture, installation string) {
	t.Helper()
	expired, expiredSession := "01890f00-0000-7000-8000-00000000d101", "01890f00-0000-7000-8000-00000000d102"
	paused, pausedSession := "01890f00-0000-7000-8000-00000000d103", "01890f00-0000-7000-8000-00000000d104"
	_ = mustCreateKeyTx(ctx, t, tx, f.manager, f.workspace, expired, expiredSession, "runs out", 7*24*time.Hour, "d101")
	_ = mustCreateKeyTx(ctx, t, tx, f.manager, f.workspace, paused, pausedSession, "paused", 30*24*time.Hour, "d103")
	execReplicaTx(ctx, t, tx, `UPDATE mesh.account_session
SET issued_at = issued_at - interval '8 days', last_used_at = last_used_at - interval '8 days',
    created_at = created_at - interval '8 days', updated_at = updated_at - interval '8 days',
    authentication_time = authentication_time - interval '8 days',
    absolute_expires_at = pg_catalog.transaction_timestamp() - interval '1 second',
    idle_expires_at = pg_catalog.transaction_timestamp() - interval '1 second'
WHERE public_id = $1::UUID`, expiredSession)
	// A suspended route only pauses the key: the resolver refuses it while
	// it lasts, the sweep leaves it.
	execReplicaTx(ctx, t, tx, `UPDATE mesh.workspace_identity_provider AS route SET state = 'suspended'
FROM mesh.workspace AS workspace WHERE workspace.id = route.workspace_id AND workspace.public_id = $1::UUID`,
		f.workspace)
	ended := sweepAllTx(ctx, t, tx, installation, "prepare_api_key_sweep_step_v1", "finalize_api_key_sweep_step_v1")
	if ended[expired] != "api_key.expired" || ended[paused] != "" {
		t.Fatalf("sweep with an expired key and a paused one ended %v", ended)
	}
	assertSessionEnd(ctx, t, tx, expiredSession, "expired", "absolute_expired")
	assertSessionEnd(ctx, t, tx, pausedSession, "api_key", "")
	execReplicaTx(ctx, t, tx, `UPDATE mesh.workspace_identity_provider AS route SET state = 'active'
FROM mesh.workspace AS workspace WHERE workspace.id = route.workspace_id AND workspace.public_id = $1::UUID`,
		f.workspace)
	// A membership that ran out ends the key for good: renewing it later
	// does not bring the key back (TD-SEC-108).
	execReplicaTx(ctx, t, tx, `UPDATE mesh.workspace_membership AS membership
SET expires_at = pg_catalog.transaction_timestamp() - interval '1 second'
FROM mesh.account_session AS session, mesh.workspace AS workspace
WHERE session.public_id = $1::UUID AND membership.principal_id = session.principal_id
  AND workspace.public_id = $2::UUID AND membership.workspace_id = workspace.id AND membership.state = 'active'`,
		f.manager, f.workspace)
	// The pass above found no lapsed key, so the next looks again only after
	// five minutes (schema 335); the resolver refuses the key meanwhile.
	ended = sweepAllTx(ctx, t, tx, installation, "prepare_api_key_sweep_step_v1", "finalize_api_key_sweep_step_v1")
	if ended[paused] != "" {
		t.Fatalf("a lapse pass ran within five minutes of an empty one: %v", ended)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM mesh_ops.api_key_sweep_scan`); err != nil {
		t.Fatal(err)
	}
	ended = sweepAllTx(ctx, t, tx, installation, "prepare_api_key_sweep_step_v1", "finalize_api_key_sweep_step_v1")
	if ended[paused] != "api_key.ended" {
		t.Fatalf("sweep after the membership ran out ended %v", ended)
	}
	assertSessionEnd(ctx, t, tx, pausedSession, "revoked", "membership_removed")
	assertSystemEvent(ctx, t, tx, paused, "api_key.ended")
}

func assertKeyDevicesRevokedOnPurpose(ctx context.Context, t *testing.T, tx pgx.Tx, f apiKeyMemberFixture,
	network, installation string) {
	t.Helper()
	revoked, revokedSession := "01890f00-0000-7000-8000-00000000d201", "01890f00-0000-7000-8000-00000000d202"
	signedOut, signedOutSession := "01890f00-0000-7000-8000-00000000d203", "01890f00-0000-7000-8000-00000000d204"
	_ = mustCreateKeyTx(ctx, t, tx, f.manager, f.workspace, revoked, revokedSession, "revoked", 30*24*time.Hour, "d201")
	_ = mustCreateKeyTx(ctx, t, tx, f.manager, f.workspace, signedOut, signedOutSession, "signed out",
		30*24*time.Hour, "d203")
	member := seedKeyDeviceTx(ctx, t, tx, revokedSession, f, network, "d210", "member")
	kept := seedKeyDeviceTx(ctx, t, tx, revokedSession, f, network, "d211", "workspace")
	signedOutDevice := seedKeyDeviceTx(ctx, t, tx, signedOutSession, f, network, "d212", "member")
	// Signing out everywhere ends the key but keeps its Devices.
	execReplicaTx(ctx, t, tx, `UPDATE mesh.account_session SET state = 'revoked', end_reason = 'logout_all',
    ended_at = pg_catalog.transaction_timestamp(), version = version + 1 WHERE public_id = $1::UUID`, signedOutSession)
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT mesh_ops.revoke_api_key_v3(`+memberActorArgsSQL+`,
    $2::UUID, NULL, $3::UUID, pg_catalog.uuidv7())`+memberActorFromSQL+`WHERE session.public_id = $1::UUID`,
		f.manager, f.workspace, revoked).Scan(&raw); err != nil {
		t.Fatalf("revoke_api_key_v3: %v", err)
	}
	var answer struct {
		Devices *int `json:"devices_to_revoke"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil || answer.Devices == nil || *answer.Devices != 1 {
		t.Fatalf("revoke_api_key_v3 = %s, %v; want one Device to remove", raw, err)
	}
	removed := sweepAllTx(ctx, t, tx, installation, "prepare_api_key_device_revocation_step_v1",
		"finalize_api_key_device_revocation_step_v1")
	if removed[member] != "device.revoked" || removed[kept] != "" || removed[signedOutDevice] != "" {
		t.Fatalf("Device step removed %v", removed)
	}
	for device, want := range map[string]string{member: "revoked", kept: "active", signedOutDevice: "active"} {
		var state string
		if err := tx.QueryRow(ctx, `SELECT state FROM mesh.device WHERE public_id = $1::UUID`, device).
			Scan(&state); err != nil || state != want {
			t.Errorf("Device %s state = %q, %v; want %s", device, state, err, want)
		}
	}
	assertSystemEvent(ctx, t, tx, member, "device.revoked")
}

// seedKeyDeviceTx writes a Device enrolled through a fresh Enrollment key of
// the key session, in replica mode, without the whole registration.
func seedKeyDeviceTx(ctx context.Context, t *testing.T, tx pgx.Tx, keySession string, f apiKeyMemberFixture,
	network, seed, ownership string) string {
	t.Helper()
	credential := "01890f00-0000-7000-8000-0000000c" + seed
	lifetime := int64(10 * 24 * 3600)
	if err := issueEnrollmentKeyTx(ctx, tx, keySession, f.workspace, network, credential, 3600, &lifetime, seed); err != nil {
		t.Fatalf("issue an Enrollment key with the key: %v", err)
	}
	device := "01890f00-0000-7000-8000-0000000e" + seed
	execReplicaTx(ctx, t, tx, `INSERT INTO mesh.device (public_id, workspace_id, network_id, enrollment_profile_id,
    owner_principal_id, custodian_principal_id, registered_by_kind, registered_by_principal_id, hostname,
    hostname_key, is_ephemeral, expires_at, state, ownership, created_at, updated_at)
SELECT $2::UUID, credential.workspace_id, credential.network_id, credential.enrollment_profile_id,
    session.principal_id, session.principal_id, 'principal', session.principal_id, 'key-' || $3, 'key-' || $3,
    FALSE, pg_catalog.transaction_timestamp() + interval '9 days', 'active', $4,
    pg_catalog.transaction_timestamp(), pg_catalog.transaction_timestamp()
FROM mesh.enrollment_credential AS credential, mesh.account_session AS session
WHERE credential.public_id = $1::UUID AND session.public_id = $5::UUID`, credential, device, seed, ownership, keySession)
	execReplicaTx(ctx, t, tx, `INSERT INTO mesh.enrollment_credential_use (public_id, workspace_id, network_id,
    enrollment_credential_id, pending_registration_id, device_id, machine_key_fingerprint, result, used_at)
SELECT pg_catalog.uuidv7(), credential.workspace_id, credential.network_id, credential.id, device.id, device.id,
    pg_catalog.sha256(pg_catalog.convert_to($3, 'UTF8')), 'created', pg_catalog.transaction_timestamp()
FROM mesh.enrollment_credential AS credential JOIN mesh.device AS device ON device.public_id = $2::UUID
WHERE credential.public_id = $1::UUID`, credential, device, seed)
	return device
}

// sweepAllTx runs prepare and finalize until nothing is due, as the worker
// does, and returns each changed aggregate with its action. The event hash
// is a stand-in: the transaction rolls back.
func sweepAllTx(ctx context.Context, t *testing.T, tx pgx.Tx, installation, prepare, finalize string) map[string]string {
	t.Helper()
	changed := map[string]string{}
	for range 64 {
		change, err := publicid.New()
		if err != nil {
			t.Fatal(err)
		}
		var proof map[string]any
		if err := tx.QueryRow(ctx, `SELECT mesh_ops.`+prepare+`($1::UUID, $2::UUID)`, installation,
			change.String()).Scan(&proof); err != nil {
			t.Fatalf("%s: %v", prepare, err)
		}
		if proof["changed"] != true {
			if proof["failed"] != float64(0) {
				t.Fatalf("%s failed steps: %v", prepare, proof)
			}
			return changed
		}
		aggregate, _ := proof["key_id"].(string)
		if device, ok := proof["device_id"].(string); ok {
			aggregate = device
		}
		changed[aggregate] = proof["action"].(string)
		hash := make([]byte, 32)
		_, _ = rand.Read(hash)
		eventID, _ := publicid.New()
		outboxID, _ := publicid.New()
		event, _ := json.Marshal(map[string]any{"stream_id": proof["stream_id"], "sequence": proof["sequence"],
			"previous_hash": proof["previous_hash"], "audit_payload": proof["audit_payload"],
			"outbox_payload": proof["outbox_payload"], "event_id": eventID.String(), "outbox_id": outboxID.String(),
			"event_hash": hex.EncodeToString(hash)})
		if _, err := tx.Exec(ctx, `SELECT mesh_ops.`+finalize+`($1::UUID, $2::JSONB)`, change.String(),
			event); err != nil {
			t.Fatalf("%s: %v", finalize, err)
		}
		assertStepEvidenceComplete(ctx, t, tx, change.String())
	}
	t.Fatalf("%s never ran dry", prepare)
	return nil
}

func assertSessionEnd(ctx context.Context, t *testing.T, tx pgx.Tx, session, state, reason string) {
	t.Helper()
	var gotState string
	var gotReason *string
	if err := tx.QueryRow(ctx, `SELECT state, end_reason FROM mesh.account_session WHERE public_id = $1::UUID`,
		session).Scan(&gotState, &gotReason); err != nil {
		t.Fatal(err)
	}
	if gotState != state || (gotReason == nil) != (reason == "") || (gotReason != nil && *gotReason != reason) {
		t.Fatalf("key session %s = %s/%v, want %s/%s", session, gotState, gotReason, state, reason)
	}
}

func assertSystemEvent(ctx context.Context, t *testing.T, tx pgx.Tx, target, action string) {
	t.Helper()
	var events int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM mesh_audit.audit_event AS event
WHERE event.target_public_id = $1::UUID AND event.action = $2
  AND event.actor_principal_public_id IS NULL AND event.permission = 'system.reconcile'`,
		target, action).Scan(&events); err != nil || events != 1 {
		t.Fatalf("%s evidence for %s: %d by the system, %v", action, target, events, err)
	}
}

// assertStepEvidenceComplete is the commit-time evidence check
// (mesh_audit.enforce_authority_evidence) for one step's change: every
// authority mutation it made has its audit event and outbox wakeup. The
// fixture's own SQL calls write no evidence (their stores do, in Go), so
// SET CONSTRAINTS ALL IMMEDIATE cannot isolate the step.
func assertStepEvidenceComplete(ctx context.Context, t *testing.T, tx pgx.Tx, change string) {
	t.Helper()
	var mutations, missing int
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.count(*),
    pg_catalog.count(*) FILTER (WHERE NOT EXISTS (
        SELECT 1 FROM mesh_audit.audit_event_identity AS identity
        JOIN mesh_audit.audit_event AS event
          ON event.event_identity_id = identity.id AND event.occurred_at = identity.occurred_at
        WHERE identity.change_public_id = mutation.change_public_id
          AND identity.transaction_id = mutation.transaction_id)
      OR NOT EXISTS (
        SELECT 1 FROM mesh_ops.outbox_event AS outbox
        WHERE outbox.change_public_id = mutation.change_public_id
          AND outbox.transaction_id = mutation.transaction_id))
FROM mesh_audit.authority_mutation AS mutation WHERE mutation.change_public_id = $1::UUID`,
		change).Scan(&mutations, &missing); err != nil {
		t.Fatal(err)
	}
	if mutations == 0 || missing != 0 {
		t.Fatalf("step %s: %d authority mutations, %d without evidence", change, mutations, missing)
	}
}

// assertAPIKeySweepRecordsEmptyPass runs the sweep through its store on the
// worker pool, in its own committed transaction: an empty lapse pass is
// kept, so the next full pass waits five minutes (schema 335).
func assertAPIKeySweepRecordsEmptyPass(ctx context.Context, t *testing.T, admin *pgx.Conn,
	workerPool *postgresadapter.Pool) {
	t.Helper()
	if _, err := admin.Exec(ctx, `DELETE FROM mesh_ops.api_key_sweep_scan`); err != nil {
		t.Fatal(err)
	}
	store, err := postgresadapter.NewAPIKeySweepWorkerStore(workerPool)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Step(ctx, integrationDeploymentID(ctx, t, admin), 1); err != nil {
		t.Fatalf("sweep step: %v", err)
	}
	var next *time.Time
	if err := admin.QueryRow(ctx, `SELECT max(next_lapse_scan_at) FROM mesh_ops.api_key_sweep_scan`).
		Scan(&next); err != nil || next == nil || time.Until(*next) < 4*time.Minute {
		t.Fatalf("an empty lapse pass was not kept: %v, %v", next, err)
	}
}

// assertLiveKeysByDigestKey (schema 336): live keys grouped by digest key,
// in this Deployment only, expired keys left out.
func assertLiveKeysByDigestKey(ctx context.Context, t *testing.T, admin *pgx.Conn) {
	t.Helper()
	var installation string
	if err := admin.QueryRow(ctx, `SELECT installation_public_id::TEXT FROM mesh.deployment ORDER BY id LIMIT 1`).
		Scan(&installation); err != nil {
		t.Fatal(err)
	}
	var grouped, direct int64
	if err := admin.QueryRow(ctx, `SELECT COALESCE(sum(live), 0)::BIGINT
FROM mesh_ops.count_live_api_keys_by_digest_key_v1($1::UUID)`, installation).Scan(&grouped); err != nil {
		t.Fatal(err)
	}
	if err := admin.QueryRow(ctx, `SELECT mesh_ops.count_live_api_keys_v1($1::UUID)`, installation).
		Scan(&direct); err != nil {
		t.Fatal(err)
	}
	if grouped != direct {
		t.Fatalf("live keys by digest key sum to %d, the total is %d", grouped, direct)
	}
	var other int64
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM mesh_ops.count_live_api_keys_by_digest_key_v1(
    '01890f00-0000-7000-8000-00000000dead'::UUID)`).Scan(&other); err != nil || other != 0 {
		t.Fatalf("another Deployment's keys counted: %d, %v", other, err)
	}
}
