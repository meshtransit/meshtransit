//go:build integration

package integration

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	postgresadapter "meshtransit.net/core/internal/adapter/postgres"
	"meshtransit.net/core/internal/domain/deployment"
	"meshtransit.net/core/internal/domain/identity/credentialchange"
	"meshtransit.net/core/internal/domain/identity/oidcauth"
)

const (
	credentialPrincipalID = "01890f00-0000-7000-8000-000000009271"
	credentialAccountID   = "01890f00-0000-7000-8000-000000009272"
	credentialIssuer      = "https://id.integration.test/password"
)

var credentialSessionIDs = [3]string{
	"01890f00-0000-7000-8000-000000009281", "01890f00-0000-7000-8000-000000009282",
	"01890f00-0000-7000-8000-000000009283",
}

// assertPostgreSQLCredentialChange qualifies schema 338 through the store: a
// broker credential change ends the person's sign-in Sessions (not their API
// keys) and advances the generation once, with evidence; a repeat is a
// duplicate, an older change is stale; and a Session that authenticated
// before the change can no longer be inserted.
func assertPostgreSQLCredentialChange(ctx context.Context, t *testing.T, admin *pgx.Conn,
	runtimePool *postgresadapter.Pool) {
	t.Helper()
	store, err := postgresadapter.NewCredentialChangeStore(runtimePool, postgresadapter.AccountSessionOptions{
		StatementTimeout: 3 * time.Second, IdleTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	seedCredentialChangePerson(ctx, t, admin)
	// The API key row is a bare Session (no mesh.api_key): end it after, so
	// the API key sweep that runs later finds nothing of this check's.
	defer revocationBypass(ctx, t, admin, []string{`UPDATE mesh.account_session SET state = 'revoked',
    ended_at = now(), end_reason = 'administrative' WHERE principal_id = 9271 AND state IN ('active', 'api_key')`})
	deploymentID, err := deployment.ParseID("01890f00-0000-7000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	keyID, _ := oidcauth.NewDigestKeyID("integration-v1")
	var value [32]byte
	copy(value[:], bytes.Repeat([]byte{0xd4}, 32))
	digest, err := oidcauth.NewSubjectDigest(keyID, value)
	if err != nil {
		t.Fatal(err)
	}
	providerID, err := oidcauth.ParseProviderID("01890f00-0000-7000-8000-000000009602")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	change := func(id string, at time.Time) credentialchange.Change {
		return credentialchange.Change{DeploymentID: deploymentID, ProviderID: providerID, Issuer: credentialIssuer,
			Event: credentialchange.Event{ID: id, Connector: "password", UserID: "1c7a9e2b-3d4f-4a5b-8c6d-7e8f9a0b1c2d",
				Kind: credentialchange.PasswordReset, ChangedAt: at},
			Digests: []oidcauth.SubjectDigest{digest}}
	}
	result, err := store.Apply(ctx, change("0b6f3c2e-5d1a-4c3e-9f2a-1d2e3f4a5b61", now), newCorrelationID(t))
	if err != nil || result.Outcome != credentialchange.Applied || result.SessionsEnded != 2 {
		t.Fatalf("apply = %+v, %v", result, err)
	}
	for index, want := range []string{"credentials_changed", "credentials_changed", ""} {
		var reason *string
		if err := admin.QueryRow(ctx, `SELECT end_reason FROM mesh.account_session WHERE public_id = $1::UUID`,
			credentialSessionIDs[index]).Scan(&reason); err != nil {
			t.Fatal(err)
		}
		if got := ""; reason != nil {
			got = *reason
			if got != want {
				t.Fatalf("session %d ended as %q, want %q", index, got, want)
			}
		} else if want != "" {
			t.Fatalf("session %d still live, want %q", index, want)
		}
	}
	// The Account's session generation stays, so the API key still matches
	// it (every API key check compares the two).
	var generation, keyGeneration, events int64
	if err := admin.QueryRow(ctx, `SELECT account.session_generation, session.account_session_generation
FROM mesh.account AS account JOIN mesh.account_session AS session ON session.principal_id = account.principal_id
WHERE account.id = 9272 AND session.public_id = $1::UUID AND session.state = 'api_key'`,
		credentialSessionIDs[2]).Scan(&generation, &keyGeneration); err != nil || generation != 1 ||
		keyGeneration != generation {
		t.Fatalf("generation %d, API key generation %d, %v", generation, keyGeneration, err)
	}
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM mesh_audit.audit_event
WHERE target_kind = 'account' AND target_public_id = $1::UUID AND action = 'account.credentials_changed'`,
		credentialAccountID).Scan(&events); err != nil || events != 1 {
		t.Fatalf("%d credential change events, %v", events, err)
	}
	if again, err := store.Apply(ctx, change("0b6f3c2e-5d1a-4c3e-9f2a-1d2e3f4a5b61", now),
		newCorrelationID(t)); err != nil || again.Outcome != credentialchange.Duplicate {
		t.Fatalf("repeat = %+v, %v", again, err)
	}
	if older, err := store.Apply(ctx, change("0b6f3c2e-5d1a-4c3e-9f2a-1d2e3f4a5b62", now.Add(-time.Hour)),
		newCorrelationID(t)); err != nil || older.Outcome != credentialchange.Stale {
		t.Fatalf("older = %+v, %v", older, err)
	}
	other := change("0b6f3c2e-5d1a-4c3e-9f2a-1d2e3f4a5b63", now)
	other.Event.Connector = "github-v1"
	if _, err := store.Apply(ctx, other, newCorrelationID(t)); !errors.Is(err, credentialchange.ErrRefused) {
		t.Fatalf("an unknown connector: %v", err)
	}
	assertCredentialChangeGuard(ctx, t, admin, now)
}

// assertCredentialChangeGuard inserts Sessions with the triggers on: one
// that authenticated before the change is refused (MTC10).
func assertCredentialChangeGuard(ctx context.Context, t *testing.T, admin *pgx.Conn, changedAt time.Time) {
	t.Helper()
	insert := func(id string, authenticated time.Time) error {
		tx, err := admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		_, err = tx.Exec(ctx, `INSERT INTO mesh.account_session (
    public_id, deployment_id, principal_id, identity_provider_id, identity_subject_id, identity_provider_client_id,
    login_workspace_id, token_digest_algorithm, token_digest_key_id, token_digest, provider_generation,
    authentication_time, acr, amr, principal_authority_generation, account_session_generation,
    deployment_recovery_epoch, issued_at, last_used_at, idle_expires_at, absolute_expires_at, state
) VALUES ($1::UUID, 1, 9271, 9602, 9273, 621, NULL, 'hmac-sha256-v1', 'integration-v1',
    pg_catalog.sha256(pg_catalog.convert_to($3::TEXT, 'UTF8')), 1, $2, NULL, ARRAY['pwd'], 1, 1, 1,
    now(), now(), now() + INTERVAL '30 minutes', now() + INTERVAL '8 hours', 'active')`, id,
			authenticated.Truncate(time.Second), id)
		return err
	}
	var pgError *pgconn.PgError
	if err := insert("01890f00-0000-7000-8000-000000009284", changedAt.Add(-time.Minute)); !errors.As(err, &pgError) ||
		pgError.Code != "MTC10" {
		t.Fatalf("a Session authenticated before the change was inserted: %v", err)
	}
	if err := insert("01890f00-0000-7000-8000-000000009285", changedAt.Add(time.Minute)); errors.As(err, &pgError) &&
		pgError.Code == "MTC10" {
		t.Fatalf("a Session authenticated after the change was refused: %v", err)
	}
}

// seedCredentialChangePerson adds a password provider (a copy of provider
// 601 with its own issuer and connector) and one person with two live
// sign-in Sessions and one API key Session.
func seedCredentialChangePerson(ctx context.Context, t *testing.T, admin *pgx.Conn) {
	t.Helper()
	statements := []string{
		`CREATE TEMP TABLE credential_provider ON COMMIT DROP AS SELECT * FROM mesh.identity_provider WHERE id = 601`,
		`UPDATE credential_provider SET id = 9602, public_id = '01890f00-0000-7000-8000-000000009602',
    issuer = '` + credentialIssuer + `', issuer_digest = pg_catalog.sha256(pg_catalog.convert_to('` +
			credentialIssuer + `', 'UTF8')), connector_id = 'password', connector_kind = 'password',
    upstream_digest = pg_catalog.decode(pg_catalog.repeat('e5', 32), 'hex')`,
		`INSERT INTO mesh.identity_provider OVERRIDING SYSTEM VALUE SELECT * FROM credential_provider`,
		`INSERT INTO mesh.principal (id, public_id, deployment_id, kind, state) OVERRIDING SYSTEM VALUE
VALUES (9271, '` + credentialPrincipalID + `', 1, 'account', 'active')`,
		`INSERT INTO mesh.account (id, public_id, deployment_id, principal_id, display_name, session_generation,
    recovery_state) OVERRIDING SYSTEM VALUE
VALUES (9272, '` + credentialAccountID + `', 1, 9271, 'Credential Person', 1, 'verified')`,
		`INSERT INTO mesh.identity_subject (id, public_id, deployment_id, identity_provider_id, principal_id,
    subject_digest_algorithm, subject_digest_key_id, subject_digest, claims_revision, last_seen_at, state)
OVERRIDING SYSTEM VALUE VALUES (9273, '01890f00-0000-7000-8000-000000009273', 1, 9602, 9271, 'hmac-sha256-v1',
    'integration-v1', pg_catalog.decode(pg_catalog.repeat('d4', 32), 'hex'), 1, now(), 'active')`,
	}
	for index, id := range credentialSessionIDs {
		// Two sign-in Sessions and one API key (bound to Workspace 103, no idle
		// expiry of its own).
		kind, state, workspace, idle := "'interactive'", "'active'", "NULL", "now() + INTERVAL '30 minutes'"
		if index == 2 {
			kind, state, workspace, idle = "'api_key'", "'api_key'", "103", "now() + INTERVAL '8 hours'"
		}
		statements = append(statements, `INSERT INTO mesh.account_session (
    public_id, deployment_id, principal_id, identity_provider_id, identity_subject_id, identity_provider_client_id,
    login_workspace_id, token_digest_algorithm, token_digest_key_id, token_digest, provider_generation,
    authentication_time, acr, amr, principal_authority_generation, account_session_generation,
    deployment_recovery_epoch, issued_at, last_used_at, idle_expires_at, absolute_expires_at, state, kind
) VALUES ('`+id+`', 1, 9271, 9602, 9273, 621, `+workspace+`, 'hmac-sha256-v1', 'integration-v1',
    pg_catalog.sha256(pg_catalog.convert_to('`+id+`', 'UTF8')), 1, now() - INTERVAL '10 minutes', NULL,
    ARRAY['pwd'], 1, 1, 1, now(), now(), `+idle+`, now() + INTERVAL '8 hours', `+state+`, `+kind+`)`)
	}
	revocationBypass(ctx, t, admin, statements)
}
