//go:build integration

package integration

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	postgresadapter "meshtransit.net/core/internal/adapter/postgres"
	"meshtransit.net/core/internal/domain/enrollment"
	"meshtransit.net/core/internal/domain/enrollment/enrollmentkey"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/identity/apikey"
	"meshtransit.net/core/internal/domain/network"
	"meshtransit.net/core/internal/domain/publicid"
)

// assertPostgreSQLAPIKeyRuntime exercises V1-80 A3 end-to-end over runtimePool:
// APIKeyAuthStore + apikey.Service authentication, 5-min usage touch throttle,
// actor credential audit GUC propagation on EnrollmentKeyStore writes, and
// immediate rejection after revocation.
func assertPostgreSQLAPIKeyRuntime(
	ctx context.Context,
	t *testing.T,
	admin *pgx.Conn,
	runtimePool *postgresadapter.Pool,
) {
	t.Helper()
	members := newNetworkMemberFixture(t, runtimePool)
	confirmer := members.confirmer
	revokeAdmin := seedEnrollmentKeyRole(ctx, t, admin, confirmer, 1995, "admin")
	defer revokeAdmin()
	defer keepNetwork203Membership(ctx, t, admin, confirmer)()
	setNetwork203Membership(ctx, t, admin, confirmer, "active")

	keyID, err := apikey.NewID()
	keySessionID, err2 := publicid.New()
	token, err3 := apikey.GenerateToken(keyID)
	if err != nil || err2 != nil || err3 != nil {
		t.Fatalf("generate API key fixture: %v %v %v", err, err2, err3)
	}
	digestKeyID, _ := apikey.NewDigestKeyID("it-ak-v1")
	digestKey, _ := apikey.NewDigestKey(digestKeyID, bytes.Repeat([]byte{0x42}, 32))
	keyring, _ := apikey.NewKeyring(digestKey)
	digest, err := keyring.ActiveDigest(token)
	if err != nil {
		t.Fatalf("ActiveDigest(): %v", err)
	}
	createIntegrationAPIKey(ctx, t, admin, confirmer, keyID, keySessionID, digest)
	defer revokeIntegrationAPIKey(ctx, t, admin, confirmer, keySessionID, keyID)
	authStore, err := postgresadapter.NewAPIKeyAuthStore(runtimePool, postgresadapter.AccountSessionOptions{
		StatementTimeout: 5 * time.Second, IdleTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewAPIKeyAuthStore(): %v", err)
	}
	authService, err := apikey.NewService(
		confirmer.DeploymentID(), confirmer.DeploymentRecoveryEpoch(),
		keyring, authStore, accountsession.SystemClock{},
	)
	if err != nil {
		t.Fatalf("apikey.NewService(): %v", err)
	}
	apiKeySession := assertAPIKeyAuthAndUsageTouch(ctx, t, admin, authService, token, keyID, confirmer)
	assertAPIKeyAuditGUCPropagation(ctx, t, admin, runtimePool, apiKeySession, keyID, members.scope)
	revokeIntegrationAPIKey(ctx, t, admin, confirmer, keySessionID, keyID)
	if _, err := authService.Authenticate(ctx, token); !errors.Is(err, apikey.ErrUnauthenticated) {
		t.Fatalf("revoked API key Authenticate() err = %v, want ErrUnauthenticated", err)
	}
}

func assertAPIKeyAuthAndUsageTouch(
	ctx context.Context,
	t *testing.T,
	admin *pgx.Conn,
	authService *apikey.Service,
	token apikey.Token,
	keyID apikey.ID,
	confirmer accountsession.Session,
) accountsession.Session {
	t.Helper()
	sess, err := authService.Authenticate(ctx, token)
	if err != nil {
		t.Fatalf("Authenticate(valid key): %v", err)
	}
	gotKeyID, isKey := sess.APIKeyID()
	if !sess.IsAPIKey() || !isKey || gotKeyID != publicid.ID(keyID) || sess.PrincipalID() != confirmer.PrincipalID() {
		t.Fatalf("resolved session mismatch: kind=%q key=%v principal=%v", sess.Kind(), gotKeyID, sess.PrincipalID())
	}
	var firstUsed time.Time
	if err := admin.QueryRow(ctx, `SELECT u.last_used_at FROM mesh.api_key_usage AS u
JOIN mesh.api_key AS k ON k.id = u.api_key_id WHERE k.public_id = $1::UUID`, keyID.String()).Scan(&firstUsed); err != nil {
		t.Fatalf("read api_key_usage: %v", err)
	}
	// Second immediate call stays within 5-minute throttle window.
	if _, err := authService.Authenticate(ctx, token); err != nil {
		t.Fatalf("second Authenticate(): %v", err)
	}
	var secondUsed time.Time
	if err := admin.QueryRow(ctx, `SELECT u.last_used_at FROM mesh.api_key_usage AS u
JOIN mesh.api_key AS k ON k.id = u.api_key_id WHERE k.public_id = $1::UUID`, keyID.String()).Scan(&secondUsed); err != nil {
		t.Fatalf("re-read api_key_usage: %v", err)
	}
	if !secondUsed.Equal(firstUsed) {
		t.Fatalf("usage touch was not throttled: %v -> %v", firstUsed, secondUsed)
	}
	wrongToken, _ := apikey.GenerateToken(keyID)
	if _, err := authService.Authenticate(ctx, wrongToken); !errors.Is(err, apikey.ErrUnauthenticated) {
		t.Fatalf("wrong secret err = %v, want ErrUnauthenticated", err)
	}
	return sess
}

func assertAPIKeyAuditGUCPropagation(
	ctx context.Context,
	t *testing.T,
	admin *pgx.Conn,
	runtimePool *postgresadapter.Pool,
	apiKeySession accountsession.Session,
	keyID apikey.ID,
	scope network.Scope,
) {
	t.Helper()
	service := newIntegrationEnrollmentKeyService(t, runtimePool)
	ctxWithCred := accountsession.WithActorCredential(ctx, apiKeySession)
	if _, err := service.Issue(ctxWithCred, apiKeySession, enrollmentkey.IssueRequest{
		Scope: scope, Description: "must fail before write allowlist",
		DeviceLifetime: enrollment.NeverExpiringDeviceLifetime(), CorrelationID: newCorrelationID(t),
	}); !errors.Is(err, enrollmentkey.ErrForbidden) {
		t.Fatalf("unallowlisted write err = %v, want ErrForbidden", err)
	}
	defer grantTemporaryAPIKeyPermission(ctx, t, admin, "enrollment_credential.issue")()
	defer grantTemporaryAPIKeyPermission(ctx, t, admin, "enrollment_credential.revoke")()
	if _, err := service.List(ctxWithCred, apiKeySession, scope); err != nil {
		t.Fatalf("enrollment key List() with API key: %v", err)
	}
	issued, err := service.Issue(ctxWithCred, apiKeySession, enrollmentkey.IssueRequest{
		Scope: scope, Description: "created by api key",
		DeviceLifetime: enrollment.NeverExpiringDeviceLifetime(), CorrelationID: newCorrelationID(t),
	})
	if err != nil {
		t.Fatalf("enrollment key Issue() with API key: %v", err)
	}
	var kind, credID *string
	if err := admin.QueryRow(ctx, `SELECT actor_credential_kind, actor_credential_public_id::TEXT
FROM mesh_audit.audit_event
WHERE target_kind = 'enrollment_credential' AND target_public_id = $1::UUID AND action = 'enrollment_key.created'
ORDER BY event_identity_id DESC LIMIT 1`, issued.Key().ID().String()).Scan(&kind, &credID); err != nil {
		t.Fatalf("read enrollment_key.created audit event: %v", err)
	}
	if kind == nil || *kind != "api_key" || credID == nil || *credID != keyID.String() {
		t.Fatalf("audit actor credential = (%v, %v), want ('api_key', %s)", kind, credID, keyID)
	}
	if _, err := service.Revoke(ctxWithCred, apiKeySession, scope, issued.Key().ID(), newCorrelationID(t)); err != nil {
		t.Fatalf("revoke temporary enrollment key: %v", err)
	}
}

func grantTemporaryAPIKeyPermission(ctx context.Context, t *testing.T, admin *pgx.Conn, permissionKey string) func() {
	t.Helper()
	if _, err := admin.Exec(ctx, `INSERT INTO mesh.api_key_permission (permission_id)
SELECT id FROM mesh.permission WHERE permission_key = $1 ON CONFLICT DO NOTHING`, permissionKey); err != nil {
		t.Fatalf("grant temporary api_key_permission %s: %v", permissionKey, err)
	}
	return func() {
		_, _ = admin.Exec(ctx, `DELETE FROM mesh.api_key_permission
WHERE permission_id = (SELECT id FROM mesh.permission WHERE permission_key = $1)`, permissionKey)
	}
}

func createIntegrationAPIKey(
	ctx context.Context,
	t *testing.T,
	admin *pgx.Conn,
	confirmer accountsession.Session,
	keyID apikey.ID,
	keySessionID publicid.ID,
	digest apikey.Digest,
) {
	t.Helper()
	digestBytes := digest.Bytes()
	tx, err := admin.Begin(ctx)
	if err != nil {
		t.Fatalf("begin seed API key tx: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
		t.Fatalf("set replica role: %v", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mesh.account_session (
		public_id, deployment_id, principal_id, identity_subject_id, identity_provider_id,
		identity_provider_client_id, login_workspace_id, state, kind,
		token_digest_algorithm, token_digest_key_id, token_digest,
		authentication_time, acr, amr, principal_authority_generation, account_session_generation,
		provider_generation, deployment_recovery_epoch, issued_at, last_used_at,
		idle_expires_at, absolute_expires_at
	)
	SELECT $1::UUID, s.deployment_id, s.principal_id, s.identity_subject_id, s.identity_provider_id,
		s.identity_provider_client_id, s.login_workspace_id, 'api_key', 'api_key',
		$2::TEXT, $3::TEXT, $4::BYTEA,
		pg_catalog.transaction_timestamp(), s.acr, s.amr, s.principal_authority_generation,
		s.account_session_generation, s.provider_generation, s.deployment_recovery_epoch,
		pg_catalog.transaction_timestamp(), pg_catalog.transaction_timestamp(),
		pg_catalog.transaction_timestamp() + INTERVAL '30 days', pg_catalog.transaction_timestamp() + INTERVAL '30 days'
	FROM mesh.account_session AS s WHERE s.public_id = $5::UUID`,
		keySessionID.String(), apikey.DigestAlgorithmHMACSHA256V1, digest.KeyID().String(),
		digestBytes[:], confirmer.ID().String()); err != nil {
		t.Fatalf("seed API key session: %v", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mesh.api_key (
		public_id, deployment_id, workspace_id, principal_id, account_session_id,
		created_by_session_id, owner_kind, name, created_at, expires_at
	)
	SELECT $1::UUID, s.deployment_id, s.login_workspace_id, s.principal_id, s.id,
		creator.id, 'principal', 'runtime-it-key', s.issued_at, s.absolute_expires_at
	FROM mesh.account_session AS s
	JOIN mesh.account_session AS creator ON creator.public_id = $3::UUID
	WHERE s.public_id = $2::UUID`,
		keyID.String(), keySessionID.String(), confirmer.ID().String()); err != nil {
		t.Fatalf("seed mesh.api_key: %v", err)
	}
	if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = origin`); err != nil {
		t.Fatalf("restore origin role: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit seed API key tx: %v", err)
	}
}

func revokeIntegrationAPIKey(
	ctx context.Context,
	t *testing.T,
	admin *pgx.Conn,
	_ accountsession.Session,
	keySessionID publicid.ID,
	_ apikey.ID,
) {
	t.Helper()
	tx, err := admin.Begin(ctx)
	if err != nil {
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()
	_, _ = tx.Exec(ctx, `SET LOCAL session_replication_role = replica`)
	_, _ = tx.Exec(ctx, `UPDATE mesh.account_session
		SET state = 'revoked', ended_at = GREATEST(pg_catalog.clock_timestamp(), issued_at),
			end_reason = 'api_key_revoked', version = version + 1,
			updated_at = GREATEST(pg_catalog.clock_timestamp(), updated_at)
		WHERE public_id = $1::UUID AND state = 'api_key'`, keySessionID.String())
	_, _ = tx.Exec(ctx, `SET LOCAL session_replication_role = origin`)
	_ = tx.Commit(ctx)
}
