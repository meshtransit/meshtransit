//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	postgresadapter "meshtransit.net/core/internal/adapter/postgres"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/identity/apikey"
	"meshtransit.net/core/internal/domain/identity/oidcauth"
	"meshtransit.net/core/internal/domain/publicid"
	"meshtransit.net/core/internal/domain/workspace"
)

// assertPostgreSQLAPIKeyStepUp verifies Schema 324 + StepUpTransactionStore end-to-end.
func assertPostgreSQLAPIKeyStepUp(
	ctx context.Context,
	t *testing.T,
	admin *pgx.Conn,
	runtimeConn *pgx.Conn,
	runtimePool *postgresadapter.Pool,
	workerPool *postgresadapter.Pool,
) {
	t.Helper()
	confirmer := newNetworkMemberFixture(t, runtimePool).confirmer
	wsID, _ := confirmer.LoginWorkspaceID()
	route, meta, subjectDigest := loadIntegrationStepUpFixture(ctx, t, admin, confirmer)
	store, err := postgresadapter.NewStepUpTransactionStore(runtimePool, postgresadapter.AuthTransactionOptions{
		StatementTimeout: 5 * time.Second, LockTimeout: 2 * time.Second, IdleTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewStepUpTransactionStore(): %v", err)
	}
	assertStepUpHashParity(ctx, t, admin, confirmer, wsID)
	freshAuthTime := assertStepUpHappyPathAndCreateAPIKeyV2(
		ctx, t, admin, runtimeConn, store, route, meta, confirmer, wsID, subjectDigest,
	)
	assertStepUpSecurityRejections(ctx, t, admin, store, route, meta, confirmer, wsID, subjectDigest, freshAuthTime)
	assertStepUpWorkerExpiry(ctx, t, admin, workerPool, store, route, meta, confirmer, wsID)
	assertStepUpConcurrentLogoutAllNoDeadlock(ctx, t, admin, runtimeConn, store, route, meta, confirmer, wsID, subjectDigest)
	assertGoAPIKeyManagement(ctx, t, admin, runtimePool, store, route, meta, confirmer, wsID, subjectDigest, freshAuthTime)
}

func assertStepUpHashParity(
	ctx context.Context, t *testing.T, admin *pgx.Conn,
	session accountsession.Session, wsID workspace.ID,
) {
	t.Helper()
	goHash, err := oidcauth.StepUpOperationHash(
		session.DeploymentID(), wsID, session.PrincipalID(), session.ID(), oidcauth.StepUpCreateAPIKey,
	)
	if err != nil {
		t.Fatalf("StepUpOperationHash(): %v", err)
	}
	var sqlHash []byte
	if err := admin.QueryRow(ctx, `SELECT mesh_ops.step_up_operation_hash_internal_v1(
		$1::UUID, $2::UUID, $3::UUID, $4::UUID, 'create_api_key')`,
		session.DeploymentID().String(), wsID.String(), session.PrincipalID().String(), session.ID().String(),
	).Scan(&sqlHash); err != nil {
		t.Fatalf("SQL step_up_operation_hash_internal_v1(): %v", err)
	}
	if !bytes.Equal(goHash[:], sqlHash) {
		t.Fatalf("step-up hash mismatch: go=%x sql=%x", goHash, sqlHash)
	}
}

func createAndClaimStepUp(
	ctx context.Context, t *testing.T, admin *pgx.Conn,
	store *postgresadapter.StepUpTransactionStore, route oidcauth.Route, meta oidcauth.Metadata,
	session accountsession.Session, wsID workspace.ID,
) (oidcauth.StepUpPending, oidcauth.StepUpClaimed) {
	t.Helper()
	pending := newIntegrationStepUpPending(ctx, t, admin, route, meta, session, wsID)
	if _, err := store.CreateStepUp(ctx, pending, session); err != nil {
		t.Fatalf("CreateStepUp(): %v", err)
	}
	snap, found, err := store.LoadStepUpPending(ctx, route, session, wsID, oidcauth.StepUpCreateAPIKey, pending.StateDigest())
	if err != nil || !found || snap.TransactionID() != pending.TransactionID() {
		t.Fatalf("LoadStepUpPending() = (found=%v, err=%v)", found, err)
	}
	claimIDs, _ := (oidcauth.SystemClaimIDs{}).NewClaimIDs()
	claimed, err := store.ClaimStepUp(ctx, snap, session, oidcauth.StepUpCreateAPIKey, claimIDs)
	if err != nil {
		t.Fatalf("ClaimStepUp(): %v", err)
	}
	return pending, claimed
}

func assertStepUpHappyPathAndCreateAPIKeyV2(
	ctx context.Context, t *testing.T, admin, runtimeConn *pgx.Conn,
	store *postgresadapter.StepUpTransactionStore, route oidcauth.Route, meta oidcauth.Metadata,
	session accountsession.Session, wsID workspace.ID, subjectDigest oidcauth.SubjectDigest,
) time.Time {
	t.Helper()
	pending, claimed := createAndClaimStepUp(ctx, t, admin, store, route, meta, session, wsID)
	dbNow := readIntegrationDBClock(ctx, t, admin)
	freshAuthTime := dbNow.UTC().Truncate(time.Second)
	if !freshAuthTime.After(session.AuthenticationTime()) {
		freshAuthTime = session.AuthenticationTime().UTC().Truncate(time.Second).Add(time.Second)
	}
	completed, err := store.CompleteStepUp(ctx, oidcauth.StepUpCompleteCommand{
		Claimed: claimed, Session: session, OperationKind: oidcauth.StepUpCreateAPIKey,
		SubjectActive: subjectDigest, AuthTime: freshAuthTime, ACR: session.ACR(),
		ProviderExpiresAt: dbNow.Add(10 * time.Minute), IDs: newIntegrationStepUpCompletionIDs(t),
	})
	if err != nil || !completed.IsValid() {
		t.Fatalf("CompleteStepUp() err = %v", err)
	}
	verifyCreateAPIKeyV2AndReplay(ctx, t, admin, runtimeConn, session, wsID, pending.TransactionID())
	return freshAuthTime
}

func verifyCreateAPIKeyV2AndReplay(
	ctx context.Context, t *testing.T, admin, runtimeConn *pgx.Conn,
	session accountsession.Session, wsID workspace.ID, stepUpTxID oidcauth.TransactionID,
) {
	t.Helper()
	// 1) Prove API login role (mesh_api_rights) executes create_api_key_v2 and rejects replay/unknown with MTA20.
	apiTx, err := runtimeConn.Begin(ctx)
	if err != nil {
		t.Fatalf("begin api create_api_key_v2 tx: %v", err)
	}
	defer func() { _ = apiTx.Rollback(ctx) }()
	keyID, _ := apikey.NewID()
	keySessID, _ := publicid.New()
	changeID, _ := publicid.New()
	callCreateAPIKeyV2InTx(ctx, t, apiTx, session, wsID, stepUpTxID, keyID, keySessID, changeID, "")
	keyID2, _ := apikey.NewID()
	keySessID2, _ := publicid.New()
	changeID2, _ := publicid.New()
	callCreateAPIKeyV2InTx(ctx, t, apiTx, session, wsID, stepUpTxID, keyID2, keySessID2, changeID2, "MTA20")
	unknownTx, _ := publicid.New()
	callCreateAPIKeyV2InTx(ctx, t, apiTx, session, wsID, oidcauth.TransactionID(unknownTx), keyID2, keySessID2, changeID2, "MTA20")
	// A retried creation finds the key its grant made, as metadata only.
	assertReadAPIKeyByStepUp(ctx, t, apiTx, session, wsID.String(), stepUpTxID.String(), keyID.String())
	assertReadAPIKeyByStepUp(ctx, t, apiTx, session, wsID.String(), unknownTx.String(), "")
	_ = apiTx.Rollback(ctx)

	// 2) Verify exact DB row state in a rolled-back admin transaction.
	adminTx, err := admin.Begin(ctx)
	if err != nil {
		t.Fatalf("begin admin verify tx: %v", err)
	}
	defer func() { _ = adminTx.Rollback(ctx) }()
	callCreateAPIKeyV2InTx(ctx, t, adminTx, session, wsID, stepUpTxID, keyID, keySessID, changeID, "")
	assertStepUpConsumedState(ctx, t, adminTx, stepUpTxID, keyID)
	assertReadAPIKeyByStepUpRefusals(ctx, t, adminTx, session, wsID.String(), stepUpTxID.String(), keySessID.String())
}

func assertStepUpSecurityRejections(
	ctx context.Context, t *testing.T, admin *pgx.Conn,
	store *postgresadapter.StepUpTransactionStore, route oidcauth.Route, meta oidcauth.Metadata,
	session accountsession.Session, wsID workspace.ID,
	subjectDigest oidcauth.SubjectDigest, prevAuthTime time.Time,
) {
	t.Helper()
	if session.ACR() == "" {
		t.Fatal("positive control failed: step-up fixture session must have non-empty ACR")
	}
	pending, claimed := createAndClaimStepUp(ctx, t, admin, store, route, meta, session, wsID)
	wrongSub, _ := oidcauth.NewSubjectDigest(subjectDigest.KeyID(), [32]byte{0x99})
	exp := time.Now().UTC().Add(5 * time.Minute)
	for name, cmd := range map[string]oidcauth.StepUpCompleteCommand{
		"stale login auth_time": {
			Claimed: claimed, Session: session, OperationKind: oidcauth.StepUpCreateAPIKey,
			SubjectActive: subjectDigest, AuthTime: session.AuthenticationTime().UTC().Truncate(time.Second),
			ACR: session.ACR(), ProviderExpiresAt: exp, IDs: newIntegrationStepUpCompletionIDs(t),
		},
		"duplicate previous auth_time": {
			Claimed: claimed, Session: session, OperationKind: oidcauth.StepUpCreateAPIKey,
			SubjectActive: subjectDigest, AuthTime: prevAuthTime,
			ACR: session.ACR(), ProviderExpiresAt: exp, IDs: newIntegrationStepUpCompletionIDs(t),
		},
		"wrong subject": {
			Claimed: claimed, Session: session, OperationKind: oidcauth.StepUpCreateAPIKey,
			SubjectActive: wrongSub, AuthTime: prevAuthTime.Add(time.Second),
			ACR: session.ACR(), ProviderExpiresAt: exp, IDs: newIntegrationStepUpCompletionIDs(t),
		},
		"missing acr assurance": {
			Claimed: claimed, Session: session, OperationKind: oidcauth.StepUpCreateAPIKey,
			SubjectActive: subjectDigest, AuthTime: prevAuthTime.Add(time.Second),
			ACR: "", ProviderExpiresAt: exp, IDs: newIntegrationStepUpCompletionIDs(t),
		},
	} {
		if _, err := store.CompleteStepUp(ctx, cmd); !errors.Is(err, oidcauth.ErrStepUpRejected) {
			t.Fatalf("CompleteStepUp(%s) err = %v, want ErrStepUpRejected", name, err)
		}
	}
	failIDs, _ := (oidcauth.SystemClaimIDs{}).NewClaimIDs()
	if err := store.FailStepUp(ctx, claimed, failIDs); err != nil {
		t.Fatalf("FailStepUp(): %v", err)
	}
	assertFailedStepUpPKCEErased(ctx, t, admin, pending.TransactionID())
}

func assertFailedStepUpPKCEErased(ctx context.Context, t *testing.T, admin *pgx.Conn, txID oidcauth.TransactionID) {
	t.Helper()
	var state string
	var pkceNil bool
	if err := admin.QueryRow(ctx, `SELECT state, pkce_verifier_ciphertext IS NULL
		AND pkce_verifier_encryption_algorithm IS NULL AND pkce_verifier_encryption_key_id IS NULL
		FROM mesh.auth_transaction WHERE public_id = $1::UUID`, txID.String()).Scan(&state, &pkceNil); err != nil {
		t.Fatalf("read failed step-up tx: %v", err)
	}
	if state != "failed" || !pkceNil {
		t.Fatalf("failed step-up state=%q pkceNil=%v, want failed/true", state, pkceNil)
	}
}

func assertStepUpWorkerExpiry(
	ctx context.Context, t *testing.T, admin *pgx.Conn, workerPool *postgresadapter.Pool,
	store *postgresadapter.StepUpTransactionStore, route oidcauth.Route, meta oidcauth.Metadata,
	session accountsession.Session, wsID workspace.ID,
) {
	t.Helper()
	p1 := newIntegrationStepUpPending(ctx, t, admin, route, meta, session, wsID)
	if _, err := store.CreateStepUp(ctx, p1, session); err != nil {
		t.Fatalf("CreateStepUp(expiry v1): %v", err)
	}
	p2, _ := createAndClaimStepUp(ctx, t, admin, store, route, meta, session, wsID)
	backdateStepUpExpiry(ctx, t, admin, p1.TransactionID(), p2.TransactionID())

	expiryStore, err := postgresadapter.NewAuthExpiryStore(workerPool, postgresadapter.AuthTransactionOptions{
		StatementTimeout: 5 * time.Second, LockTimeout: 2 * time.Second, IdleTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewAuthExpiryStore(): %v", err)
	}
	service := integrationExpiryService(t, expiryStore, &integrationExpiryTransactions{store: expiryStore})
	batch, err := expiryStore.ListDue(ctx, route.DeploymentID(), 128)
	if err != nil {
		t.Fatalf("ListDue(): %v", err)
	}
	matched := 0
	for _, snap := range batch {
		if snap.TransactionID() != p1.TransactionID() && snap.TransactionID() != p2.TransactionID() {
			continue
		}
		matched++
		if res, err := service.Expire(ctx, snap); err != nil || !res.IsValid() {
			t.Fatalf("Expire(%s) failed: valid=%v err=%v", snap.TransactionID(), res.IsValid(), err)
		}
		assertStepUpRowExpiredPKCEErased(ctx, t, admin, snap.TransactionID())
	}
	if matched != 2 {
		t.Fatalf("worker due step_up count = %d, want 2", matched)
	}
}

func assertStepUpRowExpiredPKCEErased(ctx context.Context, t *testing.T, admin *pgx.Conn, txID oidcauth.TransactionID) {
	t.Helper()
	var state string
	var pkceNil bool
	if err := admin.QueryRow(ctx, `SELECT state, pkce_verifier_ciphertext IS NULL
		AND pkce_verifier_encryption_algorithm IS NULL AND pkce_verifier_encryption_key_id IS NULL
		FROM mesh.auth_transaction WHERE public_id = $1::UUID`, txID.String()).Scan(&state, &pkceNil); err != nil {
		t.Fatalf("read expired step-up tx: %v", err)
	}
	if state != "expired" || !pkceNil {
		t.Fatalf("expired step-up state=%q pkceNil=%v, want expired/true", state, pkceNil)
	}
}

func assertStepUpConcurrentLogoutAllNoDeadlock(
	ctx context.Context, t *testing.T, admin, runtimeConn *pgx.Conn,
	store *postgresadapter.StepUpTransactionStore, route oidcauth.Route, meta oidcauth.Metadata,
	session accountsession.Session, wsID workspace.ID, subjectDigest oidcauth.SubjectDigest,
) {
	t.Helper()
	_, claimed := createAndClaimStepUp(ctx, t, admin, store, route, meta, session, wsID)
	dbNow := readIntegrationDBClock(ctx, t, admin)
	var wg sync.WaitGroup
	var errA, errB error
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, errA = store.CompleteStepUp(ctx, oidcauth.StepUpCompleteCommand{
			Claimed: claimed, Session: session, OperationKind: oidcauth.StepUpCreateAPIKey,
			SubjectActive: subjectDigest, AuthTime: dbNow.UTC().Truncate(time.Second).Add(2 * time.Second),
			ACR: session.ACR(), ProviderExpiresAt: dbNow.Add(10 * time.Minute), IDs: newIntegrationStepUpCompletionIDs(t),
		})
	}()
	go func() {
		defer wg.Done()
		errB = runRolledBackLogoutAllContender(ctx, runtimeConn, session)
	}()
	wg.Wait()
	for _, err := range []error{errA, errB} {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "40P01" {
			t.Fatalf("deadlock 40P01 between complete_oidc_step_up_v1 and logout_all: %v", err)
		}
	}
}

func runRolledBackLogoutAllContender(ctx context.Context, runtimeConn *pgx.Conn, session accountsession.Session) error {
	tx, err := runtimeConn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	changeID, _ := publicid.New()
	_, err = tx.Exec(ctx, `SELECT * FROM mesh_ops.logout_all_account_sessions_v1(
		$1::UUID, $2::UUID, $3::UUID, $4::UUID, $5::BIGINT, $6::BIGINT, $7::BIGINT, $8::BIGINT, $9::BIGINT, $10::UUID)`,
		session.ID().String(), session.DeploymentID().String(), session.PrincipalID().String(),
		session.IdentitySubjectID().String(), session.Version(), session.PrincipalAuthorityGeneration(),
		session.AccountSessionGeneration(), session.ProviderGeneration(), session.DeploymentRecoveryEpoch(),
		changeID.String(),
	)
	return err
}

func loadIntegrationStepUpFixture(
	ctx context.Context, t *testing.T, admin *pgx.Conn, session accountsession.Session,
) (oidcauth.Route, oidcauth.Metadata, oidcauth.SubjectDigest) {
	t.Helper()
	var provPub, cliPub, issuer, disc, authEP, tokEP, jwks, oidcCli, authMethod, subKeyID string
	var scopes, algs, redirs []string
	var subDig []byte
	err := admin.QueryRow(ctx, `SELECT
		p.public_id::TEXT, c.public_id::TEXT, p.issuer, p.discovery_uri,
		p.authorization_endpoint, p.token_endpoint, p.jwks_uri,
		c.client_id, c.client_auth_method, c.allowed_scopes, c.allowed_algorithms, c.redirect_uris,
		sub.subject_digest_key_id, sub.subject_digest
	FROM mesh.account_session AS s
	JOIN mesh.identity_provider AS p ON p.id = s.identity_provider_id
	JOIN mesh.identity_provider_client AS c ON c.id = s.identity_provider_client_id
	JOIN mesh.identity_subject AS sub ON sub.id = s.identity_subject_id
	WHERE s.public_id = $1::UUID`, session.ID().String()).Scan(
		&provPub, &cliPub, &issuer, &disc, &authEP, &tokEP, &jwks,
		&oidcCli, &authMethod, &scopes, &algs, &redirs, &subKeyID, &subDig,
	)
	if err != nil {
		t.Fatalf("load step-up route fixture: %v", err)
	}
	provID, _ := oidcauth.ParseProviderID(provPub)
	cliID, _ := oidcauth.ParseClientID(cliPub)
	route, err := oidcauth.NewRoute(oidcauth.RouteParams{
		DeploymentID: session.DeploymentID(), ProviderID: provID, ClientID: cliID,
		ProviderGeneration: session.ProviderGeneration(), RecoveryEpoch: session.DeploymentRecoveryEpoch(),
		Issuer: issuer, DiscoveryURI: disc, AuthorizationEndpoint: authEP,
		TokenEndpoint: tokEP, JWKSURI: jwks, OIDCClientID: oidcCli,
		ClientKind: "confidential", ClientAuthMethod: authMethod,
		Scopes: scopes, AllowedAlgorithms: algs,
		RedirectID: "console-callback", RedirectURI: redirs[0], ReturnRouteID: "workspace-home",
	})
	if err != nil {
		t.Fatalf("oidcauth.NewRoute(): %v", err)
	}
	meta, err := oidcauth.NewMetadata(oidcauth.MetadataParams{
		Issuer: issuer, AuthorizationEndpoint: authEP, TokenEndpoint: tokEP, JWKSURI: jwks,
		ResponseTypes: []string{"code"}, CodeChallengeMethods: []string{"S256"},
		IDTokenSigningAlgorithms: algs, TokenAuthMethods: []string{authMethod},
	})
	if err != nil {
		t.Fatalf("oidcauth.NewMetadata(): %v", err)
	}
	keyID, _ := oidcauth.NewDigestKeyID(subKeyID)
	subjectDigest, err := oidcauth.NewSubjectDigest(keyID, [32]byte(subDig))
	if err != nil {
		t.Fatalf("oidcauth.NewSubjectDigest(): %v", err)
	}
	return route, meta, subjectDigest
}

func readIntegrationDBClock(ctx context.Context, t *testing.T, admin *pgx.Conn) time.Time {
	t.Helper()
	var dbNow time.Time
	if err := admin.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&dbNow); err != nil {
		t.Fatalf("read db clock: %v", err)
	}
	return dbNow
}

func newIntegrationStepUpPending(
	ctx context.Context, t *testing.T, admin *pgx.Conn,
	route oidcauth.Route, meta oidcauth.Metadata,
	session accountsession.Session, wsID workspace.ID,
) oidcauth.StepUpPending {
	t.Helper()
	txID, mutIDs, _ := (oidcauth.SystemStartIDs{}).NewStartIDs()
	secrets, _ := oidcauth.GenerateSecrets()
	dKeyID, _ := oidcauth.NewDigestKeyID("it-step-up-digest-v1")
	dKey, _ := oidcauth.NewDigestKey(dKeyID, integrationFilledBytes(0x61, 32))
	cKeyID, _ := oidcauth.NewVerifierEncryptionKeyID("it-step-up-aead-v1")
	cipher, _ := oidcauth.NewVerifierCipher(cKeyID, integrationFilledBytes(0x62, 32))
	dbNow := readIntegrationDBClock(ctx, t, admin)
	pending, err := oidcauth.NewStepUpPending(oidcauth.StepUpPendingParams{
		TransactionID: txID, Route: route, Metadata: meta,
		WorkspaceID: wsID, PrincipalID: session.PrincipalID(), ActorSessionID: session.ID(),
		AccountSessionGeneration: session.AccountSessionGeneration(),
		OperationKind:            oidcauth.StepUpCreateAPIKey, Secrets: secrets,
		DigestKey: dKey, VerifierCipher: cipher, MutationIDs: mutIDs,
		CreatedAt: dbNow.UTC(), ExpiresAt: dbNow.UTC().Add(5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("NewStepUpPending(): %v", err)
	}
	return pending
}

func callCreateAPIKeyV2InTx(
	ctx context.Context, t *testing.T, tx pgx.Tx,
	session accountsession.Session, wsID workspace.ID, stepUpTxID oidcauth.TransactionID,
	keyID apikey.ID, keySessID, changeID publicid.ID, wantCode string,
) {
	t.Helper()
	if wantCode != "" {
		if _, err := tx.Exec(ctx, `SAVEPOINT sp_step_up_v2`); err != nil {
			t.Fatalf("savepoint: %v", err)
		}
		defer func() { _, _ = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT sp_step_up_v2`) }()
	}
	digest := bytes.Repeat([]byte{0x77}, 32)
	var doc []byte
	err := tx.QueryRow(ctx, `SELECT mesh_ops.create_api_key_v2(
		$1::UUID, $2::UUID, $3::UUID, $4::UUID, $5::BIGINT, $6::BIGINT, $7::BIGINT, $8::BIGINT, $9::BIGINT,
		$10::UUID, $11::UUID, $12::UUID, $13::UUID, 'step-up-key', pg_catalog.transaction_timestamp() + INTERVAL '30 days',
		'hmac-sha256-v1', 'ak-v1', $14::BYTEA, $15::UUID)`,
		session.ID().String(), session.DeploymentID().String(), session.PrincipalID().String(),
		session.IdentitySubjectID().String(), session.Version(), session.PrincipalAuthorityGeneration(),
		session.AccountSessionGeneration(), session.ProviderGeneration(), session.DeploymentRecoveryEpoch(),
		wsID.String(), stepUpTxID.String(), keyID.String(), keySessID.String(), digest, changeID.String(),
	).Scan(&doc)
	if wantCode != "" {
		assertPostgreSQLCode(t, err, wantCode)
		return
	}
	if err != nil {
		t.Fatalf("create_api_key_v2(): %v", err)
	}
}

func assertStepUpConsumedState(
	ctx context.Context, t *testing.T, tx pgx.Tx,
	txID oidcauth.TransactionID, keyID apikey.ID,
) {
	t.Helper()
	var txState, resKind, targetKey string
	var grantVer int64
	var pkceNil bool
	if err := tx.QueryRow(ctx, `SELECT a.state, a.consumed_result_kind,
		a.pkce_verifier_ciphertext IS NULL, g.version, g.consumed_target_public_id::TEXT
	FROM mesh.auth_transaction AS a
	JOIN mesh.step_up_grant AS g ON g.auth_transaction_id = a.id
	WHERE a.public_id = $1::UUID`, txID.String()).Scan(&txState, &resKind, &pkceNil, &grantVer, &targetKey); err != nil {
		t.Fatalf("verify consumed step_up_grant: %v", err)
	}
	if txState != "succeeded" || resKind != "step_up" || !pkceNil || grantVer != 2 || targetKey != keyID.String() {
		t.Fatalf("consumed step_up mismatch: state=%q kind=%q pkceNil=%v ver=%d target=%q",
			txState, resKind, pkceNil, grantVer, targetKey)
	}
}

func backdateStepUpExpiry(
	ctx context.Context, t *testing.T, admin *pgx.Conn,
	tx1, tx2 oidcauth.TransactionID,
) {
	t.Helper()
	tx, err := admin.Begin(ctx)
	if err != nil {
		t.Fatalf("begin backdate tx: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	_, _ = tx.Exec(ctx, `SET LOCAL session_replication_role = replica`)
	if _, err := tx.Exec(ctx, `UPDATE mesh.auth_transaction
		SET created_at = created_at - INTERVAL '10 minutes',
		    consumed_at = CASE WHEN consumed_at IS NOT NULL THEN consumed_at - INTERVAL '10 minutes' ELSE NULL END,
		    expires_at = expires_at - INTERVAL '10 minutes',
		    updated_at = updated_at - INTERVAL '10 minutes'
		WHERE public_id IN ($1::UUID, $2::UUID)`, tx1.String(), tx2.String()); err != nil {
		t.Fatalf("backdate step-up rows: %v", err)
	}
	_, _ = tx.Exec(ctx, `SET LOCAL session_replication_role = origin`)
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit backdate tx: %v", err)
	}
}

func newIntegrationStepUpCompletionIDs(t *testing.T) oidcauth.StepUpCompletionIDs {
	t.Helper()
	var ids [6]publicid.ID
	for i := range ids {
		id, err := publicid.New()
		if err != nil {
			t.Fatal(err)
		}
		ids[i] = id
	}
	return oidcauth.StepUpCompletionIDs{
		GrantID: ids[0], ChangeID: ids[1], GrantAuditID: ids[2],
		GrantOutboxID: ids[3], SuccessAuditID: ids[4], SuccessOutboxID: ids[5],
	}
}

func assertReadAPIKeyByStepUp(
	ctx context.Context, t *testing.T, tx pgx.Tx, session accountsession.Session, wsID, stepUpTxID, wantKeyID string,
) {
	t.Helper()
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT mesh_ops.read_api_key_by_step_up_v1(
		$1::UUID, $2::UUID, $3::UUID, $4::UUID, $5::BIGINT, $6::BIGINT, $7::BIGINT, $8::BIGINT, $9::BIGINT,
		$10::UUID, $11::UUID)`,
		session.ID().String(), session.DeploymentID().String(), session.PrincipalID().String(),
		session.IdentitySubjectID().String(), session.Version(), session.PrincipalAuthorityGeneration(),
		session.AccountSessionGeneration(), session.ProviderGeneration(), session.DeploymentRecoveryEpoch(),
		wsID, stepUpTxID,
	).Scan(&raw); err != nil {
		t.Fatalf("read_api_key_by_step_up_v1(): %v", err)
	}
	if wantKeyID == "" {
		if raw != nil {
			t.Errorf("read_api_key_by_step_up_v1(unknown) = %s, want NULL", string(raw))
		}
		return
	}
	if bytes.Contains(raw, []byte("token")) || bytes.Contains(raw, []byte("digest")) {
		t.Errorf("read_api_key_by_step_up_v1() leaks secret material: %s", string(raw))
	}
	var doc struct {
		Key struct {
			ID string `json:"id"`
		} `json:"key"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Key.ID != wantKeyID {
		t.Errorf("read_api_key_by_step_up_v1() = %s (%v), want key %s", string(raw), err, wantKeyID)
	}
}

// assertReadAPIKeyByStepUpRefusals proves the replay read answers only the
// Session that consumed the grant, in its Workspace, with a live Session.
func assertReadAPIKeyByStepUpRefusals(
	ctx context.Context, t *testing.T, tx pgx.Tx, session accountsession.Session, wsID, stepUpTxID, keySessID string,
) {
	t.Helper()
	call := func(name, generationShift, sessionID, ws string) ([]byte, error) {
		var raw []byte
		err := inSavepointTx(ctx, t, tx, func() error {
			return tx.QueryRow(ctx, `SELECT mesh_ops.read_api_key_by_step_up_v1(
    session.public_id, deployment.installation_public_id, principal.public_id, subject.public_id,
    session.version, session.principal_authority_generation, session.account_session_generation + `+generationShift+`,
    session.provider_generation, session.deployment_recovery_epoch, $2::UUID, $3::UUID)`+memberActorFromSQL+
				`WHERE session.public_id = $1::UUID`, sessionID, ws, stepUpTxID).Scan(&raw)
		})
		if err != nil && errors.Is(err, pgx.ErrNoRows) {
			t.Fatalf("%s: Session row %s missing", name, sessionID)
		}
		return raw, err
	}
	if raw, err := call("baseline", "0", session.ID().String(), wsID); err != nil || raw == nil {
		t.Fatalf("baseline: replay read by the consuming Session = %s, %v", string(raw), err)
	}
	twin := "01890f00-0000-7000-8000-00000000f301"
	execReplicaTx(ctx, t, tx, `INSERT INTO mesh.account_session (`+sessionRowColumns+`)
SELECT $1::UUID, deployment_id, principal_id, identity_provider_id, identity_subject_id, identity_provider_client_id,
    login_workspace_id, token_digest_algorithm, token_digest_key_id, pg_catalog.sha256(pg_catalog.convert_to($1::TEXT, 'UTF8')),
    provider_generation, authentication_time, acr, amr, principal_authority_generation, account_session_generation,
    deployment_recovery_epoch, issued_at, last_used_at, idle_expires_at, absolute_expires_at, state, kind,
    created_at, updated_at
FROM mesh.account_session WHERE public_id = $2::UUID`, twin, session.ID().String())
	if raw, err := call("second Session", "0", twin, wsID); err != nil || raw != nil {
		t.Errorf("second Session of the same person: replay read = %s, %v; want NULL", string(raw), err)
	}
	for _, refused := range []struct{ name, shift, session, ws string }{
		{"API key Session", "0", keySessID, wsID},
		{"another Workspace", "0", session.ID().String(), "01890f00-0000-7000-8000-00000000f3ff"},
		{"stale Account Session generation", "1", session.ID().String(), wsID},
	} {
		raw, err := call(refused.name, refused.shift, refused.session, refused.ws)
		if raw != nil {
			t.Errorf("%s: replay read returned %s", refused.name, string(raw))
		}
		assertPGError(t, refused.name, err, "42501", "API key read is not authorized")
	}
}
