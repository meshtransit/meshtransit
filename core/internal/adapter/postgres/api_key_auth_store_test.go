package postgres

import (
	"bytes"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"meshtransit.net/core/internal/domain/deployment"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/identity/apikey"
	"meshtransit.net/core/internal/domain/publicid"
)

func TestAPIKeyAuthStoreResolvesAndTouchesUsage(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	exp := now.Add(24 * time.Hour)
	depID, _ := deployment.ParseID("01890f00-0000-7000-8000-000000000001")
	keyID, _ := apikey.ParseID("01890f00-0000-7000-8000-000000000930")
	acr := "urn:meshtransit:assurance:mfa"
	digestRaw := bytes.Repeat([]byte{0xab}, 32)
	lastUsed := now.Add(-10 * time.Minute)
	tx := &fakeAccountSessionTransaction{
		row: fakeAccountSessionRow{values: []any{
			"01890f00-0000-7000-8000-000000000830", depID.String(),
			"01890f00-0000-7000-8000-000000000011", "01890f00-0000-7000-8000-000000000711",
			"01890f00-0000-7000-8000-000000000101", now.Add(-time.Minute), &acr, []string{"pwd"},
			int64(1), int64(1), int64(1), int64(1), int64(7), exp, exp,
			keyID.String(), apikey.DigestAlgorithmHMACSHA256V1, "k1", digestRaw, &lastUsed, "read", now,
		}},
	}
	store, err := newAPIKeyAuthStore(
		&fakeAccountSessionDatabase{transaction: tx},
		AccountSessionOptions{StatementTimeout: time.Second, IdleTimeout: 2 * time.Second},
		nil,
	)
	if err != nil {
		t.Fatalf("newAPIKeyAuthStore() error = %v", err)
	}
	resolved, found, err := store.ResolveAPIKey(t.Context(), depID, 7, keyID)
	if err != nil || !found {
		t.Fatalf("ResolveAPIKey() = (%+v, %t, %v), want found", resolved, found, err)
	}
	gotKeyID, isKey := resolved.Session.APIKeyID()
	if !resolved.Session.IsAPIKey() || !isKey || gotKeyID != publicid.ID(keyID) || resolved.Session.APIKeyMayWrite() ||
		resolved.Digest.KeyID().String() != "k1" || resolved.LastUsedAt == nil ||
		!resolved.LastUsedAt.Equal(lastUsed) || !resolved.ResolvedAt.Equal(now) {
		t.Fatalf("unexpected resolved payload: %+v", resolved)
	}
	if tx.commits != 1 || tx.rollbacks != 0 {
		t.Fatalf("commits/rollbacks = %d/%d, want 1/0", tx.commits, tx.rollbacks)
	}
	if shouldTouchAccountSession(resolved.Session, now) {
		t.Fatal("shouldTouchAccountSession must return false for API key sessions")
	}
}

func TestAPIKeyAuthStoreTouchesUsage(t *testing.T) {
	t.Parallel()

	depID, _ := deployment.ParseID("01890f00-0000-7000-8000-000000000001")
	keyID, _ := apikey.ParseID("01890f00-0000-7000-8000-000000000930")
	touchTx := &fakeAccountSessionTransaction{row: fakeAccountSessionRow{values: []any{true}}}
	touchStore, _ := newAPIKeyAuthStore(
		&fakeAccountSessionDatabase{transaction: touchTx},
		AccountSessionOptions{StatementTimeout: time.Second, IdleTimeout: 2 * time.Second},
		nil,
	)
	if err := touchStore.TouchAPIKeyUsage(t.Context(), depID, keyID); err != nil {
		t.Fatalf("TouchAPIKeyUsage() error = %v", err)
	}
	if touchTx.commits != 1 || touchTx.rollbacks != 0 {
		t.Fatalf("touch commits/rollbacks = %d/%d, want 1/0", touchTx.commits, touchTx.rollbacks)
	}
}

func TestAPIKeyAuthStoreHandlesNotFoundAndMalformed(t *testing.T) {
	t.Parallel()

	depID, _ := deployment.ParseID("01890f00-0000-7000-8000-000000000001")
	keyID, _ := apikey.ParseID("01890f00-0000-7000-8000-000000000931")

	missingTx := &fakeAccountSessionTransaction{row: fakeAccountSessionRow{err: pgx.ErrNoRows}}
	missingStore, _ := newAPIKeyAuthStore(
		&fakeAccountSessionDatabase{transaction: missingTx},
		AccountSessionOptions{StatementTimeout: time.Second, IdleTimeout: 2 * time.Second},
		nil,
	)
	resolved, found, err := missingStore.ResolveAPIKey(t.Context(), depID, 7, keyID)
	if err != nil || found || resolved.Session.IsValid() || missingTx.commits != 1 {
		t.Fatalf("not found result = (%+v, %t, %v), commits=%d", resolved, found, err, missingTx.commits)
	}

	badTx := &fakeAccountSessionTransaction{row: fakeAccountSessionRow{values: make([]any, 21)}}
	badStore, _ := newAPIKeyAuthStore(
		&fakeAccountSessionDatabase{transaction: badTx},
		AccountSessionOptions{StatementTimeout: time.Second, IdleTimeout: 2 * time.Second},
		nil,
	)
	if _, _, err := badStore.ResolveAPIKey(t.Context(), depID, 7, keyID); err == nil || badTx.rollbacks != 1 {
		t.Fatalf("malformed err = %v, rollbacks = %d, want error and rollback", err, badTx.rollbacks)
	}

	// AccountSessionStore must refuse API key sessions on Console-only endpoints.
	sessStore, _ := newAccountSessionStore(
		&fakeAccountSessionDatabase{transaction: missingTx},
		AccountSessionOptions{StatementTimeout: time.Second, IdleTimeout: 2 * time.Second},
		nil,
	)
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	exp := now.Add(time.Hour)
	keySess, _ := accountsession.NewSession(accountsession.Params{
		ID: accountsession.ID(keyID), Kind: accountsession.KindAPIKey, APIKeyID: publicid.ID(keyID),
		DeploymentID: depID, PrincipalID: [16]byte(keyID), IdentitySubjectID: accountsession.IdentitySubjectID(keyID),
		LoginWorkspaceID: [16]byte(keyID), HasLoginWorkspace: true,
		AuthenticationTime: now.Add(-time.Minute), Version: 1,
		PrincipalAuthorityGeneration: 1, AccountSessionGeneration: 1,
		ProviderGeneration: 1, DeploymentRecoveryEpoch: 7,
		IdleExpiresAt: exp, AbsoluteExpiresAt: exp,
	})
	if _, err := sessStore.ReadDeploymentCapabilities(t.Context(), keySess); err == nil {
		t.Fatal("ReadDeploymentCapabilities must reject API key session")
	}
}
