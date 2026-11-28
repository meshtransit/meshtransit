package apikey_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"meshtransit.net/core/internal/domain/deployment"
	"meshtransit.net/core/internal/domain/identity"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/identity/apikey"
	"meshtransit.net/core/internal/domain/publicid"
	"meshtransit.net/core/internal/domain/workspace"
)

type fixedClock struct{ now time.Time }

func (clock fixedClock) Now() time.Time { return clock.now }

type stubResolver struct {
	resolved     apikey.Resolved
	found        bool
	resolveErr   error
	touchCalls   int
	touchErr     error
	resolveCalls int
}

func (stub *stubResolver) ResolveAPIKey(
	context.Context, deployment.ID, int64, apikey.ID,
) (apikey.Resolved, bool, error) {
	stub.resolveCalls++
	return stub.resolved, stub.found, stub.resolveErr
}

func (stub *stubResolver) TouchAPIKeyUsage(context.Context, deployment.ID, apikey.ID) error {
	stub.touchCalls++
	return stub.touchErr
}

func TestServiceAuthenticateAndThrottleUsageTouch(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	depID, _ := deployment.ParseID("01890f00-0000-7000-8000-000000000001")
	keyID, _ := apikey.ParseID("01890f00-0000-7000-8000-000000000920")
	tok, _ := apikey.GenerateToken(keyID)
	ring, _ := apikey.NewKeyring(mustDigestKey(t, "k1", 0x44))
	digest, _ := ring.ActiveDigest(tok)
	sess := validAPIKeySession(t, depID, keyID, now)

	// 1. First use (LastUsedAt == nil) -> touches usage once.
	resolver := &stubResolver{
		found: true,
		resolved: apikey.Resolved{
			Session: sess, KeyID: keyID, Digest: digest, ResolvedAt: now,
		},
	}
	service, err := apikey.NewService(depID, 7, ring, resolver, fixedClock{now: now})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	got, err := service.Authenticate(context.Background(), tok)
	if err != nil || got.ID() != sess.ID() || resolver.resolveCalls != 1 || resolver.touchCalls != 1 {
		t.Fatalf("first Authenticate() = (%v, %v), resolve=%d touch=%d", got.ID(), err, resolver.resolveCalls, resolver.touchCalls)
	}

	// 2. Within 5 minutes -> does NOT touch usage.
	recent := now.Add(-4 * time.Minute)
	resolver.resolved.LastUsedAt = &recent
	if _, err := service.Authenticate(context.Background(), tok); err != nil {
		t.Fatalf("recent Authenticate() error = %v", err)
	}
	if resolver.touchCalls != 1 {
		t.Fatalf("touchCalls = %d, want 1 (throttled)", resolver.touchCalls)
	}

	// 3. At 5 minutes -> touches usage again.
	stale := now.Add(-5 * time.Minute)
	resolver.resolved.LastUsedAt = &stale
	if _, err := service.Authenticate(context.Background(), tok); err != nil {
		t.Fatalf("stale Authenticate() error = %v", err)
	}
	if resolver.touchCalls != 2 {
		t.Fatalf("touchCalls = %d, want 2", resolver.touchCalls)
	}
}

func TestServiceAuthenticateRejectsBadSecretAndErrors(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	depID, _ := deployment.ParseID("01890f00-0000-7000-8000-000000000001")
	keyID, _ := apikey.ParseID("01890f00-0000-7000-8000-000000000921")
	tok, _ := apikey.GenerateToken(keyID)
	otherTok, _ := apikey.GenerateToken(keyID)
	ring, _ := apikey.NewKeyring(mustDigestKey(t, "k1", 0x55))
	digest, _ := ring.ActiveDigest(tok)
	sess := validAPIKeySession(t, depID, keyID, now)

	resolver := &stubResolver{
		found:    true,
		resolved: apikey.Resolved{Session: sess, KeyID: keyID, Digest: digest, ResolvedAt: now},
	}
	service, _ := apikey.NewService(depID, 7, ring, resolver, fixedClock{now: now})
	if _, err := service.Authenticate(context.Background(), otherTok); !errors.Is(err, apikey.ErrUnauthenticated) {
		t.Fatalf("wrong secret err = %v, want ErrUnauthenticated", err)
	}
	if resolver.touchCalls != 0 {
		t.Fatalf("touchCalls = %d on bad secret, want 0", resolver.touchCalls)
	}
	resolver.resolveErr = errors.New("db down")
	if _, err := service.Authenticate(context.Background(), tok); !errors.Is(err, apikey.ErrAuthenticationUnavailable) {
		t.Fatalf("db err = %v, want ErrAuthenticationUnavailable", err)
	}
	// DB clock (ResolvedAt) is authoritative even if host wall clock lags authentication_time.
	resolver.resolveErr = nil
	laggingService, _ := apikey.NewService(depID, 7, ring, resolver, fixedClock{now: now.Add(-10 * time.Minute)})
	if _, err := laggingService.Authenticate(context.Background(), tok); err != nil {
		t.Fatalf("lagging host clock failed DB-clock-valid key: %v", err)
	}
	// Zero ResolvedAt must fail closed.
	resolver.resolved.ResolvedAt = time.Time{}
	if _, err := service.Authenticate(context.Background(), tok); !errors.Is(err, apikey.ErrUnauthenticated) {
		t.Fatalf("zero ResolvedAt err = %v, want ErrUnauthenticated", err)
	}
}

func validAPIKeySession(t *testing.T, depID deployment.ID, keyID apikey.ID, now time.Time) accountsession.Session {
	t.Helper()
	sessionID, _ := accountsession.ParseID("01890f00-0000-7000-8000-000000000820")
	principalID, _ := identity.ParsePrincipalID("01890f00-0000-7000-8000-000000000011")
	subjectID, _ := accountsession.ParseIdentitySubjectID("01890f00-0000-7000-8000-000000000711")
	wsID, _ := workspace.ParseID("01890f00-0000-7000-8000-000000000101")
	exp := now.Add(24 * time.Hour)
	sess, err := accountsession.NewSession(accountsession.Params{
		ID: sessionID, Kind: accountsession.KindAPIKey, APIKeyID: publicid.ID(keyID),
		DeploymentID: depID, PrincipalID: principalID, IdentitySubjectID: subjectID,
		LoginWorkspaceID: wsID, HasLoginWorkspace: true,
		AuthenticationTime: now.Add(-time.Minute), ACR: "urn:meshtransit:assurance:mfa",
		AMR: []string{"pwd"}, Version: 1,
		PrincipalAuthorityGeneration: 1, AccountSessionGeneration: 1,
		ProviderGeneration: 1, DeploymentRecoveryEpoch: 7,
		IdleExpiresAt: exp, AbsoluteExpiresAt: exp,
	})
	if err != nil {
		t.Fatalf("NewSession() error = %v", err)
	}
	return sess
}
