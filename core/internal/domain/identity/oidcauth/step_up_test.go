package oidcauth

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/url"
	"testing"
	"time"

	"meshtransit.net/core/internal/domain/deployment"
	"meshtransit.net/core/internal/domain/identity"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/publicid"
	"meshtransit.net/core/internal/domain/workspace"
)

func TestStepUpOperationHashMatchesSQLCanonicalVector(t *testing.T) {
	t.Parallel()
	depID, _ := deployment.ParseID("01890f00-0000-7000-8000-000000000001")
	wsID, _ := workspace.ParseID("01890f00-0000-7000-8000-000000000002")
	prID, _ := identity.ParsePrincipalID("01890f00-0000-7000-8000-000000000003")
	sessRaw, _ := publicid.Parse("01890f00-0000-7000-8000-000000000004")
	got, err := StepUpOperationHash(depID, wsID, prID, accountsession.ID(sessRaw), StepUpCreateAPIKey)
	if err != nil {
		t.Fatalf("StepUpOperationHash(): %v", err)
	}
	// Must match mesh_ops.step_up_operation_hash_internal_v1 output byte-for-byte.
	const wantHex = "f2a31cec3fb5b4bf91071cd0c8c35b3d66091054d0f55dfd27e445e7ab3adc38"
	if hex.EncodeToString(got[:]) != wantHex {
		t.Fatalf("StepUpOperationHash() = %x, want %s", got, wantHex)
	}
}

func TestStepUpAuthorizationRequestRequiresExactPromptAndMaxAge(t *testing.T) {
	t.Parallel()
	route, metadata, secrets := stepUpTestAuthFixtures(t)
	loginReq, err := NewAuthorizationRequest(route, metadata, secrets)
	if err != nil || !loginReq.IsValid() || loginReq.IsStepUp() {
		t.Fatalf("login request invalid: valid=%v stepUp=%v err=%v", loginReq.IsValid(), loginReq.IsStepUp(), err)
	}
	stepUpReq, err := NewStepUpAuthorizationRequest(route, metadata, secrets)
	if err != nil || !stepUpReq.IsValid() || !stepUpReq.IsStepUp() {
		t.Fatalf("step-up request invalid: valid=%v stepUp=%v err=%v", stepUpReq.IsValid(), stepUpReq.IsStepUp(), err)
	}
	parsed, _ := url.Parse(stepUpReq.Location())
	if parsed.Query().Get("prompt") != "login" || parsed.Query().Get("max_age") != "0" {
		t.Fatalf("missing prompt/max_age in %s", stepUpReq.Location())
	}
	// Reject half-present or altered prompt/max_age parameters.
	for _, mutate := range []func(url.Values){
		func(q url.Values) { q.Del("max_age") },
		func(q url.Values) { q.Del("prompt") },
		func(q url.Values) { q.Set("prompt", "none") },
		func(q url.Values) { q.Set("max_age", "60") },
	} {
		q := parsed.Query()
		mutate(q)
		copyURL := *parsed
		copyURL.RawQuery = q.Encode()
		tampered := AuthorizationRequest{location: copyURL.String()}
		if tampered.IsValid() || tampered.IsStepUp() {
			t.Fatalf("tampered request accepted: %s", copyURL.RawQuery)
		}
	}
}

type stepUpLifecycleFixture struct {
	now         time.Time
	route       Route
	secrets     Secrets
	session     accountsession.Session
	wsID        workspace.ID
	digestKey   DigestKey
	cipher      *VerifierCipher
	subjectKeys *SubjectKeyring
	store       *fakeStepUpStore
	startSvc    *StepUpStartService
	cmd         CallbackCommand
}

func newStepUpLifecycleFixture(t *testing.T) stepUpLifecycleFixture {
	t.Helper()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	route, metadata, secrets := stepUpTestAuthFixtures(t)
	session, wsID := stepUpTestInteractiveSession(t, route, now.Add(-10*time.Minute))
	digestKey, cipher, subjectKeys := stepUpTestCrypto(t)
	store := &fakeStepUpStore{now: now}
	startSvc, err := NewStepUpStartService(
		StepUpStartOptions{RequestTimeout: 5 * time.Second, PendingLifetime: 5 * time.Minute},
		StepUpStartDependencies{
			Metadata: staticMetadataResolver{meta: metadata}, Store: store,
			IDs: SystemStartIDs{}, Secrets: staticSecretsGen{secrets: secrets},
			CreationClock: staticCreationClock{at: now}, Clock: staticStartClock{at: now},
			DigestKey: digestKey, VerifierCipher: cipher,
		},
	)
	if err != nil {
		t.Fatalf("NewStepUpStartService(): %v", err)
	}
	code, _ := ParseCode("step-up-auth-code-123")
	cmd, err := NewCallbackCommand(CallbackCommandParams{
		Route: route, State: secrets.State(), PreAuthCookie: secrets.PreAuthCookie(),
		Code: code, Kind: CallbackCodeReceived,
	})
	if err != nil {
		t.Fatalf("NewCallbackCommand(): %v", err)
	}
	return stepUpLifecycleFixture{
		now: now, route: route, secrets: secrets, session: session, wsID: wsID,
		digestKey: digestKey, cipher: cipher, subjectKeys: subjectKeys,
		store: store, startSvc: startSvc, cmd: cmd,
	}
}

func (f stepUpLifecycleFixture) newCallbackService(authTime, issuedAt time.Time) *StepUpCallbackService {
	provider := staticStepUpProvider{
		issuer: f.route.Issuer(), nonce: f.secrets.Nonce(), subject: "user-sub-1",
		authTime: authTime, issuedAt: issuedAt, expiresAt: f.now.Add(5 * time.Minute),
	}
	svc, _ := NewStepUpCallbackService(
		StepUpCallbackOptions{RequestTimeout: 5 * time.Second, FailureTimeout: 2 * time.Second, MaxConcurrent: 4},
		StepUpCallbackDependencies{
			Store: f.store, Provider: provider, DigestKey: f.digestKey,
			VerifierCipher: f.cipher, SubjectKeys: f.subjectKeys,
			Clock: staticStartClock{at: f.now.Add(2 * time.Second)},
		},
	)
	return svc
}

func TestStepUpStartRejectsAPIKeySession(t *testing.T) {
	t.Parallel()
	f := newStepUpLifecycleFixture(t)
	started, err := f.startSvc.StartStepUp(t.Context(), f.route, f.session, f.wsID, StepUpCreateAPIKey)
	if err != nil || !started.IsValid() || !started.AuthorizationRequest().IsStepUp() {
		t.Fatalf("StartStepUp() failed: valid=%v err=%v", started.IsValid(), err)
	}
	apiKeySess := stepUpTestAPIKeySession(t, f.route, f.now)
	if _, err := f.startSvc.StartStepUp(t.Context(), f.route, apiKeySess, f.wsID, StepUpCreateAPIKey); !errors.Is(err, ErrInvalidStepUp) {
		t.Fatalf("API key session StartStepUp() err = %v, want ErrInvalidStepUp", err)
	}
}

func TestStepUpCallbackRejectsStaleAuthTime(t *testing.T) {
	t.Parallel()
	f := newStepUpLifecycleFixture(t)
	if _, err := f.startSvc.StartStepUp(t.Context(), f.route, f.session, f.wsID, StepUpCreateAPIKey); err != nil {
		t.Fatalf("StartStepUp(): %v", err)
	}
	staleSvc := f.newCallbackService(f.session.AuthenticationTime(), f.now)
	if _, err := staleSvc.CompleteStepUp(t.Context(), f.cmd, f.session, StepUpCreateAPIKey); !errors.Is(err, ErrStepUpRejected) {
		t.Fatalf("stale auth_time err = %v, want ErrStepUpRejected", err)
	}
	if f.store.failCalls != 1 {
		t.Fatalf("expected FailStepUp cleanup on stale auth_time, got %d", f.store.failCalls)
	}
}

func TestStepUpCallbackCompletesFreshAndCleansProviderError(t *testing.T) {
	t.Parallel()
	f := newStepUpLifecycleFixture(t)
	if _, err := f.startSvc.StartStepUp(t.Context(), f.route, f.session, f.wsID, StepUpCreateAPIKey); err != nil {
		t.Fatalf("StartStepUp(): %v", err)
	}
	freshSvc := f.newCallbackService(f.now.Add(time.Second), f.now.Add(time.Second))
	res, err := freshSvc.CompleteStepUp(t.Context(), f.cmd, f.session, StepUpCreateAPIKey)
	if err != nil || !res.Completed().IsValid() {
		t.Fatalf("CompleteStepUp(fresh) err = %v, completed=%v", err, res.Completed().IsValid())
	}
	f.store.resetPending()
	errCmd, _ := NewCallbackCommand(CallbackCommandParams{
		Route: f.route, State: f.secrets.State(), PreAuthCookie: f.secrets.PreAuthCookie(),
		Kind: CallbackProviderErrorReceived,
	})
	errRes, err := freshSvc.CompleteStepUp(t.Context(), errCmd, f.session, StepUpCreateAPIKey)
	if err != nil || !errRes.Failed() || errRes.Completed().IsValid() || f.store.failCalls != 1 {
		t.Fatalf("provider error result = %+v, err=%v, failCalls=%d", errRes, err, f.store.failCalls)
	}
}

func TestStepUpCallbackCompleteRejectionCleansPKCEAndPreservesCommitUnknown(t *testing.T) {
	t.Parallel()
	f := newStepUpLifecycleFixture(t)
	if _, err := f.startSvc.StartStepUp(t.Context(), f.route, f.session, f.wsID, StepUpCreateAPIKey); err != nil {
		t.Fatalf("StartStepUp(): %v", err)
	}
	svc := f.newCallbackService(f.now.Add(time.Second), f.now.Add(time.Second))
	f.store.completeErr = ErrStepUpRejected
	if _, err := svc.CompleteStepUp(t.Context(), f.cmd, f.session, StepUpCreateAPIKey); !errors.Is(err, ErrStepUpRejected) {
		t.Fatalf("rejected CompleteStepUp err = %v, want ErrStepUpRejected", err)
	}
	if f.store.failCalls != 1 {
		t.Fatalf("expected FailStepUp cleanup after ErrStepUpRejected, got %d", f.store.failCalls)
	}
	f.store.resetPending()
	f.store.completeErr = ErrCommitOutcomeUnknown
	_, err := svc.CompleteStepUp(t.Context(), f.cmd, f.session, StepUpCreateAPIKey)
	if !errors.Is(err, ErrCommitOutcomeUnknown) || errors.Is(err, ErrStepUpRejected) {
		t.Fatalf("commit-unknown CompleteStepUp err = %v, want ErrCommitOutcomeUnknown only", err)
	}
	if f.store.failCalls != 1 {
		t.Fatalf("must not call FailStepUp after ErrCommitOutcomeUnknown, got failCalls=%d", f.store.failCalls)
	}
}

func stepUpTestAuthFixtures(t *testing.T) (Route, Metadata, Secrets) {
	t.Helper()
	depRaw, _ := publicid.New()
	provRaw, _ := publicid.New()
	cliRaw, _ := publicid.New()
	// #nosec G101 -- synthetic OIDC route metadata, no credentials.
	route, err := NewRoute(RouteParams{
		DeploymentID: deployment.ID(depRaw), ProviderID: ProviderID(provRaw), ClientID: ClientID(cliRaw),
		ProviderGeneration: 1, RecoveryEpoch: 1,
		Issuer: "https://idp.example", DiscoveryURI: "https://idp.example/.well-known/openid-configuration",
		AuthorizationEndpoint: "https://idp.example/auth", TokenEndpoint: "https://idp.example/token",
		JWKSURI: "https://idp.example/jwks", OIDCClientID: "mesh-console",
		ClientKind: "confidential", ClientAuthMethod: "client_secret_basic",
		Scopes: []string{"openid"}, AllowedAlgorithms: []string{"RS256"},
		RedirectID: "console-cb", RedirectURI: "https://console.example/auth/v1/callback",
		ReturnRouteID: "console-home",
	})
	if err != nil {
		t.Fatalf("NewRoute(): %v", err)
	}
	meta, err := NewMetadata(MetadataParams{
		Issuer: route.Issuer(), AuthorizationEndpoint: route.AuthorizationEndpoint(),
		TokenEndpoint: route.TokenEndpoint(), JWKSURI: route.JWKSURI(),
		ResponseTypes: []string{"code"}, IDTokenSigningAlgorithms: []string{"RS256"},
		TokenAuthMethods: []string{"client_secret_basic"}, CodeChallengeMethods: []string{"S256"},
	})
	if err != nil {
		t.Fatalf("NewMetadata(): %v", err)
	}
	secrets, err := (SystemSecrets{}).NewSecrets()
	if err != nil {
		t.Fatalf("NewSecrets(): %v", err)
	}
	return route, meta, secrets
}

func stepUpTestInteractiveSession(t *testing.T, route Route, authAt time.Time) (accountsession.Session, workspace.ID) {
	t.Helper()
	sessID, _ := publicid.New()
	prID, _ := publicid.New()
	subID, _ := publicid.New()
	wsRaw, _ := publicid.New()
	wsID := workspace.ID(wsRaw)
	sess, err := accountsession.NewSession(accountsession.Params{
		ID: accountsession.ID(sessID), DeploymentID: route.DeploymentID(),
		PrincipalID: identity.PrincipalID(prID), IdentitySubjectID: accountsession.IdentitySubjectID(subID),
		LoginWorkspaceID: wsID, HasLoginWorkspace: true, Version: 1, PrincipalAuthorityGeneration: 1,
		AccountSessionGeneration: 1, ProviderGeneration: route.ProviderGeneration(),
		DeploymentRecoveryEpoch: route.RecoveryEpoch(), AuthenticationTime: authAt,
		IdleExpiresAt: authAt.Add(time.Hour), AbsoluteExpiresAt: authAt.Add(8 * time.Hour),
	})
	if err != nil {
		t.Fatalf("NewSession(): %v", err)
	}
	return sess, wsID
}

func stepUpTestAPIKeySession(t *testing.T, route Route, now time.Time) accountsession.Session {
	t.Helper()
	sessID, _ := publicid.New()
	keyID, _ := publicid.New()
	prID, _ := publicid.New()
	subID, _ := publicid.New()
	wsRaw, _ := publicid.New()
	wsID := workspace.ID(wsRaw)
	sess, err := accountsession.NewSession(accountsession.Params{
		ID: accountsession.ID(sessID), DeploymentID: route.DeploymentID(),
		PrincipalID: identity.PrincipalID(prID), IdentitySubjectID: accountsession.IdentitySubjectID(subID),
		LoginWorkspaceID: wsID, HasLoginWorkspace: true, Kind: accountsession.KindAPIKey, APIKeyID: keyID,
		Version: 1, PrincipalAuthorityGeneration: 1, AccountSessionGeneration: 1,
		ProviderGeneration: route.ProviderGeneration(), DeploymentRecoveryEpoch: route.RecoveryEpoch(),
		AuthenticationTime: now, IdleExpiresAt: now.Add(24 * time.Hour), AbsoluteExpiresAt: now.Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatalf("NewSession(api_key): %v", err)
	}
	return sess
}

func stepUpTestCrypto(t *testing.T) (DigestKey, *VerifierCipher, *SubjectKeyring) {
	t.Helper()
	keyID, _ := NewDigestKeyID("tx-v1")
	digestKey, err := NewDigestKey(keyID, bytes.Repeat([]byte{0x11}, 32))
	if err != nil {
		t.Fatalf("NewDigestKey(): %v", err)
	}
	encID, _ := NewVerifierEncryptionKeyID("enc-v1")
	cipher, err := NewVerifierCipher(encID, bytes.Repeat([]byte{0x22}, 32))
	if err != nil {
		t.Fatalf("NewVerifierCipher(): %v", err)
	}
	subID, _ := NewDigestKeyID("sub-v1")
	subKey, _ := NewSubjectKey(subID, bytes.Repeat([]byte{0x33}, 32))
	subjectKeys, err := NewSubjectKeyring(subKey)
	if err != nil {
		t.Fatalf("NewSubjectKeyring(): %v", err)
	}
	return digestKey, cipher, subjectKeys
}

type staticMetadataResolver struct{ meta Metadata }

func (r staticMetadataResolver) Resolve(context.Context, Route) (Metadata, error) { return r.meta, nil }

type staticSecretsGen struct{ secrets Secrets }

func (g staticSecretsGen) NewSecrets() (Secrets, error) { return g.secrets, nil }

type staticCreationClock struct{ at time.Time }

func (c staticCreationClock) CreationTime(context.Context) (time.Time, error) { return c.at, nil }

type staticStartClock struct{ at time.Time }

func (c staticStartClock) Now() time.Time { return c.at }

type staticStepUpProvider struct {
	issuer, subject    string
	nonce              Nonce
	authTime, issuedAt time.Time
	expiresAt          time.Time
}

func (p staticStepUpProvider) Authenticate(_ context.Context, _ ExchangeRequest) (TokenEvidence, error) {
	return NewTokenEvidence(TokenEvidenceParams{
		Issuer: p.issuer, Subject: p.subject, Nonce: p.nonce,
		IssuedAt: p.issuedAt, ExpiresAt: p.expiresAt, AuthTime: p.authTime,
	})
}

type fakeStepUpStore struct {
	now         time.Time
	pending     StepUpPending
	claimed     bool
	failCalls   int
	completeErr error
}

func (s *fakeStepUpStore) resetPending() { s.claimed = false }

func (s *fakeStepUpStore) CreateStepUp(_ context.Context, p StepUpPending, _ accountsession.Session) (Created, error) {
	s.pending = p
	return NewCreated(p.TransactionID(), 1, p.CreatedAt(), p.ExpiresAt())
}

func (s *fakeStepUpStore) LoadStepUpPending(_ context.Context, _ Route, _ accountsession.Session, _ workspace.ID, _ StepUpOperationKind, _ Digest) (StepUpSnapshot, bool, error) {
	if s.claimed || !s.pending.IsValid() {
		return StepUpSnapshot{}, false, nil
	}
	snap, err := NewStepUpSnapshot(StepUpSnapshotParams{
		TransactionID: s.pending.TransactionID(), Route: s.pending.Route(),
		Version: 1, State: "pending", FlowKind: "browser_authorization_code", OperationKind: "step_up",
		WorkspaceID: s.pending.WorkspaceID(), PrincipalID: s.pending.PrincipalID(),
		AccountSessionGeneration: s.pending.AccountSessionGeneration(),
		OperationHash:            s.pending.OperationHash(), StateDigest: s.pending.StateDigest(),
		NonceDigest: s.pending.NonceDigest(), VerifierCiphertext: s.pending.VerifierCiphertext(),
		SemanticHash: s.pending.SemanticHash(), CreatedAt: s.pending.CreatedAt(), ExpiresAt: s.pending.ExpiresAt(),
	})
	return snap, err == nil, err
}

func (s *fakeStepUpStore) ClaimStepUp(_ context.Context, snap StepUpSnapshot, _ accountsession.Session, _ StepUpOperationKind, _ MutationIDs) (StepUpClaimed, error) {
	s.claimed = true
	return NewStepUpClaimed(snap, 2, s.now.Add(time.Second))
}

func (s *fakeStepUpStore) FailStepUp(_ context.Context, _ StepUpClaimed, _ MutationIDs) error {
	s.failCalls++
	return nil
}

func (s *fakeStepUpStore) CompleteStepUp(_ context.Context, cmd StepUpCompleteCommand) (StepUpCompleted, error) {
	if s.completeErr != nil {
		return StepUpCompleted{}, s.completeErr
	}
	return NewStepUpCompleted(
		cmd.Claimed.Snapshot().Route(), cmd.Claimed.TransactionID(), cmd.IDs.GrantID,
		s.now.Add(2*time.Second), s.now.Add(5*time.Minute), cmd.AuthTime,
	)
}
