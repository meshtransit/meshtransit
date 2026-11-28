package oidcauth

import (
	"context"
	"crypto/hmac"
	"errors"
	"time"

	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/publicid"
	"meshtransit.net/core/internal/domain/workspace"
)

// StepUpCompleteCommand binds confirmed claim, subject evidence, and fresh IDs.
type StepUpCompleteCommand struct {
	Claimed           StepUpClaimed
	Session           accountsession.Session
	OperationKind     StepUpOperationKind
	SubjectActive     SubjectDigest
	SubjectPrevious   SubjectDigest
	HasPrevious       bool
	AuthTime          time.Time
	ACR               string
	ProviderExpiresAt time.Time
	IDs               StepUpCompletionIDs
}

// StepUpStore persists and transitions step-up transactions atomically with audit evidence.
type StepUpStore interface {
	CreateStepUp(context.Context, StepUpPending, accountsession.Session) (Created, error)
	LoadStepUpPending(context.Context, Route, accountsession.Session, workspace.ID, StepUpOperationKind, Digest) (StepUpSnapshot, bool, error)
	ClaimStepUp(context.Context, StepUpSnapshot, accountsession.Session, StepUpOperationKind, MutationIDs) (StepUpClaimed, error)
	FailStepUp(context.Context, StepUpClaimed, MutationIDs) error
	CompleteStepUp(context.Context, StepUpCompleteCommand) (StepUpCompleted, error)
}

// StepUpStartOptions bounds step-up initiation.
type StepUpStartOptions struct {
	RequestTimeout  time.Duration
	PendingLifetime time.Duration
}

// StepUpStartDependencies names ports required to begin a step-up transaction.
type StepUpStartDependencies struct {
	Metadata       MetadataResolver
	Store          StepUpStore
	IDs            StartIDGenerator
	Secrets        SecretsGenerator
	CreationClock  CreationClock
	Clock          StartClock
	DigestKey      DigestKey
	VerifierCipher *VerifierCipher
}

// StepUpStartService creates forced re-auth transactions bound to an active Session.
type StepUpStartService struct {
	options      StepUpStartOptions
	dependencies StepUpStartDependencies
}

// NewStepUpStartService rejects incomplete dependencies or unsafe lifetimes.
func NewStepUpStartService(
	options StepUpStartOptions,
	dependencies StepUpStartDependencies,
) (*StepUpStartService, error) {
	validOpts := options.RequestTimeout > 0 && options.RequestTimeout <= 30*time.Second &&
		options.PendingLifetime >= time.Minute && options.PendingLifetime <= MaximumStepUpLifetime
	validDeps := dependencies.Metadata != nil && dependencies.Store != nil && dependencies.IDs != nil &&
		dependencies.Secrets != nil && dependencies.CreationClock != nil && dependencies.Clock != nil &&
		dependencies.DigestKey.isValid() && dependencies.VerifierCipher != nil && dependencies.VerifierCipher.ID().IsValid()
	if !validOpts || !validDeps {
		return nil, ErrInvalidStepUp
	}
	return &StepUpStartService{options: options, dependencies: dependencies}, nil
}

// StartStepUp verifies interactive Session scope, prepares forced re-auth redirect,
// commits the pending step-up transaction, and releases the redirect only after commit.
func (service *StepUpStartService) StartStepUp(
	ctx context.Context,
	route Route,
	session accountsession.Session,
	workspaceID workspace.ID,
	kind StepUpOperationKind,
) (StartResult, error) {
	if ctx == nil || service == nil || !route.IsValid() || !session.IsValid() || session.IsAPIKey() ||
		!workspaceID.IsValid() || !kind.IsValid() {
		return StartResult{}, ErrInvalidStepUp
	}
	loginWS, hasWS := session.LoginWorkspaceID()
	if !hasWS || loginWS != workspaceID || session.DeploymentID() != route.DeploymentID() ||
		session.DeploymentRecoveryEpoch() != route.RecoveryEpoch() {
		return StartResult{}, ErrStepUpRejected
	}
	requestCtx, cancel := context.WithTimeout(ctx, service.options.RequestTimeout)
	defer cancel()
	pending, preAuthCookie, err := service.prepare(requestCtx, route, session, workspaceID, kind)
	if err != nil {
		return StartResult{}, err
	}
	created, err := service.dependencies.Store.CreateStepUp(requestCtx, pending, session)
	if err != nil {
		if errors.Is(err, ErrCommitOutcomeUnknown) || errors.Is(err, ErrStepUpRejected) {
			return StartResult{}, err
		}
		return StartResult{}, errors.Join(ErrStepUpUnavailable, err, requestCtx.Err())
	}
	if !createdMatchesStepUp(created, pending) || requestCtx.Err() != nil {
		return StartResult{}, errors.Join(ErrStepUpUnavailable, requestCtx.Err())
	}
	now := service.dependencies.Clock.Now().UTC()
	if !authorityTimeReached(now, created.CreatedAt()) || !now.Before(created.ExpiresAt()) {
		return StartResult{}, ErrStepUpRejected
	}
	return StartResult{
		created: created, request: pending.AuthorizationRequest(), preAuthCookie: preAuthCookie,
	}, nil
}

func (service *StepUpStartService) prepare(
	ctx context.Context,
	route Route,
	session accountsession.Session,
	workspaceID workspace.ID,
	kind StepUpOperationKind,
) (StepUpPending, PreAuthCookie, error) {
	metadata, err := service.dependencies.Metadata.Resolve(ctx, route)
	if err != nil {
		return StepUpPending{}, PreAuthCookie{}, errors.Join(ErrStepUpUnavailable, err)
	}
	txID, mutationIDs, err := service.dependencies.IDs.NewStartIDs()
	if err != nil {
		return StepUpPending{}, PreAuthCookie{}, errors.Join(ErrStepUpUnavailable, err)
	}
	secrets, err := service.dependencies.Secrets.NewSecrets()
	if err != nil {
		return StepUpPending{}, PreAuthCookie{}, errors.Join(ErrStepUpUnavailable, err)
	}
	now, err := service.dependencies.CreationClock.CreationTime(ctx)
	if err != nil || now.IsZero() {
		return StepUpPending{}, PreAuthCookie{}, errors.Join(ErrStepUpUnavailable, err)
	}
	now = now.UTC()
	localNow := service.dependencies.Clock.Now().UTC()
	if !authorityTimeReached(localNow, now) || !localNow.Before(now.Add(service.options.PendingLifetime)) {
		return StepUpPending{}, PreAuthCookie{}, ErrStepUpRejected
	}
	pending, err := NewStepUpPending(StepUpPendingParams{
		TransactionID: txID, Route: route, Metadata: metadata,
		WorkspaceID: workspaceID, PrincipalID: session.PrincipalID(),
		ActorSessionID: session.ID(), AccountSessionGeneration: session.AccountSessionGeneration(),
		OperationKind: kind, Secrets: secrets, DigestKey: service.dependencies.DigestKey,
		VerifierCipher: service.dependencies.VerifierCipher, MutationIDs: mutationIDs,
		CreatedAt: now, ExpiresAt: now.Add(service.options.PendingLifetime),
	})
	if err != nil {
		return StepUpPending{}, PreAuthCookie{}, err
	}
	return pending, secrets.PreAuthCookie(), nil
}

func createdMatchesStepUp(created Created, pending StepUpPending) bool {
	return created.IsValid() && created.TransactionID() == pending.TransactionID() &&
		created.CreatedAt().Equal(pending.CreatedAt()) && created.ExpiresAt().Equal(pending.ExpiresAt())
}

// StepUpCallbackOptions bounds step-up callback completion and PKCE failure cleanup.
type StepUpCallbackOptions struct {
	RequestTimeout time.Duration
	FailureTimeout time.Duration
	MaxConcurrent  int
}

// StepUpCallbackDependencies names ports required to complete a step-up callback.
type StepUpCallbackDependencies struct {
	Store          StepUpStore
	Provider       TokenAuthenticator
	DigestKey      DigestKey
	VerifierCipher *VerifierCipher
	SubjectKeys    *SubjectKeyring
	Clock          StartClock
}

// StepUpCallbackService completes step-up browser callbacks without minting a Session.
type StepUpCallbackService struct {
	options      StepUpCallbackOptions
	dependencies StepUpCallbackDependencies
	active       chan struct{}
}

// NewStepUpCallbackService validates step-up callback dependencies and concurrency bounds.
func NewStepUpCallbackService(
	options StepUpCallbackOptions,
	dependencies StepUpCallbackDependencies,
) (*StepUpCallbackService, error) {
	validOpts := options.RequestTimeout > 0 && options.RequestTimeout <= 30*time.Second &&
		options.FailureTimeout > 0 && options.FailureTimeout <= 10*time.Second &&
		options.MaxConcurrent > 0 && options.MaxConcurrent <= 256
	validDeps := dependencies.Store != nil && dependencies.Provider != nil &&
		dependencies.DigestKey.isValid() && dependencies.VerifierCipher != nil &&
		dependencies.VerifierCipher.ID().IsValid() && dependencies.SubjectKeys != nil &&
		dependencies.Clock != nil
	if !validOpts || !validDeps {
		return nil, ErrInvalidStepUp
	}
	return &StepUpCallbackService{
		options: options, dependencies: dependencies,
		active: make(chan struct{}, options.MaxConcurrent),
	}, nil
}

// CompleteStepUp verifies possession, claims, exchanges, validates fresh auth_time
// and subject identity, and persists one single-use step-up grant.
func (service *StepUpCallbackService) CompleteStepUp(
	ctx context.Context,
	command CallbackCommand,
	session accountsession.Session,
	kind StepUpOperationKind,
) (StepUpResult, error) {
	if ctx == nil || service == nil || service.active == nil || !command.IsValid() ||
		!session.IsValid() || session.IsAPIKey() || !kind.IsValid() {
		return StepUpResult{}, ErrInvalidStepUp
	}
	workspaceID, hasWorkspace := session.LoginWorkspaceID()
	if !hasWorkspace || session.DeploymentID() != command.params.Route.DeploymentID() ||
		session.DeploymentRecoveryEpoch() != command.params.Route.RecoveryEpoch() {
		return StepUpResult{}, ErrStepUpRejected
	}
	ctx, cancel := context.WithTimeout(ctx, service.options.RequestTimeout)
	defer cancel()
	select {
	case service.active <- struct{}{}:
		defer func() { <-service.active }()
	default:
		return StepUpResult{}, ErrCallbackLimited
	}
	snapshot, err := service.verifyPending(ctx, command.params, session, workspaceID, kind)
	if err != nil {
		return StepUpResult{}, err
	}
	claimIDs, err := (SystemClaimIDs{}).NewClaimIDs()
	if err != nil {
		return StepUpResult{}, ErrStepUpUnavailable
	}
	claimed, err := service.dependencies.Store.ClaimStepUp(ctx, snapshot, session, kind, claimIDs)
	if err != nil {
		if errors.Is(err, ErrCommitOutcomeUnknown) || errors.Is(err, ErrStepUpRejected) {
			return StepUpResult{}, err
		}
		return StepUpResult{}, errors.Join(ErrStepUpUnavailable, err)
	}
	if command.params.Kind == CallbackProviderErrorReceived {
		return service.failProviderError(ctx, claimed)
	}
	return service.exchangeAndComplete(ctx, claimed, command.params.Code, session, kind)
}

func (service *StepUpCallbackService) verifyPending(
	ctx context.Context,
	params CallbackCommandParams,
	session accountsession.Session,
	workspaceID workspace.ID,
	kind StepUpOperationKind,
) (StepUpSnapshot, error) {
	route := params.Route
	stateDigest, err := service.dependencies.DigestKey.State(route.DeploymentID(), route.RecoveryEpoch(), params.State)
	if err != nil {
		return StepUpSnapshot{}, ErrStepUpRejected
	}
	snapshot, found, err := service.dependencies.Store.LoadStepUpPending(
		ctx, route, session, workspaceID, kind, stateDigest,
	)
	if err != nil {
		return StepUpSnapshot{}, ErrStepUpUnavailable
	}
	now := service.dependencies.Clock.Now().UTC()
	if !found || !authorityTimeReached(now, snapshot.CreatedAt()) || !now.Before(snapshot.ExpiresAt()) {
		return StepUpSnapshot{}, ErrStepUpRejected
	}
	binding, err := route.Binding(snapshot.TransactionID())
	if err != nil {
		return StepUpSnapshot{}, ErrStepUpRejected
	}
	proof, err := service.dependencies.VerifierCipher.OpenBrowser(binding, snapshot.VerifierCiphertext())
	if err != nil || !service.dependencies.DigestKey.VerifyPreAuthCookie(binding, params.PreAuthCookie, proof.CookieDigest()) {
		return StepUpSnapshot{}, ErrStepUpRejected
	}
	return snapshot, nil
}

func (service *StepUpCallbackService) failProviderError(
	ctx context.Context,
	claimed StepUpClaimed,
) (StepUpResult, error) {
	if err := service.failClaimed(ctx, claimed); err != nil {
		return StepUpResult{}, ErrCallbackCleanupFailed
	}
	return StepUpResult{failed: true, route: claimed.Snapshot().Route()}, nil
}

func (service *StepUpCallbackService) exchangeAndComplete(
	ctx context.Context,
	claimed StepUpClaimed,
	code Code,
	session accountsession.Session,
	kind StepUpOperationKind,
) (StepUpResult, error) {
	identityEvidence, err := service.exchangeCode(ctx, claimed, code)
	if err != nil {
		return StepUpResult{}, errors.Join(err, service.failClaimed(ctx, claimed))
	}
	if !freshStepUpAuthTime(identityEvidence, claimed, session, service.dependencies.Clock.Now().UTC()) {
		return StepUpResult{}, errors.Join(ErrStepUpRejected, service.failClaimed(ctx, claimed))
	}
	digests, err := service.dependencies.SubjectKeys.Digests(claimed.Snapshot().Route(), identityEvidence)
	if err != nil || len(digests) == 0 {
		return StepUpResult{}, errors.Join(ErrStepUpRejected, service.failClaimed(ctx, claimed))
	}
	ids, err := newStepUpCompletionIDs()
	if err != nil {
		return StepUpResult{}, errors.Join(ErrStepUpUnavailable, service.failClaimed(ctx, claimed))
	}
	completeCmd := StepUpCompleteCommand{
		Claimed: claimed, Session: session, OperationKind: kind,
		SubjectActive: digests[0], AuthTime: identityEvidence.AuthTime(),
		ACR: identityEvidence.ACR(), ProviderExpiresAt: identityEvidence.ExpiresAt(), IDs: ids,
	}
	if len(digests) == 2 {
		completeCmd.SubjectPrevious, completeCmd.HasPrevious = digests[1], true
	}
	completed, err := service.dependencies.Store.CompleteStepUp(ctx, completeCmd)
	if err != nil {
		if errors.Is(err, ErrCommitOutcomeUnknown) {
			return StepUpResult{}, err
		}
		if errors.Is(err, ErrStepUpRejected) {
			return StepUpResult{}, errors.Join(ErrStepUpRejected, err, service.failClaimed(ctx, claimed))
		}
		return StepUpResult{}, errors.Join(ErrStepUpUnavailable, err)
	}
	if !completed.IsLiveAt(service.dependencies.Clock.Now().UTC()) {
		return StepUpResult{}, ErrStepUpRejected
	}
	return StepUpResult{completed: completed, route: claimed.Snapshot().Route()}, nil
}

func (service *StepUpCallbackService) exchangeCode(
	ctx context.Context,
	claimed StepUpClaimed,
	code Code,
) (ExternalIdentity, error) {
	route := claimed.Snapshot().Route()
	binding, err := route.Binding(claimed.TransactionID())
	if err != nil {
		return ExternalIdentity{}, ErrStepUpRejected
	}
	proof, err := service.dependencies.VerifierCipher.OpenBrowser(binding, claimed.Snapshot().VerifierCiphertext())
	if err != nil || !proof.IsValid() {
		return ExternalIdentity{}, ErrStepUpRejected
	}
	evidence, err := service.dependencies.Provider.Authenticate(
		ctx, newStepUpExchangeRequest(claimed, code, proof.Verifier()),
	)
	if err != nil {
		return ExternalIdentity{}, ErrStepUpUnavailable
	}
	if !evidence.IsValid() || evidence.Issuer() != route.Issuer() {
		return ExternalIdentity{}, ErrStepUpRejected
	}
	digest, err := service.dependencies.DigestKey.Nonce(binding.DeploymentID, binding.RecoveryEpoch, evidence.nonce)
	expected := claimed.Snapshot().NonceDigest()
	actualBytes, expectedBytes := digest.Bytes(), expected.Bytes()
	if err != nil || digest.KeyID() != expected.KeyID() || !hmac.Equal(actualBytes[:], expectedBytes[:]) {
		return ExternalIdentity{}, ErrStepUpRejected
	}
	return evidence.identity, nil
}

func freshStepUpAuthTime(
	evidence ExternalIdentity,
	claimed StepUpClaimed,
	session accountsession.Session,
	now time.Time,
) bool {
	authTime := evidence.AuthTime()
	if authTime.IsZero() || !now.Before(evidence.ExpiresAt()) {
		return false
	}
	if !authTime.After(session.AuthenticationTime()) {
		return false
	}
	minAllowed := claimed.Snapshot().CreatedAt().Truncate(time.Second).Add(-stepUpClockSkewAllowance)
	return !authTime.Before(minAllowed) && !authTime.After(now.Add(stepUpClockSkewAllowance))
}

func (service *StepUpCallbackService) failClaimed(ctx context.Context, claimed StepUpClaimed) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), service.options.FailureTimeout)
	defer cancel()
	ids, err := (SystemClaimIDs{}).NewClaimIDs()
	if err != nil {
		return err
	}
	return service.dependencies.Store.FailStepUp(cleanupCtx, claimed, ids)
}

func newStepUpCompletionIDs() (StepUpCompletionIDs, error) {
	var raw [6]publicid.ID
	for index := range raw {
		id, err := publicid.New()
		if err != nil {
			return StepUpCompletionIDs{}, err
		}
		raw[index] = id
	}
	ids := StepUpCompletionIDs{
		GrantID: raw[0], ChangeID: raw[1], GrantAuditID: raw[2],
		GrantOutboxID: raw[3], SuccessAuditID: raw[4], SuccessOutboxID: raw[5],
	}
	if !ids.IsValid() {
		return StepUpCompletionIDs{}, ErrInvalidStepUp
	}
	return ids, nil
}
