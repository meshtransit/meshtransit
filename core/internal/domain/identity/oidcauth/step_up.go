package oidcauth

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"log/slog"
	"strings"
	"time"

	"meshtransit.net/core/internal/domain/deployment"
	"meshtransit.net/core/internal/domain/identity"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/publicid"
	"meshtransit.net/core/internal/domain/workspace"
)

const (
	// MaximumStepUpLifetime bounds a pending step-up AuthTransaction.
	MaximumStepUpLifetime     = 5 * time.Minute
	stepUpOperationHashDomain = "meshtransit/step-up/v1\x00"
	stepUpPendingHashDomain   = "meshtransit/oidc-auth/step-up-pending/v1\x00"
	stepUpClockSkewAllowance  = 5 * time.Second
)

// StepUpOperationKind names a closed step-up protected operation.
type StepUpOperationKind string

const (
	// StepUpCreateAPIKey authorizes creating one personal API key in one Workspace.
	StepUpCreateAPIKey StepUpOperationKind = "create_api_key"
)

var (
	// ErrInvalidStepUp rejects malformed step-up inputs, options, or proofs.
	ErrInvalidStepUp = errors.New("oidc auth: invalid step-up authentication")
	// ErrStepUpRejected conceals expired, stale, wrong-subject, or mismatched re-auth.
	ErrStepUpRejected = errors.New("oidc auth: step-up authentication rejected")
	// ErrStepUpUnavailable conceals dependency, cancellation, or capacity failures.
	ErrStepUpUnavailable = errors.New("oidc auth: step-up authentication unavailable")
)

// ParseStepUpOperationKind validates one closed step-up operation identifier.
func ParseStepUpOperationKind(value string) (StepUpOperationKind, error) {
	switch StepUpOperationKind(value) {
	case StepUpCreateAPIKey:
		return StepUpCreateAPIKey, nil
	default:
		return "", ErrInvalidStepUp
	}
}

// IsValid reports whether kind names a supported step-up operation.
func (kind StepUpOperationKind) IsValid() bool { return kind == StepUpCreateAPIKey }

// StepUpOperationHash computes the deterministic 32-byte operation hash shared
// with PostgreSQL mesh_ops.step_up_operation_hash_internal_v1.
func StepUpOperationHash(
	deploymentID deployment.ID,
	workspaceID workspace.ID,
	principalID identity.PrincipalID,
	sessionID accountsession.ID,
	kind StepUpOperationKind,
) ([sha256.Size]byte, error) {
	if !deploymentID.IsValid() || !workspaceID.IsValid() || !principalID.IsValid() ||
		!sessionID.IsValid() || !kind.IsValid() {
		return [sha256.Size]byte{}, ErrInvalidStepUp
	}
	var buffer bytes.Buffer
	buffer.WriteString(stepUpOperationHashDomain)
	buffer.WriteString(strings.ToLower(deploymentID.String()))
	buffer.WriteByte(':')
	buffer.WriteString(strings.ToLower(workspaceID.String()))
	buffer.WriteByte(':')
	buffer.WriteString(strings.ToLower(principalID.String()))
	buffer.WriteByte(':')
	buffer.WriteString(strings.ToLower(sessionID.String()))
	buffer.WriteByte(':')
	buffer.WriteString(string(kind))
	return sha256.Sum256(buffer.Bytes()), nil
}

// StepUpPendingParams supplies all inputs needed to prepare a step-up transaction.
type StepUpPendingParams struct {
	TransactionID            TransactionID
	Route                    Route
	Metadata                 Metadata
	WorkspaceID              workspace.ID
	PrincipalID              identity.PrincipalID
	ActorSessionID           accountsession.ID
	AccountSessionGeneration int64
	OperationKind            StepUpOperationKind
	Secrets                  Secrets
	DigestKey                DigestKey
	VerifierCipher           *VerifierCipher
	MutationIDs              MutationIDs
	CreatedAt                time.Time
	ExpiresAt                time.Time
}

// StepUpPending is an immutable, domain-separated step-up transaction ready to store.
type StepUpPending struct {
	transactionID            TransactionID
	route                    Route
	workspaceID              workspace.ID
	principalID              identity.PrincipalID
	accountSessionGeneration int64
	operationKind            StepUpOperationKind
	operationHash            [sha256.Size]byte
	stateDigest              Digest
	nonceDigest              Digest
	verifierCiphertext       Ciphertext
	mutationIDs              MutationIDs
	createdAt                time.Time
	expiresAt                time.Time
	authorizationRequest     AuthorizationRequest
	semanticHash             [sha256.Size]byte
}

// NewStepUpPending builds forced re-auth redirect evidence before any DB transaction.
func NewStepUpPending(params StepUpPendingParams) (StepUpPending, error) {
	createdAt := params.CreatedAt.UTC().Truncate(time.Microsecond)
	expiresAt := params.ExpiresAt.UTC().Truncate(time.Microsecond)
	if !validStepUpPendingParams(params, createdAt, expiresAt) {
		return StepUpPending{}, ErrInvalidStepUp
	}
	opHash, err := StepUpOperationHash(
		params.Route.DeploymentID(), params.WorkspaceID,
		params.PrincipalID, params.ActorSessionID, params.OperationKind,
	)
	if err != nil {
		return StepUpPending{}, ErrInvalidStepUp
	}
	req, stateDigest, nonceDigest, ciphertext, err := sealStepUpEvidence(params)
	if err != nil {
		return StepUpPending{}, errors.Join(ErrInvalidStepUp, err)
	}
	pending := StepUpPending{
		transactionID: params.TransactionID, route: params.Route,
		workspaceID: params.WorkspaceID, principalID: params.PrincipalID,
		accountSessionGeneration: params.AccountSessionGeneration,
		operationKind:            params.OperationKind, operationHash: opHash,
		stateDigest: stateDigest, nonceDigest: nonceDigest,
		verifierCiphertext: ciphertext, mutationIDs: params.MutationIDs,
		createdAt: createdAt, expiresAt: expiresAt, authorizationRequest: req,
	}
	pending.semanticHash = hashStepUpPending(pending)
	if !pending.IsValid() {
		return StepUpPending{}, ErrInvalidStepUp
	}
	return pending, nil
}

func validStepUpPendingParams(params StepUpPendingParams, createdAt, expiresAt time.Time) bool {
	if params.CreatedAt.IsZero() || params.ExpiresAt.IsZero() || !expiresAt.After(createdAt) ||
		expiresAt.Sub(createdAt) > MaximumStepUpLifetime || !params.ExpiresAt.After(params.CreatedAt) ||
		params.ExpiresAt.Sub(params.CreatedAt) > MaximumStepUpLifetime {
		return false
	}
	txID := publicid.ID(params.TransactionID)
	idsAlias := txID == params.MutationIDs.ChangeID() || txID == params.MutationIDs.AuditEventID() ||
		txID == params.MutationIDs.OutboxEventID() || txID == publicid.ID(params.ActorSessionID)
	return params.TransactionID.IsValid() && params.Route.IsValid() && params.Metadata.IsValid() &&
		params.WorkspaceID.IsValid() && params.PrincipalID.IsValid() && params.ActorSessionID.IsValid() &&
		params.AccountSessionGeneration > 0 && params.OperationKind.IsValid() && params.Secrets.IsValid() &&
		params.DigestKey.isValid() && params.VerifierCipher != nil && params.VerifierCipher.ID().IsValid() &&
		params.MutationIDs.IsValid() && !idsAlias
}

func sealStepUpEvidence(
	params StepUpPendingParams,
) (AuthorizationRequest, Digest, Digest, Ciphertext, error) {
	req, err := NewStepUpAuthorizationRequest(params.Route, params.Metadata, params.Secrets)
	if err != nil {
		return AuthorizationRequest{}, Digest{}, Digest{}, Ciphertext{}, err
	}
	stateDigest, err := params.DigestKey.State(params.Route.DeploymentID(), params.Route.RecoveryEpoch(), params.Secrets.State())
	if err != nil {
		return AuthorizationRequest{}, Digest{}, Digest{}, Ciphertext{}, err
	}
	nonceDigest, err := params.DigestKey.Nonce(params.Route.DeploymentID(), params.Route.RecoveryEpoch(), params.Secrets.Nonce())
	if err != nil {
		return AuthorizationRequest{}, Digest{}, Digest{}, Ciphertext{}, err
	}
	binding, err := params.Route.Binding(params.TransactionID)
	if err != nil {
		return AuthorizationRequest{}, Digest{}, Digest{}, Ciphertext{}, err
	}
	cookieDigest, err := params.DigestKey.PreAuthCookie(binding, params.Secrets.PreAuthCookie())
	if err != nil {
		return AuthorizationRequest{}, Digest{}, Digest{}, Ciphertext{}, err
	}
	ciphertext, err := params.VerifierCipher.SealBrowser(binding, params.Secrets.Verifier(), cookieDigest)
	if err != nil {
		return AuthorizationRequest{}, Digest{}, Digest{}, Ciphertext{}, err
	}
	return req, stateDigest, nonceDigest, ciphertext, nil
}

// TransactionID returns the pending step-up transaction public ID.
func (p StepUpPending) TransactionID() TransactionID { return p.transactionID }

// Route returns the pinned OIDC route for the step-up redirect.
func (p StepUpPending) Route() Route { return p.route }

// WorkspaceID returns the Workspace scoped to the step-up operation.
func (p StepUpPending) WorkspaceID() workspace.ID { return p.workspaceID }

// PrincipalID returns the acting principal bound to the step-up transaction.
func (p StepUpPending) PrincipalID() identity.PrincipalID { return p.principalID }

// AccountSessionGeneration returns the expected account session generation.
func (p StepUpPending) AccountSessionGeneration() int64 { return p.accountSessionGeneration }

// OperationKind returns the closed step-up operation kind.
func (p StepUpPending) OperationKind() StepUpOperationKind { return p.operationKind }

// OperationHash returns the canonical operation binding hash.
func (p StepUpPending) OperationHash() [sha256.Size]byte { return p.operationHash }

// StateDigest returns the HMAC digest of the OIDC state secret.
func (p StepUpPending) StateDigest() Digest { return p.stateDigest }

// NonceDigest returns the HMAC digest of the OIDC nonce secret.
func (p StepUpPending) NonceDigest() Digest { return p.nonceDigest }

// MutationIDs returns the change, audit, and outbox identities for creation.
func (p StepUpPending) MutationIDs() MutationIDs { return p.mutationIDs }

// CreatedAt returns the step-up transaction creation timestamp.
func (p StepUpPending) CreatedAt() time.Time { return p.createdAt }

// ExpiresAt returns the step-up transaction expiry timestamp.
func (p StepUpPending) ExpiresAt() time.Time { return p.expiresAt }

// AuthorizationRequest returns the forced re-auth authorization URL.
func (p StepUpPending) AuthorizationRequest() AuthorizationRequest { return p.authorizationRequest }

// SemanticHash returns the immutable binding hash of the pending transaction.
func (p StepUpPending) SemanticHash() [sha256.Size]byte { return p.semanticHash }

// String redacts pending step-up material from formatting output.
func (StepUpPending) String() string { return "[REDACTED]" }

// GoString redacts pending step-up material from Go syntax formatting.
func (StepUpPending) GoString() string { return "oidcauth.StepUpPending([REDACTED])" }

// LogValue redacts pending step-up material from structured logs.
func (StepUpPending) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

// VerifierCiphertext returns a defensive copy of the sealed PKCE payload.
func (p StepUpPending) VerifierCiphertext() Ciphertext {
	copied, err := NewCiphertext(p.verifierCiphertext.KeyID(), p.verifierCiphertext.Bytes())
	if err != nil {
		return Ciphertext{}
	}
	return copied
}

// IsValid verifies complete binding including mandatory prompt=login + max_age=0.
func (p StepUpPending) IsValid() bool {
	if !p.transactionID.IsValid() || !p.route.IsValid() || !p.workspaceID.IsValid() ||
		!p.principalID.IsValid() || p.accountSessionGeneration <= 0 || !p.operationKind.IsValid() ||
		p.operationHash == ([sha256.Size]byte{}) || !p.stateDigest.IsValid() || !p.nonceDigest.IsValid() ||
		p.stateDigest == p.nonceDigest || !p.verifierCiphertext.IsValid() || !p.mutationIDs.IsValid() ||
		!p.authorizationRequest.IsStepUp() || p.createdAt.IsZero() || p.expiresAt.IsZero() ||
		!p.expiresAt.After(p.createdAt) || p.expiresAt.Sub(p.createdAt) > MaximumStepUpLifetime ||
		p.semanticHash == ([sha256.Size]byte{}) {
		return false
	}
	return hashStepUpPending(p) == p.semanticHash
}

// StepUpSnapshotParams holds loaded pending step-up evidence from PostgreSQL.
type StepUpSnapshotParams struct {
	TransactionID            TransactionID
	Route                    Route
	Version                  int64
	State                    string
	FlowKind                 string
	OperationKind            string
	WorkspaceID              workspace.ID
	PrincipalID              identity.PrincipalID
	AccountSessionGeneration int64
	OperationHash            [sha256.Size]byte
	StateDigest              Digest
	NonceDigest              Digest
	VerifierCiphertext       Ciphertext
	SemanticHash             [sha256.Size]byte
	CreatedAt                time.Time
	ExpiresAt                time.Time
}

// StepUpSnapshot is verified creation-bound step-up evidence loaded from SQL.
type StepUpSnapshot struct {
	pending StepUpPending
	version int64
}

// NewStepUpSnapshot validates loaded step-up row shape and recomputes its binding hash.
func NewStepUpSnapshot(params StepUpSnapshotParams) (StepUpSnapshot, error) {
	if params.Version != 1 || params.State != "pending" ||
		params.FlowKind != "browser_authorization_code" || params.OperationKind != "step_up" {
		return StepUpSnapshot{}, ErrInvalidPendingSnapshot
	}
	ciphertext, err := NewCiphertext(params.VerifierCiphertext.KeyID(), params.VerifierCiphertext.Bytes())
	if err != nil {
		return StepUpSnapshot{}, ErrInvalidPendingSnapshot
	}
	snapshot := StepUpSnapshot{
		version: params.Version,
		pending: StepUpPending{
			transactionID: params.TransactionID, route: params.Route,
			workspaceID: params.WorkspaceID, principalID: params.PrincipalID,
			accountSessionGeneration: params.AccountSessionGeneration,
			operationHash:            params.OperationHash,
			stateDigest:              params.StateDigest, nonceDigest: params.NonceDigest,
			verifierCiphertext: ciphertext, semanticHash: params.SemanticHash,
			createdAt: params.CreatedAt.UTC(), expiresAt: params.ExpiresAt.UTC(),
		},
	}
	if !snapshot.IsValid() {
		return StepUpSnapshot{}, ErrInvalidPendingSnapshot
	}
	return snapshot, nil
}

// IsValid verifies canonical step-up pending snapshot integrity.
func (s StepUpSnapshot) IsValid() bool {
	p := s.pending
	if s.version != 1 || !p.transactionID.IsValid() || !p.route.IsValid() ||
		!p.workspaceID.IsValid() || !p.principalID.IsValid() || p.accountSessionGeneration <= 0 ||
		p.operationHash == ([sha256.Size]byte{}) || !p.stateDigest.IsValid() || !p.nonceDigest.IsValid() ||
		p.stateDigest.KeyID() != p.nonceDigest.KeyID() || !p.verifierCiphertext.IsValid() ||
		p.createdAt.IsZero() || p.expiresAt.IsZero() || p.createdAt.Nanosecond()%1000 != 0 ||
		p.expiresAt.Nanosecond()%1000 != 0 || !p.createdAt.Before(p.expiresAt) ||
		p.expiresAt.Sub(p.createdAt) > MaximumStepUpLifetime || p.semanticHash == ([sha256.Size]byte{}) {
		return false
	}
	state, nonce := p.stateDigest.Bytes(), p.nonceDigest.Bytes()
	if hmac.Equal(state[:], nonce[:]) {
		return false
	}
	size := len(p.verifierCiphertext.value) - 12 - 16
	if size < browserProofFixedBytes+1 || size > browserProofFixedBytes+128 {
		return false
	}
	actual := hashStepUpPending(p)
	return hmac.Equal(actual[:], p.semanticHash[:])
}

// TransactionID returns the loaded step-up transaction public ID.
func (s StepUpSnapshot) TransactionID() TransactionID { return s.pending.transactionID }

// Route returns the pinned OIDC route for the loaded snapshot.
func (s StepUpSnapshot) Route() Route { return s.pending.route }

// Version returns the loaded transaction row version.
func (s StepUpSnapshot) Version() int64 { return s.version }

// WorkspaceID returns the Workspace bound to the loaded snapshot.
func (s StepUpSnapshot) WorkspaceID() workspace.ID { return s.pending.workspaceID }

// PrincipalID returns the acting principal bound to the loaded snapshot.
func (s StepUpSnapshot) PrincipalID() identity.PrincipalID { return s.pending.principalID }

// AccountSessionGeneration returns the bound account session generation.
func (s StepUpSnapshot) AccountSessionGeneration() int64 { return s.pending.accountSessionGeneration }

// OperationHash returns the bound operation hash from PostgreSQL.
func (s StepUpSnapshot) OperationHash() [sha256.Size]byte { return s.pending.operationHash }

// StateDigest returns the stored HMAC digest of the OIDC state parameter.
func (s StepUpSnapshot) StateDigest() Digest { return s.pending.stateDigest }

// NonceDigest returns the stored HMAC digest of the OIDC nonce parameter.
func (s StepUpSnapshot) NonceDigest() Digest { return s.pending.nonceDigest }

// VerifierCiphertext returns a defensive copy of the sealed PKCE payload.
func (s StepUpSnapshot) VerifierCiphertext() Ciphertext { return s.pending.VerifierCiphertext() }

// SemanticHash returns the verified creation binding hash.
func (s StepUpSnapshot) SemanticHash() [sha256.Size]byte { return s.pending.semanticHash }

// CreatedAt returns the transaction creation timestamp.
func (s StepUpSnapshot) CreatedAt() time.Time { return s.pending.createdAt }

// ExpiresAt returns the transaction expiry timestamp.
func (s StepUpSnapshot) ExpiresAt() time.Time { return s.pending.expiresAt }

// String redacts snapshot evidence from formatting output.
func (StepUpSnapshot) String() string { return "[REDACTED]" }

// GoString redacts snapshot evidence from Go syntax formatting.
func (StepUpSnapshot) GoString() string { return "oidcauth.StepUpSnapshot([REDACTED])" }

// LogValue redacts snapshot evidence from structured logs.
func (StepUpSnapshot) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

// StepUpClaimed represents a version-2 consuming step-up transaction.
type StepUpClaimed struct {
	snapshot   StepUpSnapshot
	consumedAt time.Time
}

// NewStepUpClaimed validates version-2 claim timestamps against the original snapshot.
func NewStepUpClaimed(snapshot StepUpSnapshot, version int64, consumedAt time.Time) (StepUpClaimed, error) {
	claimed := StepUpClaimed{snapshot: snapshot, consumedAt: consumedAt.UTC()}
	if version != 2 || !claimed.IsValid() {
		return StepUpClaimed{}, ErrInvalidClaim
	}
	return claimed, nil
}

// IsValid verifies consuming step-up claim timestamps and binding integrity.
func (c StepUpClaimed) IsValid() bool {
	return c.snapshot.IsValid() && !c.consumedAt.IsZero() && c.consumedAt.Nanosecond()%1000 == 0 &&
		!c.consumedAt.Before(c.snapshot.CreatedAt()) && c.consumedAt.Before(c.snapshot.ExpiresAt())
}

// Snapshot returns the verified pending snapshot that was claimed.
func (c StepUpClaimed) Snapshot() StepUpSnapshot { return c.snapshot }

// TransactionID returns the claimed step-up transaction public ID.
func (c StepUpClaimed) TransactionID() TransactionID { return c.snapshot.TransactionID() }

// ConsumedAt returns the PostgreSQL timestamp recorded when claiming the row.
func (c StepUpClaimed) ConsumedAt() time.Time { return c.consumedAt }

// BeforeSemanticHash returns the pre-claim lifecycle hash for audit evidence.
func (c StepUpClaimed) BeforeSemanticHash() [32]byte {
	return hashClaimLifecycle(c.snapshot.SemanticHash(), 1, time.Time{})
}

// AfterSemanticHash returns the post-claim lifecycle hash for audit evidence.
func (c StepUpClaimed) AfterSemanticHash() [32]byte {
	return hashClaimLifecycle(c.snapshot.SemanticHash(), 2, c.consumedAt)
}

// String redacts claimed step-up evidence from formatting output.
func (StepUpClaimed) String() string { return "[REDACTED]" }

// GoString redacts claimed step-up evidence from Go syntax formatting.
func (StepUpClaimed) GoString() string { return "oidcauth.StepUpClaimed([REDACTED])" }

// LogValue redacts claimed step-up evidence from structured logs.
func (StepUpClaimed) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

// StepUpCompletionIDs holds six distinct UUIDv7 identities for atomic step-up completion.
type StepUpCompletionIDs struct {
	GrantID, ChangeID, GrantAuditID, GrantOutboxID, SuccessAuditID, SuccessOutboxID publicid.ID
}

// IsValid rejects missing or duplicate UUIDv7 identities.
func (ids StepUpCompletionIDs) IsValid() bool {
	values := [6]publicid.ID{
		ids.GrantID, ids.ChangeID, ids.GrantAuditID,
		ids.GrantOutboxID, ids.SuccessAuditID, ids.SuccessOutboxID,
	}
	for index, id := range values {
		if !id.IsValid() {
			return false
		}
		for _, prev := range values[:index] {
			if id == prev {
				return false
			}
		}
	}
	return true
}

// StepUpCompleted holds confirmed durable step-up grant metadata.
type StepUpCompleted struct {
	route         Route
	transactionID TransactionID
	grantID       publicid.ID
	issuedAt      time.Time
	expiresAt     time.Time
	authTime      time.Time
}

// NewStepUpCompleted validates durable step-up completion metadata.
func NewStepUpCompleted(
	route Route, txID TransactionID, grantID publicid.ID, issuedAt, expiresAt, authTime time.Time,
) (StepUpCompleted, error) {
	completed := StepUpCompleted{
		route: route, transactionID: txID, grantID: grantID,
		issuedAt: issuedAt.UTC(), expiresAt: expiresAt.UTC(), authTime: authTime.UTC(),
	}
	if !completed.IsValid() {
		return StepUpCompleted{}, ErrInvalidStepUp
	}
	return completed, nil
}

// IsValid verifies confirmed step-up grant lifetime bounds.
func (c StepUpCompleted) IsValid() bool {
	return c.route.IsValid() && c.transactionID.IsValid() && c.grantID.IsValid() &&
		publicid.ID(c.transactionID) != c.grantID && !c.issuedAt.IsZero() && !c.expiresAt.IsZero() &&
		c.expiresAt.After(c.issuedAt) && c.expiresAt.Sub(c.issuedAt) <= MaximumStepUpLifetime &&
		!c.authTime.IsZero() && c.authTime.Nanosecond() == 0
}

// IsLiveAt reports whether this completion is safe to release at local clock now.
func (c StepUpCompleted) IsLiveAt(now time.Time) bool {
	return c.IsValid() && authorityTimeReached(now.UTC(), c.issuedAt) && now.UTC().Before(c.expiresAt)
}

// Route returns the OIDC route that completed the step-up transaction.
func (c StepUpCompleted) Route() Route { return c.route }

// TransactionID returns the completed step-up transaction public ID.
func (c StepUpCompleted) TransactionID() TransactionID { return c.transactionID }

// GrantID returns the durable step-up grant public ID.
func (c StepUpCompleted) GrantID() publicid.ID { return c.grantID }

// IssuedAt returns the PostgreSQL timestamp when the grant was issued.
func (c StepUpCompleted) IssuedAt() time.Time { return c.issuedAt }

// ExpiresAt returns the step-up grant expiry timestamp.
func (c StepUpCompleted) ExpiresAt() time.Time { return c.expiresAt }

// AuthTime returns the verified IdP authentication timestamp.
func (c StepUpCompleted) AuthTime() time.Time { return c.authTime }

// StepUpResult represents either confirmed step-up grant issuance or confirmed failure erasure.
type StepUpResult struct {
	completed StepUpCompleted
	failed    bool
	route     Route
}

// Completed returns confirmed grant evidence (zero if provider error erased transaction).
func (r StepUpResult) Completed() StepUpCompleted { return r.completed }

// Failed reports confirmed no-grant provider-error cleanup.
func (r StepUpResult) Failed() bool { return r.failed }

// Route returns the exact route that completed or failed.
func (r StepUpResult) Route() Route {
	if r.completed.IsValid() {
		return r.completed.route
	}
	return r.route
}

// IsLiveAt reports whether this result may be released at now.
func (r StepUpResult) IsLiveAt(now time.Time) bool {
	if r.completed.IsValid() {
		return r.completed.IsLiveAt(now)
	}
	return r.failed && r.route.IsValid()
}

func hashStepUpPending(pending StepUpPending) [sha256.Size]byte {
	var encoded bytes.Buffer
	writePendingField(&encoded, []byte(stepUpPendingHashDomain))
	txID := pending.transactionID.Bytes()
	wsID := pending.workspaceID.Bytes()
	prID := pending.principalID.Bytes()
	writePendingField(&encoded, txID[:])
	writePendingField(&encoded, wsID[:])
	writePendingField(&encoded, prID[:])
	writePendingField(&encoded, pending.operationHash[:])
	writeStepUpRouteFields(&encoded, pending)
	var number [binary.MaxVarintLen64]byte
	for _, value := range []int64{
		pending.route.ProviderGeneration(), pending.route.RecoveryEpoch(),
		pending.accountSessionGeneration, pending.createdAt.UnixNano(), pending.expiresAt.UnixNano(),
	} {
		length := binary.PutVarint(number[:], value)
		writePendingField(&encoded, number[:length])
	}
	return sha256.Sum256(encoded.Bytes())
}

func writeStepUpRouteFields(encoded *bytes.Buffer, pending StepUpPending) {
	route := pending.route
	depID, provID, cliID := route.DeploymentID().Bytes(), route.ProviderID().Bytes(), route.ClientID().Bytes()
	writePendingField(encoded, depID[:])
	writePendingField(encoded, provID[:])
	writePendingField(encoded, cliID[:])
	for _, value := range []string{
		route.Issuer(), route.DiscoveryURI(), route.AuthorizationEndpoint(),
		route.TokenEndpoint(), route.JWKSURI(), route.OIDCClientID(),
		route.ClientAuthMethod(), route.RedirectID(), route.RedirectURI(),
		route.ReturnRouteID(), pending.stateDigest.Algorithm(),
		pending.stateDigest.KeyID().String(), pending.nonceDigest.Algorithm(),
		pending.nonceDigest.KeyID().String(), pending.verifierCiphertext.Algorithm(),
		pending.verifierCiphertext.KeyID().String(), route.ConnectorID(),
	} {
		writePendingField(encoded, []byte(value))
	}
	for _, value := range route.Scopes() {
		writePendingField(encoded, []byte(value))
	}
	writePendingField(encoded, nil)
	for _, value := range route.AllowedAlgorithms() {
		writePendingField(encoded, []byte(value))
	}
	writePendingField(encoded, nil)
	state, nonce := pending.stateDigest.Bytes(), pending.nonceDigest.Bytes()
	writePendingField(encoded, state[:])
	writePendingField(encoded, nonce[:])
	writePendingField(encoded, pending.verifierCiphertext.Bytes())
}
