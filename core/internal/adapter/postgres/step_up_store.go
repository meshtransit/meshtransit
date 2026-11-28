package postgres

import (
	"context"
	"crypto/hmac"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"meshtransit.net/core/internal/domain/identity"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/identity/oidcauth"
	"meshtransit.net/core/internal/domain/publicid"
	"meshtransit.net/core/internal/domain/workspace"
)

// StepUpTransactionStore persists step-up OIDC transactions over the runtime pool.
type StepUpTransactionStore struct {
	database authTransactionDatabase
	options  AuthTransactionOptions
}

var _ oidcauth.StepUpStore = (*StepUpTransactionStore)(nil)

// NewStepUpTransactionStore constructs a step-up store on a PoolRoleRuntime pool.
func NewStepUpTransactionStore(
	pool *Pool,
	options AuthTransactionOptions,
) (*StepUpTransactionStore, error) {
	if pool == nil || pool.role != PoolRoleRuntime || pool.authTransactionDatabase == nil ||
		!validAuthTransactionOptions(options) {
		return nil, ErrInvalidAuthTransactionStore
	}
	return &StepUpTransactionStore{database: pool.authTransactionDatabase, options: options}, nil
}

func (store *StepUpTransactionStore) beginConfigured(
	ctx context.Context,
	readOnly bool,
) (authTransactionDatabaseTransaction, error) {
	tx, err := store.database.Begin(ctx, readOnly)
	if err != nil {
		return nil, classifyAuthTransactionDatabaseError(ctx, err)
	}
	if err := tx.Exec(ctx, configureAuthTransactionSQL,
		postgresTimeout(store.options.StatementTimeout),
		postgresTimeout(store.options.LockTimeout),
		postgresTimeout(store.options.IdleTimeout),
	); err != nil {
		_ = tx.Rollback(context.WithoutCancel(ctx))
		return nil, classifyAuthTransactionDatabaseError(ctx, err)
	}
	return tx, nil
}

func rollbackIfOpen(ctx context.Context, tx authTransactionDatabaseTransaction, committed bool) {
	if committed || tx == nil {
		return
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), authTransactionSetupRollbackWindow)
	defer cancel()
	_ = tx.Rollback(cleanup)
}

// CreateStepUp atomically inserts a pending step-up AuthTransaction with audit evidence.
func (store *StepUpTransactionStore) CreateStepUp(
	ctx context.Context,
	pending oidcauth.StepUpPending,
	session accountsession.Session,
) (oidcauth.Created, error) {
	if ctx == nil || store == nil || !pending.IsValid() || !session.IsValid() || session.IsAPIKey() {
		return oidcauth.Created{}, ErrInvalidAuthTransactionStore
	}
	tx, err := store.beginConfigured(ctx, false)
	if err != nil {
		return oidcauth.Created{}, err
	}
	committed := false
	defer func() { rollbackIfOpen(ctx, tx, committed) }()
	if err := tx.Exec(ctx, setAuthTransactionChangeSQL, pending.MutationIDs().ChangeID().String()); err != nil {
		return oidcauth.Created{}, classifyAuthTransactionDatabaseError(ctx, err)
	}
	created, err := queryCreateStepUp(ctx, tx, pending, session)
	if err != nil {
		return oidcauth.Created{}, classifyStepUpQueryError(ctx, err, false)
	}
	head, err := lockDeploymentHead(ctx, tx, pending.Route().DeploymentID().String())
	if err != nil {
		return oidcauth.Created{}, classifyAuthTransactionDatabaseError(ctx, err)
	}
	if err := appendStepUpCreatedEvidence(ctx, tx, pending, created, head); err != nil {
		return oidcauth.Created{}, classifyAuthTransactionDatabaseError(ctx, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return oidcauth.Created{}, classifyAuthTransactionCommitError(ctx, err)
	}
	committed = true
	return created, nil
}

func queryCreateStepUp(
	ctx context.Context,
	tx authTransactionDatabaseTransaction,
	pending oidcauth.StepUpPending,
	session accountsession.Session,
) (oidcauth.Created, error) {
	route := pending.Route()
	opHash, state, nonce, bind := pending.OperationHash(), pending.StateDigest().Bytes(),
		pending.NonceDigest().Bytes(), pending.SemanticHash()
	var idText string
	var version int64
	var createdAt, expiresAt time.Time
	err := tx.QueryRow(ctx, createStepUpAuthTransactionSQL,
		pending.TransactionID().String(), route.DeploymentID().String(), pending.WorkspaceID().String(),
		session.ID().String(), session.PrincipalID().String(), session.IdentitySubjectID().String(),
		session.Version(), session.PrincipalAuthorityGeneration(), session.AccountSessionGeneration(),
		route.ProviderID().String(), route.ClientID().String(), route.ProviderGeneration(), route.RecoveryEpoch(),
		route.Issuer(), route.DiscoveryURI(), route.AuthorizationEndpoint(), route.TokenEndpoint(),
		route.JWKSURI(), route.OIDCClientID(), route.ClientAuthMethod(), route.Scopes(),
		route.AllowedAlgorithms(), route.RedirectID(), route.RedirectURI(), route.ReturnRouteID(),
		string(pending.OperationKind()), opHash[:],
		pending.StateDigest().Algorithm(), pending.StateDigest().KeyID().String(), state[:],
		pending.NonceDigest().Algorithm(), pending.NonceDigest().KeyID().String(), nonce[:],
		pending.VerifierCiphertext().Algorithm(), pending.VerifierCiphertext().KeyID().String(),
		pending.VerifierCiphertext().Bytes(), bind[:], pending.CreatedAt(), pending.ExpiresAt(),
	).Scan(&idText, &version, &createdAt, &expiresAt)
	if err != nil {
		return oidcauth.Created{}, err
	}
	parsedID, err := oidcauth.ParseTransactionID(idText)
	if err != nil {
		return oidcauth.Created{}, ErrAuthTransactionEvidence
	}
	return oidcauth.NewCreated(parsedID, version, createdAt, expiresAt)
}

// LoadStepUpPending loads a pending step-up transaction scoped to the caller's Session.
func (store *StepUpTransactionStore) LoadStepUpPending(
	ctx context.Context,
	route oidcauth.Route,
	session accountsession.Session,
	workspaceID workspace.ID,
	kind oidcauth.StepUpOperationKind,
	stateDigest oidcauth.Digest,
) (oidcauth.StepUpSnapshot, bool, error) {
	if ctx == nil || store == nil || !route.IsValid() || !session.IsValid() || session.IsAPIKey() ||
		!workspaceID.IsValid() || !kind.IsValid() || !stateDigest.IsValid() {
		return oidcauth.StepUpSnapshot{}, false, ErrInvalidAuthTransactionStore
	}
	tx, err := store.beginConfigured(ctx, true)
	if err != nil {
		return oidcauth.StepUpSnapshot{}, false, err
	}
	committed := false
	defer func() { rollbackIfOpen(ctx, tx, committed) }()
	state := stateDigest.Bytes()
	row := tx.QueryRow(ctx, loadStepUpPendingSQL,
		route.DeploymentID().String(), workspaceID.String(), session.ID().String(),
		session.PrincipalID().String(), session.IdentitySubjectID().String(),
		session.Version(), session.PrincipalAuthorityGeneration(), session.AccountSessionGeneration(),
		route.ProviderID().String(), route.ClientID().String(), route.ProviderGeneration(), route.RecoveryEpoch(),
		route.Issuer(), route.DiscoveryURI(), route.AuthorizationEndpoint(), route.TokenEndpoint(),
		route.JWKSURI(), route.OIDCClientID(), route.ClientAuthMethod(), route.Scopes(),
		route.AllowedAlgorithms(), route.RedirectURI(), stateDigest.Algorithm(),
		stateDigest.KeyID().String(), state[:], route.RedirectID(), route.ReturnRouteID(), string(kind),
	)
	snapshot, err := scanStepUpSnapshot(row, route)
	if errors.Is(err, pgx.ErrNoRows) {
		return oidcauth.StepUpSnapshot{}, false, nil
	}
	if err != nil {
		return oidcauth.StepUpSnapshot{}, false, classifyAuthTransactionDatabaseError(ctx, err)
	}
	expected := snapshot.StateDigest().Bytes()
	if snapshot.StateDigest().KeyID() != stateDigest.KeyID() || !hmac.Equal(state[:], expected[:]) {
		return oidcauth.StepUpSnapshot{}, false, ErrAuthTransactionEvidence
	}
	if err := tx.Commit(ctx); err != nil {
		return oidcauth.StepUpSnapshot{}, false, classifyAuthTransactionCommitError(ctx, err)
	}
	committed = true
	return snapshot, true, nil
}

func scanStepUpSnapshot(row authTransactionRow, route oidcauth.Route) (oidcauth.StepUpSnapshot, error) {
	var txIDText, state, flow, opKind, wsIDText, prIDText string
	var stateAlg, stateKeyID, nonceAlg, nonceKeyID, cipherAlg, cipherKeyID string
	var version, sessGen int64
	var opHash, stateBytes, nonceBytes, ciphertext, bindHash []byte
	var createdAt, expiresAt time.Time
	if err := row.Scan(
		&txIDText, &version, &state, &flow, &opKind, &wsIDText, &prIDText, &sessGen, &opHash,
		&stateAlg, &stateKeyID, &stateBytes, &nonceAlg, &nonceKeyID, &nonceBytes,
		&cipherAlg, &cipherKeyID, &ciphertext, &bindHash, &createdAt, &expiresAt,
	); err != nil {
		return oidcauth.StepUpSnapshot{}, err
	}
	return buildStepUpSnapshot(route, txIDText, state, flow, opKind, wsIDText, prIDText, version, sessGen,
		opHash, stateAlg, stateKeyID, stateBytes, nonceAlg, nonceKeyID, nonceBytes,
		cipherAlg, cipherKeyID, ciphertext, bindHash, createdAt, expiresAt)
}

func buildStepUpSnapshot(
	route oidcauth.Route,
	txIDText, state, flow, opKind, wsIDText, prIDText string,
	version, sessGen int64,
	opHash []byte,
	stateAlg, stateKeyID string, stateBytes []byte,
	nonceAlg, nonceKeyID string, nonceBytes []byte,
	cipherAlg, cipherKeyID string, ciphertext, bindHash []byte,
	createdAt, expiresAt time.Time,
) (oidcauth.StepUpSnapshot, error) {
	if stateAlg != oidcauth.DigestAlgorithmHMACSHA256V1 || nonceAlg != oidcauth.DigestAlgorithmHMACSHA256V1 ||
		cipherAlg != oidcauth.VerifierEncryptionAlgorithmAES256GCMV1 ||
		len(opHash) != 32 || len(stateBytes) != 32 || len(nonceBytes) != 32 || len(bindHash) != 32 {
		return oidcauth.StepUpSnapshot{}, ErrAuthTransactionEvidence
	}
	txID, err := oidcauth.ParseTransactionID(txIDText)
	wsID, err2 := workspace.ParseID(wsIDText)
	prID, err3 := identity.ParsePrincipalID(prIDText)
	sKeyID, err4 := oidcauth.NewDigestKeyID(stateKeyID)
	nKeyID, err5 := oidcauth.NewDigestKeyID(nonceKeyID)
	cKeyID, err6 := oidcauth.NewVerifierEncryptionKeyID(cipherKeyID)
	if err != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil || err6 != nil {
		return oidcauth.StepUpSnapshot{}, ErrAuthTransactionEvidence
	}
	sDig, err := oidcauth.NewDigest(sKeyID, [32]byte(stateBytes))
	nDig, err2 := oidcauth.NewDigest(nKeyID, [32]byte(nonceBytes))
	enc, err3 := oidcauth.NewCiphertext(cKeyID, ciphertext)
	if err != nil || err2 != nil || err3 != nil {
		return oidcauth.StepUpSnapshot{}, ErrAuthTransactionEvidence
	}
	return oidcauth.NewStepUpSnapshot(oidcauth.StepUpSnapshotParams{
		TransactionID: txID, Route: route, Version: version, State: state, FlowKind: flow,
		OperationKind: opKind, WorkspaceID: wsID, PrincipalID: prID, AccountSessionGeneration: sessGen,
		OperationHash: [32]byte(opHash), StateDigest: sDig, NonceDigest: nDig,
		VerifierCiphertext: enc, SemanticHash: [32]byte(bindHash), CreatedAt: createdAt, ExpiresAt: expiresAt,
	})
}

// ClaimStepUp atomically transitions pending -> consuming (v1 -> v2) with audit evidence.
func (store *StepUpTransactionStore) ClaimStepUp(
	ctx context.Context,
	snapshot oidcauth.StepUpSnapshot,
	session accountsession.Session,
	kind oidcauth.StepUpOperationKind,
	ids oidcauth.MutationIDs,
) (oidcauth.StepUpClaimed, error) {
	if ctx == nil || store == nil || !snapshot.IsValid() || !session.IsValid() || session.IsAPIKey() ||
		!kind.IsValid() || !ids.IsValid() {
		return oidcauth.StepUpClaimed{}, ErrInvalidAuthTransactionStore
	}
	tx, err := store.beginConfigured(ctx, false)
	if err != nil {
		return oidcauth.StepUpClaimed{}, err
	}
	committed := false
	defer func() { rollbackIfOpen(ctx, tx, committed) }()
	if err := tx.Exec(ctx, setAuthTransactionChangeSQL, ids.ChangeID().String()); err != nil {
		return oidcauth.StepUpClaimed{}, classifyAuthTransactionDatabaseError(ctx, err)
	}
	claimed, err := queryClaimStepUp(ctx, tx, snapshot, session, kind)
	if err != nil {
		return oidcauth.StepUpClaimed{}, classifyStepUpQueryError(ctx, err, true)
	}
	head, err := lockDeploymentHead(ctx, tx, snapshot.Route().DeploymentID().String())
	if err != nil {
		return oidcauth.StepUpClaimed{}, classifyAuthTransactionDatabaseError(ctx, err)
	}
	if err := appendStepUpClaimedEvidence(ctx, tx, claimed, ids, head); err != nil {
		return oidcauth.StepUpClaimed{}, classifyAuthTransactionDatabaseError(ctx, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return oidcauth.StepUpClaimed{}, classifyAuthTransactionCommitError(ctx, err)
	}
	committed = true
	return claimed, nil
}

func queryClaimStepUp(
	ctx context.Context,
	tx authTransactionDatabaseTransaction,
	snapshot oidcauth.StepUpSnapshot,
	session accountsession.Session,
	kind oidcauth.StepUpOperationKind,
) (oidcauth.StepUpClaimed, error) {
	route := snapshot.Route()
	state, bind := snapshot.StateDigest().Bytes(), snapshot.SemanticHash()
	var idText string
	var version int64
	var createdAt, expiresAt, consumedAt time.Time
	var returnedBind []byte
	err := tx.QueryRow(ctx, claimStepUpSQL,
		route.DeploymentID().String(), snapshot.WorkspaceID().String(), session.ID().String(),
		session.PrincipalID().String(), session.IdentitySubjectID().String(),
		session.Version(), session.PrincipalAuthorityGeneration(), session.AccountSessionGeneration(),
		route.ProviderID().String(), route.ClientID().String(), route.ProviderGeneration(), route.RecoveryEpoch(),
		route.Issuer(), route.DiscoveryURI(), route.AuthorizationEndpoint(), route.TokenEndpoint(),
		route.JWKSURI(), route.OIDCClientID(), route.ClientAuthMethod(), route.Scopes(),
		route.AllowedAlgorithms(), route.RedirectURI(), snapshot.StateDigest().Algorithm(),
		snapshot.StateDigest().KeyID().String(), state[:], route.RedirectID(), route.ReturnRouteID(),
		string(kind), snapshot.TransactionID().String(), snapshot.Version(), bind[:],
	).Scan(&idText, &version, &createdAt, &expiresAt, &consumedAt, &returnedBind)
	if err != nil {
		return oidcauth.StepUpClaimed{}, err
	}
	if idText != snapshot.TransactionID().String() || !hmac.Equal(returnedBind, bind[:]) ||
		!createdAt.Equal(snapshot.CreatedAt()) || !expiresAt.Equal(snapshot.ExpiresAt()) {
		return oidcauth.StepUpClaimed{}, ErrAuthTransactionEvidence
	}
	return oidcauth.NewStepUpClaimed(snapshot, version, consumedAt)
}

// FailStepUp erases PKCE ciphertext and transitions consuming -> failed|expired with audit evidence.
func (store *StepUpTransactionStore) FailStepUp(
	ctx context.Context,
	claimed oidcauth.StepUpClaimed,
	ids oidcauth.MutationIDs,
) error {
	if ctx == nil || store == nil || !claimed.IsValid() || !ids.IsValid() {
		return ErrInvalidAuthTransactionStore
	}
	tx, err := store.beginConfigured(ctx, false)
	if err != nil {
		return err
	}
	committed := false
	defer func() { rollbackIfOpen(ctx, tx, committed) }()
	if err := tx.Exec(ctx, setAuthTransactionChangeSQL, ids.ChangeID().String()); err != nil {
		return classifyAuthTransactionDatabaseError(ctx, err)
	}
	state, failClass, terminatedAt, head, err := queryFailStepUp(ctx, tx, claimed)
	if err != nil {
		return classifyStepUpQueryError(ctx, err, false)
	}
	if err := appendStepUpFailedEvidence(ctx, tx, claimed, ids, state, failClass, terminatedAt, head); err != nil {
		return classifyAuthTransactionDatabaseError(ctx, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return classifyAuthTransactionCommitError(ctx, err)
	}
	committed = true
	return nil
}

func queryFailStepUp(
	ctx context.Context,
	tx authTransactionDatabaseTransaction,
	claimed oidcauth.StepUpClaimed,
) (string, string, time.Time, authTransactionAuditHead, error) {
	snapshot := claimed.Snapshot()
	route, bind := snapshot.Route(), snapshot.SemanticHash()
	var idText, state, failClass string
	var version, streamID, nextSeq int64
	var createdAt, expiresAt, consumedAt, terminatedAt time.Time
	var retBind, prevHash []byte
	err := tx.QueryRow(ctx, failStepUpSQL,
		route.DeploymentID().String(), route.ProviderID().String(), route.ClientID().String(),
		route.ProviderGeneration(), route.RecoveryEpoch(), claimed.TransactionID().String(),
		int64(2), bind[:], claimed.ConsumedAt(),
	).Scan(&idText, &version, &createdAt, &expiresAt, &consumedAt, &retBind,
		&state, &failClass, &terminatedAt, &streamID, &nextSeq, &prevHash)
	if err != nil {
		return "", "", time.Time{}, authTransactionAuditHead{}, err
	}
	validTerminal := (state == "failed" && failClass == "authentication_failed") ||
		(state == "expired" && failClass == "deadline_expired")
	if idText != claimed.TransactionID().String() || version != 3 || !hmac.Equal(retBind, bind[:]) ||
		!createdAt.Equal(snapshot.CreatedAt()) || !expiresAt.Equal(snapshot.ExpiresAt()) ||
		!consumedAt.Equal(claimed.ConsumedAt()) || !validTerminal ||
		streamID <= 0 || nextSeq <= 0 || len(prevHash) != 32 {
		return "", "", time.Time{}, authTransactionAuditHead{}, ErrAuthTransactionEvidence
	}
	head := authTransactionAuditHead{
		streamInternalID: streamID, nextSequence: nextSeq, previousHash: [32]byte(prevHash),
	}
	return state, failClass, terminatedAt, head, nil
}

// CompleteStepUp atomically marks auth_transaction succeeded, inserts step_up_grant, and appends audit evidence.
func (store *StepUpTransactionStore) CompleteStepUp(
	ctx context.Context,
	cmd oidcauth.StepUpCompleteCommand,
) (oidcauth.StepUpCompleted, error) {
	if ctx == nil || store == nil || !cmd.Claimed.IsValid() || !cmd.Session.IsValid() ||
		cmd.Session.IsAPIKey() || !cmd.OperationKind.IsValid() || !cmd.IDs.IsValid() {
		return oidcauth.StepUpCompleted{}, ErrInvalidAuthTransactionStore
	}
	tx, err := store.beginConfigured(ctx, false)
	if err != nil {
		return oidcauth.StepUpCompleted{}, err
	}
	committed := false
	defer func() { rollbackIfOpen(ctx, tx, committed) }()
	if err := tx.Exec(ctx, setAuthTransactionChangeSQL, cmd.IDs.ChangeID.String()); err != nil {
		return oidcauth.StepUpCompleted{}, classifyAuthTransactionDatabaseError(ctx, err)
	}
	completed, head, err := queryCompleteStepUp(ctx, tx, cmd)
	if err != nil {
		return oidcauth.StepUpCompleted{}, classifyStepUpQueryError(ctx, err, true)
	}
	if err := appendStepUpCompletedEvidence(ctx, tx, cmd, completed, head); err != nil {
		return oidcauth.StepUpCompleted{}, classifyAuthTransactionDatabaseError(ctx, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return oidcauth.StepUpCompleted{}, classifyAuthTransactionCommitError(ctx, err)
	}
	committed = true
	return completed, nil
}

func queryCompleteStepUp(
	ctx context.Context,
	tx authTransactionDatabaseTransaction,
	cmd oidcauth.StepUpCompleteCommand,
) (oidcauth.StepUpCompleted, authTransactionAuditHead, error) {
	snapshot, session := cmd.Claimed.Snapshot(), cmd.Session
	route, bind := snapshot.Route(), snapshot.SemanticHash()
	activeBytes := cmd.SubjectActive.Bytes()
	var prevKeyID, prevBytes, acr any
	if cmd.HasPrevious {
		pb := cmd.SubjectPrevious.Bytes()
		prevKeyID, prevBytes = cmd.SubjectPrevious.KeyID().String(), pb[:]
	}
	if cmd.ACR != "" {
		acr = cmd.ACR
	}
	var txIDText, grantIDText string
	var txVer, streamID, nextSeq int64
	var retBind, prevHash []byte
	var consumedAt, issuedAt, expiresAt time.Time
	err := tx.QueryRow(ctx, completeStepUpSQL,
		route.DeploymentID().String(), snapshot.WorkspaceID().String(), session.ID().String(),
		session.PrincipalID().String(), session.IdentitySubjectID().String(),
		session.Version(), session.PrincipalAuthorityGeneration(), session.AccountSessionGeneration(),
		route.ProviderID().String(), route.ClientID().String(), route.ProviderGeneration(), route.RecoveryEpoch(),
		route.Issuer(), route.DiscoveryURI(), route.AuthorizationEndpoint(), route.TokenEndpoint(),
		route.JWKSURI(), route.OIDCClientID(), route.ClientAuthMethod(), route.Scopes(),
		route.AllowedAlgorithms(), route.RedirectURI(), route.RedirectID(), route.ReturnRouteID(),
		string(cmd.OperationKind), snapshot.TransactionID().String(), int64(2), bind[:], cmd.Claimed.ConsumedAt(),
		cmd.SubjectActive.Algorithm(), cmd.SubjectActive.KeyID().String(), activeBytes[:],
		prevKeyID, prevBytes, cmd.IDs.GrantID.String(), cmd.AuthTime, acr, cmd.ProviderExpiresAt,
	).Scan(&txIDText, &txVer, &retBind, &consumedAt, &grantIDText, &issuedAt, &expiresAt, &streamID, &nextSeq, &prevHash)
	if err != nil {
		return oidcauth.StepUpCompleted{}, authTransactionAuditHead{}, err
	}
	grantID, parseErr := publicid.Parse(grantIDText)
	if parseErr != nil || txIDText != snapshot.TransactionID().String() || txVer != 3 ||
		!hmac.Equal(retBind, bind[:]) || !consumedAt.Equal(cmd.Claimed.ConsumedAt()) ||
		grantID != cmd.IDs.GrantID || streamID <= 0 || nextSeq <= 0 || len(prevHash) != 32 {
		return oidcauth.StepUpCompleted{}, authTransactionAuditHead{}, ErrAuthTransactionEvidence
	}
	completed, err := oidcauth.NewStepUpCompleted(route, snapshot.TransactionID(), grantID, issuedAt, expiresAt, cmd.AuthTime)
	if err != nil {
		return oidcauth.StepUpCompleted{}, authTransactionAuditHead{}, err
	}
	head := authTransactionAuditHead{
		streamInternalID: streamID, nextSequence: nextSeq, previousHash: [32]byte(prevHash),
	}
	return completed, head, nil
}

func classifyStepUpQueryError(ctx context.Context, err error, noRowsRejected bool) error {
	if err == nil {
		return nil
	}
	if noRowsRejected && errors.Is(err, pgx.ErrNoRows) {
		return errors.Join(oidcauth.ErrStepUpRejected, err)
	}
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
		switch pgErr.Code {
		case "42501", "23505":
			return errors.Join(oidcauth.ErrStepUpRejected, classifyAuthTransactionDatabaseError(ctx, err))
		}
	}
	return classifyAuthTransactionDatabaseError(ctx, err)
}

func lockDeploymentHead(
	ctx context.Context,
	tx authTransactionDatabaseTransaction,
	deploymentPublicID string,
) (authTransactionAuditHead, error) {
	var head authTransactionAuditHead
	var prevHash []byte
	if err := tx.QueryRow(ctx, lockAuthTransactionAuditStreamSQL, deploymentPublicID).Scan(
		&head.streamInternalID, &head.nextSequence, &prevHash,
	); err != nil {
		return authTransactionAuditHead{}, err
	}
	if head.streamInternalID <= 0 || head.nextSequence <= 0 || len(prevHash) != 32 {
		return authTransactionAuditHead{}, ErrAuthTransactionEvidence
	}
	head.previousHash = [32]byte(prevHash)
	return head, nil
}
