package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"meshtransit.net/core/internal/domain/identity/credentialchange"
	"meshtransit.net/core/internal/domain/publicid"
)

const applyCredentialChangeSQL = `SELECT outcome, COALESCE(account_public_id::TEXT, ''),
 COALESCE(account_version, 0), COALESCE(session_generation, 0), COALESCE(sessions_ended, 0), applied_at
FROM mesh_ops.apply_identity_credential_change_v1($1::UUID, $2::UUID, $3::TEXT, $4::TEXT, $5::UUID, $6::TEXT,
 $7::TIMESTAMPTZ, $8::TEXT[], $9::BYTEA[], $10::UUID)`

const credentialChangeLockTimeout = 2 * time.Second

var (
	// ErrCredentialChange reports a change Core cannot apply as given (an
	// unknown connector, input the database refuses).
	ErrCredentialChange = fmt.Errorf("postgres credential change: %w", credentialchange.ErrRefused)
	// ErrCredentialChangeUnavailable reports a failure worth retrying.
	ErrCredentialChangeUnavailable = errors.New("postgres credential change unavailable")
)

// CredentialChangeStore applies broker credential changes through the
// runtime pool (schema 338).
type CredentialChangeStore struct {
	database accountSessionDatabase
	options  AccountSessionOptions
}

// NewCredentialChangeStore uses the runtime pool.
func NewCredentialChangeStore(pool *Pool, options AccountSessionOptions) (*CredentialChangeStore, error) {
	if pool == nil || pool.role != PoolRoleRuntime || pool.workspaceRenameDatabase == nil ||
		!validAccountSessionOptions(options) {
		return nil, ErrCredentialChange
	}
	return &CredentialChangeStore{database: pool.workspaceRenameDatabase, options: options}, nil
}

// Apply records the event and, when it advances the person's marker, ends
// their sign-in Sessions and records account.credentials_changed on the
// Deployment stream, in one transaction.
func (store *CredentialChangeStore) Apply(ctx context.Context, change credentialchange.Change,
	correlationID publicid.ID) (_ credentialchange.Result, resultErr error) {
	if ctx == nil || store == nil || store.database == nil || !change.DeploymentID.IsValid() ||
		len(change.Digests) == 0 || len(change.Digests) > 2 || !correlationID.IsValid() {
		return credentialchange.Result{}, ErrCredentialChange
	}
	ids, err := newAccountEvidenceIDs()
	if err != nil {
		return credentialchange.Result{}, errors.Join(ErrCredentialChangeUnavailable, err)
	}
	tx, err := store.database.Begin(ctx)
	if err != nil || tx == nil {
		return credentialchange.Result{}, errors.Join(ErrCredentialChangeUnavailable, err)
	}
	committed := false
	defer func() {
		if !committed {
			resultErr = errors.Join(resultErr, rollbackAccountSessionTransaction(tx))
		}
	}()
	// A lock wait ends fast (503, the broker retries): the receipt holds a key
	// share on the provider row that every sign-in through it locks.
	if err := tx.Exec(ctx, configureAccountSessionLogoutSQL, postgresTimeout(store.options.StatementTimeout),
		postgresTimeout(credentialChangeLockTimeout), postgresTimeout(store.options.IdleTimeout)); err != nil {
		return credentialchange.Result{}, errors.Join(ErrCredentialChangeUnavailable, err)
	}
	outcome, result, err := applyCredentialChange(ctx, tx, change, ids.change)
	if err != nil {
		return credentialchange.Result{}, err
	}
	if outcome == credentialchange.Applied {
		if err := appendAccountEvidence(ctx, tx.QueryRow, credentialChangeEvidence(change, ids, result,
			correlationID)); err != nil {
			return credentialchange.Result{}, errors.Join(ErrCredentialChangeUnavailable, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		committed = true
		return credentialchange.Result{}, errors.Join(ErrCredentialChangeUnavailable, err)
	}
	committed = true
	return credentialchange.Result{Outcome: outcome, SessionsEnded: result.sessionsEnded}, nil
}

func applyCredentialChange(ctx context.Context, tx accountSessionTransaction, change credentialchange.Change,
	changeID publicid.ID) (credentialchange.Outcome, accountRecoveryResult, error) {
	keyIDs := make([]string, 0, len(change.Digests))
	digests := make([][]byte, 0, len(change.Digests))
	for _, digest := range change.Digests {
		value := digest.Bytes()
		keyIDs, digests = append(keyIDs, digest.KeyID().String()), append(digests, value[:])
	}
	var outcome, accountID string
	var result accountRecoveryResult
	err := tx.QueryRow(ctx, applyCredentialChangeSQL, change.DeploymentID.String(), change.ProviderID.String(),
		change.Issuer,
		change.Event.Connector, change.Event.ID, string(change.Event.Kind), change.Event.ChangedAt.UTC(), keyIDs,
		digests, changeID.String()).Scan(&outcome, &accountID, &result.version, &result.generation,
		&result.sessionsEnded, &result.changedAt)
	if err != nil {
		var pgError *pgconn.PgError
		if errors.As(err, &pgError) && (pgError.Code == "MTC01" || pgError.Code == "MTC02" ||
			pgError.Code == "MTC03") {
			return "", accountRecoveryResult{}, ErrCredentialChange
		}
		return "", accountRecoveryResult{}, errors.Join(ErrCredentialChangeUnavailable, err)
	}
	if credentialchange.Outcome(outcome) != credentialchange.Applied {
		return credentialchange.Outcome(outcome), accountRecoveryResult{}, nil
	}
	if result.account, err = publicid.Parse(accountID); err != nil || !result.valid() {
		// An invariant of the function, not of the event: retryable.
		return "", accountRecoveryResult{}, ErrCredentialChangeUnavailable
	}
	return credentialchange.Applied, result, nil
}

func credentialChangeEvidence(change credentialchange.Change, ids accountEvidenceIDs, result accountRecoveryResult,
	correlationID publicid.ID) accountEvidence {
	return accountEvidence{
		deploymentID: change.DeploymentID.String(), ids: ids, result: result,
		action: "account.credentials_changed", permission: "identity.credentials_change",
		correlationID: correlationID, outboxClass: "identity.account.credentials_changed",
		payload: map[string]any{
			"account_public_id": result.account.String(), "connector": change.Event.Connector,
			"kind": string(change.Event.Kind), "event_id": change.Event.ID,
			"credentials_changed_at": change.Event.ChangedAt.UTC().Truncate(time.Second).Format(time.RFC3339),
			"session_generation":     result.generation, "sessions_ended": result.sessionsEnded,
			"end_reason": "credentials_changed", "ended_at": result.changedAt.UTC().Format(time.RFC3339Nano),
		},
	}
}
