package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"meshtransit.net/core/internal/domain/deployment"
	"meshtransit.net/core/internal/domain/identity"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/identity/apikey"
	"meshtransit.net/core/internal/domain/publicid"
	"meshtransit.net/core/internal/domain/workspace"
)

const resolveAPIKeyAtSQL = `SELECT resolved.*, pg_catalog.transaction_timestamp()
FROM (SELECT
    session_public_id::TEXT,
    deployment_public_id::TEXT,
    principal_public_id::TEXT,
    identity_subject_public_id::TEXT,
    login_workspace_public_id::TEXT,
    authentication_time,
    acr,
    amr,
    session_version,
    principal_authority_generation,
    account_session_generation,
    provider_generation,
    deployment_recovery_epoch,
    idle_expires_at,
    absolute_expires_at,
    api_key_public_id::TEXT,
    token_digest_algorithm,
    token_digest_key_id,
    token_digest,
    last_used_at,
    access
FROM mesh_ops.resolve_api_key_v2(
    $1::UUID,
    $2::BIGINT,
    $3::UUID
)) AS resolved`

// #nosec G101 -- SQL statement name, not a credential.
const touchAPIKeyUsageSQL = `SELECT mesh_ops.touch_api_key_usage_v1($1::UUID, $2::UUID)`

var (
	// ErrInvalidAPIKeyAuthStore reports an unsafe dependency or option.
	ErrInvalidAPIKeyAuthStore = errors.New("invalid postgres api key auth store")
	// ErrResolveAPIKey classifies durable API key resolution failure.
	ErrResolveAPIKey = errors.New("resolve postgres api key")
	// ErrAPIKeyEvidence reports malformed API key authority returned by PostgreSQL.
	ErrAPIKeyEvidence = errors.New("postgres api key evidence is invalid")
)

// APIKeyAuthStore resolves live API key authority and records throttled usage.
type APIKeyAuthStore struct {
	database activityAccountSessionDatabase
	options  AccountSessionOptions
	metrics  *postgresPoolMetrics
}

var _ apikey.Resolver = (*APIKeyAuthStore)(nil)

// NewAPIKeyAuthStore constructs an API key resolver from a runtime pool.
func NewAPIKeyAuthStore(pool *Pool, options AccountSessionOptions) (*APIKeyAuthStore, error) {
	if pool == nil || pool.role != PoolRoleRuntime || pool.accountSessionDatabase == nil {
		return nil, ErrInvalidAPIKeyAuthStore
	}
	return newAPIKeyAuthStore(pool.accountSessionDatabase, options, pool.metrics)
}

func newAPIKeyAuthStore(
	database activityAccountSessionDatabase,
	options AccountSessionOptions,
	metrics *postgresPoolMetrics,
) (*APIKeyAuthStore, error) {
	if database == nil || !validAccountSessionOptions(options) {
		return nil, ErrInvalidAPIKeyAuthStore
	}
	return &APIKeyAuthStore{database: database, options: options, metrics: metrics}, nil
}

// ResolveAPIKey loads live API key authority and its stored digest verifier in one round trip.
func (store *APIKeyAuthStore) ResolveAPIKey(
	ctx context.Context,
	deploymentID deployment.ID,
	recoveryEpoch int64,
	keyID apikey.ID,
) (_ apikey.Resolved, found bool, resultErr error) {
	startedAt := time.Now()
	defer func() { store.observeOperation(postgresOperationAPIKeyResolve, startedAt, resultErr) }()
	if ctx == nil || store == nil || store.database == nil ||
		!validAccountSessionOptions(store.options) || !deploymentID.IsValid() ||
		recoveryEpoch <= 0 || !keyID.IsValid() {
		return apikey.Resolved{}, false, ErrInvalidAPIKeyAuthStore
	}
	tx, err := store.database.Begin(ctx)
	if err != nil || tx == nil {
		return apikey.Resolved{}, false, errors.Join(ErrResolveAPIKey, err)
	}
	closed := false
	defer func() {
		if !closed {
			resultErr = errors.Join(resultErr, rollbackAccountSessionTransaction(tx))
		}
	}()
	if err := tx.Exec(ctx, configureAccountSessionReadTransactionSQL,
		postgresTimeout(store.options.StatementTimeout), postgresTimeout(store.options.IdleTimeout)); err != nil {
		return apikey.Resolved{}, false, errors.Join(ErrResolveAPIKey, err)
	}
	resolved, err := scanResolvedAPIKey(tx.QueryRow(ctx, resolveAPIKeyAtSQL,
		deploymentID.String(), recoveryEpoch, keyID.String()))
	if errors.Is(err, pgx.ErrNoRows) {
		if commitErr := tx.Commit(ctx); commitErr != nil {
			return apikey.Resolved{}, false, errors.Join(ErrResolveAPIKey, commitErr)
		}
		closed = true
		return apikey.Resolved{}, false, nil
	}
	if err != nil {
		return apikey.Resolved{}, false, errors.Join(ErrResolveAPIKey, err)
	}
	if resolved.KeyID != keyID || resolved.Session.DeploymentID() != deploymentID ||
		resolved.Session.DeploymentRecoveryEpoch() != recoveryEpoch {
		return apikey.Resolved{}, false, errors.Join(ErrResolveAPIKey, ErrAPIKeyEvidence)
	}
	if err := tx.Commit(ctx); err != nil {
		return apikey.Resolved{}, false, errors.Join(ErrResolveAPIKey, err)
	}
	closed = true
	return resolved, true, nil
}

// TouchAPIKeyUsage updates mesh.api_key_usage when the 5-minute throttle window elapsed.
func (store *APIKeyAuthStore) TouchAPIKeyUsage(
	ctx context.Context,
	deploymentID deployment.ID,
	keyID apikey.ID,
) (resultErr error) {
	startedAt := time.Now()
	defer func() {
		store.observeOperation(postgresOperationAPIKeyTouchUsage, startedAt, resultErr)
	}()
	if ctx == nil || store == nil || store.database == nil ||
		!validAccountSessionOptions(store.options) || !deploymentID.IsValid() || !keyID.IsValid() {
		return ErrInvalidAPIKeyAuthStore
	}
	tx, err := store.database.BeginActivity(ctx)
	if err != nil || tx == nil {
		return errors.Join(ErrResolveAPIKey, err)
	}
	closed := false
	defer func() {
		if !closed {
			resultErr = errors.Join(resultErr, rollbackAccountSessionTransaction(tx))
		}
	}()
	if err := tx.Exec(ctx, configureAccountSessionTransactionSQL,
		postgresTimeout(store.options.StatementTimeout), postgresTimeout(store.options.IdleTimeout)); err != nil {
		return errors.Join(ErrResolveAPIKey, err)
	}
	var updated bool
	if err := tx.QueryRow(ctx, touchAPIKeyUsageSQL, deploymentID.String(), keyID.String()).Scan(&updated); err != nil {
		return errors.Join(ErrResolveAPIKey, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.Join(ErrResolveAPIKey, err)
	}
	closed = true
	return nil
}

func scanResolvedAPIKey(row accountSessionRow) (apikey.Resolved, error) {
	var sessionPublicID, deploymentPublicID, principalPublicID, subjectPublicID, workspacePublicID string
	var apiKeyPublicID, digestAlgorithm, digestKeyID, access string
	var digestRaw []byte
	var authenticationTime, idleExpiresAt, absoluteExpiresAt, resolvedAt time.Time
	var lastUsedAt *time.Time
	var acr *string
	var amr []string
	var sessionVersion, principalGeneration, accountGeneration, providerGeneration, recoveryEpoch int64
	err := row.Scan(
		&sessionPublicID, &deploymentPublicID, &principalPublicID, &subjectPublicID,
		&workspacePublicID, &authenticationTime, &acr, &amr, &sessionVersion,
		&principalGeneration, &accountGeneration, &providerGeneration, &recoveryEpoch,
		&idleExpiresAt, &absoluteExpiresAt, &apiKeyPublicID,
		&digestAlgorithm, &digestKeyID, &digestRaw, &lastUsedAt, &access, &resolvedAt,
	)
	if err != nil {
		return apikey.Resolved{}, err
	}
	return buildResolvedAPIKey(resolvedAPIKeyFields{
		sessionPublicID: sessionPublicID, deploymentPublicID: deploymentPublicID,
		principalPublicID: principalPublicID, subjectPublicID: subjectPublicID,
		workspacePublicID: workspacePublicID, apiKeyPublicID: apiKeyPublicID,
		digestAlgorithm: digestAlgorithm, digestKeyID: digestKeyID, digestRaw: digestRaw,
		authenticationTime: authenticationTime, idleExpiresAt: idleExpiresAt,
		absoluteExpiresAt: absoluteExpiresAt, resolvedAt: resolvedAt, lastUsedAt: lastUsedAt,
		acr: acr, amr: amr, sessionVersion: sessionVersion,
		principalGeneration: principalGeneration, accountGeneration: accountGeneration,
		providerGeneration: providerGeneration, recoveryEpoch: recoveryEpoch, access: access,
	})
}

type resolvedAPIKeyFields struct {
	sessionPublicID, deploymentPublicID, principalPublicID, subjectPublicID, workspacePublicID string
	apiKeyPublicID, digestAlgorithm, digestKeyID, access                                       string
	digestRaw                                                                                  []byte
	authenticationTime, idleExpiresAt, absoluteExpiresAt, resolvedAt                           time.Time
	lastUsedAt                                                                                 *time.Time
	acr                                                                                        *string
	amr                                                                                        []string
	sessionVersion, principalGeneration, accountGeneration, providerGeneration, recoveryEpoch  int64
}

func buildResolvedAPIKey(fields resolvedAPIKeyFields) (apikey.Resolved, error) {
	if fields.resolvedAt.IsZero() || fields.digestAlgorithm != apikey.DigestAlgorithmHMACSHA256V1 ||
		len(fields.digestRaw) != sha256.Size || !apikey.Access(fields.access).IsValid() {
		return apikey.Resolved{}, ErrAPIKeyEvidence
	}
	keyID, err := apikey.ParseID(fields.apiKeyPublicID)
	if err != nil {
		return apikey.Resolved{}, ErrAPIKeyEvidence
	}
	digestKeyID, err := apikey.NewDigestKeyID(fields.digestKeyID)
	if err != nil {
		return apikey.Resolved{}, ErrAPIKeyEvidence
	}
	var digestBytes [sha256.Size]byte
	copy(digestBytes[:], fields.digestRaw)
	digest, err := apikey.NewDigest(digestKeyID, digestBytes)
	if err != nil {
		return apikey.Resolved{}, ErrAPIKeyEvidence
	}
	session, err := buildAPIKeySession(fields, keyID)
	if err != nil {
		return apikey.Resolved{}, err
	}
	var lastUsedCopy *time.Time
	if fields.lastUsedAt != nil {
		utc := fields.lastUsedAt.UTC()
		lastUsedCopy = &utc
	}
	return apikey.Resolved{
		Session:    session,
		KeyID:      keyID,
		Digest:     digest,
		LastUsedAt: lastUsedCopy,
		ResolvedAt: fields.resolvedAt.UTC(),
	}, nil
}

func buildAPIKeySession(fields resolvedAPIKeyFields, keyID apikey.ID) (accountsession.Session, error) {
	sessionID, err := accountsession.ParseID(fields.sessionPublicID)
	if err != nil {
		return accountsession.Session{}, ErrAPIKeyEvidence
	}
	deploymentID, err := deployment.ParseID(fields.deploymentPublicID)
	if err != nil {
		return accountsession.Session{}, ErrAPIKeyEvidence
	}
	principalID, err := identity.ParsePrincipalID(fields.principalPublicID)
	if err != nil {
		return accountsession.Session{}, ErrAPIKeyEvidence
	}
	subjectID, err := accountsession.ParseIdentitySubjectID(fields.subjectPublicID)
	if err != nil {
		return accountsession.Session{}, ErrAPIKeyEvidence
	}
	workspaceID, err := workspace.ParseID(fields.workspacePublicID)
	if err != nil {
		return accountsession.Session{}, ErrAPIKeyEvidence
	}
	acrValue := ""
	if fields.acr != nil {
		acrValue = *fields.acr
	}
	session, err := accountsession.NewSession(accountsession.Params{
		ID: sessionID, Kind: accountsession.KindAPIKey, APIKeyID: publicid.ID(keyID),
		APIKeyMayWrite: apikey.Access(fields.access) == apikey.AccessReadWrite,
		DeploymentID:   deploymentID, PrincipalID: principalID, IdentitySubjectID: subjectID,
		LoginWorkspaceID: workspaceID, HasLoginWorkspace: true,
		AuthenticationTime: fields.authenticationTime, ACR: acrValue, AMR: fields.amr,
		Version: fields.sessionVersion, PrincipalAuthorityGeneration: fields.principalGeneration,
		AccountSessionGeneration: fields.accountGeneration, ProviderGeneration: fields.providerGeneration,
		DeploymentRecoveryEpoch: fields.recoveryEpoch,
		IdleExpiresAt:           fields.idleExpiresAt, AbsoluteExpiresAt: fields.absoluteExpiresAt,
	})
	if err != nil {
		return accountsession.Session{}, ErrAPIKeyEvidence
	}
	return session, nil
}

func (store *APIKeyAuthStore) observeOperation(op postgresOperation, startedAt time.Time, err error) {
	if store != nil && store.metrics != nil {
		store.metrics.observeOperation(op, time.Since(startedAt), err)
	}
}
