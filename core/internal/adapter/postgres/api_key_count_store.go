package postgres

import (
	"context"
	"errors"
	"time"

	"meshtransit.net/core/internal/domain/deployment"
)

const (
	// #nosec G101 -- SQL text naming a count function, not a credential.
	countLiveAPIKeysSQL = `SELECT mesh_ops.count_live_api_keys_v1($1::UUID)`
	apiKeyCountTimeout  = 2 * time.Second
)

// ErrAPIKeyCount reports a failed or invalid live API key count.
var ErrAPIKeyCount = errors.New("postgres: live API key count failed")

// APIKeyCountStore counts the Deployment's live personal API keys for the
// meshtransit_api_keys_active gauge, through the worker pool.
type APIKeyCountStore struct {
	database outboxDatabase
}

// NewAPIKeyCountStore uses the worker pool.
func NewAPIKeyCountStore(pool *Pool) (*APIKeyCountStore, error) {
	if pool == nil || pool.role != PoolRoleWorker || pool.outboxDatabase == nil {
		return nil, ErrAPIKeyCount
	}
	return &APIKeyCountStore{database: pool.outboxDatabase}, nil
}

// CountLive reads the number of live keys in one read-only transaction.
func (store *APIKeyCountStore) CountLive(ctx context.Context, installation deployment.ID) (_ int64, resultErr error) {
	if ctx == nil || store == nil || store.database == nil || !installation.IsValid() {
		return 0, ErrAPIKeyCount
	}
	transaction, err := store.database.Begin(ctx, true)
	if err != nil || transaction == nil {
		return 0, errors.Join(ErrAPIKeyCount, err)
	}
	defer func() { resultErr = errors.Join(resultErr, rollbackOutboxTransaction(transaction)) }()
	timeout := postgresTimeout(apiKeyCountTimeout)
	if err := transaction.Exec(ctx, configureAuthTransactionSQL, timeout, "2000", timeout); err != nil {
		return 0, errors.Join(ErrAPIKeyCount, err)
	}
	var count int64
	if err := transaction.QueryRow(ctx, countLiveAPIKeysSQL, installation.String()).Scan(&count); err != nil {
		return 0, errors.Join(ErrAPIKeyCount, err)
	}
	if count < 0 {
		return 0, ErrAPIKeyCount
	}
	return count, nil
}

// maxDigestKeyCounts bounds the per-key answer (schema 336).
const maxDigestKeyCounts = 128

// CountLiveByDigestKey reads the live keys per digest key ID (schema 336).
func (store *APIKeyCountStore) CountLiveByDigestKey(ctx context.Context, installation deployment.ID) (
	_ map[string]int64, resultErr error) {
	if ctx == nil || store == nil || store.database == nil || !installation.IsValid() {
		return nil, ErrAPIKeyCount
	}
	transaction, err := store.database.Begin(ctx, true)
	if err != nil || transaction == nil {
		return nil, errors.Join(ErrAPIKeyCount, err)
	}
	defer func() { resultErr = errors.Join(resultErr, rollbackOutboxTransaction(transaction)) }()
	timeout := postgresTimeout(apiKeyCountTimeout)
	if err := transaction.Exec(ctx, configureAuthTransactionSQL, timeout, "2000", timeout); err != nil {
		return nil, errors.Join(ErrAPIKeyCount, err)
	}
	var document string
	if err := transaction.QueryRow(ctx, `SELECT COALESCE(pg_catalog.jsonb_object_agg(digest_key_id, live), '{}')::TEXT
FROM mesh_ops.count_live_api_keys_by_digest_key_v1($1::UUID)`, installation.String()).Scan(&document); err != nil {
		return nil, errors.Join(ErrAPIKeyCount, err)
	}
	counts := map[string]int64{}
	if err := decodeIdentityCatalogJSON([]byte(document), &counts); err != nil || len(counts) > maxDigestKeyCounts {
		return nil, ErrAPIKeyCount
	}
	for keyID, count := range counts {
		if keyID == "" || len(keyID) > 128 || count < 0 {
			return nil, ErrAPIKeyCount
		}
	}
	return counts, nil
}
