package postgres

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"

	"meshtransit.net/core/internal/domain/deployment"
	"meshtransit.net/core/internal/domain/identity/signin"
)

// readIdentityConnectorsSQL reads the deployment's providers (schema 337)
// as one JSON array: the runtime transaction reads a single row.
const readIdentityConnectorsSQL = `SELECT COALESCE(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
    'provider_id', connector.provider_public_id::TEXT, 'connector_id', connector.connector_id,
    'kind', connector.connector_kind, 'upstream_digest', pg_catalog.encode(connector.upstream_digest, 'hex'),
    'state', connector.state)), '[]'::JSONB)::TEXT
FROM mesh_ops.read_identity_connectors_v1($1::UUID) AS connector`

// ErrIdentityConnectorRead reports an unusable store or a failed read.
var ErrIdentityConnectorRead = errors.New("postgres identity connector read failed")

// IdentityConnectorReadStore reads the deployment's identity providers for
// Core's start-up connector check, on the runtime pool.
type IdentityConnectorReadStore struct {
	database accountSessionDatabase
	options  AccountSessionOptions
}

// NewIdentityConnectorReadStore uses the runtime pool.
func NewIdentityConnectorReadStore(pool *Pool, options AccountSessionOptions) (*IdentityConnectorReadStore, error) {
	if pool == nil || pool.role != PoolRoleRuntime || pool.workspaceRenameDatabase == nil ||
		!validAccountSessionOptions(options) {
		return nil, ErrIdentityConnectorRead
	}
	return &IdentityConnectorReadStore{database: pool.workspaceRenameDatabase, options: options}, nil
}

type storedConnectorRow struct {
	ProviderID     string  `json:"provider_id"`
	ConnectorID    *string `json:"connector_id"`
	Kind           *string `json:"kind"`
	UpstreamDigest *string `json:"upstream_digest"`
	State          string  `json:"state"`
}

// Read returns every provider of the deployment.
func (store *IdentityConnectorReadStore) Read(ctx context.Context, deploymentID deployment.ID) (
	_ []signin.StoredProvider, resultErr error) {
	if ctx == nil || store == nil || store.database == nil || !deploymentID.IsValid() {
		return nil, ErrIdentityConnectorRead
	}
	tx, err := store.database.Begin(ctx)
	if err != nil || tx == nil {
		return nil, errors.Join(ErrIdentityConnectorRead, err)
	}
	defer func() {
		if err := rollbackAccountSessionTransaction(tx); err != nil {
			resultErr = errors.Join(resultErr, ErrIdentityConnectorRead)
		}
	}()
	if err := tx.Exec(ctx, configureAccountSessionTransactionSQL,
		postgresTimeout(store.options.StatementTimeout), postgresTimeout(store.options.IdleTimeout)); err != nil {
		return nil, errors.Join(ErrIdentityConnectorRead, err)
	}
	var encoded string
	if err := tx.QueryRow(ctx, readIdentityConnectorsSQL, deploymentID.String()).Scan(&encoded); err != nil {
		return nil, errors.Join(ErrIdentityConnectorRead, err)
	}
	return decodeStoredConnectors(encoded)
}

func decodeStoredConnectors(encoded string) ([]signin.StoredProvider, error) {
	var rows []storedConnectorRow
	if err := json.Unmarshal([]byte(encoded), &rows); err != nil {
		return nil, ErrIdentityConnectorRead
	}
	providers := make([]signin.StoredProvider, 0, len(rows))
	for _, row := range rows {
		provider := signin.StoredProvider{ProviderID: row.ProviderID, Active: row.State == "active"}
		if row.ConnectorID != nil && row.Kind != nil && row.UpstreamDigest != nil {
			digest, err := hex.DecodeString(*row.UpstreamDigest)
			if err != nil {
				return nil, ErrIdentityConnectorRead
			}
			provider.ConnectorID, provider.Kind, provider.UpstreamDigest = *row.ConnectorID, signin.Kind(*row.Kind), digest
		}
		providers = append(providers, provider)
	}
	return providers, nil
}
