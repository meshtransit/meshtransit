package postgres

import (
	"context"
	"errors"
	"regexp"

	"github.com/jackc/pgx/v5"
	"meshtransit.net/core/internal/domain/publicid"
)

const resolveTenantDisplayCodeSQL = `SELECT mesh_ops.resolve_tenant_display_code_v1($1::TEXT,$2::TEXT)::TEXT`

// ErrTenantDisplayCodeStore reports an unusable store or a failed lookup.
var ErrTenantDisplayCodeStore = errors.New("postgres tenant display code lookup failed")

var tenantDisplayCode = regexp.MustCompile(`^[0-9]{12}$`)

// TenantDisplayCodeStore turns the 12-digit Workspace or Network ID people
// see into the tenant's public ID (schema 334), on the runtime pool.
type TenantDisplayCodeStore struct {
	database accountSessionDatabase
	options  AccountSessionOptions
}

// NewTenantDisplayCodeStore uses the runtime pool.
func NewTenantDisplayCodeStore(pool *Pool, options AccountSessionOptions) (*TenantDisplayCodeStore, error) {
	if pool == nil || pool.role != PoolRoleRuntime || pool.workspaceRenameDatabase == nil ||
		!validAccountSessionOptions(options) {
		return nil, ErrTenantDisplayCodeStore
	}
	return &TenantDisplayCodeStore{database: pool.workspaceRenameDatabase, options: options}, nil
}

// Resolve returns the public ID behind a Workspace ("workspace") or Network
// ("network") display code; found is false for an unknown code.
func (store *TenantDisplayCodeStore) Resolve(ctx context.Context, kind, code string) (
	_ publicid.ID, found bool, resultErr error) {
	if ctx == nil || store == nil || store.database == nil || (kind != "workspace" && kind != "network") ||
		!tenantDisplayCode.MatchString(code) {
		return publicid.ID{}, false, ErrTenantDisplayCodeStore
	}
	tx, err := store.database.Begin(ctx)
	if err != nil || tx == nil {
		return publicid.ID{}, false, errors.Join(ErrTenantDisplayCodeStore, err)
	}
	defer func() {
		if err := rollbackAccountSessionTransaction(tx); err != nil {
			resultErr = errors.Join(resultErr, ErrTenantDisplayCodeStore)
		}
	}()
	if err := tx.Exec(ctx, configureAccountSessionTransactionSQL,
		postgresTimeout(store.options.StatementTimeout), postgresTimeout(store.options.IdleTimeout)); err != nil {
		return publicid.ID{}, false, errors.Join(ErrTenantDisplayCodeStore, err)
	}
	var encoded *string
	if err := tx.QueryRow(ctx, resolveTenantDisplayCodeSQL, kind, code).Scan(&encoded); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return publicid.ID{}, false, nil
		}
		return publicid.ID{}, false, errors.Join(ErrTenantDisplayCodeStore, err)
	}
	if encoded == nil {
		return publicid.ID{}, false, nil
	}
	id, err := publicid.Parse(*encoded)
	if err != nil {
		return publicid.ID{}, false, ErrTenantDisplayCodeStore
	}
	return id, true, nil
}
