package postgres

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"meshtransit.net/core/internal/domain/identity/accountsession"
)

// #nosec G101 -- PostgreSQL GUC configuration SQL, not a credential.
const setActorCredentialContextSQL = `SELECT
    pg_catalog.set_config('mesh.actor_credential_kind', $1, TRUE),
    pg_catalog.set_config('mesh.actor_credential_public_id', $2, TRUE),
    pg_catalog.set_config('mesh.actor_credential_source', '', TRUE)`

// beginPoolTxWithActorCredential starts a pgx transaction and, for read-write
// transactions carrying a verified API key credential in ctx, propagates the
// transaction-local GUCs consumed by mesh_audit.append_authority_evidence.
func beginPoolTxWithActorCredential(
	ctx context.Context,
	pool *pgxpool.Pool,
	options pgx.TxOptions,
) (pgx.Tx, error) {
	tx, err := pool.BeginTx(ctx, options)
	if err != nil {
		return nil, err
	}
	if options.AccessMode == pgx.ReadOnly {
		return tx, nil
	}
	kind, credID, ok := accountsession.ActorCredential(ctx)
	if !ok {
		return tx, nil
	}
	if _, err := tx.Exec(ctx, setActorCredentialContextSQL, string(kind), credID.String()); err != nil {
		_ = tx.Rollback(context.WithoutCancel(ctx))
		return nil, err
	}
	return tx, nil
}
