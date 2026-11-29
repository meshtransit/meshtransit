// Package meshpass stores email-and-password sign-in for the identity
// broker (design §11, §15): accounts, one-time tokens and codes, failure
// counters, the mail outbox and credential events. It lives in the broker's
// own database, in schema meshpass, next to Dex's tables.
package meshpass

import (
	"context"
	"crypto/sha256"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"

	"github.com/jackc/pgx/v5"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// migrationLockKey serialises every meshpass migration (a constant shared by
// all replicas and Jobs; "meshpass" in ASCII).
const migrationLockKey int64 = 0x6d65736870617373

var (
	// ErrMigration reports a migration that could not be applied.
	ErrMigration = errors.New("meshpass migration failed")

	migrationName = regexp.MustCompile(`^([0-9]{4})_[a-z0-9_]+\.sql$`)
)

type migration struct {
	version int
	name    string
	sql     string
	digest  [sha256.Size]byte
}

// migrations lists the embedded migrations in version order.
func migrations() ([]migration, error) {
	entries, err := fs.ReadDir(migrationFiles, "migrations")
	if err != nil {
		return nil, errors.Join(ErrMigration, err)
	}
	result := make([]migration, 0, len(entries))
	for _, entry := range entries {
		match := migrationName.FindStringSubmatch(entry.Name())
		if match == nil {
			return nil, fmt.Errorf("%w: unexpected file %s", ErrMigration, entry.Name())
		}
		version, _ := strconv.Atoi(match[1])
		contents, err := fs.ReadFile(migrationFiles, "migrations/"+entry.Name())
		if err != nil {
			return nil, errors.Join(ErrMigration, err)
		}
		result = append(result, migration{version: version, name: entry.Name(), sql: string(contents),
			digest: sha256.Sum256(contents)})
	}
	sort.Slice(result, func(left, right int) bool { return result[left].version < result[right].version })
	for index, each := range result {
		if each.version != index+1 {
			return nil, fmt.Errorf("%w: versions must run 1..n without gaps", ErrMigration)
		}
	}
	return result, nil
}

// Migrate applies every embedded migration the database lacks, each in its
// own transaction (with lock and statement timeouts), under one session
// advisory lock, as the role that owns schema meshpass (the identity
// migrator). An applied file whose digest changed, or a database version the
// binary does not know, is refused. It returns the schema version.
func Migrate(ctx context.Context, connection *pgx.Conn) (_ int, resultErr error) {
	if ctx == nil || connection == nil {
		return 0, ErrMigration
	}
	all, err := migrations()
	if err != nil {
		return 0, err
	}
	// Wait for another migration at most a minute, never forever.
	if _, err := connection.Exec(ctx, `SET lock_timeout = '60s'`); err != nil {
		return 0, errors.Join(ErrMigration, err)
	}
	if _, err := connection.Exec(ctx, `SELECT pg_catalog.pg_advisory_lock($1)`, migrationLockKey); err != nil {
		return 0, errors.Join(ErrMigration, err)
	}
	defer func() {
		_, err := connection.Exec(context.WithoutCancel(ctx), `SELECT pg_catalog.pg_advisory_unlock($1)`,
			migrationLockKey)
		resultErr = errors.Join(resultErr, err)
	}()
	if _, err := connection.Exec(ctx, `CREATE SCHEMA IF NOT EXISTS meshpass;
CREATE TABLE IF NOT EXISTS meshpass.schema_migration (
    version INTEGER PRIMARY KEY CHECK (version > 0),
    name TEXT NOT NULL,
    sha256 BYTEA NOT NULL CHECK (pg_catalog.octet_length(sha256) = 32),
    applied_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now()
);
REVOKE ALL ON SCHEMA meshpass FROM PUBLIC;
REVOKE ALL ON meshpass.schema_migration FROM PUBLIC;`); err != nil {
		return 0, errors.Join(ErrMigration, err)
	}
	// The functions run as the schema's owner: it must be the migrating role,
	// not a schema someone created beforehand.
	var owned bool
	if err := connection.QueryRow(ctx, `SELECT n.nspowner = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = current_user)
FROM pg_catalog.pg_namespace AS n WHERE n.nspname = 'meshpass'`).Scan(&owned); err != nil || !owned {
		return 0, fmt.Errorf("%w: schema meshpass is not owned by the migrating role", ErrMigration)
	}
	if err := checkAppliedMigrations(ctx, connection, all); err != nil {
		return 0, err
	}
	current := 0
	for _, each := range all {
		applied, err := applyMigration(ctx, connection, each)
		if err != nil {
			return current, err
		}
		if applied || each.version > current {
			current = each.version
		}
	}
	return current, nil
}

func applyMigration(ctx context.Context, connection *pgx.Conn, each migration) (bool, error) {
	tx, err := connection.Begin(ctx)
	if err != nil {
		return false, errors.Join(ErrMigration, err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('lock_timeout', '5s', TRUE),
 pg_catalog.set_config('statement_timeout', '60s', TRUE)`); err != nil {
		return false, errors.Join(ErrMigration, err)
	}
	var done bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM meshpass.schema_migration WHERE version = $1)`,
		each.version).Scan(&done); err != nil {
		return false, errors.Join(ErrMigration, err)
	}
	if done {
		return false, nil
	}
	if _, err := tx.Exec(ctx, each.sql); err != nil {
		return false, fmt.Errorf("%w: %s: %w", ErrMigration, each.name, err)
	}
	if err := closeToPublic(ctx, tx); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO meshpass.schema_migration (version, name, sha256) VALUES ($1, $2, $3)`,
		each.version, each.name, each.digest[:]); err != nil {
		return false, errors.Join(ErrMigration, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return false, errors.Join(ErrMigration, err)
	}
	return true, nil
}

// checkAppliedMigrations refuses an applied migration this binary does not
// have, or whose file changed after it ran.
func checkAppliedMigrations(ctx context.Context, connection *pgx.Conn, all []migration) error {
	rows, err := connection.Query(ctx, `SELECT version, sha256 FROM meshpass.schema_migration ORDER BY version`)
	if err != nil {
		return errors.Join(ErrMigration, err)
	}
	applied, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (migration, error) {
		var each migration
		var digest []byte
		err := row.Scan(&each.version, &digest)
		copy(each.digest[:], digest)
		return each, err
	})
	if err != nil {
		return errors.Join(ErrMigration, err)
	}
	for _, each := range applied {
		if each.version > len(all) {
			return fmt.Errorf("%w: the database has version %d, newer than this binary", ErrMigration, each.version)
		}
		if all[each.version-1].digest != each.digest {
			return fmt.Errorf("%w: migration %d changed after it ran", ErrMigration, each.version)
		}
	}
	return nil
}

// closeToPublic revokes PUBLIC from everything in schema meshpass (PUBLIC
// may execute a new function by default, and that default cannot be revoked
// per schema) and fails if any PUBLIC grant is left.
func closeToPublic(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `REVOKE ALL ON ALL FUNCTIONS IN SCHEMA meshpass FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA meshpass FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA meshpass FROM PUBLIC;
REVOKE ALL ON SCHEMA meshpass FROM PUBLIC;`); err != nil {
		return errors.Join(ErrMigration, err)
	}
	var open int
	if err := tx.QueryRow(ctx, `SELECT
    (SELECT pg_catalog.count(*) FROM pg_catalog.pg_proc AS p WHERE p.pronamespace = 'meshpass'::regnamespace
        AND pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE'))
  + (SELECT pg_catalog.count(*) FROM pg_catalog.pg_class AS c WHERE c.relnamespace = 'meshpass'::regnamespace
        AND c.relkind IN ('r', 'S', 'v') AND (
            pg_catalog.has_table_privilege('public', c.oid, 'SELECT')
            OR pg_catalog.has_table_privilege('public', c.oid, 'INSERT')
            OR pg_catalog.has_table_privilege('public', c.oid, 'UPDATE')
            OR pg_catalog.has_table_privilege('public', c.oid, 'DELETE')))`).Scan(&open); err != nil {
		return errors.Join(ErrMigration, err)
	}
	if open != 0 {
		return fmt.Errorf("%w: %d meshpass objects are open to PUBLIC", ErrMigration, open)
	}
	return nil
}
