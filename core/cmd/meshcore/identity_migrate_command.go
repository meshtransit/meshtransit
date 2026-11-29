package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/jackc/pgx/v5"

	"meshtransit.net/core/internal/adapter/meshpass"
	postgresadapter "meshtransit.net/core/internal/adapter/postgres"
	"meshtransit.net/core/internal/platform/buildinfo"
	"meshtransit.net/core/internal/platform/config"
	"meshtransit.net/core/internal/platform/observability"
	"meshtransit.net/core/internal/platform/selfhost"
)

// identityMigrateLockKey serialises "meshcore identity migrate" runs over
// all three steps (Dex schema, password sign-in storage, grants).
const identityMigrateLockKey int64 = 0x6d74696473746f72

// runIdentityMigrate migrates the identity broker's database (Dex and the
// password sign-in storage) and grants its runtime role, as the identity
// migrator (meshcore setup migrate and the chart's Job).
func runIdentityMigrate(ctx context.Context, lookup config.LookupFunc, output, errorOutput io.Writer) int {
	logger, err := observability.NewLogger(errorOutput, slog.LevelInfo)
	if err != nil {
		return 1
	}
	migration, err := config.LoadMigration(lookup)
	if err != nil {
		logger.ErrorContext(ctx, "identity migrate failed", "error_code", "invalid_migration_configuration", "error", err)
		return 1
	}
	if err := migrateIdentityDatabase(ctx, migration, logger); err != nil {
		logger.ErrorContext(ctx, "identity migrate failed", "error_code", "identity_migration_failure", "error", err)
		return 1
	}
	return writeInstallReport(output, map[string]any{"operation": "identity migrate", "migrated": true})
}

// migrateIdentityDatabase migrates the broker's schema and the password
// sign-in storage, then grants the runtime login, holding one session lock
// so two runs never interleave.
func migrateIdentityDatabase(ctx context.Context, migration config.MigrationConfig, logger *slog.Logger) error {
	options := postgresadapter.MigrationOptions{
		Address: migration.PostgreSQL.Address, Database: migration.PostgreSQL.Database,
		User: migration.PostgreSQL.User, PasswordFile: migration.PostgreSQL.PasswordFile,
		CAFile: migration.PostgreSQL.CAFile, ConnectTimeout: migration.ConnectTimeout,
		LockTimeout: migration.LockTimeout, StatementTimeout: migration.StatementTimeout,
		Actor: migration.Actor, CodeRelease: buildinfo.Release(),
	}
	return postgresadapter.WithIdentityMigrationConnection(ctx, options, "meshcore-identity-migrate",
		func(connection *pgx.Conn) (resultErr error) {
			if _, err := connection.Exec(ctx, `SET lock_timeout = '120s'`); err != nil {
				return err
			}
			if _, err := connection.Exec(ctx, `SELECT pg_catalog.pg_advisory_lock($1)`, identityMigrateLockKey); err != nil {
				return fmt.Errorf("identity migration lock: %w", err)
			}
			defer func() {
				_, err := connection.Exec(context.WithoutCancel(ctx), `SELECT pg_catalog.pg_advisory_unlock($1)`,
					identityMigrateLockKey)
				resultErr = errors.Join(resultErr, err)
			}()
			if err := migrateIdentityStorage(ctx, migration, logger); err != nil {
				return fmt.Errorf("identity broker schema: %w", err)
			}
			// Password sign-in storage (design §15), in the same database.
			if _, err := meshpass.Migrate(ctx, connection); err != nil {
				return fmt.Errorf("password sign-in storage: %w", err)
			}
			if err := meshpass.GrantRuntime(ctx, connection, selfhost.IdentityRuntimeRole); err != nil {
				return fmt.Errorf("password sign-in grants: %w", err)
			}
			if err := postgresadapter.GrantIdentityRuntime(ctx, options, selfhost.IdentityRuntimeRole); err != nil {
				return fmt.Errorf("identity broker grants: %w", err)
			}
			return nil
		})
}
