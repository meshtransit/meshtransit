package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// errNoConnectorRoutes ends the batches: no Workspace needs a route.
var errNoConnectorRoutes = errors.New("no connector routes to add")

// ensureConnectorRoutes gives every Workspace with an active route to the
// template a route to the connector's provider, through its copy of the
// client, one batch per transaction. A Workspace whose admin chose its sign-in
// methods gets the route suspended. Each route takes the Workspace's next
// free priority (the active-priority index allows one route per priority).
func ensureConnectorRoutes(ctx context.Context, options MigrationOptions, plan IdentityConnectorPlan,
	provider IdentityConnectorProvider) (int64, error) {
	var total int64
	for {
		var added int64
		err := withMigrationTransaction(ctx, options, "meshcore-identity-connector-routes", true,
			func(tx pgx.Tx) error {
				var err error
				added, err = addConnectorRouteBatch(ctx, tx, plan, provider)
				return err
			})
		if errors.Is(err, errNoConnectorRoutes) {
			return total, nil
		}
		total += added
		if err != nil || added < identityConnectorRouteBatch {
			return total, err
		}
	}
}

func addConnectorRouteBatch(ctx context.Context, tx pgx.Tx, plan IdentityConnectorPlan,
	provider IdentityConnectorProvider) (int64, error) {
	ids, err := newBootstrapChange(ctx, tx)
	if err != nil {
		return 0, err
	}
	// The provider row first (the authority lock order: provider, then
	// Workspaces and their routes in ID order); each batch is one more
	// version of it.
	var version int64
	if err := tx.QueryRow(ctx, `UPDATE mesh.identity_provider AS p SET version = p.version + 1, updated_at = pg_catalog.now()
FROM mesh.deployment AS d
WHERE d.id = p.deployment_id AND d.installation_public_id = $1::UUID AND p.public_id = $2::UUID
  AND p.state = 'active' AND p.deleted_at IS NULL
RETURNING p.version`, plan.Deployment.String(), provider.Provider.String()).Scan(&version); err != nil {
		return 0, connectorStoreError(err)
	}
	var added int64
	err = tx.QueryRow(ctx, connectorRouteBatchSQL, plan.Deployment.String(), plan.Template.String(),
		provider.Provider.String(), provider.Client.String(), identityConnectorRouteBatch).Scan(&added)
	if err != nil {
		return 0, connectorStoreError(err)
	}
	if added == 0 {
		// Nothing to record: roll the version bump back with the transaction.
		return 0, errNoConnectorRoutes
	}
	return added, appendSystemEvidence(ctx, tx, plan.Deployment.String(), ids, "identity_provider",
		"identity_provider.routes_added", version, provider.Provider,
		map[string]any{"connector_id": provider.Connector, "routes": added})
}

// connectorRouteBatchSQL adds up to $5 routes. It locks each candidate's
// template route: the Workspace sign-in method change (design §2.6) locks
// every route of its Workspace for update, so the two serialise and this
// sees a narrowing made at the same moment. (The migration role may only
// read Workspaces, so it cannot lock them.) A Workspace with no free
// priority left (the check allows 0 to 10000) is skipped.
const connectorRouteBatchSQL = `WITH target AS (
    SELECT p.deployment_id, p.id AS provider_id, c.id AS client_id
    FROM mesh.deployment d
    JOIN mesh.identity_provider p ON p.deployment_id = d.id
    JOIN mesh.identity_provider_client c ON c.deployment_id = p.deployment_id AND c.identity_provider_id = p.id
    WHERE d.installation_public_id = $1::UUID AND p.public_id = $3::UUID AND c.public_id = $4::UUID
), candidate AS (
    SELECT route.workspace_id, route.admission_mode, route.minimum_assurance,
        workspace.sign_in_methods_customized
    FROM target
    JOIN mesh.identity_provider AS template ON template.deployment_id = target.deployment_id
     AND template.public_id = $2::UUID
    JOIN mesh.workspace_identity_provider AS route ON route.deployment_id = template.deployment_id
     AND route.identity_provider_id = template.id AND route.state = 'active' AND route.deleted_at IS NULL
    JOIN mesh.workspace AS workspace ON workspace.deployment_id = route.deployment_id AND workspace.id = route.workspace_id
     AND workspace.deleted_at IS NULL
    WHERE NOT EXISTS (
        SELECT 1 FROM mesh.workspace_identity_provider AS existing
        WHERE existing.deployment_id = route.deployment_id AND existing.workspace_id = route.workspace_id
          AND existing.identity_provider_id = target.provider_id AND existing.deleted_at IS NULL)
      AND (SELECT pg_catalog.max(other.routing_priority) FROM mesh.workspace_identity_provider AS other
           WHERE other.deployment_id = route.deployment_id AND other.workspace_id = route.workspace_id) < 10000
    ORDER BY route.workspace_id
    LIMIT $5
    FOR SHARE OF route
), inserted AS (
    INSERT INTO mesh.workspace_identity_provider (
        public_id, deployment_id, workspace_id, identity_provider_id, identity_provider_client_id,
        admission_mode, minimum_assurance, routing_priority, state)
    SELECT pg_catalog.uuidv7(), target.deployment_id, candidate.workspace_id, target.provider_id, target.client_id,
        candidate.admission_mode, candidate.minimum_assurance,
        (SELECT pg_catalog.max(other.routing_priority) + 1 FROM mesh.workspace_identity_provider AS other
         WHERE other.deployment_id = target.deployment_id AND other.workspace_id = candidate.workspace_id),
        CASE WHEN candidate.sign_in_methods_customized THEN 'suspended' ELSE 'active' END
    FROM target CROSS JOIN candidate
    RETURNING 1
)
SELECT pg_catalog.count(*) FROM inserted`

// withMigrationTransaction runs work in one read-committed transaction as the
// migration role, with the configured lock and statement timeouts. With
// commit false the deferred constraints are forced and it rolls back.
func withMigrationTransaction(ctx context.Context, options MigrationOptions, application string, commit bool,
	work func(pgx.Tx) error) (resultErr error) {
	password, err := options.PasswordFile.Read()
	if err != nil {
		return errors.Join(ErrBootstrapUnavailable, err)
	}
	caPEM, err := options.CAFile.Read()
	if err != nil {
		return errors.Join(ErrBootstrapUnavailable, err)
	}
	connectionConfig, err := buildMigrationConnectionConfig(options, password, caPEM)
	if err != nil {
		return err
	}
	connectionConfig.RuntimeParams["application_name"] = application
	connection, err := connectDirect(ctx, connectionConfig)
	if err != nil {
		return errors.Join(ErrBootstrapUnavailable, err)
	}
	defer func() {
		closeContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), options.ConnectTimeout)
		defer cancel()
		resultErr = errors.Join(resultErr, connection.Close(closeContext))
	}()
	tx, err := connection.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return errors.Join(ErrBootstrapUnavailable, err)
	}
	defer func() {
		rollbackContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), options.ConnectTimeout)
		defer cancel()
		if rollbackErr := tx.Rollback(rollbackContext); rollbackErr != nil && !errors.Is(rollbackErr, pgx.ErrTxClosed) {
			resultErr = errors.Join(resultErr, rollbackErr)
		}
	}()
	if _, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('lock_timeout', $1, TRUE),
 pg_catalog.set_config('statement_timeout', $2, TRUE)`,
		postgresTimeoutValue(options.LockTimeout), postgresTimeoutValue(options.StatementTimeout)); err != nil {
		return errors.Join(ErrBootstrapUnavailable, err)
	}
	if err := work(tx); err != nil {
		return err
	}
	if !commit {
		if _, err := tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
			return errors.Join(ErrBootstrapConflict, err)
		}
		return nil
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.Join(ErrBootstrapUnavailable, ErrMigrationCommitUncertain, err)
	}
	return nil
}
