package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"

	postgresadapter "meshtransit.net/core/internal/adapter/postgres"
	"meshtransit.net/core/internal/platform/buildinfo"
	"meshtransit.net/core/internal/platform/config"
	"meshtransit.net/core/internal/platform/observability"
)

type identityConnectorsOutput struct {
	Operation   string                           `json:"operation"`
	Committed   bool                             `json:"committed"`
	Adopted     bool                             `json:"adopted"`
	RoutesAdded int64                            `json:"routes_added"`
	Connectors  []identityConnectorsOutputRecord `json:"connectors"`
}

type identityConnectorsOutputRecord struct {
	Connector string `json:"connector_id"`
	Provider  string `json:"provider_id"`
	Client    string `json:"client_id"`
	Created   bool   `json:"created"`
}

// runIdentityConnectors ensures the broker's sign-in connectors in Core's
// database (schema 337). It loads the api-role configuration and the login
// profile, whose provider and client are the template and whose connector
// must be the broker's OIDC connector, the broker's connector settings (the
// OIDC connector variables and MESHTRANSIT_IDENTITY_CONNECTORS_FILE) and the
// migration credentials. "check" runs the
// provider step and rolls back; "apply" commits and adds the routes. The
// output names each connector's provider and client for the login profile.
func runIdentityConnectors(ctx context.Context, operation string, lookup config.LookupFunc,
	output, errorOutput io.Writer) int {
	logger, err := observability.NewLogger(errorOutput, slog.LevelInfo)
	if err != nil {
		return 1
	}
	fail := func(code string) int {
		logger.ErrorContext(ctx, "identity connectors failed", "error_code", code)
		return 1
	}
	if operation != "check" && operation != "apply" {
		return fail("invalid_identity_connectors_operation")
	}
	processConfig, err := config.Load(lookup)
	if err != nil || processConfig.PrivateLogin == nil {
		return fail("invalid_identity_connectors_configuration")
	}
	profile, err := processConfig.PrivateLogin.Load(ctx, processConfig)
	if err != nil {
		return fail("private_login_configuration_failure")
	}
	connectorPlan, err := config.LoadIdentityConnectorPlan(lookup)
	if err != nil {
		return fail("identity_connector_plan_unavailable")
	}
	route := profile.Route()
	if connectorPlan.Template.ID() != route.ConnectorID() {
		return fail("identity_connector_template_mismatch")
	}
	migrationConfig, err := config.LoadMigration(lookup)
	if err != nil {
		return fail("invalid_migration_configuration")
	}
	report, err := postgresadapter.EnsureIdentityConnectors(ctx, postgresadapter.MigrationOptions{
		Address: migrationConfig.PostgreSQL.Address, Database: migrationConfig.PostgreSQL.Database,
		User: migrationConfig.PostgreSQL.User, PasswordFile: migrationConfig.PostgreSQL.PasswordFile,
		CAFile: migrationConfig.PostgreSQL.CAFile, ConnectTimeout: migrationConfig.ConnectTimeout,
		LockTimeout: migrationConfig.LockTimeout, StatementTimeout: migrationConfig.StatementTimeout,
		Actor: migrationConfig.Actor, CodeRelease: buildinfo.Release(),
	}, postgresadapter.IdentityConnectorPlan{
		Deployment: route.DeploymentID(), Issuer: route.Issuer(), Template: route.ProviderID(),
		TemplateClient: route.ClientID(), TemplateConnector: connectorPlan.Template, Connectors: connectorPlan.Connectors,
	}, operation == "apply")
	if err != nil {
		logger.ErrorContext(ctx, "identity connectors failed", "error_code", "identity_connectors_failure",
			"error", err)
		return 1
	}
	result := identityConnectorsOutput{Operation: operation, Committed: operation == "apply",
		Adopted: report.Adopted, RoutesAdded: report.RoutesAdded}
	for _, provider := range report.Providers {
		result.Connectors = append(result.Connectors, identityConnectorsOutputRecord{
			Connector: provider.Connector, Provider: provider.Provider.String(), Client: provider.Client.String(),
			Created: provider.Created,
		})
	}
	if err := json.NewEncoder(output).Encode(result); err != nil {
		return fail("identity_connectors_output_failure")
	}
	return 0
}
