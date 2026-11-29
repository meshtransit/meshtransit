//go:build integration

package integration

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	postgresadapter "meshtransit.net/core/internal/adapter/postgres"
	"meshtransit.net/core/internal/domain/deployment"
	"meshtransit.net/core/internal/domain/identity/oidcauth"
	"meshtransit.net/core/internal/domain/identity/signin"
)

// assertIdentityConnectorProviders drives schema 337: each broker connector
// is its own identity provider. Everything runs in one transaction that is
// rolled back, so the commit-time evidence checks never see these rows.
func assertIdentityConnectorProviders(ctx context.Context, t *testing.T, admin *pgx.Conn) {
	t.Helper()
	tx, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	setIntegrationChange(ctx, t, tx, "01890f01-0000-7000-8000-000000003370")

	adoptLegacyConnector(ctx, t, tx)
	assertConnectorImmutable(ctx, t, tx)
	assertConnectorShape(ctx, t, tx)
	insertSiblingConnector(ctx, t, tx)
	expectConnectorState(ctx, t, tx, "a second github-v1 for the issuer", "23505", `INSERT INTO mesh.identity_provider (
    public_id, deployment_id, issuer, issuer_digest_algorithm, issuer_digest_key_id, issuer_digest, protocol,
    authority_kind, discovery_uri, jwks_uri, current_generation, recovery_state, state,
    connector_id, connector_kind, upstream_digest)
SELECT '01890f00-0000-7000-8000-000000003379', deployment_id, issuer, issuer_digest_algorithm, 'integration-dup',
    issuer_digest, protocol, authority_kind, discovery_uri, jwks_uri, 1, 'verified', 'active',
    'github-v1', 'github', pg_catalog.decode(pg_catalog.repeat('bb', 32), 'hex')
FROM mesh.identity_provider WHERE id = 601`)
	assertProvisionRoutesEveryConnector(ctx, t, tx)

	var noRecovery int
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.count(*) FROM pg_catalog.pg_constraint
WHERE conname = 'identity_link_request_no_approved_recovery_check'`).Scan(&noRecovery); err != nil {
		t.Fatal(err)
	}
	if noRecovery != 1 {
		t.Fatal("identity_link_request still allows approved_recovery")
	}
}

// adoptLegacyConnector claims the pre-337 provider row for its connector,
// exactly once.
func adoptLegacyConnector(ctx context.Context, t *testing.T, tx pgx.Tx) {
	t.Helper()
	var connector *string
	if err := tx.QueryRow(ctx, `SELECT connector_id FROM mesh.identity_provider WHERE id = 601`).
		Scan(&connector); err != nil {
		t.Fatal(err)
	}
	if connector != nil {
		t.Fatalf("legacy provider has connector %q before adoption, want none", *connector)
	}
	if _, err := tx.Exec(ctx, `UPDATE mesh.identity_provider
SET connector_id = 'google-v1', connector_kind = 'google', version = version + 1,
    upstream_digest = pg_catalog.decode(pg_catalog.repeat('aa', 32), 'hex')
WHERE id = 601`); err != nil {
		t.Fatalf("adopt the legacy provider: %v", err)
	}
}

func assertConnectorImmutable(ctx context.Context, t *testing.T, tx pgx.Tx) {
	t.Helper()
	for name, statement := range map[string]string{
		"re-point the connector":    `UPDATE mesh.identity_provider SET connector_id = 'github-v1' WHERE id = 601`,
		"change the connector kind": `UPDATE mesh.identity_provider SET connector_kind = 'oidc' WHERE id = 601`,
		"swap the upstream": `UPDATE mesh.identity_provider
SET upstream_digest = pg_catalog.decode(pg_catalog.repeat('cc', 32), 'hex') WHERE id = 601`,
		"clear the connector": `UPDATE mesh.identity_provider
SET connector_id = NULL, connector_kind = NULL, upstream_digest = NULL WHERE id = 601`,
		"move the issuer": `UPDATE mesh.identity_provider SET issuer = 'https://other.example.test', version = version + 1
WHERE id = 601`,
		"delete the provider": `DELETE FROM mesh.identity_provider WHERE id = 601`,
	} {
		expectConnectorState(ctx, t, tx, name, "MTI01", statement)
	}
}

func assertConnectorShape(ctx context.Context, t *testing.T, tx pgx.Tx) {
	t.Helper()
	insert := func(connector, kind, digest string) string {
		return `INSERT INTO mesh.identity_provider (
    public_id, deployment_id, issuer, issuer_digest_algorithm, issuer_digest_key_id, issuer_digest, protocol,
    authority_kind, discovery_uri, jwks_uri, current_generation, recovery_state, state,
    connector_id, connector_kind, upstream_digest)
SELECT '01890f00-0000-7000-8000-000000003378', deployment_id, issuer, issuer_digest_algorithm, 'integration-shape',
    issuer_digest, protocol, authority_kind, discovery_uri, jwks_uri, 1, 'verified', 'active',
    ` + connector + `, ` + kind + `, ` + digest + `
FROM mesh.identity_provider WHERE id = 601`
	}
	full := `pg_catalog.decode(pg_catalog.repeat('dd', 32), 'hex')`
	for name, statement := range map[string]string{
		"an upper-case connector ID":   insert(`'GitHub'`, `'github'`, full),
		"an unknown connector kind":    insert(`'gitlab-v1'`, `'gitlab'`, full),
		"a connector without a kind":   insert(`'gitlab-v1'`, `NULL`, full),
		"a connector without upstream": insert(`'gitlab-v1'`, `'github'`, `NULL`),
		"a short upstream digest": insert(`'gitlab-v1'`, `'github'`,
			`pg_catalog.decode(pg_catalog.repeat('dd', 31), 'hex')`),
	} {
		expectConnectorState(ctx, t, tx, name, "23514", statement)
	}
}

// insertSiblingConnector adds a GitHub connector behind the same broker
// issuer, with its generation and the same Core client.
func insertSiblingConnector(ctx context.Context, t *testing.T, tx pgx.Tx) {
	t.Helper()
	statements := []string{
		`INSERT INTO mesh.identity_provider (
    id, public_id, deployment_id, issuer, issuer_digest_algorithm, issuer_digest_key_id, issuer_digest, protocol,
    authority_kind, discovery_uri, authorization_endpoint, token_endpoint, jwks_uri, current_generation,
    recovery_state, state, connector_id, connector_kind, upstream_digest)
OVERRIDING SYSTEM VALUE
SELECT 3371, '01890f00-0000-7000-8000-000000003371', deployment_id, issuer, issuer_digest_algorithm,
    'integration-github', issuer_digest, protocol, authority_kind, discovery_uri, authorization_endpoint,
    token_endpoint, jwks_uri, 1, 'verified', 'active', 'github-v1', 'github',
    pg_catalog.decode(pg_catalog.repeat('bb', 32), 'hex')
FROM mesh.identity_provider WHERE id = 601`,
		`INSERT INTO mesh.identity_provider_generation (
    public_id, deployment_id, identity_provider_id, generation, trust_configuration_semantic_hash,
    recovery_mode, valid_from, state)
VALUES ('01890f00-0000-7000-8000-000000003372', 1, 3371, 1,
    pg_catalog.decode(pg_catalog.repeat('22', 32), 'hex'), 'initial', pg_catalog.transaction_timestamp(), 'current')`,
		`INSERT INTO mesh.identity_provider_client (
    id, public_id, deployment_id, identity_provider_id, client_kind, client_id, allowed_flows, allowed_scopes,
    allowed_algorithms, redirect_uris, post_logout_redirect_uris, pkce_s256_required, client_auth_method,
    credential_reference, state)
OVERRIDING SYSTEM VALUE
SELECT 3373, '01890f00-0000-7000-8000-000000003373', deployment_id, 3371, client_kind, client_id, allowed_flows,
    allowed_scopes, allowed_algorithms, redirect_uris, post_logout_redirect_uris, pkce_s256_required,
    client_auth_method, credential_reference, 'active'
FROM mesh.identity_provider_client WHERE id = 621`,
	}
	for _, statement := range statements {
		if _, err := tx.Exec(ctx, statement); err != nil {
			t.Fatalf("insert the sibling GitHub connector: %v", err)
		}
	}
}

// assertProvisionRoutesEveryConnector checks a new Workspace gets a route for
// every connector of the broker, each at its own priority.
func assertProvisionRoutesEveryConnector(ctx context.Context, t *testing.T, tx pgx.Tx) {
	t.Helper()
	var workspaceID int64
	if err := tx.QueryRow(ctx, `SELECT mesh_ops.provision_workspace_v1(
    1, (SELECT owner_principal_id FROM mesh.workspace WHERE id = 101),
    '01890f00-0000-7000-8000-000000003374', 'Connector routes 337', '01890f00-0000-7000-8000-000000003375',
    '01890f00-0000-7000-8000-000000003376', 601, 621, NULL, '01890f00-0000-7000-8000-000000003377',
    '01890f00-0000-7000-8000-00000000337a', '01890f00-0000-7000-8000-00000000337b',
    'fdab:cdef:3370::/48'::CIDR, pg_catalog.transaction_timestamp())`).Scan(&workspaceID); err != nil {
		t.Fatalf("provision a Workspace with two connectors: %v", err)
	}
	rows, err := tx.Query(ctx, `SELECT identity_provider_id, identity_provider_client_id, routing_priority, state
FROM mesh.workspace_identity_provider WHERE workspace_id = $1 ORDER BY routing_priority`, workspaceID)
	if err != nil {
		t.Fatal(err)
	}
	type route struct {
		provider, client int64
		priority         int32
		state            string
	}
	got, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (route, error) {
		var value route
		err := row.Scan(&value.provider, &value.client, &value.priority, &value.state)
		return value, err
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []route{{601, 621, 10, "active"}, {3371, 3373, 11, "active"}}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("routes = %+v, want %+v", got, want)
	}
	var customized bool
	if err := tx.QueryRow(ctx, `SELECT sign_in_methods_customized FROM mesh.workspace WHERE id = $1`,
		workspaceID).Scan(&customized); err != nil {
		t.Fatal(err)
	}
	if customized {
		t.Fatal("a new Workspace starts with customized sign-in methods")
	}
}

func expectConnectorState(ctx context.Context, t *testing.T, tx pgx.Tx, name, state, statement string) {
	t.Helper()
	if _, err := tx.Exec(ctx, "SAVEPOINT connector_case"); err != nil {
		t.Fatal(err)
	}
	_, err := tx.Exec(ctx, statement)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != state {
		t.Fatalf("%s: err = %v, want SQLSTATE %s", name, err, state)
	}
	if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT connector_case"); err != nil {
		t.Fatal(err)
	}
}

// assertIdentityConnectorEnsure drives setup's connector step on the
// bootstrapped provider: adopt it, add GitHub and Microsoft, route both
// bootstrapped Workspaces to them, and do nothing the second time.
func assertIdentityConnectorEnsure(ctx context.Context, t *testing.T, admin *pgx.Conn,
	options postgresadapter.MigrationOptions) {
	t.Helper()
	deploymentID, _ := deployment.ParseID(integrationDeploymentPublicID)
	providerID, _ := oidcauth.ParseProviderID(bootstrapProviderPublicID)
	clientID, _ := oidcauth.ParseClientID(bootstrapClientPublicID)
	template, err := signin.NewOIDC("corp-v1", "Corp", bootstrapIssuer)
	if err != nil {
		t.Fatal(err)
	}
	github, _ := signin.NewTyped("github-v1", signin.GitHub, "GitHub")
	microsoft, _ := signin.NewTyped("microsoft-v1", signin.Microsoft, "Microsoft")
	plan := postgresadapter.IdentityConnectorPlan{Deployment: deploymentID, Issuer: bootstrapIssuer,
		Template: providerID, TemplateClient: clientID, TemplateConnector: template,
		Connectors: []signin.Connector{github, microsoft}}

	report, err := postgresadapter.EnsureIdentityConnectors(ctx, options, plan, false)
	if err != nil || !report.Adopted || len(report.Providers) != 3 || !report.Providers[1].Created {
		t.Fatalf("dry run = %+v, %v", report, err)
	}
	if connectorOf(ctx, t, admin, bootstrapProviderPublicID) != "" {
		t.Fatal("dry run adopted the provider")
	}
	report, err = postgresadapter.EnsureIdentityConnectors(ctx, options, plan, true)
	if err != nil || !report.Adopted || report.RoutesAdded != 4 {
		t.Fatalf("apply = %+v, %v", report, err)
	}
	if connectorOf(ctx, t, admin, bootstrapProviderPublicID) != "corp-v1" {
		t.Fatal("the template was not adopted")
	}
	var workspaces, routes, priorities int64
	if err := admin.QueryRow(ctx, `SELECT count(DISTINCT r.workspace_id), count(*),
    count(DISTINCT (r.workspace_id, r.routing_priority))
FROM mesh.workspace_identity_provider r
JOIN mesh.workspace_identity_provider t ON t.workspace_id = r.workspace_id AND t.state = 'active'
JOIN mesh.identity_provider tp ON tp.id = t.identity_provider_id AND tp.public_id = $1::UUID
WHERE r.state = 'active'`, bootstrapProviderPublicID).Scan(&workspaces, &routes, &priorities); err != nil {
		t.Fatal(err)
	}
	if workspaces != 2 || routes != 6 || priorities != 6 {
		t.Fatalf("Workspaces=%d routes=%d distinct priorities=%d, want 2, 6, 6", workspaces, routes, priorities)
	}
	var subjects int64
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM mesh.identity_subject s
JOIN mesh.identity_provider p ON p.id = s.identity_provider_id WHERE p.public_id = $1::UUID AND s.state = 'active'`,
		bootstrapProviderPublicID).Scan(&subjects); err != nil || subjects != 2 {
		t.Fatalf("bootstrapped subjects on the adopted provider = %d, %v; want both kept", subjects, err)
	}

	// The install's login read (ReadLoginIdentity) still finds exactly the
	// login connector's provider, though GitHub and Microsoft share its issuer
	// and Core client.
	var loginProviders int64
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM mesh.identity_provider p
JOIN mesh.identity_provider_client c ON c.identity_provider_id = p.id
WHERE p.issuer = $1 AND c.client_id = 'meshtransit-console' AND p.state <> 'deleted' AND c.state <> 'deleted'
  AND (p.connector_kind IS NULL OR p.connector_kind IN ('google', 'oidc'))`, bootstrapIssuer).Scan(&loginProviders); err != nil ||
		loginProviders != 1 {
		t.Fatalf("login providers for the install = %d, %v; want 1", loginProviders, err)
	}

	again, err := postgresadapter.EnsureIdentityConnectors(ctx, options, plan, true)
	if err != nil || again.Adopted || again.RoutesAdded != 0 || again.Providers[1].Created || again.Providers[2].Created ||
		again.Providers[1].Provider != report.Providers[1].Provider {
		t.Fatalf("second apply = %+v, %v", again, err)
	}
	swapped, _ := signin.NewTyped("github-v1", signin.Microsoft, "GitHub")
	conflicts := map[string]postgresadapter.IdentityConnectorPlan{
		"another upstream behind github-v1": {Deployment: deploymentID, Issuer: bootstrapIssuer, Template: providerID,
			TemplateClient: clientID, TemplateConnector: template, Connectors: []signin.Connector{swapped}},
		"the template under another connector": {Deployment: deploymentID, Issuer: bootstrapIssuer,
			Template: providerID, TemplateClient: clientID, TemplateConnector: github},
		"another issuer": {Deployment: deploymentID, Issuer: "https://other.example.test/realms/main",
			Template: providerID, TemplateClient: clientID, TemplateConnector: template},
	}
	for name, conflict := range conflicts {
		if _, err := postgresadapter.EnsureIdentityConnectors(ctx, options, conflict, true); !errors.Is(err,
			postgresadapter.ErrIdentityConnectorConflict) {
			t.Errorf("%s: %v, want a connector conflict", name, err)
		}
	}
}

func connectorOf(ctx context.Context, t *testing.T, admin *pgx.Conn, providerPublicID string) string {
	t.Helper()
	var connector *string
	if err := admin.QueryRow(ctx, `SELECT connector_id FROM mesh.identity_provider WHERE public_id = $1::UUID`,
		providerPublicID).Scan(&connector); err != nil {
		t.Fatal(err)
	}
	if connector == nil {
		return ""
	}
	return *connector
}

// assertIdentityConnectorRead reads the providers as the runtime would for
// the start-up connector check, after setup adopted and added connectors.
func assertIdentityConnectorRead(ctx context.Context, t *testing.T, pool *postgresadapter.Pool) {
	t.Helper()
	store, err := postgresadapter.NewIdentityConnectorReadStore(pool, postgresadapter.AccountSessionOptions{
		StatementTimeout: 2 * time.Second, IdleTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	deploymentID, _ := deployment.ParseID(integrationDeploymentPublicID)
	providers, err := store.Read(ctx, deploymentID)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]signin.Kind{}
	for _, provider := range providers {
		if provider.ConnectorID != "" {
			kinds[provider.ConnectorID] = provider.Kind
		}
		if provider.ConnectorID != "" && len(provider.UpstreamDigest) != 32 {
			t.Fatalf("provider %s digest length %d", provider.ProviderID, len(provider.UpstreamDigest))
		}
	}
	if kinds["corp-v1"] != signin.OIDC || kinds["github-v1"] != signin.GitHub || kinds["microsoft-v1"] != signin.Microsoft {
		t.Fatalf("connectors read = %v", kinds)
	}
}
