package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"meshtransit.net/core/internal/domain/deployment"
	"meshtransit.net/core/internal/domain/identity/oidcauth"
	"meshtransit.net/core/internal/domain/identity/signin"
	"meshtransit.net/core/internal/domain/publicid"
)

// identityConnectorRouteBatch bounds each route transaction (design §2.3).
const identityConnectorRouteBatch = 500

// ErrIdentityConnectorConflict means the database disagrees with the
// connector plan: another upstream behind a known connector ID (MTI01), a
// legacy row left unadopted, or a template that is not the broker's.
var ErrIdentityConnectorConflict = errors.New("identity connector conflict")

// IdentityConnectorPlan is what setup ensures for one deployment (schema
// 337). Template is the provider Core signs in through today; new
// connectors copy its endpoints, its Core client and its Workspace routes.
type IdentityConnectorPlan struct {
	Deployment deployment.ID
	Issuer     string
	Template   oidcauth.ProviderID
	// TemplateClient is the login profile's client of the template; new
	// connectors copy it.
	TemplateClient oidcauth.ClientID
	// TemplateConnector is the template's own connector: adopted when the
	// row has none yet (a deployment from before schema 337), otherwise it
	// must match the row.
	TemplateConnector signin.Connector
	Connectors        []signin.Connector
}

// IdentityConnectorProvider is the provider and Core client of a connector,
// for the login profile.
type IdentityConnectorProvider struct {
	Connector string
	Provider  publicid.ID
	Client    publicid.ID
	Created   bool
}

// IdentityConnectorReport says what ensuring changed.
type IdentityConnectorReport struct {
	Adopted     bool
	Providers   []IdentityConnectorProvider
	RoutesAdded int64
}

type connectorTemplate struct {
	deploymentID, providerID, clientID, version int64
	providerPublicID, clientPublicID            publicid.ID
	connectorID                                 *string
	connectorKind                               *string
	upstream                                    []byte
}

// EnsureIdentityConnectors adopts the template row for its connector, adds
// a provider for every other connector and gives every Workspace routed to
// the template a route to it, in batches. It runs as the migration role and
// can run again: a second run changes nothing. With commit false nothing is
// committed and only the provider step is checked.
func EnsureIdentityConnectors(ctx context.Context, options MigrationOptions, plan IdentityConnectorPlan,
	commit bool) (IdentityConnectorReport, error) {
	if ctx == nil || !validIdentityConnectorPlan(plan) {
		return IdentityConnectorReport{}, ErrInvalidMigrationOptions
	}
	var report IdentityConnectorReport
	err := withMigrationTransaction(ctx, options, "meshcore-identity-connectors", commit, func(tx pgx.Tx) error {
		var err error
		report, err = ensureConnectorProviders(ctx, tx, plan)
		return err
	})
	if err != nil || !commit {
		return report, err
	}
	for _, provider := range report.Providers {
		if provider.Connector == plan.TemplateConnector.ID() {
			continue
		}
		added, err := ensureConnectorRoutes(ctx, options, plan, provider)
		report.RoutesAdded += added
		if err != nil {
			return report, err
		}
	}
	return report, nil
}

func validIdentityConnectorPlan(plan IdentityConnectorPlan) bool {
	if !plan.Deployment.IsValid() || plan.Issuer == "" || !publicid.ID(plan.Template).IsValid() ||
		!publicid.ID(plan.TemplateClient).IsValid() || !plan.TemplateConnector.IsValid() {
		return false
	}
	seen := map[string]struct{}{plan.TemplateConnector.ID(): {}}
	for _, connector := range plan.Connectors {
		if _, duplicate := seen[connector.ID()]; duplicate || !connector.IsValid() {
			return false
		}
		seen[connector.ID()] = struct{}{}
	}
	return true
}

func ensureConnectorProviders(ctx context.Context, tx pgx.Tx, plan IdentityConnectorPlan) (
	IdentityConnectorReport, error) {
	template, err := lockConnectorTemplate(ctx, tx, plan)
	if err != nil {
		return IdentityConnectorReport{}, err
	}
	var report IdentityConnectorReport
	report.Adopted, err = adoptConnectorTemplate(ctx, tx, plan, template)
	if err != nil {
		return IdentityConnectorReport{}, err
	}
	report.Providers = append(report.Providers, IdentityConnectorProvider{
		Connector: plan.TemplateConnector.ID(), Provider: template.providerPublicID, Client: template.clientPublicID,
	})
	var unadopted int64
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.count(*) FROM mesh.identity_provider
WHERE deployment_id = $1 AND issuer = $2 AND connector_id IS NULL AND deleted_at IS NULL`,
		template.deploymentID, plan.Issuer).Scan(&unadopted); err != nil {
		return IdentityConnectorReport{}, errors.Join(ErrBootstrapUnavailable, err)
	}
	if unadopted != 0 {
		return IdentityConnectorReport{}, fmt.Errorf("%w: a provider of the broker has no connector", ErrIdentityConnectorConflict)
	}
	for _, connector := range plan.Connectors {
		provider, err := ensureConnectorProvider(ctx, tx, plan, template, connector)
		if err != nil {
			return IdentityConnectorReport{}, err
		}
		report.Providers = append(report.Providers, provider)
	}
	return report, nil
}

func lockConnectorTemplate(ctx context.Context, tx pgx.Tx, plan IdentityConnectorPlan) (connectorTemplate, error) {
	var template connectorTemplate
	var provider, client string
	err := tx.QueryRow(ctx, `SELECT d.id, p.id, p.public_id::TEXT, p.version, p.connector_id, p.connector_kind,
 p.upstream_digest, c.id, c.public_id::TEXT
FROM mesh.deployment d
JOIN mesh.identity_provider p ON p.deployment_id = d.id
JOIN mesh.identity_provider_client c ON c.deployment_id = p.deployment_id AND c.identity_provider_id = p.id
 AND c.state = 'active' AND c.deleted_at IS NULL
WHERE d.installation_public_id = $1::UUID AND p.public_id = $2::UUID AND p.issuer = $3
 AND c.public_id = $4::UUID AND p.state = 'active' AND p.deleted_at IS NULL
FOR UPDATE OF p`, plan.Deployment.String(), plan.Template.String(), plan.Issuer, plan.TemplateClient.String()).Scan(
		&template.deploymentID, &template.providerID, &provider, &template.version, &template.connectorID,
		&template.connectorKind, &template.upstream, &template.clientID, &client)
	if errors.Is(err, pgx.ErrNoRows) {
		return connectorTemplate{}, fmt.Errorf("%w: no active template provider on the broker issuer",
			ErrIdentityConnectorConflict)
	}
	if err != nil {
		return connectorTemplate{}, errors.Join(ErrBootstrapUnavailable, err)
	}
	if template.providerPublicID, err = publicid.Parse(provider); err != nil {
		return connectorTemplate{}, ErrBootstrapUnavailable
	}
	if template.clientPublicID, err = publicid.Parse(client); err != nil {
		return connectorTemplate{}, ErrBootstrapUnavailable
	}
	return template, nil
}

// adoptConnectorTemplate records the template's connector on a row that has
// none, or checks it matches one that has.
func adoptConnectorTemplate(ctx context.Context, tx pgx.Tx, plan IdentityConnectorPlan,
	template connectorTemplate) (bool, error) {
	connector := plan.TemplateConnector
	digest := connector.UpstreamDigest()
	if template.connectorID != nil {
		if !sameConnector(template.connectorID, template.connectorKind, template.upstream, connector) {
			return false, fmt.Errorf("%w: the template provider belongs to another connector or upstream",
				ErrIdentityConnectorConflict)
		}
		return false, nil
	}
	ids, err := newBootstrapChange(ctx, tx)
	if err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE mesh.identity_provider
SET connector_id = $2, connector_kind = $3, upstream_digest = $4, version = version + 1, updated_at = pg_catalog.now()
WHERE id = $1`, template.providerID, connector.ID(), string(connector.Kind()), digest[:]); err != nil {
		return false, connectorStoreError(err)
	}
	return true, appendSystemEvidence(ctx, tx, plan.Deployment.String(), ids, "identity_provider",
		"identity_provider.connector_adopted", template.version+1, template.providerPublicID,
		map[string]any{"connector_id": connector.ID(), "connector_kind": connector.Kind()})
}

func sameConnector(id, kind *string, upstream []byte, connector signin.Connector) bool {
	digest := connector.UpstreamDigest()
	return id != nil && kind != nil && *id == connector.ID() && *kind == string(connector.Kind()) &&
		string(upstream) == string(digest[:])
}

// ensureConnectorProvider finds or creates the provider of one connector,
// with generation 1 and a copy of the template's Core client.
func ensureConnectorProvider(ctx context.Context, tx pgx.Tx, plan IdentityConnectorPlan,
	template connectorTemplate, connector signin.Connector) (IdentityConnectorProvider, error) {
	var kind *string
	var upstream []byte
	var provider, client string
	err := tx.QueryRow(ctx, `SELECT p.connector_kind, p.upstream_digest, p.public_id::TEXT, c.public_id::TEXT
FROM mesh.identity_provider p
JOIN mesh.identity_provider_client c ON c.deployment_id = p.deployment_id AND c.identity_provider_id = p.id
 AND c.state = 'active' AND c.deleted_at IS NULL
WHERE p.deployment_id = $1 AND p.issuer = $2 AND p.connector_id = $3 AND p.deleted_at IS NULL
ORDER BY c.id LIMIT 1`, template.deploymentID, plan.Issuer, connector.ID()).Scan(&kind, &upstream, &provider, &client)
	if err == nil {
		id := connector.ID()
		if !sameConnector(&id, kind, upstream, connector) {
			return IdentityConnectorProvider{}, fmt.Errorf("%w: connector %s is bound to another upstream (MTI01)",
				ErrIdentityConnectorConflict, connector.ID())
		}
		return parsedConnectorProvider(connector.ID(), provider, client, false)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return IdentityConnectorProvider{}, errors.Join(ErrBootstrapUnavailable, err)
	}
	return createConnectorProvider(ctx, tx, plan, template, connector)
}

func parsedConnectorProvider(connector, provider, client string, created bool) (IdentityConnectorProvider, error) {
	providerID, err := publicid.Parse(provider)
	if err != nil {
		return IdentityConnectorProvider{}, ErrBootstrapUnavailable
	}
	clientID, err := publicid.Parse(client)
	if err != nil {
		return IdentityConnectorProvider{}, ErrBootstrapUnavailable
	}
	return IdentityConnectorProvider{Connector: connector, Provider: providerID, Client: clientID, Created: created}, nil
}

func createConnectorProvider(ctx context.Context, tx pgx.Tx, plan IdentityConnectorPlan,
	template connectorTemplate, connector signin.Connector) (IdentityConnectorProvider, error) {
	ids, err := newBootstrapChange(ctx, tx)
	if err != nil {
		return IdentityConnectorProvider{}, err
	}
	var publicIDs [3]publicid.ID
	for index := range publicIDs {
		if publicIDs[index], err = publicid.New(); err != nil {
			return IdentityConnectorProvider{}, ErrBootstrapUnavailable
		}
	}
	issuerDigest, err := unrecoverableDigest(plan.Issuer + "\x00" + connector.ID())
	if err != nil {
		return IdentityConnectorProvider{}, err
	}
	digest := connector.UpstreamDigest()
	trust, err := json.Marshal(struct{ Issuer, Connector, Kind string }{plan.Issuer, connector.ID(),
		string(connector.Kind())})
	if err != nil {
		return IdentityConnectorProvider{}, err
	}
	trustHash := sha256.Sum256(append(trust, digest[:]...))
	var providerID int64
	if err := tx.QueryRow(ctx, `INSERT INTO mesh.identity_provider (
 public_id, deployment_id, issuer, issuer_digest_algorithm, issuer_digest_key_id, issuer_digest, protocol,
 authority_kind, discovery_uri, authorization_endpoint, token_endpoint, jwks_uri, current_generation,
 recovery_state, state, connector_id, connector_kind, upstream_digest)
SELECT $1::UUID, deployment_id, issuer, 'hmac-sha256-v1', 'bootstrap-unrecoverable-v1', $2, protocol,
 authority_kind, discovery_uri, authorization_endpoint, token_endpoint, jwks_uri, 1, 'verified', 'active',
 $3, $4, $5
FROM mesh.identity_provider WHERE id = $6
RETURNING id`, publicIDs[0].String(), issuerDigest[:], connector.ID(), string(connector.Kind()), digest[:],
		template.providerID).Scan(&providerID); err != nil {
		return IdentityConnectorProvider{}, connectorStoreError(err)
	}
	if err := insertConnectorGenerationAndClient(ctx, tx, template, providerID, trustHash, publicIDs); err != nil {
		return IdentityConnectorProvider{}, err
	}
	if err := appendBootstrapEvidence(ctx, tx, plan.Deployment.String(), ids, "identity_provider", publicIDs[0],
		map[string]any{"issuer": plan.Issuer, "connector_id": connector.ID(), "connector_kind": connector.Kind(),
			"client_id": publicIDs[2].String(), "generation": 1}); err != nil {
		return IdentityConnectorProvider{}, err
	}
	return IdentityConnectorProvider{Connector: connector.ID(), Provider: publicIDs[0], Client: publicIDs[2],
		Created: true}, nil
}

// insertConnectorGenerationAndClient gives a new connector provider its
// first generation and a copy of the template's Core client.
func insertConnectorGenerationAndClient(ctx context.Context, tx pgx.Tx, template connectorTemplate, providerID int64,
	trustHash [sha256.Size]byte, publicIDs [3]publicid.ID) error {
	if _, err := tx.Exec(ctx, `INSERT INTO mesh.identity_provider_generation (
 public_id, deployment_id, identity_provider_id, generation, trust_configuration_semantic_hash, recovery_mode,
 valid_from, state)
VALUES ($1::UUID, $2, $3, 1, $4, 'initial', pg_catalog.transaction_timestamp(), 'current')`,
		publicIDs[1].String(), template.deploymentID, providerID, trustHash[:]); err != nil {
		return connectorStoreError(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mesh.identity_provider_client (
 public_id, deployment_id, identity_provider_id, client_kind, client_id, allowed_flows, allowed_scopes,
 allowed_algorithms, redirect_uris, post_logout_redirect_uris, pkce_s256_required, client_auth_method,
 credential_reference, state)
SELECT $1::UUID, deployment_id, $2, client_kind, client_id, allowed_flows, allowed_scopes, allowed_algorithms,
 redirect_uris, post_logout_redirect_uris, pkce_s256_required, client_auth_method, credential_reference, 'active'
FROM mesh.identity_provider_client WHERE id = $3`, publicIDs[2].String(), providerID, template.clientID); err != nil {
		return connectorStoreError(err)
	}
	return nil
}

// connectorStoreError tells a refused write (a constraint, MTI01) from a
// database that could not answer.
func connectorStoreError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505", "23514", "23503", "MTI01":
			return errors.Join(ErrIdentityConnectorConflict, err)
		}
	}
	return errors.Join(ErrBootstrapUnavailable, err)
}
