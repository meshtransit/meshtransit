//go:build dexbroker

package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"

	"github.com/prometheus/client_golang/prometheus"
	"meshtransit.net/core/internal/adapter/dexbroker"
	"meshtransit.net/core/internal/adapter/httpapi"
	"meshtransit.net/core/internal/domain/identity/signin"
	"meshtransit.net/core/internal/platform/app"
	"meshtransit.net/core/internal/platform/config"
)

type identityPostgreSQLChecker struct {
	resource *dexbroker.PostgreSQLResource
}

type identityConfigurationChecker struct {
	service *dexbroker.Service
}

type identitySignerChecker struct {
	service *dexbroker.Service
}

func (checker *identityConfigurationChecker) Component() app.Component {
	return app.ComponentIdentityConfiguration
}

func (checker *identityConfigurationChecker) Check(ctx context.Context) error {
	if checker == nil || checker.service == nil {
		return errInvalidIdentityBrokerComposition
	}
	return checker.service.CheckConfiguration(ctx)
}

func (checker *identitySignerChecker) Component() app.Component {
	return app.ComponentIdentitySigner
}

func (checker *identitySignerChecker) Check(ctx context.Context) error {
	if checker == nil || checker.service == nil || ctx == nil || ctx.Err() != nil {
		return errInvalidIdentityBrokerComposition
	}
	// The dependency monitor runs its first check before services start; the
	// application checks again once they have (a broker may start degraded,
	// without a runtime, and then fails this check until it is up).
	if checker.service.Done() == nil {
		return nil
	}
	return checker.service.CheckSigner(ctx)
}

func (checker *identityPostgreSQLChecker) Component() app.Component {
	return app.ComponentIdentityPostgreSQL
}

func (checker *identityPostgreSQLChecker) Check(ctx context.Context) error {
	if checker == nil || checker.resource == nil {
		return errInvalidIdentityBrokerComposition
	}
	return checker.resource.Check(ctx)
}

func composeIdentityBroker(
	ctx context.Context,
	identity config.IdentityConfig,
	resources *resourceOwner,
	logger *slog.Logger,
) (identityBrokerComposition, error) {
	if ctx == nil || ctx.Err() != nil || resources == nil || logger == nil {
		return identityBrokerComposition{}, errInvalidIdentityBrokerComposition
	}
	dexDatabase, passwordConnections, err := identityConnectionBudget(identity)
	if err != nil {
		return identityBrokerComposition{}, err
	}
	resource, err := openIdentityResource(ctx, dexDatabase, resources, logger)
	if err != nil {
		return identityBrokerComposition{}, err
	}
	passwordSignIn, err := composePasswordSignIn(ctx, identity, passwordConnections, resources, logger)
	if err != nil {
		return identityBrokerComposition{}, errors.Join(errInvalidIdentityBrokerComposition, err)
	}
	options := identityServiceOptions(identity)
	options.PasswordCodes = passwordSignIn.codes
	service, err := dexbroker.NewService(options, resource, logger)
	if err != nil {
		return identityBrokerComposition{}, errors.Join(errInvalidIdentityBrokerComposition, err)
	}
	listener, err := composeIdentityListener(identity, service, passwordSignIn.pages, logger)
	if err != nil {
		return identityBrokerComposition{}, errors.Join(errInvalidIdentityBrokerComposition, err)
	}
	services := []app.OwnedService{
		{Name: "identity-broker", Service: service},
		{Name: "identity-listener", Service: listener},
	}
	if passwordSignIn.mail != nil {
		services = append(services, app.OwnedService{Name: "identity-password-mail", Service: passwordSignIn.mail},
			app.OwnedService{Name: "identity-credential-events", Service: passwordSignIn.events})
	}
	return identityBrokerComposition{
		checkers: []app.DependencyChecker{
			&identityPostgreSQLChecker{resource: resource},
			&identityConfigurationChecker{service: service},
			&identitySignerChecker{service: service},
		},
		services: services,
		metrics:  []prometheus.Collector{listener.MetricsCollector()},
	}, nil
}

// openIdentityResource opens Dex's storage on the identity database.
func openIdentityResource(ctx context.Context, postgres config.IdentityPostgreSQLConfig, resources *resourceOwner,
	logger *slog.Logger) (*dexbroker.PostgreSQLResource, error) {
	resource, err := dexbroker.OpenPostgreSQLResource(ctx, identityPostgreSQLResourceOptions(postgres), logger)
	if err != nil {
		reason := errStartupIdentityDatabase
		if errors.Is(err, dexbroker.ErrInvalidPostgreSQLResource) {
			reason = errStartupIdentityDatabaseSettings
		}
		return nil, withCause(errInvalidIdentityBrokerComposition, reason, err)
	}
	if err := resources.Add("identity-postgresql", resource.Shutdown); err != nil {
		return nil, errors.Join(errInvalidIdentityBrokerComposition, err, resource.Shutdown(ctx))
	}
	return resource, nil
}

// identityConnectionBudget splits the configured identity database
// connections: with password sign-in, a quarter of them (one to four) go
// to its store and the rest to Dex, so the total stays the operator's.
func identityConnectionBudget(identity config.IdentityConfig) (config.IdentityPostgreSQLConfig, int32, error) {
	postgres := identity.PostgreSQL
	if identity.PasswordConnector == nil {
		return postgres, 0, nil
	}
	password := min(max(postgres.MaxOpenConnections/4, 1), maximumPasswordConnections)
	if postgres.MaxOpenConnections-password < 1 {
		return config.IdentityPostgreSQLConfig{}, 0, withCause(errInvalidIdentityBrokerComposition,
			errStartupIdentityDatabaseSettings)
	}
	postgres.MaxOpenConnections -= password
	postgres.MaxIdleConnections = min(postgres.MaxIdleConnections, postgres.MaxOpenConnections)
	return postgres, int32(password), nil
}

func composeIdentityListener(
	identity config.IdentityConfig,
	service *dexbroker.Service,
	passwordPages http.Handler,
	logger *slog.Logger,
) (*httpapi.IdentityServer, error) {
	certificatePEM, err := identity.Listener.TLSCertificateFile.Read()
	if err != nil {
		return nil, withCause(errInvalidIdentityBrokerComposition, errStartupFilesUnreadable)
	}
	defer clear(certificatePEM)
	privateKeyPEM, err := identity.Listener.TLSPrivateKeyFile.Read()
	if err != nil {
		return nil, withCause(errInvalidIdentityBrokerComposition, errStartupFilesUnreadable)
	}
	defer clear(privateKeyPEM)
	listener, err := httpapi.NewIdentityServer(httpapi.IdentityServerOptions{
		Address: identity.Listener.Address, Issuer: identity.Issuer,
		CertificatePEM: certificatePEM, PrivateKeyPEM: privateKeyPEM,
		Handler: service, ConnectorIDs: identityConnectorIDs(identity), ConnectorDirectory: identityConnectorDirectory(identity),
		RequestTimeout:        identity.Listener.RequestTimeout,
		MaxConnections:        identity.Listener.MaxConnections,
		MaxConcurrentRequests: identity.Listener.MaxConcurrentRequests,
		// cert-manager renews the files in place; serve the new one.
		ReloadPEM: func() ([]byte, []byte, error) {
			certificatePEM, err := identity.Listener.TLSCertificateFile.Read()
			if err != nil {
				return nil, nil, err
			}
			privateKeyPEM, err := identity.Listener.TLSPrivateKeyFile.Read()
			if err != nil {
				clear(certificatePEM)
				return nil, nil, err
			}
			return certificatePEM, privateKeyPEM, nil
		},
		Logger:        logger,
		PasswordPages: passwordPages,
	})
	if err != nil {
		return nil, withCause(errInvalidIdentityBrokerComposition, err)
	}
	return listener, nil
}

// identityConnectorIDs lists every connector the listener routes.
func identityConnectorIDs(identity config.IdentityConfig) []string {
	ids := make([]string, 0, len(identity.OIDCConnectors)+len(identity.TypedConnectors)+1)
	for _, connector := range identity.OIDCConnectors {
		ids = append(ids, connector.ID)
	}
	for _, connector := range identity.TypedConnectors {
		ids = append(ids, connector.ID)
	}
	if identity.PasswordConnector != nil {
		ids = append(ids, identity.PasswordConnector.ID)
	}
	return ids
}

func identityPostgreSQLResourceOptions(
	postgres config.IdentityPostgreSQLConfig,
) dexbroker.PostgreSQLResourceOptions {
	return dexbroker.PostgreSQLResourceOptions{
		Address:               postgres.Address,
		Database:              postgres.Database,
		User:                  postgres.RuntimeUser,
		PasswordFile:          postgres.RuntimePasswordFile,
		CAFile:                postgres.CAFile,
		MaxOpenConnections:    postgres.MaxOpenConnections,
		MaxIdleConnections:    postgres.MaxIdleConnections,
		ConnectTimeout:        postgres.ConnectTimeout,
		MaxConnectionLifetime: postgres.MaxConnectionLifetime,
	}
}

func identityServiceOptions(identity config.IdentityConfig) dexbroker.ServiceOptions {
	connectors := make([]dexbroker.OIDCConnectorOptions, 0, len(identity.OIDCConnectors))
	for _, connector := range identity.OIDCConnectors {
		endpoints := dexbroker.GoogleOIDCProviderEndpoints()
		if connector.Endpoints != (config.IdentityOIDCConnectorEndpoints{}) {
			endpoints = dexbroker.ProviderEndpointsFor(connector.Issuer, dexbroker.OIDCProviderEndpoints{
				AuthorizationURL: connector.Endpoints.AuthorizationURL,
				TokenURL:         connector.Endpoints.TokenURL,
				JWKSURL:          connector.Endpoints.JWKSURL,
				UserInfoURL:      connector.Endpoints.UserInfoURL,
			})
		}
		behaviour := connector.Behaviour
		connectors = append(connectors, dexbroker.OIDCConnectorOptions{
			ID: connector.ID, DisplayName: connector.DisplayName, Generation: connector.Generation,
			Issuer: connector.Issuer, Endpoints: endpoints,
			ClientID:         connector.ClientID,
			ClientSecretFile: connector.ClientSecretFile,
			Prompt:           dexbroker.ConnectorPrompt(behaviour.Prompt),
			NameClaim:        behaviour.NameClaim,
			EmailMode:        dexbroker.EmailMode(behaviour.EmailMode),
			TokenAuth:        dexbroker.TokenAuth(behaviour.TokenAuth),
			CAFile:           behaviour.CAFile,
			PrivateNetworks:  slices.Clone(behaviour.PrivateNetworks),
		})
	}
	typed := typedServiceOptions(identity.TypedConnectors)
	clients := make([]dexbroker.ClientOptions, 0, len(identity.Clients))
	for _, client := range identity.Clients {
		clients = append(clients, dexbroker.ClientOptions{
			ID: client.ID, DisplayName: client.DisplayName, Generation: client.Generation,
			SecretFile: client.SecretFile, RedirectURI: client.RedirectURI,
		})
	}
	password := passwordServiceOptions(identity.PasswordConnector)
	return dexbroker.ServiceOptions{
		Issuer:                    identity.Issuer,
		OIDCConnectors:            connectors,
		TypedConnectors:           typed,
		PasswordConnector:         password,
		Clients:                   clients,
		ExpectedFingerprint:       dexbroker.ConfigurationFingerprint(identity.ExpectedFingerprint),
		IDTokenLifetime:           identity.IDTokenLifetime,
		AuthRequestLifetime:       identity.AuthRequestLifetime,
		SigningKeyRotation:        identity.SigningKeyRotation,
		GarbageCollectionInterval: identity.GarbageCollectionInterval,
	}
}

func typedServiceOptions(connectors []config.IdentityTypedConnectorConfig) []dexbroker.TypedConnectorOptions {
	typed := make([]dexbroker.TypedConnectorOptions, 0, len(connectors))
	for _, connector := range connectors {
		typed = append(typed, dexbroker.TypedConnectorOptions{
			ID: connector.ID, DisplayName: connector.DisplayName, Kind: dexbroker.TypedConnectorKind(connector.Kind),
			Generation: connector.Generation, ClientID: connector.ClientID, ClientSecretFile: connector.ClientSecretFile,
		})
	}
	return typed
}

var _ app.Service = (*httpapi.IdentityServer)(nil)

// identityConnectorDirectory lists the broker's connectors for Core's
// start-up check. A connector ID Core cannot store leaves the directory out:
// Core then signs in through one route only, as before schema 337.
func identityConnectorDirectory(identity config.IdentityConfig) []byte {
	connectors := make([]signin.Connector, 0, len(identity.OIDCConnectors)+len(identity.TypedConnectors))
	for _, connector := range identity.OIDCConnectors {
		value, err := signin.NewOIDC(connector.ID, connector.DisplayName, connector.Issuer)
		if err != nil {
			return nil
		}
		connectors = append(connectors, value)
	}
	for _, connector := range identity.TypedConnectors {
		value, err := signin.NewTyped(connector.ID, signin.Kind(connector.Kind), connector.DisplayName)
		if err != nil {
			return nil
		}
		connectors = append(connectors, value)
	}
	if connector := identity.PasswordConnector; connector != nil {
		value, err := signin.NewTyped(connector.ID, signin.Password, connector.DisplayName)
		if err != nil {
			return nil
		}
		connectors = append(connectors, value)
	}
	encoded, err := signin.EncodeDirectory(connectors)
	if err != nil {
		return nil
	}
	return encoded
}
