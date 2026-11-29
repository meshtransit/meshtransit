package main

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	"meshtransit.net/core/internal/adapter/httpapi"
	postgresadapter "meshtransit.net/core/internal/adapter/postgres"
	"meshtransit.net/core/internal/domain/identity/credentialchange"
	"meshtransit.net/core/internal/domain/identity/oidcauth"
	"meshtransit.net/core/internal/platform/config"
)

var errInvalidCredentialEventsComposition = errors.New("meshcore: invalid credential events composition")

// composeCredentialEvents builds the handler that receives the identity
// broker's credential changes (design §17), served on the operator port.
// The routes name the connectors whose subjects Core accepts changes for.
func composeCredentialEvents(settings *config.CredentialEventsConfig, factory *privateIdentityFactory,
	runtime *postgresadapter.Pool, logger *slog.Logger) (http.Handler, error) {
	if settings == nil {
		return nil, nil
	}
	if factory == nil || factory.subjects == nil || runtime == nil || logger == nil {
		return nil, errInvalidCredentialEventsComposition
	}
	keys, err := settings.ReadKeys()
	if err != nil {
		return nil, withCause(errInvalidCredentialEventsComposition, errStartupFilesUnreadable)
	}
	store, err := postgresadapter.NewCredentialChangeStore(runtime, postgresadapter.AccountSessionOptions{
		StatementTimeout: managementStatementTimeout, IdleTimeout: managementTransactionIdle,
	})
	if err != nil {
		return nil, errors.Join(errInvalidCredentialEventsComposition, err)
	}
	routes := append([]oidcauth.Route{factory.route}, factory.otherRoutes...)
	service, err := credentialchange.NewService(routes, factory.subjects, store, time.Now)
	if err != nil {
		return nil, errors.Join(errInvalidCredentialEventsComposition, err)
	}
	return httpapi.NewCredentialEventsHandler(httpapi.CredentialEventsOptions{
		Keys: keys, Deployment: factory.route.DeploymentID().String(), Applier: service, Logger: logger,
		Now: time.Now,
	})
}
