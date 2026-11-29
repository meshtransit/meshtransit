package main

import (
	"context"
	"errors"

	"meshtransit.net/core/internal/adapter/httpapi"
	"meshtransit.net/core/internal/adapter/oidc"
	postgresadapter "meshtransit.net/core/internal/adapter/postgres"
	"meshtransit.net/core/internal/domain/identity/oidcauth"
	"meshtransit.net/core/internal/domain/identity/signin"
)

var errLoginConnectorCheck = errors.New("meshcore: login connectors disagree with the providers or the broker")

// loginConnectorChecker proves that every login route signs in through the
// provider that records its connector and that the broker serves that
// connector from the same upstream (schema 337). It runs in the readiness
// check, so Core is not served until it holds (and stops being served when a
// redeployed broker no longer matches), and so a broker that starts after
// Core, in the same process or not, does not stop Core from starting.
type loginConnectorChecker struct {
	store     *postgresadapter.IdentityConnectorReadStore
	discovery *oidc.Resolver
	routes    []oidcauth.Route
}

func newLoginConnectorChecker(runtime *postgresadapter.Pool, discovery *oidc.Resolver, routes []oidcauth.Route,
	window postgresadapter.AuthTransactionOptions) (*loginConnectorChecker, error) {
	store, err := postgresadapter.NewIdentityConnectorReadStore(runtime, postgresadapter.AccountSessionOptions{
		StatementTimeout: window.StatementTimeout, IdleTimeout: window.IdleTimeout,
	})
	if err != nil || discovery == nil || len(routes) == 0 {
		return nil, errInvalidPrivateIdentityComposition
	}
	return &loginConnectorChecker{store: store, discovery: discovery, routes: routes}, nil
}

// options lists every route's connector with its kind as the database
// records it (empty while a provider is not adopted or cannot be read).
func (checker *loginConnectorChecker) options(ctx context.Context) []httpapi.LoginRouteOption {
	kinds := map[string]signin.Kind{}
	if providers, err := checker.store.Read(ctx, checker.routes[0].DeploymentID()); err == nil {
		for _, provider := range providers {
			kinds[provider.ProviderID] = provider.Kind
		}
	}
	options := make([]httpapi.LoginRouteOption, 0, len(checker.routes))
	for _, route := range checker.routes {
		options = append(options, httpapi.LoginRouteOption{
			Connector: route.ConnectorID(), Kind: string(kinds[route.ProviderID().String()]),
		})
	}
	return options
}

// check runs the full comparison: the routes, the providers and the
// broker's directory. Only a provider not yet adopted or a broker without a
// directory, with a single route, is the pre-337 sign-in and passes.
func (checker *loginConnectorChecker) check(ctx context.Context) error {
	providers, err := checker.store.Read(ctx, checker.routes[0].DeploymentID())
	if err != nil {
		return errors.Join(errLoginConnectorCheck, err)
	}
	directory, err := checker.discovery.ConnectorDirectory(ctx, checker.routes[0])
	served := err == nil
	if err != nil && !errors.Is(err, oidc.ErrNoConnectorDirectory) {
		return errors.Join(errLoginConnectorCheck, err)
	}
	checked := make([]signin.LoginRoute, 0, len(checker.routes))
	for _, route := range checker.routes {
		checked = append(checked, signin.LoginRoute{
			ConnectorID: route.ConnectorID(), ProviderID: route.ProviderID().String(),
		})
	}
	if _, err := signin.CheckLoginConnectors(checked, providers, directory, served); err != nil {
		return errors.Join(errLoginConnectorCheck, err)
	}
	return nil
}
