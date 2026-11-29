package oidc

import (
	"context"

	"meshtransit.net/core/internal/domain/identity/oidcauth"
)

// RouteAuthenticators exchanges a code with the authenticator of the
// exchange's own route (schema 337: one route per broker connector). Each
// authenticator still checks that the request is its exact route and that
// the token names its connector; this only picks which one is asked.
type RouteAuthenticators struct {
	byProvider map[oidcauth.ProviderID]*Authenticator
}

// NewRouteAuthenticators builds one authenticator per route, sharing the
// token options and the client secret (one Core client at the broker).
func NewRouteAuthenticators(options TokenOptions, routes []oidcauth.Route, secret BasicSecret) (
	*RouteAuthenticators, error) {
	if len(routes) == 0 {
		return nil, ErrInvalidAuthenticator
	}
	owned := &RouteAuthenticators{byProvider: make(map[oidcauth.ProviderID]*Authenticator, len(routes))}
	for _, route := range routes {
		if _, duplicate := owned.byProvider[route.ProviderID()]; duplicate {
			owned.Close()
			return nil, ErrInvalidAuthenticator
		}
		authenticator, err := NewAuthenticator(options, route, secret)
		if err != nil {
			owned.Close()
			return nil, err
		}
		owned.byProvider[route.ProviderID()] = authenticator
	}
	return owned, nil
}

// Authenticate exchanges the code with the request's route's authenticator.
func (owned *RouteAuthenticators) Authenticate(ctx context.Context, request oidcauth.ExchangeRequest) (
	oidcauth.TokenEvidence, error) {
	if owned == nil || !request.IsValid() {
		return oidcauth.TokenEvidence{}, ErrInvalidAuthenticator
	}
	authenticator, exists := owned.byProvider[request.Route().ProviderID()]
	if !exists {
		return oidcauth.TokenEvidence{}, ErrInvalidAuthenticator
	}
	return authenticator.Authenticate(ctx, request)
}

// Close releases every authenticator's idle connections.
func (owned *RouteAuthenticators) Close() {
	if owned == nil {
		return
	}
	for _, authenticator := range owned.byProvider {
		authenticator.Close()
	}
}

// String conceals the authenticators.
func (*RouteAuthenticators) String() string { return "[REDACTED]" }

// GoString conceals the authenticators.
func (*RouteAuthenticators) GoString() string { return "oidc.RouteAuthenticators([REDACTED])" }
