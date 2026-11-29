package oidc

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"meshtransit.net/core/internal/domain/identity/oidcauth"
)

func TestRouteAuthenticatorsOwnOneAuthenticatorPerProvider(t *testing.T) {
	t.Parallel()
	options := TokenOptions{Timeout: time.Second, MaxTokenAge: 10 * time.Minute, ClockSkew: time.Minute,
		Clock: tokenClock{now: tokenNow}}
	secret, err := NewBasicSecret(strings.Repeat("synthetic-", 4))
	if err != nil {
		t.Fatal(err)
	}
	route := tokenRoute(t, discoveryRoute(t), "RS256", "", "")
	if _, err := NewRouteAuthenticators(options, nil, secret); !errors.Is(err, ErrInvalidAuthenticator) {
		t.Fatalf("no routes: %v", err)
	}
	if _, err := NewRouteAuthenticators(options, []oidcauth.Route{route, route}, secret); !errors.Is(err,
		ErrInvalidAuthenticator) {
		t.Fatalf("one provider twice: %v", err)
	}
	owned, err := NewRouteAuthenticators(options, []oidcauth.Route{route}, secret)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(owned.Close)
	if _, err := owned.Authenticate(context.Background(), oidcauth.ExchangeRequest{}); !errors.Is(err,
		ErrInvalidAuthenticator) {
		t.Fatalf("an invalid exchange: %v", err)
	}
	var none *RouteAuthenticators
	if _, err := none.Authenticate(context.Background(), oidcauth.ExchangeRequest{}); !errors.Is(err,
		ErrInvalidAuthenticator) {
		t.Fatalf("nil authenticators: %v", err)
	}
}
