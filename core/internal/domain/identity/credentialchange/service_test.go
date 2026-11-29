package credentialchange

import (
	"context"
	"errors"
	"testing"
	"time"

	"meshtransit.net/core/internal/domain/deployment"
	"meshtransit.net/core/internal/domain/identity/oidcauth"
	"meshtransit.net/core/internal/domain/identity/signin"
	"meshtransit.net/core/internal/domain/publicid"
)

type fakeStore struct {
	changes []Change
	result  Result
	err     error
}

func (store *fakeStore) Apply(_ context.Context, change Change, _ publicid.ID) (Result, error) {
	store.changes = append(store.changes, change)
	return store.result, store.err
}

func passwordRoute(t *testing.T) oidcauth.Route {
	t.Helper()
	deploymentID, _ := deployment.ParseID("01890f00-0000-7000-8000-000000000001")
	providerID, _ := oidcauth.ParseProviderID("01890f00-0000-7000-8000-000000000003")
	clientID, _ := oidcauth.ParseClientID("01890f00-0000-7000-8000-000000000004")
	// #nosec G101 -- synthetic OIDC client metadata contains no credential material.
	route, err := oidcauth.NewRoute(oidcauth.RouteParams{
		DeploymentID: deploymentID, ProviderID: providerID, ClientID: clientID,
		ProviderGeneration: 3, RecoveryEpoch: 7, ConnectorID: "password",
		Issuer:                "https://id.example.test/dex",
		DiscoveryURI:          "https://id.example.test/dex/.well-known/openid-configuration",
		AuthorizationEndpoint: "https://id.example.test/dex/auth",
		TokenEndpoint:         "https://id.example.test/dex/token",
		JWKSURI:               "https://id.example.test/dex/keys",
		OIDCClientID:          "meshtransit-core", ClientKind: "confidential",
		ClientAuthMethod: "client_secret_basic", Scopes: []string{"openid", "federated:id"},
		AllowedAlgorithms: []string{"RS256"}, RedirectID: "console.callback.v1",
		RedirectURI: "https://app.example.test/auth/callback", ReturnRouteID: "workspace.home",
	})
	if err != nil {
		t.Fatal(err)
	}
	return route
}

func subjectKeyring(t *testing.T) *oidcauth.SubjectKeyring {
	t.Helper()
	id, _ := oidcauth.NewDigestKeyID("subject-v1")
	material := make([]byte, 32)
	material[0] = 7
	key, err := oidcauth.NewSubjectKey(id, material)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := oidcauth.NewSubjectKeyring(key)
	if err != nil {
		t.Fatal(err)
	}
	return ring
}

func TestServiceResolvesTheSubjectOfTheRoute(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	route, ring, store := passwordRoute(t), subjectKeyring(t), &fakeStore{result: Result{Outcome: Applied, SessionsEnded: 2}}
	service, err := NewService([]oidcauth.Route{route}, ring, store, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	event := Event{ID: "0b6f3c2e-5d1a-4c3e-9f2a-1d2e3f4a5b6c", Connector: "password",
		UserID: "1c7a9e2b-3d4f-4a5b-8c6d-7e8f9a0b1c2d", Kind: PasswordReset, ChangedAt: now}
	correlation, _ := publicid.New()
	result, err := service.Apply(t.Context(), event, correlation)
	if err != nil || result.Outcome != Applied || len(store.changes) != 1 {
		t.Fatalf("apply: %+v, %v", result, err)
	}
	want, _ := ring.SubjectDigestsFor(route, signin.DexSubject(event.UserID, "password"))
	change := store.changes[0]
	if change.Issuer != route.Issuer() || change.DeploymentID != route.DeploymentID() ||
		len(change.Digests) != 1 || change.Digests[0] != want[0] {
		t.Fatalf("change = %+v", change)
	}
	other := event
	other.Connector = "github-v1"
	if _, err := service.Apply(t.Context(), other, correlation); !errors.Is(err, ErrUnknownConnector) {
		t.Fatalf("unknown connector: %v", err)
	}
	bad := event
	bad.ChangedAt = now.Add(time.Hour)
	if _, err := service.Apply(t.Context(), bad, correlation); !errors.Is(err, ErrInvalidEvent) ||
		len(store.changes) != 1 {
		t.Fatalf("future event: %v", err)
	}
	if _, err := NewService(nil, ring, store, time.Now); err == nil {
		t.Fatal("a service without routes was built")
	}
}
