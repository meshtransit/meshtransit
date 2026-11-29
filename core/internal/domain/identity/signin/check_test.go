package signin

import (
	"errors"
	"testing"
)

func TestCheckLoginConnectors(t *testing.T) {
	t.Parallel()
	google, _ := NewOIDC("google-v1", "Google", GoogleIssuer)
	github, _ := NewTyped("github-v1", GitHub, "GitHub")
	googleDigest, githubDigest := google.UpstreamDigest(), github.UpstreamDigest()
	directory := []DirectoryEntry{
		{ID: "google-v1", Kind: Google, UpstreamDigest: googleDigest},
		{ID: "github-v1", Kind: GitHub, UpstreamDigest: githubDigest},
	}
	routes := []LoginRoute{{ConnectorID: "google-v1", ProviderID: "p1"}, {ConnectorID: "github-v1", ProviderID: "p2"}}
	adopted := []StoredProvider{
		{ProviderID: "p1", ConnectorID: "google-v1", Kind: Google, UpstreamDigest: googleDigest[:], Active: true},
		{ProviderID: "p2", ConnectorID: "github-v1", Kind: GitHub, UpstreamDigest: githubDigest[:], Active: true},
	}
	kinds, err := CheckLoginConnectors(routes, adopted, directory, true)
	if err != nil || kinds["google-v1"] != Google || kinds["github-v1"] != GitHub {
		t.Fatalf("matching connectors: %v, %v", kinds, err)
	}
	legacy := []StoredProvider{{ProviderID: "p1", Active: true}}
	if kinds, err := CheckLoginConnectors(routes[:1], legacy, nil, false); err != nil || kinds["google-v1"] != "" {
		t.Fatalf("pre-337 single route: %v, %v", kinds, err)
	}
	swapped := []StoredProvider{adopted[0],
		{ProviderID: "p2", ConnectorID: "github-v1", Kind: GitHub, UpstreamDigest: googleDigest[:], Active: true}}
	crossed := []LoginRoute{{ConnectorID: "google-v1", ProviderID: "p2"}, {ConnectorID: "github-v1", ProviderID: "p1"}}
	suspended := []StoredProvider{adopted[0], {ProviderID: "p2", ConnectorID: "github-v1", Kind: GitHub,
		UpstreamDigest: githubDigest[:]}}
	for name, run := range map[string]func() error{
		"an unadopted provider among several": func() error {
			_, err := CheckLoginConnectors(routes, []StoredProvider{legacy[0], adopted[1]}, directory, true)
			return err
		},
		"a broker without a directory, several routes": func() error {
			_, err := CheckLoginConnectors(routes, adopted, nil, false)
			return err
		},
		"the broker serving another upstream": func() error {
			_, err := CheckLoginConnectors(routes, swapped, directory, true)
			return err
		},
		"routes crossed onto each other's provider": func() error {
			_, err := CheckLoginConnectors(crossed, adopted, directory, true)
			return err
		},
		"a connector the broker does not list": func() error {
			_, err := CheckLoginConnectors(routes, adopted, directory[:1], true)
			return err
		},
		"an inactive provider": func() error {
			_, err := CheckLoginConnectors(routes, suspended, directory, true)
			return err
		},
		"an unknown provider": func() error {
			_, err := CheckLoginConnectors(routes, adopted[:1], directory, true)
			return err
		},
	} {
		if err := run(); !errors.Is(err, ErrConnectorMismatch) {
			t.Errorf("%s: %v, want a mismatch", name, err)
		}
	}
}
