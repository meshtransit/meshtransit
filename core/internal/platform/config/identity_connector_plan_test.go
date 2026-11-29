package config

import (
	"os"
	"path/filepath"
	"testing"

	"meshtransit.net/core/internal/domain/identity/signin"
)

func TestLoadIdentityConnectorPlanReadsTheBrokerSettings(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "connectors.json")
	if err := os.WriteFile(file, []byte(validTypedConnectors), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := map[string]string{
		envIdentityOIDCConnectorID:          "google-v1",
		envIdentityOIDCConnectorDisplayName: "Google",
		envIdentityOIDCConnectorIssuer:      signin.GoogleIssuer,
		envIdentityConnectorsFile:           file,
	}
	lookup := func(key string) (string, bool) { value, ok := settings[key]; return value, ok }
	plan, err := LoadIdentityConnectorPlan(lookup)
	if err != nil || plan.Template.Kind() != signin.Google || len(plan.Connectors) != 2 ||
		plan.Connectors[0].Kind() != signin.GitHub || plan.Connectors[1].Kind() != signin.Microsoft {
		t.Fatalf("plan = %+v, %v", plan, err)
	}
	delete(settings, envIdentityConnectorsFile)
	if plan, err := LoadIdentityConnectorPlan(lookup); err != nil || len(plan.Connectors) != 0 {
		t.Fatalf("OIDC only: %+v, %v", plan, err)
	}
	settings[envIdentityOIDCConnectorID] = "google_v1"
	if _, err := LoadIdentityConnectorPlan(lookup); err == nil {
		t.Fatal("a connector ID Core cannot store was accepted")
	}
}

func TestLoadIdentityConnectorPlanIncludesThePasswordConnector(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "connectors.json")
	if err := os.WriteFile(file, []byte(passwordFile(validPasswordEntry)), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := map[string]string{
		envIdentityOIDCConnectorID:          "google-v1",
		envIdentityOIDCConnectorDisplayName: "Google",
		envIdentityOIDCConnectorIssuer:      signin.GoogleIssuer,
		envIdentityConnectorsFile:           file,
	}
	lookup := func(key string) (string, bool) { value, ok := settings[key]; return value, ok }
	plan, err := LoadIdentityConnectorPlan(lookup)
	if err != nil || len(plan.Connectors) != 1 || plan.Connectors[0].Kind() != signin.Password ||
		plan.Connectors[0].ID() != "password" {
		t.Fatalf("plan = %+v, %v", plan, err)
	}
}
