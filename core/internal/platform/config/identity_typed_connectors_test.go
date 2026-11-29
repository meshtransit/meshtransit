package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const validTypedConnectors = `{"version": 1, "connectors": [
 {"id": "github-v1", "type": "github", "display_name": "GitHub", "generation": 1,
  "client_id": "Iv1.abc", "client_secret_file": "/run/meshtransit/identity/connectors/github-v1"},
 {"id": "microsoft-v1", "type": "microsoft", "display_name": "Microsoft", "generation": 2,
  "client_id": "00000000-1111-2222-3333-444444444444", "tenant": "common",
  "client_secret_file": "/run/meshtransit/identity/connectors/microsoft-v1"}]}`

func TestParseIdentityTypedConnectorsAcceptsGitHubAndMicrosoft(t *testing.T) {
	t.Parallel()
	set, err := parseIdentityConnectorsFile([]byte(validTypedConnectors), "google-v1")
	connectors := set.typed
	if err != nil || set.password != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(connectors) != 2 || connectors[0].Kind != IdentityConnectorGitHub || connectors[0].Tenant != "" ||
		connectors[1].Kind != IdentityConnectorMicrosoft || connectors[1].Tenant != IdentityMicrosoftTenant ||
		connectors[1].Generation != 2 || connectors[0].ClientSecretFile.path == "" {
		t.Fatalf("connectors = %+v", connectors)
	}
}

func TestParseIdentityTypedConnectorsRefusesUnsafeShapes(t *testing.T) {
	t.Parallel()
	entry := func(fields string) string {
		return `{"version": 1, "connectors": [{` + fields + `}]}`
	}
	github := `"id": "github-v1", "type": "github", "display_name": "GitHub", "generation": 1,
 "client_id": "Iv1.abc", "client_secret_file": "/run/s/github"`
	microsoft := `"id": "microsoft-v1", "type": "microsoft", "display_name": "Microsoft", "generation": 1,
 "client_id": "abc", "client_secret_file": "/run/s/ms"`
	cases := map[string]string{
		"GitHub hostName (every email marked verified)": entry(github + `, "hostName": "ghe.example.test"`),
		"GitHub login as ID (renamable)":                entry(github + `, "useLoginAsID": true`),
		"GitHub orgs":                                   entry(github + `, "orgs": []`),
		"GitHub preferred email domain":                 entry(github + `, "preferredEmailDomain": "x.test"`),
		"GitHub with a tenant":                          entry(github + `, "tenant": "common"`),
		"Microsoft without a tenant":                    entry(microsoft),
		"Microsoft single tenant":                       entry(microsoft + `, "tenant": "organizations"`),
		"Microsoft graph URL":                           entry(microsoft + `, "tenant": "common", "graphURL": "https://x"`),
		"Microsoft groups":                              entry(microsoft + `, "tenant": "common", "groups": ["a"]`),
		"unknown type":                                  entry(strings.Replace(github, `"github"`, `"gitlab"`, 1)),
		"OIDC through the file":                         entry(strings.Replace(github, `"github"`, `"oidc"`, 1)),
		"upper-case ID":                                 entry(strings.Replace(github, "github-v1", "GitHub", 1)),
		"underscore ID (not storable)":                  entry(strings.Replace(github, "github-v1", "github_v1", 1)),
		"generation zero":                               entry(strings.Replace(github, `"generation": 1`, `"generation": 0`, 1)),
		"relative secret path":                          entry(strings.Replace(github, "/run/s/github", "s/github", 1)),
		"the OIDC connector's ID":                       entry(strings.Replace(github, "github-v1", "google-v1", 1)),
		"wrong version":                                 strings.Replace(entry(github), `"version": 1`, `"version": 2`, 1),
		"no connectors":                                 `{"version": 1, "connectors": []}`,
		"duplicate IDs":                                 `{"version": 1, "connectors": [{` + github + `}, {` + github + `}]}`,
		"trailing document":                             entry(github) + `{}`,
	}
	for name, contents := range cases {
		if _, err := parseIdentityConnectorsFile([]byte(contents), "google-v1"); err == nil {
			t.Errorf("%s: accepted, want refused", name)
		}
	}
}

func TestParseIdentityTypedConnectorsRefusesTooMany(t *testing.T) {
	t.Parallel()
	var entries []string
	for _, id := range []string{"a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8"} {
		entries = append(entries, `{"id": "`+id+`", "type": "github", "display_name": "GitHub", "generation": 1,
 "client_id": "c", "client_secret_file": "/run/s/`+id+`"}`)
	}
	contents := `{"version": 1, "connectors": [` + strings.Join(entries, ",") + `]}`
	if _, err := parseIdentityConnectorsFile([]byte(contents), "google-v1"); err == nil {
		t.Fatal("eight typed connectors accepted, want at most seven")
	}
}

func TestLoadIdentityTypedConnectorsReadsBoundedFile(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	valid := filepath.Join(directory, "connectors.json")
	if err := os.WriteFile(valid, []byte(validTypedConnectors), 0o600); err != nil {
		t.Fatal(err)
	}
	large := filepath.Join(directory, "large.json")
	if err := os.WriteFile(large, []byte(strings.Repeat(" ", maximumIdentityConnectorsFileBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	lookup := func(path string) LookupFunc {
		return func(key string) (string, bool) {
			if key == envIdentityConnectorsFile {
				return path, true
			}
			return "", false
		}
	}
	if set, err := loadIdentityConnectorsFile(lookup(valid), "google-v1"); err != nil || len(set.typed) != 2 {
		t.Fatalf("valid file: %d connectors, %v", len(set.typed), err)
	}
	if _, err := loadIdentityConnectorsFile(lookup(large), "google-v1"); err == nil {
		t.Fatal("oversized file accepted")
	}
	if _, err := loadIdentityConnectorsFile(lookup(filepath.Join(directory, "missing.json")), "google-v1"); err == nil {
		t.Fatal("missing file accepted")
	}
	none := func(string) (string, bool) { return "", false }
	if set, err := loadIdentityConnectorsFile(none, "google-v1"); err != nil || set.typed != nil || set.password != nil {
		t.Fatalf("unset: %+v, %v", set, err)
	}
}
