package signin

import (
	"strings"
	"testing"
)

func TestDirectoryRoundTrip(t *testing.T) {
	t.Parallel()
	google, _ := NewOIDC("google-v1", "Google", GoogleIssuer)
	github, _ := NewTyped("github-v1", GitHub, "GitHub")
	encoded, err := EncodeDirectory([]Connector{google, github})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "Google\"") || strings.Contains(string(encoded), "accounts.google.com") {
		t.Fatalf("directory carries more than IDs, kinds and digests: %s", encoded)
	}
	entries, err := ParseDirectory(encoded)
	if err != nil || len(entries) != 2 || entries[0].ID != "google-v1" || entries[0].Kind != Google ||
		entries[0].UpstreamDigest != google.UpstreamDigest() || entries[1].UpstreamDigest != github.UpstreamDigest() {
		t.Fatalf("entries = %+v, %v", entries, err)
	}
}

func TestParseDirectoryRefusesMalformed(t *testing.T) {
	t.Parallel()
	digest := strings.Repeat("ab", 32)
	entry := func(id, kind, upstream string) string {
		return `{"version": 1, "connectors": [{"id": "` + id + `", "kind": "` + kind + `", "upstream_digest": "` +
			upstream + `"}]}`
	}
	for name, contents := range map[string]string{
		"bad ID":        entry("GitHub", "github", digest),
		"unknown kind":  entry("x", "gitlab", digest),
		"short digest":  entry("x", "github", digest[:62]),
		"not hex":       entry("x", "github", strings.Repeat("zz", 32)),
		"unknown field": strings.Replace(entry("x", "github", digest), `"version": 1`, `"version": 1, "y": 2`, 1),
		"no connectors": `{"version": 1, "connectors": []}`,
		"duplicate": `{"version": 1, "connectors": [{"id": "x", "kind": "github", "upstream_digest": "` + digest +
			`"}, {"id": "x", "kind": "github", "upstream_digest": "` + digest + `"}]}`,
	} {
		if _, err := ParseDirectory([]byte(contents)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
