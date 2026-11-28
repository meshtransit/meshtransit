package selfhost

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// Self-host turns personal API keys on: setup writes the digest key (also on
// upgrade, as a missing file) and Core is told its ID and file.
func TestSelfHostEnablesAPIKeys(t *testing.T) {
	t.Parallel()
	if !slices.Contains(RequiredSecrets(), "api-key-digest.key") {
		t.Fatal("setup does not write the API key digest key")
	}
	rendered, err := Render(testConfig(t), approvedState(), testKeys, testLayout)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, contents := range rendered.Files {
		if bytes.Contains(contents, []byte("MESHTRANSIT_API_KEY_DIGEST_ACTIVE_KEY_ID")) &&
			bytes.Contains(contents, []byte("api-key-v1")) &&
			bytes.Contains(contents, []byte("MESHTRANSIT_API_KEY_DIGEST_ACTIVE_KEY_FILE")) &&
			bytes.Contains(contents, []byte("api-key-digest.key")) {
			found = true
		}
	}
	if !found {
		t.Fatal("Core's environment lacks the API key digest key")
	}
}

// An install from before personal API keys gets the digest key on its next
// setup, and keeps every secret it already had.
func TestGenerateSecretsAddsTheAPIKeyDigestOnUpgrade(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "secrets")
	if _, err := GenerateSecrets(testConfig(t), dir, GenerateOptions{Now: time.Now()}); err != nil {
		t.Fatal(err)
	}
	session := readFile(t, dir, "account-session-digest.key")
	if err := os.Remove(filepath.Join(dir, "api-key-digest.key")); err != nil {
		t.Fatal(err)
	}
	report, err := GenerateSecrets(testConfig(t), dir, GenerateOptions{Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(report.Created, "api-key-digest.key") || len(report.Created) != 1 {
		t.Fatalf("upgrade created %v, want only the API key digest key", report.Created)
	}
	if !bytes.Equal(readFile(t, dir, "account-session-digest.key"), session) {
		t.Fatal("upgrade replaced an existing secret")
	}
}
