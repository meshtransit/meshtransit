//go:build dexbroker

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"meshtransit.net/core/internal/adapter/dexbroker"
	"meshtransit.net/core/internal/adapter/meshpass"
	"meshtransit.net/core/internal/adapter/passwordweb"
	"meshtransit.net/core/internal/domain/identity/password"
	"meshtransit.net/core/internal/platform/config"
)

func writeSecret(t *testing.T, directory, name, contents string) config.SecretFile {
	t.Helper()
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, []byte(contents+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := config.NewSecretFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return file
}

func passwordTestConnector(t *testing.T) *config.IdentityPasswordConnectorConfig {
	t.Helper()
	directory := t.TempDir()
	key := func(fill byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, 32)) }
	return &config.IdentityPasswordConnectorConfig{
		ID: "password", DisplayName: "Email", Generation: 1, Registration: config.IdentityRegistrationOpen,
		MinimumLength: 12,
		Peppers: []config.IdentityPepperConfig{
			{ID: "pepper-1", File: writeSecret(t, directory, "pepper-1", key(1))},
			{ID: "pepper-2", File: writeSecret(t, directory, "pepper-2", key(2))},
		},
		ActivePepper:  "pepper-2",
		CSRFKeyFile:   writeSecret(t, directory, "csrf", key(3)),
		DigestKeyFile: writeSecret(t, directory, "digest", key(4)),
		MailKeyFile:   writeSecret(t, directory, "mail", key(5)),
		Turnstile: &config.IdentityTurnstileConfig{SiteKey: "0x4AAAAtest",
			SecretFile: writeSecret(t, directory, "turnstile", "turnstile-secret")},
	}
}

func TestPasswordPageOptionsReadTheSecrets(t *testing.T) {
	t.Parallel()
	connector := passwordTestConnector(t)
	identity := config.IdentityConfig{Issuer: "https://id.example.test/dex", PasswordConnector: connector}
	options, err := passwordPageOptions(identity, connector, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if len(options.Peppers) != 2 || options.Peppers["pepper-2"] == nil || options.ActivePepper != "pepper-2" ||
		!bytes.Equal(options.Keys.Mail, bytes.Repeat([]byte{5}, 32)) || options.Turnstile == nil ||
		options.SiteKey != "0x4AAAAtest" || !options.Policy.Valid() || options.ConnectorID != "password" {
		t.Fatalf("options = %+v", options)
	}
}

func TestPasswordPageOptionsRefuseBadKeys(t *testing.T) {
	t.Parallel()
	for name, contents := range map[string]string{
		"short key":    base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 16)),
		"not base64":   "!!!!",
		"URL alphabet": base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, 32)),
		"unpadded":     base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)),
	} {
		connector := passwordTestConnector(t)
		connector.MailKeyFile = writeSecret(t, t.TempDir(), "mail", contents)
		identity := config.IdentityConfig{Issuer: "https://id.example.test/dex", PasswordConnector: connector}
		if _, err := passwordPageOptions(identity, connector, slog.New(slog.DiscardHandler)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// passwordConnectorSettings adds a connectors file with a password entry,
// its key files in directory.
func passwordConnectorSettings(t *testing.T, base map[string]string, directory, registration string) map[string]string {
	t.Helper()
	files := map[string]string{}
	for index, name := range []string{"pepper-1", "csrf", "digest", "mail"} {
		key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{byte(index + 1)}, 32))
		path := filepath.Join(directory, name)
		if _, err := os.Stat(path); err != nil {
			if err := os.WriteFile(path, []byte(key+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		files[name] = path
	}
	entry := `{"version": 1, "connectors": [{"id": "password", "type": "password", "display_name": "Email",
 "generation": 1, "registration": "` + registration + `",
 "peppers": [{"id": "pepper-1", "file": "` + files["pepper-1"] + `"}], "active_pepper": "pepper-1",
 "csrf_key_file": "` + files["csrf"] + `", "digest_key_file": "` + files["digest"] + `",
 "mail_key_file": "` + files["mail"] + `"}]}`
	connectors := filepath.Join(directory, "connectors-"+registration+".json")
	if err := os.WriteFile(connectors, []byte(entry), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := maps.Clone(base)
	settings["MESHTRANSIT_IDENTITY_CONNECTORS_FILE"] = connectors
	settings["MESHTRANSIT_IDENTITY_CORE_EVENTS_URL"] = "http://meshtransit-api.meshtransit-system.svc:8081"
	settings["MESHTRANSIT_IDENTITY_CORE_EVENTS_DEPLOYMENT"] = "01890f00-0000-7000-8000-000000000001"
	settings["MESHTRANSIT_IDENTITY_CORE_EVENTS_KEY_ID"] = "events-1"
	settings["MESHTRANSIT_IDENTITY_CORE_EVENTS_KEY_FILE"] = files["mail"] + "-events"
	return settings
}

func TestPasswordSettingsJoinTheFingerprint(t *testing.T) {
	base := identityGenericSettings(t)
	directory := t.TempDir()
	plain, err := identityFingerprintFromSettings(base)
	if err != nil {
		t.Fatal(err)
	}
	open, err := identityFingerprintFromSettings(passwordConnectorSettings(t, base, directory, "open"))
	if err != nil {
		t.Fatal(err)
	}
	closed, err := identityFingerprintFromSettings(passwordConnectorSettings(t, base, directory, "disabled"))
	if err != nil {
		t.Fatal(err)
	}
	other := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	if err := os.WriteFile(filepath.Join(directory, "mail"), []byte(other+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rotated, err := identityFingerprintFromSettings(passwordConnectorSettings(t, base, directory, "open"))
	if err != nil {
		t.Fatal(err)
	}
	if plain == open || open == closed || open == rotated {
		t.Fatal("the password connector's settings or keys do not change the fingerprint")
	}
}

func TestPasswordConnectorReachesEveryPart(t *testing.T) {
	t.Parallel()
	connector := passwordTestConnector(t)
	identity := config.IdentityConfig{Issuer: "https://id.example.test/dex", PasswordConnector: connector}
	options := identityServiceOptions(identity)
	if options.PasswordConnector == nil || options.PasswordConnector.ID != connector.ID ||
		options.PasswordConnector.Registration != connector.Registration ||
		options.PasswordConnector.TurnstileSiteKey != connector.Turnstile.SiteKey ||
		len(options.PasswordConnector.Peppers) != len(connector.Peppers) {
		t.Fatalf("service options = %+v", options.PasswordConnector)
	}
	var directory struct {
		Connectors []struct {
			ID   string `json:"id"`
			Kind string `json:"kind"`
		} `json:"connectors"`
	}
	if err := json.Unmarshal(identityConnectorDirectory(identity), &directory); err != nil ||
		len(directory.Connectors) != 1 || directory.Connectors[0].ID != connector.ID ||
		directory.Connectors[0].Kind != "password" {
		t.Fatalf("directory = %+v, %v", directory, err)
	}
}

func TestIdentityConnectionBudget(t *testing.T) {
	t.Parallel()
	for total, want := range map[int][2]int{2: {1, 1}, 10: {8, 2}, 40: {36, 4}} {
		identity := config.IdentityConfig{PasswordConnector: &config.IdentityPasswordConnectorConfig{},
			PostgreSQL: config.IdentityPostgreSQLConfig{MaxOpenConnections: total, MaxIdleConnections: total}}
		dex, password, err := identityConnectionBudget(identity)
		if err != nil || dex.MaxOpenConnections != want[0] || int(password) != want[1] ||
			dex.MaxIdleConnections > dex.MaxOpenConnections {
			t.Errorf("%d: dex %d, password %d, %v", total, dex.MaxOpenConnections, password, err)
		}
	}
	tight := config.IdentityConfig{PasswordConnector: &config.IdentityPasswordConnectorConfig{},
		PostgreSQL: config.IdentityPostgreSQLConfig{MaxOpenConnections: 1, MaxIdleConnections: 1}}
	if _, _, err := identityConnectionBudget(tight); err == nil {
		t.Fatal("one connection split two ways")
	}
	without := config.IdentityConfig{PostgreSQL: config.IdentityPostgreSQLConfig{MaxOpenConnections: 10}}
	if dex, password, err := identityConnectionBudget(without); err != nil || dex.MaxOpenConnections != 10 ||
		password != 0 {
		t.Fatal("without password sign-in the budget changed")
	}
}

// recordingQuerier records the arguments of the one QueryRow it serves.
type recordingQuerier struct{ args []any }

func (querier *recordingQuerier) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, nil
}

func (querier *recordingQuerier) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, pgx.ErrNoRows
}

func (querier *recordingQuerier) QueryRow(_ context.Context, _ string, args ...any) pgx.Row {
	querier.args = args
	return noRow{}
}

type noRow struct{}

func (noRow) Scan(...any) error { return pgx.ErrNoRows }

func TestPasswordCodesSpendKeyedDigests(t *testing.T) {
	t.Parallel()
	querier := &recordingQuerier{}
	store, err := meshpass.NewStore(querier)
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{4}, 32)
	codes := passwordCodes{store: store, digestKey: key}
	code, _ := password.NewToken()
	binding, _ := password.NewToken()
	if _, ok, err := codes.ConsumeLoginCode(t.Context(), dexbroker.PasswordCode{Code: code, Binding: binding,
		AuthRequest: "req1", ConnectorID: "password"}, time.Now()); ok || err != nil {
		t.Fatalf("an unknown code: %v, %v", ok, err)
	}
	codeDigest, bindingDigest, err := passwordweb.LoginCodeDigests(key, code, binding)
	if err != nil || len(querier.args) != 5 || !bytes.Equal(querier.args[0].([]byte), codeDigest) ||
		!bytes.Equal(querier.args[3].([]byte), bindingDigest) {
		t.Fatalf("store got %v", querier.args)
	}
	querier.args = nil
	if _, ok, err := codes.ConsumeLoginCode(t.Context(), dexbroker.PasswordCode{Code: "short", Binding: binding},
		time.Now()); ok || err != nil || querier.args != nil {
		t.Fatal("a malformed code reached the store")
	}
}
