package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const validPasswordEntry = `{"id": "password", "type": "password", "display_name": "Email", "generation": 1,
 "registration": "open",
 "peppers": [{"id": "pepper-1", "file": "/run/s/pepper-1"}, {"id": "pepper-2", "file": "/run/s/pepper-2"}],
 "active_pepper": "pepper-2",
 "csrf_key_file": "/run/s/csrf", "digest_key_file": "/run/s/digest", "mail_key_file": "/run/s/mail"}`

func passwordFile(entries ...string) string {
	return `{"version": 1, "connectors": [` + strings.Join(entries, ",") + `]}`
}

func TestParseIdentityPasswordConnector(t *testing.T) {
	t.Parallel()
	set, err := parseIdentityConnectorsFile([]byte(passwordFile(validPasswordEntry)), "google-v1")
	if err != nil || set.password == nil || len(set.typed) != 0 {
		t.Fatalf("parse: %+v, %v", set, err)
	}
	connector := set.password
	if connector.ID != "password" || connector.Registration != IdentityRegistrationOpen ||
		connector.MinimumLength != defaultIdentityPasswordMinimum || len(connector.Peppers) != 2 ||
		connector.ActivePepper != "pepper-2" || connector.Turnstile != nil || connector.MailKeyFile.path != "/run/s/mail" {
		t.Fatalf("connector = %+v", connector)
	}
	withTurnstile := strings.Replace(validPasswordEntry, `"registration": "open",`,
		`"registration": "disabled", "min_length": 14,
 "turnstile": {"site_key": "0x4AAAAAAAtest", "secret_file": "/run/s/turnstile"},`, 1)
	set, err = parseIdentityConnectorsFile([]byte(passwordFile(withTurnstile, `{"id": "github-v1", "type": "github",
 "display_name": "GitHub", "generation": 1, "client_id": "Iv1.abc", "client_secret_file": "/run/s/github"}`)),
		"google-v1")
	if err != nil || set.password.Turnstile == nil || set.password.Turnstile.SiteKey != "0x4AAAAAAAtest" ||
		set.password.MinimumLength != 14 || set.password.Registration != IdentityRegistrationDisabled ||
		len(set.typed) != 1 {
		t.Fatalf("with Turnstile and GitHub: %+v, %v", set, err)
	}
}

func TestParseIdentityPasswordConnectorRefusesUnsafeShapes(t *testing.T) {
	t.Parallel()
	replace := func(from, to string) string {
		return passwordFile(strings.Replace(validPasswordEntry, from, to, 1))
	}
	cases := map[string]string{
		"no registration mode":      replace(`"registration": "open",`, ``),
		"invitation mode (not yet)": replace(`"open"`, `"invitation"`),
		"short minimum":             replace(`"registration": "open",`, `"registration": "open", "min_length": 6,`),
		"long minimum":              replace(`"registration": "open",`, `"registration": "open", "min_length": 65,`),
		"no peppers":                replace(`"peppers": [{"id": "pepper-1", "file": "/run/s/pepper-1"}, {"id": "pepper-2", "file": "/run/s/pepper-2"}],`, `"peppers": [],`),
		"active pepper not listed":  replace(`"active_pepper": "pepper-2"`, `"active_pepper": "pepper-3"`),
		"duplicate pepper":          replace(`"pepper-1", "file"`, `"pepper-2", "file"`),
		"bad pepper ID":             replace(`"pepper-1", "file"`, `"Pepper_1", "file"`),
		"relative pepper file":      replace(`/run/s/pepper-1`, `run/s/pepper-1`),
		"no mail key":               replace(`, "mail_key_file": "/run/s/mail"`, ``),
		"a client ID":               replace(`"generation": 1,`, `"generation": 1, "client_id": "x",`),
		"a tenant":                  replace(`"generation": 1,`, `"generation": 1, "tenant": "common",`),
		"bad Turnstile site key":    replace(`"registration": "open",`, `"registration": "open", "turnstile": {"site_key": "a b", "secret_file": "/run/s/t"},`),
		"Turnstile without secret":  replace(`"registration": "open",`, `"registration": "open", "turnstile": {"site_key": "abc"},`),
		"unknown field":             replace(`"registration": "open",`, `"registration": "open", "hibp": true,`),
		"two password connectors":   passwordFile(validPasswordEntry, strings.Replace(validPasswordEntry, `"id": "password"`, `"id": "password-2"`, 1)),
		"the OIDC connector's ID":   replace(`"id": "password"`, `"id": "google-v1"`),
		"GitHub with password fields": passwordFile(`{"id": "github-v1", "type": "github", "display_name": "GitHub",
 "generation": 1, "client_id": "Iv1.abc", "client_secret_file": "/run/s/github", "registration": "open"}`),
	}
	for name, contents := range cases {
		if _, err := parseIdentityConnectorsFile([]byte(contents), "google-v1"); err == nil {
			t.Errorf("%s: accepted, want refused", name)
		}
	}
}

func TestPasswordConnectorSecretPathsAreChecked(t *testing.T) {
	t.Parallel()
	set, err := parseIdentityConnectorsFile([]byte(passwordFile(strings.Replace(validPasswordEntry,
		`"/run/s/mail"`, `"/run/s/csrf"`, 1))), "google-v1")
	if err != nil {
		t.Fatal(err)
	}
	if validateIdentitySecretOwnership(IdentityConfig{PasswordConnector: set.password}) == nil {
		t.Fatal("two password keys share one file")
	}
	if paths := (*IdentityPasswordConnectorConfig)(nil).secretPaths(); paths != nil {
		t.Fatal("no connector has secret paths")
	}
}

func TestIdentityRoleNeedsMailForPasswordSignIn(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "connectors.json")
	if err := os.WriteFile(file, []byte(passwordFile(validPasswordEntry)), 0o600); err != nil {
		t.Fatal(err)
	}
	mail := map[string]string{envMailTransport: "smtp", envMailFrom: "no-reply@example.com",
		envMailSMTPHost: "smtp.example.com", envMailSMTPPort: "587", envMailSMTPTLS: "starttls"}
	withConnector := validIdentityProcessValues(coreEventsSettings(map[string]string{envIdentityConnectorsFile: file}))
	if _, err := Load(mapLookup(withConnector)); err == nil {
		t.Fatal("password sign-in without mail accepted")
	}
	for key, value := range mail {
		withConnector[key] = value
	}
	loaded, err := Load(mapLookup(withConnector))
	if err != nil || loaded.Identity.PasswordConnector == nil || loaded.Identity.Mail == nil ||
		loaded.Identity.Mail.SMTP.Host != "smtp.example.com" {
		t.Fatalf("with mail: %v", err)
	}
	withoutConnector := validIdentityProcessValues(mail)
	if _, err := Load(mapLookup(withoutConnector)); err == nil {
		t.Fatal("mail on the identity role without password sign-in accepted")
	}
}

func TestPasswordSignInNeedsTwoConnections(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "connectors.json")
	if err := os.WriteFile(file, []byte(passwordFile(validPasswordEntry)), 0o600); err != nil {
		t.Fatal(err)
	}
	values := validIdentityProcessValues(coreEventsSettings(map[string]string{envIdentityConnectorsFile: file,
		envIdentityPostgreSQLMaxOpenConnections: "1", envIdentityPostgreSQLMaxIdleConnections: "1",
		envMailTransport: "smtp", envMailFrom: "no-reply@example.com", envMailSMTPHost: "smtp.example.com",
		envMailSMTPPort: "587", envMailSMTPTLS: "starttls"}))
	if _, err := Load(mapLookup(values)); err == nil {
		t.Fatal("one identity database connection accepted with password sign-in")
	}
}

// coreEventsSettings adds the broker's Core-events settings, which password
// sign-in requires.
func coreEventsSettings(values map[string]string) map[string]string {
	values[envIdentityCoreEventsURL] = "http://meshtransit-api.meshtransit-system.svc:8081"
	values[envIdentityCoreEventsDeployment] = "01890f00-0000-7000-8000-000000000001"
	values[envIdentityCoreEventsKeyID] = "events-1"
	values[envIdentityCoreEventsKeyFile] = "/run/secrets/core-events-key"
	return values
}

func TestPasswordSignInNeedsCoreEvents(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "connectors.json")
	if err := os.WriteFile(file, []byte(passwordFile(validPasswordEntry)), 0o600); err != nil {
		t.Fatal(err)
	}
	mail := map[string]string{envIdentityConnectorsFile: file, envMailTransport: "smtp",
		envMailFrom: "no-reply@example.com", envMailSMTPHost: "smtp.example.com", envMailSMTPPort: "587",
		envMailSMTPTLS: "starttls"}
	if _, err := Load(mapLookup(validIdentityProcessValues(mail))); err == nil {
		t.Fatal("password sign-in without Core events accepted")
	}
	loaded, err := Load(mapLookup(validIdentityProcessValues(coreEventsSettings(mail))))
	if err != nil || loaded.Identity.CoreEvents == nil || loaded.Identity.CoreEvents.KeyID != "events-1" {
		t.Fatalf("with Core events: %v", err)
	}
	for name, change := range map[string][2]string{
		"bad URL":        {envIdentityCoreEventsURL, "ftp://x"},
		"bad deployment": {envIdentityCoreEventsDeployment, "x"},
		"bad key ID":     {envIdentityCoreEventsKeyID, "Events 1"},
	} {
		values := validIdentityProcessValues(coreEventsSettings(map[string]string{envIdentityConnectorsFile: file,
			envMailTransport: "smtp", envMailFrom: "no-reply@example.com", envMailSMTPHost: "smtp.example.com",
			envMailSMTPPort: "587", envMailSMTPTLS: "starttls"}))
		values[change[0]] = change[1]
		if _, err := Load(mapLookup(values)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
