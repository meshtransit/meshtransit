package config

import (
	"regexp"
)

// The broker's email-and-password connector (design §16 A) comes from the
// same connectors file as the typed ones. Its secrets are files: the pepper
// keys, the page keys (CSRF proofs, digests, mail payloads) and the optional
// Turnstile secret, each 32 random bytes in base64 except Turnstile's.
const (
	// IdentityConnectorPassword signs in with an email and a password.
	IdentityConnectorPassword = "password"
	// IdentityRegistrationOpen lets anyone register with an email.
	IdentityRegistrationOpen = "open"
	// IdentityRegistrationDisabled lets no one register.
	IdentityRegistrationDisabled = "disabled"

	defaultIdentityPasswordMinimum = 12
	minimumIdentityPasswordMinimum = 8
	maximumIdentityPasswordMinimum = 64
	maximumIdentityPeppers         = 4
)

var (
	identityPepperIDPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	identityTurnstileKeyPattern = regexp.MustCompile(`^[0-9A-Za-z_-]{1,100}$`)
)

// IdentityPepperConfig is one pepper key: its ID and key file. Old peppers
// stay listed so the passwords they hashed still check.
type IdentityPepperConfig struct {
	ID   string
	File SecretFile
}

// IdentityTurnstileConfig is the Cloudflare Turnstile site key and secret.
type IdentityTurnstileConfig struct {
	SiteKey    string
	SecretFile SecretFile
}

// IdentityPasswordConnectorConfig is the email-and-password connector.
type IdentityPasswordConnectorConfig struct {
	ID            string
	DisplayName   string
	Generation    uint64
	Registration  string
	MinimumLength int
	Peppers       []IdentityPepperConfig
	ActivePepper  string
	CSRFKeyFile   SecretFile
	DigestKeyFile SecretFile
	MailKeyFile   SecretFile
	// Turnstile is nil without a challenge (the self-host default).
	Turnstile *IdentityTurnstileConfig
}

type identityPepperEntry struct {
	ID   string `json:"id"`
	File string `json:"file"`
}

type identityTurnstileEntry struct {
	SiteKey    string `json:"site_key"`
	SecretFile string `json:"secret_file"`
}

// identityPasswordFields are the connectors-file fields only the password
// connector has.
type identityPasswordFields struct {
	Registration  string                  `json:"registration"`
	MinimumLength int                     `json:"min_length"`
	Peppers       []identityPepperEntry   `json:"peppers"`
	ActivePepper  string                  `json:"active_pepper"`
	CSRFKeyFile   string                  `json:"csrf_key_file"`
	DigestKeyFile string                  `json:"digest_key_file"`
	MailKeyFile   string                  `json:"mail_key_file"`
	Turnstile     *identityTurnstileEntry `json:"turnstile"`
}

func (fields identityPasswordFields) isSet() bool {
	return fields.Registration != "" || fields.MinimumLength != 0 || fields.Peppers != nil ||
		fields.ActivePepper != "" || fields.CSRFKeyFile != "" || fields.DigestKeyFile != "" ||
		fields.MailKeyFile != "" || fields.Turnstile != nil
}

func passwordConnectorFromEntry(entry identityConnectorEntry) (IdentityPasswordConnectorConfig, error) {
	fields := entry.identityPasswordFields
	if !identityConnectorIDPattern.MatchString(entry.ID) || validateIdentityDisplayName(entry.DisplayName) != nil ||
		entry.Generation == 0 || entry.ClientID != "" || entry.ClientSecretFile != "" || entry.Tenant != "" ||
		(fields.Registration != IdentityRegistrationOpen && fields.Registration != IdentityRegistrationDisabled) {
		return IdentityPasswordConnectorConfig{}, errIdentityConnectorsFile
	}
	minimum := fields.MinimumLength
	if minimum == 0 {
		minimum = defaultIdentityPasswordMinimum
	}
	if minimum < minimumIdentityPasswordMinimum || minimum > maximumIdentityPasswordMinimum {
		return IdentityPasswordConnectorConfig{}, errIdentityConnectorsFile
	}
	peppers, err := identityPeppers(fields.Peppers, fields.ActivePepper)
	if err != nil {
		return IdentityPasswordConnectorConfig{}, err
	}
	keys := make([]SecretFile, 0, 3)
	for _, path := range []string{fields.CSRFKeyFile, fields.DigestKeyFile, fields.MailKeyFile} {
		file, err := NewSecretFile(path)
		if err != nil {
			return IdentityPasswordConnectorConfig{}, errIdentityConnectorsFile
		}
		keys = append(keys, file)
	}
	turnstile, err := identityTurnstile(fields.Turnstile)
	if err != nil {
		return IdentityPasswordConnectorConfig{}, err
	}
	return IdentityPasswordConnectorConfig{
		ID: entry.ID, DisplayName: entry.DisplayName, Generation: entry.Generation,
		Registration: fields.Registration, MinimumLength: minimum, Peppers: peppers,
		ActivePepper: fields.ActivePepper, CSRFKeyFile: keys[0], DigestKeyFile: keys[1], MailKeyFile: keys[2],
		Turnstile: turnstile,
	}, nil
}

// identityPeppers checks the pepper list: one to four distinct IDs, the
// active one among them.
func identityPeppers(entries []identityPepperEntry, active string) ([]IdentityPepperConfig, error) {
	if len(entries) == 0 || len(entries) > maximumIdentityPeppers {
		return nil, errIdentityConnectorsFile
	}
	peppers := make([]IdentityPepperConfig, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		file, err := NewSecretFile(entry.File)
		if _, duplicate := seen[entry.ID]; err != nil || duplicate || !identityPepperIDPattern.MatchString(entry.ID) {
			return nil, errIdentityConnectorsFile
		}
		seen[entry.ID] = struct{}{}
		peppers = append(peppers, IdentityPepperConfig{ID: entry.ID, File: file})
	}
	if _, ok := seen[active]; !ok {
		return nil, errIdentityConnectorsFile
	}
	return peppers, nil
}

func identityTurnstile(entry *identityTurnstileEntry) (*IdentityTurnstileConfig, error) {
	if entry == nil {
		return nil, nil
	}
	secret, err := NewSecretFile(entry.SecretFile)
	if err != nil || !identityTurnstileKeyPattern.MatchString(entry.SiteKey) {
		return nil, errIdentityConnectorsFile
	}
	return &IdentityTurnstileConfig{SiteKey: entry.SiteKey, SecretFile: secret}, nil
}

// secretPaths lists every secret file of the connector, for the check that
// no two settings share a file.
func (connector *IdentityPasswordConnectorConfig) secretPaths() []secretPath {
	if connector == nil {
		return nil
	}
	paths := make([]secretPath, 0, len(connector.Peppers)+4)
	for _, pepper := range connector.Peppers {
		paths = append(paths, secretPath{setting: envIdentityConnectorsFile, path: pepper.File.path})
	}
	for _, file := range []SecretFile{connector.CSRFKeyFile, connector.DigestKeyFile, connector.MailKeyFile} {
		paths = append(paths, secretPath{setting: envIdentityConnectorsFile, path: file.path})
	}
	if connector.Turnstile != nil {
		paths = append(paths, secretPath{setting: envIdentityConnectorsFile, path: connector.Turnstile.SecretFile.path})
	}
	return paths
}
