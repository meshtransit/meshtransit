//go:build dexbroker

package dexbroker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"time"

	"meshtransit.net/core/internal/platform/config"
)

// The email-and-password connector (design §16 B). Its pages run outside
// Dex (adapter passwordweb) on the broker's own host; a successful sign-in
// there sends the browser to Dex's callback with a one-time code bound to
// the sign-in request and the browser, which this connector spends.

// passwordConnectorDomain names the password connector in the fingerprint.
// A configuration without one adds nothing, so an approved configuration
// stays approved.
const passwordConnectorDomain = "meshtransit/identity-connector-password/v1\x00"

// passwordKeyDomain separates the digests of the password key files.
const passwordKeyDomain = "meshtransit/identity-password-key/v1\x00"

// PasswordConnectorOptions is the deployment's email-and-password connector.
// Every setting that shapes its security joins the approved fingerprint,
// the key files by content: registration mode, minimum length, Turnstile,
// the peppers and the page keys.
type PasswordConnectorOptions struct {
	ID            string
	DisplayName   string
	Generation    uint64
	Registration  string
	MinimumLength int
	Peppers       []PasswordPepperOptions
	ActivePepper  string
	CSRFKeyFile   config.SecretFile
	DigestKeyFile config.SecretFile
	MailKeyFile   config.SecretFile
	// TurnstileSiteKey is empty without Turnstile.
	TurnstileSiteKey    string
	TurnstileSecretFile config.SecretFile
}

// PasswordPepperOptions is one pepper key file.
type PasswordPepperOptions struct {
	ID   string
	File config.SecretFile
}

// PasswordCode is one login code to spend: the code and the browser
// binding as presented (the store keys their digests with a secret the
// broker's Dex side never holds), and the Dex sign-in request and connector.
type PasswordCode struct {
	Code        string
	Binding     string
	AuthRequest string
	ConnectorID string
}

// PasswordIdentity is the account a spent code signs in.
type PasswordIdentity struct {
	ID, Email, DisplayName string
}

// PasswordCodes spends login codes (the meshpass store).
type PasswordCodes interface {
	ConsumeLoginCode(ctx context.Context, code PasswordCode, now time.Time) (PasswordIdentity, bool, error)
}

type componentPasswordConnector struct {
	id          string
	displayName string
	generation  uint64
	loginURL    string
	// settings is the fingerprint material of the security settings, each
	// key file by a digest of its contents.
	settings []string
	// codes is the service's code store, set when a runtime is built.
	codes PasswordCodes
}

// validPasswordConnector checks the connector against the IDs the other
// connectors already take.
func validPasswordConnector(connector *PasswordConnectorOptions, taken map[string]struct{}) bool {
	if connector == nil {
		return true
	}
	// A login code stores the connector ID in at most 63 characters.
	if len(taken)+1 > maximumStaticConnectors || !validObjectID(connector.ID) || len(connector.ID) > 63 ||
		!validDisplayName(connector.DisplayName) || connector.Generation == 0 ||
		(connector.Registration != "open" && connector.Registration != "disabled") ||
		connector.MinimumLength < 8 || connector.MinimumLength > 64 || !validPasswordPeppers(connector) {
		return false
	}
	_, exists := taken[connector.ID]
	return !exists
}

func validPasswordPeppers(connector *PasswordConnectorOptions) bool {
	active := false
	seen := make(map[string]struct{}, len(connector.Peppers))
	for _, pepper := range connector.Peppers {
		if _, duplicate := seen[pepper.ID]; duplicate || pepper.ID == "" {
			return false
		}
		seen[pepper.ID] = struct{}{}
		active = active || pepper.ID == connector.ActivePepper
	}
	return active && len(connector.Peppers) <= 4
}

// resolvePasswordConnector reads the key files once into the fingerprint
// material.
func resolvePasswordConnector(connector *PasswordConnectorOptions, issuer string) (*componentPasswordConnector,
	bool) {
	if connector == nil {
		return nil, true
	}
	settings := []string{connector.Registration, strconv.Itoa(connector.MinimumLength), connector.ActivePepper,
		connector.TurnstileSiteKey}
	files := []config.SecretFile{connector.CSRFKeyFile, connector.DigestKeyFile, connector.MailKeyFile}
	if connector.TurnstileSiteKey != "" {
		files = append(files, connector.TurnstileSecretFile)
	}
	for _, pepper := range connector.Peppers {
		settings = append(settings, "pepper="+pepper.ID)
		files = append(files, pepper.File)
	}
	for _, file := range files {
		contents, err := file.Read()
		if err != nil {
			return nil, false
		}
		// Only a digest of each key stays for the process lifetime.
		sum := sha256.Sum256([]byte(passwordKeyDomain + contents))
		settings = append(settings, hex.EncodeToString(sum[:]))
	}
	return &componentPasswordConnector{id: connector.ID, displayName: connector.DisplayName,
		generation: connector.Generation, loginURL: passwordLoginURL(issuer), settings: settings}, true
}

// appendPasswordConnector adds the password connector, if any, to the
// fingerprint material.
func appendPasswordConnector(material []byte, connector *componentPasswordConnector, issuer string) []byte {
	if connector == nil {
		return material
	}
	material = appendFingerprintField(material, passwordConnectorDomain)
	material = appendFingerprintField(material, connector.id)
	material = appendFingerprintField(material, connector.displayName)
	material = appendFingerprintUint64(material, connector.generation)
	material = appendFingerprintField(material, passwordLoginURL(issuer))
	material = appendFingerprintUint64(material, uint64(len(connector.settings)))
	for _, setting := range connector.settings {
		material = appendFingerprintField(material, setting)
	}
	return material
}

// passwordLoginURL is the sign-in page of the broker's password pages.
func passwordLoginURL(issuer string) string { return issuer + "/password/login" }
