//go:build dexbroker

package dexbroker

import (
	"context"
	"time"
)

// The email-and-password connector (design §16 B). Its pages run outside
// Dex (adapter passwordweb) on the broker's own host; a successful sign-in
// there sends the browser to Dex's callback with a one-time code bound to
// the sign-in request and the browser, which this connector spends.

// passwordConnectorDomain names the password connector in the fingerprint.
// A configuration without one adds nothing, so an approved configuration
// stays approved.
const passwordConnectorDomain = "meshtransit/identity-connector-password/v1\x00"

// PasswordConnectorOptions is the deployment's email-and-password connector.
type PasswordConnectorOptions struct {
	ID          string
	DisplayName string
	Generation  uint64
}

// PasswordCode is one login code to spend: its digest, the Dex sign-in
// request and connector it was issued for, and the browser binding digest.
type PasswordCode struct {
	Digest        []byte
	AuthRequest   string
	ConnectorID   string
	BindingDigest []byte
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
		!validDisplayName(connector.DisplayName) || connector.Generation == 0 {
		return false
	}
	_, exists := taken[connector.ID]
	return !exists
}

func resolvePasswordConnector(connector *PasswordConnectorOptions, issuer string) *componentPasswordConnector {
	if connector == nil {
		return nil
	}
	return &componentPasswordConnector{id: connector.ID, displayName: connector.DisplayName,
		generation: connector.Generation, loginURL: passwordLoginURL(issuer)}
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
	return appendFingerprintField(material, passwordLoginURL(issuer))
}

// passwordLoginURL is the sign-in page of the broker's password pages.
func passwordLoginURL(issuer string) string { return issuer + "/password/login" }
