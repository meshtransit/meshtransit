//go:build dexbroker

package dexbroker

import (
	"strconv"

	"meshtransit.net/core/internal/platform/config"
)

// TypedConnectorKind is a sign-in connector that is not generic OIDC.
type TypedConnectorKind string

// Typed connector kinds.
const (
	// TypedConnectorGitHub signs in with a github.com account.
	TypedConnectorGitHub TypedConnectorKind = "github"
	// TypedConnectorMicrosoft signs in with any Microsoft account (tenant
	// "common": work, school and personal).
	TypedConnectorMicrosoft TypedConnectorKind = "microsoft"
)

const (
	// typedConnectorsDomain names the typed connectors in the fingerprint.
	// A configuration without any adds nothing, so an approved Google-only
	// configuration stays approved.
	typedConnectorsDomain = "meshtransit/identity-connector-typed/v1\x00"
	microsoftTenant       = "common"
)

// TypedConnectorOptions is one GitHub or Microsoft connector. It carries no
// upstream endpoint: those are fixed in the broker (typed_outbound.go).
type TypedConnectorOptions struct {
	ID               string
	DisplayName      string
	Kind             TypedConnectorKind
	Generation       uint64
	ClientID         string
	ClientSecretFile config.SecretFile
}

type componentTypedConnector struct {
	id           string
	displayName  string
	kind         TypedConnectorKind
	generation   uint64
	clientID     string
	clientSecret string
}

func validTypedConnectorKind(kind TypedConnectorKind) bool {
	return kind == TypedConnectorGitHub || kind == TypedConnectorMicrosoft
}

// validTypedConnectors checks the typed connectors against the IDs already
// taken by the OIDC connectors, which it extends.
func validTypedConnectors(connectors []TypedConnectorOptions, taken map[string]struct{}) bool {
	if len(taken)+len(connectors) > maximumStaticConnectors {
		return false
	}
	for _, connector := range connectors {
		if !validObjectID(connector.ID) || !validDisplayName(connector.DisplayName) ||
			!validTypedConnectorKind(connector.Kind) || connector.Generation == 0 ||
			!validClientID(connector.ClientID) {
			return false
		}
		if _, exists := taken[connector.ID]; exists {
			return false
		}
		taken[connector.ID] = struct{}{}
	}
	return true
}

// resolveTypedConnectors reads each client secret once.
func resolveTypedConnectors(connectors []TypedConnectorOptions) ([]componentTypedConnector, bool) {
	resolved := make([]componentTypedConnector, 0, len(connectors))
	for _, connector := range connectors {
		secret, err := connector.ClientSecretFile.Read()
		if err != nil || len(secret) < minimumTypedClientSecretBytes {
			for index := range resolved {
				resolved[index].clientSecret = ""
			}
			return nil, false
		}
		resolved = append(resolved, componentTypedConnector{
			id: connector.ID, displayName: connector.DisplayName, kind: connector.Kind,
			generation: connector.Generation, clientID: connector.ClientID, clientSecret: secret,
		})
	}
	return resolved, true
}

// minimumTypedClientSecretBytes is shorter than the OIDC minimum: GitHub
// OAuth App secrets are 40 hexadecimal characters.
const minimumTypedClientSecretBytes = 20

// appendTypedConnectors adds the typed connectors, sorted by ID, after
// everything a Google-only fingerprint covers.
func appendTypedConnectors(material []byte, connectors []componentTypedConnector, issuer string) []byte {
	if len(connectors) == 0 {
		return material
	}
	material = appendFingerprintField(material, typedConnectorsDomain)
	material = appendFingerprintUint64(material, uint64(len(connectors)))
	for _, connector := range connectors {
		material = appendFingerprintField(material, connector.id)
		material = appendFingerprintField(material, string(connector.kind))
		material = appendFingerprintField(material, connector.displayName)
		material = appendFingerprintUint64(material, connector.generation)
		material = appendFingerprintField(material, connector.clientID)
		material = appendFingerprintField(material, connector.clientSecret)
		material = appendFingerprintField(material, issuer+"/callback")
		for _, endpoint := range typedEndpointsFor(connector.kind) {
			material = appendFingerprintField(material, endpoint)
		}
		material = appendFingerprintField(material, "tenant="+microsoftTenantFor(connector.kind))
		material = appendFingerprintField(material, "rules="+strconv.Itoa(len(typedOutboundRules(connector.kind))))
	}
	return material
}

func microsoftTenantFor(kind TypedConnectorKind) string {
	if kind == TypedConnectorMicrosoft {
		return microsoftTenant
	}
	return ""
}
