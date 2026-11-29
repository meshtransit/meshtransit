// Package signin names the sign-in connectors of the identity broker and the
// upstream each one trusts (schema 337: each connector is its own identity
// provider in Core).
package signin

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"regexp"
)

// Kind is what a connector signs in with.
type Kind string

// Connector kinds, as Core stores them on the identity provider.
const (
	Google    Kind = "google"
	OIDC      Kind = "oidc"
	GitHub    Kind = "github"
	Microsoft Kind = "microsoft"
	Password  Kind = "password"
)

// GoogleIssuer is Google's OIDC issuer: a generic-OIDC connector on it is
// the Google kind.
const GoogleIssuer = "https://accounts.google.com"

const upstreamDigestDomain = "meshtransit/identity-connector-upstream/v1\x00"

// The namespaces of the typed kinds: where their user IDs come from.
const (
	githubNamespace    = "https://github.com"
	microsoftNamespace = "https://graph.microsoft.com/common"
	passwordNamespace  = "meshtransit-password"
)

var (
	connectorIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

	// ErrInvalidConnector is returned for a connector Core cannot store.
	ErrInvalidConnector = errors.New("invalid sign-in connector")
)

// Connector is one sign-in connector: its stable ID, kind and the namespace
// of the user IDs it returns.
type Connector struct {
	id          string
	kind        Kind
	displayName string
	namespace   string
}

// NewOIDC is a generic-OIDC connector; it is the Google kind on Google's
// issuer.
func NewOIDC(id, displayName, issuer string) (Connector, error) {
	kind := OIDC
	if issuer == GoogleIssuer {
		kind = Google
	}
	if issuer == "" {
		return Connector{}, ErrInvalidConnector
	}
	return newConnector(id, kind, displayName, issuer)
}

// NewTyped is a GitHub, Microsoft or password connector, whose upstream is
// fixed.
func NewTyped(id string, kind Kind, displayName string) (Connector, error) {
	namespace := map[Kind]string{GitHub: githubNamespace, Microsoft: microsoftNamespace,
		Password: passwordNamespace}[kind]
	if namespace == "" {
		return Connector{}, ErrInvalidConnector
	}
	return newConnector(id, kind, displayName, namespace)
}

func newConnector(id string, kind Kind, displayName, namespace string) (Connector, error) {
	if !ValidConnectorID(id) || displayName == "" || len(displayName) > 80 {
		return Connector{}, ErrInvalidConnector
	}
	return Connector{id: id, kind: kind, displayName: displayName, namespace: namespace}, nil
}

// ValidConnectorID reports whether Core can store id (schema 337).
func ValidConnectorID(id string) bool { return connectorIDPattern.MatchString(id) }

// ID is the connector's stable ID, part of every subject it signs in.
func (connector Connector) ID() string { return connector.id }

// Kind is what the connector signs in with.
func (connector Connector) Kind() Kind { return connector.kind }

// DisplayName labels the connector's sign-in button.
func (connector Connector) DisplayName() string { return connector.displayName }

// IsValid reports whether the connector was built by a constructor.
func (connector Connector) IsValid() bool { return connector.id != "" && connector.namespace != "" }

// UpstreamDigest names where the connector's user IDs come from: the kind
// and the issuer or fixed upstream, never a client ID or secret (a new
// OAuth app at the same upstream keeps the same people). Core refuses to
// change it once set (MTI01).
func (connector Connector) UpstreamDigest() [sha256.Size]byte {
	material := make([]byte, 0, 128)
	for _, field := range []string{upstreamDigestDomain, string(connector.kind), connector.namespace} {
		material = binary.BigEndian.AppendUint64(material, uint64(len(field)))
		material = append(material, field...)
	}
	return sha256.Sum256(material)
}
