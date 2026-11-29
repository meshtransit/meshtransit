package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
)

// The broker's typed sign-in connectors (GitHub, Microsoft) come from one
// JSON file next to the generic-OIDC connector's environment. The schema is
// closed: Dex options that would weaken the subject or email (GitHub
// hostName, useLoginAsID, orgs; Microsoft apiURL, graphURL, groups, another
// tenant) have no field, so a file naming them is refused.
const (
	envIdentityConnectorsFile = "MESHTRANSIT_IDENTITY_CONNECTORS_FILE"

	// IdentityConnectorGitHub signs in with a github.com account.
	IdentityConnectorGitHub = "github"
	// IdentityConnectorMicrosoft signs in with a work, school or personal
	// Microsoft account.
	IdentityConnectorMicrosoft = "microsoft"
	// IdentityMicrosoftTenant is the only tenant: any Microsoft account.
	IdentityMicrosoftTenant = "common"

	maximumIdentityTypedConnectors     = 7 // with the OIDC connector, eight
	maximumIdentityConnectorsFileBytes = 16 * 1024
	identityConnectorsFileVersion      = 1
)

// identityConnectorIDPattern matches the connector ID Core stores on the
// identity provider (schema 337).
var identityConnectorIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// IdentityTypedConnectorConfig is one GitHub or Microsoft connector.
type IdentityTypedConnectorConfig struct {
	ID               string
	Kind             string
	DisplayName      string
	Generation       uint64
	ClientID         string
	ClientSecretFile SecretFile
	// Tenant is IdentityMicrosoftTenant for Microsoft and empty for GitHub.
	Tenant string
}

type identityConnectorsFile struct {
	Version    int                      `json:"version"`
	Connectors []identityConnectorEntry `json:"connectors"`
}

type identityConnectorEntry struct {
	ID               string `json:"id"`
	Type             string `json:"type"`
	DisplayName      string `json:"display_name"`
	Generation       uint64 `json:"generation"`
	ClientID         string `json:"client_id"`
	ClientSecretFile string `json:"client_secret_file"`
	Tenant           string `json:"tenant"`
}

var errIdentityConnectorsFile = errors.New("invalid identity connectors file")

// loadIdentityTypedConnectors reads the optional connectors file. oidcID is
// the generic-OIDC connector's ID, which no typed connector may reuse.
func loadIdentityTypedConnectors(lookup LookupFunc, oidcID string) ([]IdentityTypedConnectorConfig, error) {
	path, present := lookup(envIdentityConnectorsFile)
	if !present {
		return nil, nil
	}
	if validateFilePath(path) != nil {
		return nil, settingError(envIdentityConnectorsFile)
	}
	contents, err := readBoundedRegularFile(path, maximumIdentityConnectorsFileBytes)
	if err != nil {
		return nil, settingError(envIdentityConnectorsFile)
	}
	connectors, err := parseIdentityTypedConnectors(contents, oidcID)
	if err != nil {
		return nil, settingError(envIdentityConnectorsFile)
	}
	return connectors, nil
}

func parseIdentityTypedConnectors(contents []byte, oidcID string) ([]IdentityTypedConnectorConfig, error) {
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	var file identityConnectorsFile
	if err := decoder.Decode(&file); err != nil {
		return nil, errIdentityConnectorsFile
	}
	if decoder.More() || file.Version != identityConnectorsFileVersion ||
		len(file.Connectors) == 0 || len(file.Connectors) > maximumIdentityTypedConnectors {
		return nil, errIdentityConnectorsFile
	}
	seen := map[string]struct{}{oidcID: {}}
	connectors := make([]IdentityTypedConnectorConfig, 0, len(file.Connectors))
	for _, entry := range file.Connectors {
		connector, err := typedConnectorFromEntry(entry)
		if err != nil {
			return nil, err
		}
		if _, duplicate := seen[connector.ID]; duplicate {
			return nil, errIdentityConnectorsFile
		}
		seen[connector.ID] = struct{}{}
		connectors = append(connectors, connector)
	}
	return connectors, nil
}

func typedConnectorFromEntry(entry identityConnectorEntry) (IdentityTypedConnectorConfig, error) {
	if !identityConnectorIDPattern.MatchString(entry.ID) || validateIdentityDisplayName(entry.DisplayName) != nil ||
		entry.Generation == 0 || validateIdentityClientID(entry.ClientID) != nil {
		return IdentityTypedConnectorConfig{}, errIdentityConnectorsFile
	}
	switch entry.Type {
	case IdentityConnectorGitHub:
		if entry.Tenant != "" {
			return IdentityTypedConnectorConfig{}, errIdentityConnectorsFile
		}
	case IdentityConnectorMicrosoft:
		if entry.Tenant != IdentityMicrosoftTenant {
			return IdentityTypedConnectorConfig{}, errIdentityConnectorsFile
		}
	default:
		return IdentityTypedConnectorConfig{}, errIdentityConnectorsFile
	}
	secret, err := NewSecretFile(entry.ClientSecretFile)
	if err != nil {
		return IdentityTypedConnectorConfig{}, errIdentityConnectorsFile
	}
	return IdentityTypedConnectorConfig{
		ID: entry.ID, Kind: entry.Type, DisplayName: entry.DisplayName, Generation: entry.Generation,
		ClientID: entry.ClientID, ClientSecretFile: secret, Tenant: entry.Tenant,
	}, nil
}
