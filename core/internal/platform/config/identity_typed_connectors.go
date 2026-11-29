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
	identityPasswordFields
}

// identityConnectorSet is what the connectors file holds: typed connectors
// and at most one password connector.
type identityConnectorSet struct {
	typed    []IdentityTypedConnectorConfig
	password *IdentityPasswordConnectorConfig
}

var errIdentityConnectorsFile = errors.New("invalid identity connectors file")

// loadIdentityConnectorsFile reads the optional connectors file. oidcID is
// the generic-OIDC connector's ID, which no other connector may reuse.
func loadIdentityConnectorsFile(lookup LookupFunc, oidcID string) (identityConnectorSet, error) {
	path, present := lookup(envIdentityConnectorsFile)
	if !present {
		return identityConnectorSet{}, nil
	}
	if validateFilePath(path) != nil {
		return identityConnectorSet{}, settingError(envIdentityConnectorsFile)
	}
	contents, err := readBoundedRegularFile(path, maximumIdentityConnectorsFileBytes)
	if err != nil {
		return identityConnectorSet{}, settingError(envIdentityConnectorsFile)
	}
	connectors, err := parseIdentityConnectorsFile(contents, oidcID)
	if err != nil {
		return identityConnectorSet{}, settingError(envIdentityConnectorsFile)
	}
	return connectors, nil
}

func parseIdentityConnectorsFile(contents []byte, oidcID string) (identityConnectorSet, error) {
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	var file identityConnectorsFile
	if err := decoder.Decode(&file); err != nil {
		return identityConnectorSet{}, errIdentityConnectorsFile
	}
	if decoder.More() || file.Version != identityConnectorsFileVersion ||
		len(file.Connectors) == 0 || len(file.Connectors) > maximumIdentityTypedConnectors {
		return identityConnectorSet{}, errIdentityConnectorsFile
	}
	seen := map[string]struct{}{oidcID: {}}
	set := identityConnectorSet{typed: make([]IdentityTypedConnectorConfig, 0, len(file.Connectors))}
	for _, entry := range file.Connectors {
		if _, duplicate := seen[entry.ID]; duplicate {
			return identityConnectorSet{}, errIdentityConnectorsFile
		}
		seen[entry.ID] = struct{}{}
		if err := set.add(entry); err != nil {
			return identityConnectorSet{}, err
		}
	}
	return set, nil
}

// add adds one entry: the password connector at most once.
func (set *identityConnectorSet) add(entry identityConnectorEntry) error {
	if entry.Type == IdentityConnectorPassword {
		if set.password != nil {
			return errIdentityConnectorsFile
		}
		connector, err := passwordConnectorFromEntry(entry)
		if err != nil {
			return err
		}
		set.password = &connector
		return nil
	}
	connector, err := typedConnectorFromEntry(entry)
	if err != nil {
		return err
	}
	set.typed = append(set.typed, connector)
	return nil
}

func typedConnectorFromEntry(entry identityConnectorEntry) (IdentityTypedConnectorConfig, error) {
	if !identityConnectorIDPattern.MatchString(entry.ID) || validateIdentityDisplayName(entry.DisplayName) != nil ||
		entry.Generation == 0 || validateIdentityClientID(entry.ClientID) != nil ||
		entry.isSet() {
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
