package signin

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
)

// The broker's connector directory: what it serves at
// <issuer>/meshtransit/connectors and Core compares with its identity
// providers at start (schema 337). It names each connector's ID, kind and
// upstream digest; it carries no secret and no client ID.
const (
	directoryVersion           = 1
	maximumDirectoryConnectors = 16
)

// DirectoryEntry is one connector as the broker lists it.
type DirectoryEntry struct {
	ID             string
	Kind           Kind
	UpstreamDigest [32]byte
}

type directoryFile struct {
	Version    int                  `json:"version"`
	Connectors []directoryFileEntry `json:"connectors"`
}

type directoryFileEntry struct {
	ID             string `json:"id"`
	Kind           string `json:"kind"`
	UpstreamDigest string `json:"upstream_digest"`
}

// EncodeDirectory renders the broker's connectors.
func EncodeDirectory(connectors []Connector) ([]byte, error) {
	if len(connectors) == 0 || len(connectors) > maximumDirectoryConnectors {
		return nil, ErrInvalidConnector
	}
	file := directoryFile{Version: directoryVersion, Connectors: make([]directoryFileEntry, 0, len(connectors))}
	for _, connector := range connectors {
		if !connector.IsValid() {
			return nil, ErrInvalidConnector
		}
		digest := connector.UpstreamDigest()
		file.Connectors = append(file.Connectors, directoryFileEntry{
			ID: connector.ID(), Kind: string(connector.Kind()), UpstreamDigest: hex.EncodeToString(digest[:]),
		})
	}
	return json.Marshal(file)
}

// ParseDirectory reads a directory, refusing any entry Core could not store.
func ParseDirectory(contents []byte) ([]DirectoryEntry, error) {
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	var file directoryFile
	if err := decoder.Decode(&file); err != nil || decoder.More() || file.Version != directoryVersion ||
		len(file.Connectors) == 0 || len(file.Connectors) > maximumDirectoryConnectors {
		return nil, ErrInvalidConnector
	}
	entries := make([]DirectoryEntry, 0, len(file.Connectors))
	seen := make(map[string]struct{}, len(file.Connectors))
	for _, raw := range file.Connectors {
		entry := DirectoryEntry{ID: raw.ID, Kind: Kind(raw.Kind)}
		digest, err := hex.DecodeString(raw.UpstreamDigest)
		_, duplicate := seen[raw.ID]
		if err != nil || len(digest) != len(entry.UpstreamDigest) || !ValidConnectorID(raw.ID) ||
			!validKind(entry.Kind) || duplicate {
			return nil, ErrInvalidConnector
		}
		copy(entry.UpstreamDigest[:], digest)
		seen[raw.ID] = struct{}{}
		entries = append(entries, entry)
	}
	return entries, nil
}

func validKind(kind Kind) bool {
	switch kind {
	case Google, OIDC, GitHub, Microsoft, Password:
		return true
	default:
		return false
	}
}
