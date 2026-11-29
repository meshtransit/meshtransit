package signin

import (
	"errors"
	"fmt"
)

// ErrConnectorMismatch means Core's login routes, its identity providers and
// the broker disagree about a connector: Core must not serve them.
var ErrConnectorMismatch = errors.New("sign-in connector mismatch")

// LoginRoute is what Core checks of one login route.
type LoginRoute struct {
	ConnectorID string
	ProviderID  string
}

// StoredProvider is a provider row as Core stores it (schema 337). The
// connector fields are empty for a provider not yet adopted.
type StoredProvider struct {
	ProviderID     string
	ConnectorID    string
	Kind           Kind
	UpstreamDigest []byte
	Active         bool
}

// CheckLoginConnectors proves that every route signs in through the
// provider that records its connector and that the broker serves that
// connector from the same upstream. A single route on a provider not yet
// adopted, or a broker without a directory, is the pre-337 sign-in and is
// allowed; with more than one route everything must match. It returns each
// route connector's kind (empty when not known).
func CheckLoginConnectors(routes []LoginRoute, providers []StoredProvider, directory []DirectoryEntry,
	directoryServed bool) (map[string]Kind, error) {
	if len(routes) == 0 {
		return nil, ErrConnectorMismatch
	}
	stored := make(map[string]StoredProvider, len(providers))
	for _, provider := range providers {
		stored[provider.ProviderID] = provider
	}
	listed := make(map[string]DirectoryEntry, len(directory))
	for _, entry := range directory {
		listed[entry.ID] = entry
	}
	single := len(routes) == 1
	kinds := make(map[string]Kind, len(routes))
	for _, route := range routes {
		provider, exists := stored[route.ProviderID]
		if !exists || !provider.Active {
			return nil, fmt.Errorf("%w: route %s has no active provider", ErrConnectorMismatch, route.ConnectorID)
		}
		if provider.ConnectorID == "" {
			if !single {
				return nil, fmt.Errorf("%w: provider of %s not adopted", ErrConnectorMismatch, route.ConnectorID)
			}
			kinds[route.ConnectorID] = ""
			continue
		}
		if provider.ConnectorID != route.ConnectorID {
			return nil, fmt.Errorf("%w: route %s on the provider of %s", ErrConnectorMismatch, route.ConnectorID,
				provider.ConnectorID)
		}
		if err := checkListed(route.ConnectorID, provider, listed, directoryServed, single); err != nil {
			return nil, err
		}
		kinds[route.ConnectorID] = provider.Kind
	}
	return kinds, nil
}

func checkListed(connector string, provider StoredProvider, listed map[string]DirectoryEntry, served,
	single bool) error {
	if !served {
		if single {
			return nil
		}
		return fmt.Errorf("%w: the broker lists no connectors", ErrConnectorMismatch)
	}
	entry, exists := listed[connector]
	if !exists || entry.Kind != provider.Kind || string(entry.UpstreamDigest[:]) != string(provider.UpstreamDigest) {
		return fmt.Errorf("%w: the broker serves %s from another upstream", ErrConnectorMismatch, connector)
	}
	return nil
}
