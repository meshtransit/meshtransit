package config

import (
	"encoding/json"

	"meshtransit.net/core/internal/domain/identity/oidcauth"
	"meshtransit.net/core/internal/domain/identity/signin"
)

// maximumAdditionalLoginRoutes bounds the broker's other connectors.
const maximumAdditionalLoginRoutes = 7

type privateLoginRouteEntry struct {
	ConnectorID        string `json:"connector_id"`
	ProviderID         string `json:"provider_id"`
	ClientID           string `json:"client_id"`
	ProviderGeneration int64  `json:"provider_generation"`
}

// privateLoginAdditionalRoutes reads the other connectors' routes: each is
// the default route with its own connector, provider, client and
// generation (what "meshcore identity-connectors apply" printed).
func privateLoginAdditionalRoutes(raw json.RawMessage, base oidcauth.RouteParams) ([]oidcauth.Route, error) {
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil || len(entries) == 0 ||
		len(entries) > maximumAdditionalLoginRoutes {
		return nil, ErrInvalid
	}
	connectors := map[string]struct{}{base.ConnectorID: {}}
	providers := map[oidcauth.ProviderID]struct{}{base.ProviderID: {}}
	routes := make([]oidcauth.Route, 0, len(entries))
	for _, entry := range entries {
		route, err := privateLoginAdditionalRoute(entry, base)
		if err != nil {
			return nil, err
		}
		_, connectorTaken := connectors[route.ConnectorID()]
		_, providerTaken := providers[route.ProviderID()]
		if connectorTaken || providerTaken {
			return nil, ErrInvalid
		}
		connectors[route.ConnectorID()] = struct{}{}
		providers[route.ProviderID()] = struct{}{}
		routes = append(routes, route)
	}
	return routes, nil
}

func privateLoginAdditionalRoute(raw json.RawMessage, base oidcauth.RouteParams) (oidcauth.Route, error) {
	fields, err := privateLoginObject(raw, []string{"connector_id", "provider_id", "client_id", "provider_generation"})
	if err != nil || len(fields) != 4 {
		return oidcauth.Route{}, ErrInvalid
	}
	var entry privateLoginRouteEntry
	if !privateLoginField(fields, "connector_id", &entry.ConnectorID) ||
		!privateLoginField(fields, "provider_id", &entry.ProviderID) ||
		!privateLoginField(fields, "client_id", &entry.ClientID) ||
		!privateLoginField(fields, "provider_generation", &entry.ProviderGeneration) ||
		!signin.ValidConnectorID(entry.ConnectorID) || entry.ProviderGeneration < 1 {
		return oidcauth.Route{}, ErrInvalid
	}
	params := base
	if params.ProviderID, err = oidcauth.ParseProviderID(entry.ProviderID); err != nil {
		return oidcauth.Route{}, ErrInvalid
	}
	if params.ClientID, err = oidcauth.ParseClientID(entry.ClientID); err != nil {
		return oidcauth.Route{}, ErrInvalid
	}
	params.ConnectorID, params.ProviderGeneration = entry.ConnectorID, entry.ProviderGeneration
	route, err := oidcauth.NewRoute(params)
	if err != nil {
		return oidcauth.Route{}, ErrInvalid
	}
	return route, nil
}
