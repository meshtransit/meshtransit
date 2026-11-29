package oidc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"meshtransit.net/core/internal/domain/identity/oidcauth"
	"meshtransit.net/core/internal/domain/identity/signin"
)

// ErrNoConnectorDirectory means the broker serves no connector directory
// (an identity image from before schema 337, or a connector ID it cannot
// list).
var ErrNoConnectorDirectory = errors.New("oidc: the broker lists no connectors")

// connectorDirectoryPath is where the broker lists its connectors, under its
// issuer (httpapi.IdentityServer).
const connectorDirectoryPath = "/meshtransit/connectors"

// ConnectorDirectory reads the broker's connector list for the route's
// issuer, with the discovery client and its limits.
func (resolver *Resolver) ConnectorDirectory(ctx context.Context, route oidcauth.Route) (
	[]signin.DirectoryEntry, error) {
	if ctx == nil || resolver == nil || resolver.client == nil || !route.IsValid() {
		return nil, ErrInvalidResolver
	}
	issuer, err := url.Parse(route.Issuer())
	if err != nil || issuer.Scheme != "https" || strings.HasSuffix(issuer.Path, "/") {
		return nil, ErrInvalidResolver
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, route.Issuer()+connectorDirectoryPath, nil)
	if err != nil {
		return nil, ErrInvalidResolver
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "meshcore-oidc-discovery/1")
	response, err := resolver.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDiscoveryUnavailable, err)
	}
	if response == nil || response.Body == nil {
		return nil, ErrDiscoveryUnavailable
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode == http.StatusNotFound {
		return nil, ErrNoConnectorDirectory
	}
	if response.StatusCode != http.StatusOK || !isJSONContentType(response.Header.Get("Content-Type")) {
		return nil, ErrInvalidDiscoveryResponse
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, resolver.maxMetadataBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDiscoveryUnavailable, err)
	}
	if int64(len(body)) > resolver.maxMetadataBytes {
		return nil, ErrInvalidDiscoveryResponse
	}
	entries, err := signin.ParseDirectory(body)
	if err != nil {
		return nil, ErrInvalidDiscoveryResponse
	}
	return entries, nil
}
