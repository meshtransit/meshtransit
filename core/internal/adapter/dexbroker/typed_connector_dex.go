//go:build dexbroker

package dexbroker

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"

	"github.com/dexidp/dex/connector"
	dexgithub "github.com/dexidp/dex/connector/github"
	dexmicrosoft "github.com/dexidp/dex/connector/microsoft"
	"github.com/dexidp/dex/server"
	"golang.org/x/oauth2"
)

// MeshTransit's own Dex connector types wrap Dex's GitHub and Microsoft
// connectors instead of patching Dex (design §3.5). The wrappers:
//   - open only with the broker's outbound client (patch 0008 injects one
//     for every connector), and refuse every option that weakens the
//     subject or email;
//   - hand that client to the wrapped connector through the request context
//     (oauth2.HTTPClient), which both connectors use for the token exchange
//     and their API calls;
//   - add prompt=select_account to GitHub's authorization URL, so a person
//     can switch accounts after signing out.
const (
	githubConnectorType    = "mt-github"
	microsoftConnectorType = "mt-microsoft"
)

var (
	errTypedConnectorOpen = errors.New("typed connector opens only with the broker client")
	errTypedConnectorURL  = errors.New("typed connector authorization URL is not the pinned one")
)

// init adds the wrapper types to Dex's connector registry. Dex keeps the
// registry in a package-level map it only reads when it opens a connector;
// writing it at package initialisation, before any Dex server or test runs,
// is the one moment no reader can race the write.
func init() {
	server.ConnectorsConfig[githubConnectorType] = func() server.ConnectorConfig { return new(githubConnectorConfig) }
	server.ConnectorsConfig[microsoftConnectorType] = func() server.ConnectorConfig {
		return new(microsoftConnectorConfig)
	}
}

type githubConnectorConfig struct{ dexgithub.Config }

// Open refuses: the broker always injects its outbound client.
func (*githubConnectorConfig) Open(string, *slog.Logger) (connector.Connector, error) {
	return nil, errTypedConnectorOpen
}

// OpenWithHTTPClient opens the GitHub connector for github.com only, with
// the numeric user ID as the subject.
func (config *githubConnectorConfig) OpenWithHTTPClient(
	id string, logger *slog.Logger, client *http.Client,
) (connector.Connector, error) {
	unsafe := config.HostName != "" || config.RootCA != "" || config.UseLoginAsID || config.Org != "" ||
		len(config.Orgs) != 0 || config.LoadAllGroups || config.TeamNameField != "" ||
		config.PreferredEmailDomain != ""
	if client == nil || unsafe {
		return nil, errTypedConnectorOpen
	}
	return openTypedConnector(config.Config.Open, id, logger, client, githubAuthorizationURL,
		url.Values{"prompt": {"select_account"}})
}

type microsoftConnectorConfig struct{ dexmicrosoft.Config }

// Open refuses: the broker always injects its outbound client.
func (*microsoftConnectorConfig) Open(string, *slog.Logger) (connector.Connector, error) {
	return nil, errTypedConnectorOpen
}

// OpenWithHTTPClient opens the Microsoft connector for tenant "common" on
// the public endpoints, without groups.
func (config *microsoftConnectorConfig) OpenWithHTTPClient(
	id string, logger *slog.Logger, client *http.Client,
) (connector.Connector, error) {
	unsafe := config.Tenant != microsoftTenant || config.APIURL != "" || config.GraphURL != "" ||
		len(config.Groups) != 0 || config.OnlySecurityGroups || config.UseGroupsAsWhitelist ||
		config.EmailToLowercase || config.DomainHint != "" || len(config.Scopes) != 0 ||
		config.PromptType != upstreamAccountPrompt
	if client == nil || unsafe {
		return nil, errTypedConnectorOpen
	}
	return openTypedConnector(config.Config.Open, id, logger, client, microsoftAuthorizationURL, nil)
}

type connectorOpener func(string, *slog.Logger) (connector.Connector, error)

func openTypedConnector(
	open connectorOpener, id string, logger *slog.Logger, client *http.Client,
	authorizationURL string, loginParams url.Values,
) (connector.Connector, error) {
	inner, err := open(id, logger)
	if err != nil {
		return nil, err
	}
	callback, ok := inner.(connector.CallbackConnector)
	if !ok {
		return nil, errTypedConnectorOpen
	}
	return &typedCallbackConnector{
		inner: callback, client: client, authorizationURL: authorizationURL, loginParams: loginParams,
	}, nil
}

// typedCallbackConnector is a wrapped Dex callback connector.
type typedCallbackConnector struct {
	inner            connector.CallbackConnector
	client           *http.Client
	authorizationURL string
	loginParams      url.Values
}

// LoginURL returns the wrapped connector's URL, checked against the pinned
// authorization endpoint, with the wrapper's extra parameters.
func (wrapper *typedCallbackConnector) LoginURL(
	scopes connector.Scopes, callbackURL, state string,
) (string, []byte, error) {
	raw, data, err := wrapper.inner.LoginURL(scopes, callbackURL, state)
	if err != nil {
		return "", nil, err
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Fragment != "" {
		return "", nil, errTypedConnectorURL
	}
	query := parsed.Query()
	parsed.RawQuery = ""
	if parsed.String() != wrapper.authorizationURL {
		return "", nil, errTypedConnectorURL
	}
	for name, values := range wrapper.loginParams {
		query[name] = values
	}
	parsed.RawQuery = query.Encode()
	return parsed.String(), data, nil
}

// HandleCallback runs the wrapped callback with the broker's client in the
// request context, and keeps only the identity fields MeshTransit uses.
func (wrapper *typedCallbackConnector) HandleCallback(
	scopes connector.Scopes, data []byte, request *http.Request,
) (connector.Identity, error) {
	ctx := context.WithValue(request.Context(), oauth2.HTTPClient, wrapper.client)
	identity, err := wrapper.inner.HandleCallback(scopes, data, request.WithContext(ctx))
	if err != nil {
		return connector.Identity{}, err
	}
	// The email is never passed on as verified: GitHub's was verified once,
	// maybe years ago, and Microsoft's is a user principal name, not a
	// mailbox (threat assessment §3). Core then keeps no email for them
	// until it labels emails by source.
	return connector.Identity{
		UserID: identity.UserID, Username: identity.Username, PreferredUsername: identity.PreferredUsername,
		Email: identity.Email, EmailVerified: false,
	}, nil
}

// typedDexConnectorConfig is the Dex configuration of one typed connector.
func typedDexConnectorConfig(connector componentTypedConnector, brokerIssuer string) (string, []byte, error) {
	switch connector.kind {
	case TypedConnectorGitHub:
		encoded, err := json.Marshal(dexgithub.Config{ //nolint:gosec // Transient Dex input; immutable storage never persists it.
			ClientID: connector.clientID, ClientSecret: connector.clientSecret,
			RedirectURI: brokerIssuer + "/callback",
		})
		return githubConnectorType, encoded, err
	case TypedConnectorMicrosoft:
		encoded, err := json.Marshal(dexmicrosoft.Config{ //nolint:gosec // Transient Dex input; immutable storage never persists it.
			ClientID: connector.clientID, ClientSecret: connector.clientSecret,
			RedirectURI: brokerIssuer + "/callback", Tenant: microsoftTenant, PromptType: upstreamAccountPrompt,
		})
		return microsoftConnectorType, encoded, err
	default:
		return "", nil, errTypedConnectorOpen
	}
}
