//go:build dexbroker

package dexbroker

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/dexidp/dex/connector"
	"github.com/dexidp/dex/server"

	"meshtransit.net/core/internal/domain/identity/password"
)

const passwordConnectorType = "mt-password"

var (
	errPasswordBackend = errors.New("password connector has no backend")
	// errPasswordCode is the one answer for any code that cannot be spent;
	// Dex shows its generic sign-in failure page.
	errPasswordCode = errors.New("password sign-in code is not valid")
	// errPasswordUnavailable stands for a store failure: Dex logs what a
	// connector returns, and a store error may name an email.
	errPasswordUnavailable = errors.New("password sign-in store unavailable")
	// errPasswordOutbound refuses any outbound request: the connector makes
	// none.
	errPasswordOutbound = errors.New("password connector makes no outbound request")
)

func init() {
	server.ConnectorsConfig[passwordConnectorType] = func() server.ConnectorConfig {
		return new(passwordConnectorConfig)
	}
}

// passwordBackend is what the password connector uses. Dex opens a
// connector from JSON and the per-connector client only (patch 0008), so the
// backend travels in that client: its transport carries the backend and
// refuses every request.
type passwordBackend struct {
	codes    PasswordCodes
	loginURL string
	now      func() time.Time
}

type passwordBackendTransport struct{ backend passwordBackend }

func (*passwordBackendTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errPasswordOutbound
}

func newPasswordBackendClient(connector componentPasswordConnector) *http.Client {
	return &http.Client{Transport: &passwordBackendTransport{backend: passwordBackend{
		codes: connector.codes, loginURL: connector.loginURL, now: time.Now,
	}}}
}

// passwordConnectorConfig has no field: everything comes with the client.
type passwordConnectorConfig struct{}

// Open refuses: the broker always opens connectors with its client.
func (*passwordConnectorConfig) Open(string, *slog.Logger) (connector.Connector, error) {
	return nil, errTypedConnectorOpen
}

// OpenWithHTTPClient opens the connector on the backend its client carries.
func (*passwordConnectorConfig) OpenWithHTTPClient(
	id string, _ *slog.Logger, client *http.Client,
) (connector.Connector, error) {
	if client == nil {
		return nil, errPasswordBackend
	}
	transport, ok := client.Transport.(*passwordBackendTransport)
	if !ok || transport.backend.codes == nil || transport.backend.loginURL == "" {
		return nil, errPasswordBackend
	}
	return &passwordConnector{id: id, backend: transport.backend}, nil
}

type passwordConnector struct {
	id      string
	backend passwordBackend
}

// LoginURL sends the browser to the password pages for this sign-in request.
func (wrapper *passwordConnector) LoginURL(_ connector.Scopes, _, state string) (string, []byte, error) {
	return wrapper.backend.loginURL + "?" + url.Values{"state": {state}}.Encode(), nil, nil
}

// HandleCallback spends the code the pages issued, for this sign-in request,
// this connector and this browser only.
func (wrapper *passwordConnector) HandleCallback(
	_ connector.Scopes, _ []byte, request *http.Request,
) (connector.Identity, error) {
	query := request.URL.Query()
	codeDigest, codeErr := password.TokenDigest(query.Get("code"))
	cookie, cookieErr := request.Cookie(password.BindingCookie)
	if codeErr != nil || cookieErr != nil {
		return connector.Identity{}, errPasswordCode
	}
	bindingDigest, err := password.BindingDigest(cookie.Value)
	if err != nil {
		return connector.Identity{}, errPasswordCode
	}
	identity, ok, err := wrapper.backend.codes.ConsumeLoginCode(request.Context(), PasswordCode{
		Digest: codeDigest[:], AuthRequest: query.Get("state"), ConnectorID: wrapper.id,
		BindingDigest: bindingDigest[:],
	}, wrapper.backend.now())
	if err != nil {
		return connector.Identity{}, errPasswordUnavailable
	}
	if !ok {
		return connector.Identity{}, errPasswordCode
	}
	// The email was proven by the registration link (design §11.3).
	return connector.Identity{UserID: identity.ID, Username: identity.DisplayName, Email: identity.Email,
		EmailVerified: true}, nil
}
