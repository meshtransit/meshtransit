package httpapi

import (
	"encoding/json"
	"net/http"
	"slices"

	"meshtransit.net/core/internal/adapter/oidc"
	"meshtransit.net/core/internal/domain/identity/oidcauth"
)

// Schema 337: the broker's connectors are separate login routes, each with
// its own BrowserLogin. They share the callback path (one Core client at the
// broker), so the dispatcher picks the route:
//   - prepare and start: from the LoginConnectorHeader, else the default;
//   - the callback and the continuation: from the LoginRouteCookie that
//     start set, else the default; a step-up (its own cookie) always takes
//     the default route. The cookie is only a hint: a route's own checks
//     refuse a transaction, capsule or token of another route.
const (
	// LoginOptionsPath lists the sign-in connectors (public, read-only).
	LoginOptionsPath = "/auth/v1/login/options"
	// LoginConnectorHeader names the connector to sign in with.
	LoginConnectorHeader = "X-MeshTransit-Connector"
	// LoginRouteCookie remembers the connector a sign-in started with.
	LoginRouteCookie       = "__Host-mt_login_route"
	loginRouteCookieMaxAge = 10 * 60
	maximumLoginRoutes     = 8
)

// LoginRouteOption is one connector of the options list.
type LoginRouteOption struct {
	Connector string `json:"connector"`
	Kind      string `json:"kind"`
}

// WithRoutes adds the broker's other connectors' logins. Each must belong to
// the same deployment, origin, host and callback path as the default one,
// under its own connector. options lists every connector, the default first.
func (dispatcher *LoginDispatcher) WithRoutes(logins []*BrowserLogin, options []LoginRouteOption) (
	*LoginDispatcher, error) {
	if dispatcher == nil || dispatcher.metrics == nil || len(logins) == 0 || len(logins)+1 > maximumLoginRoutes {
		return nil, ErrInvalidLoginDispatcher
	}
	base := dispatcher.browser.reader
	if base.route.ConnectorID() == "" {
		// A direct-OIDC default route cannot sit beside broker connectors.
		return nil, ErrInvalidLoginDispatcher
	}
	routes := map[string]*BrowserLogin{base.route.ConnectorID(): dispatcher.browser}
	for _, login := range logins {
		if login == nil || login.start == nil || login.reader == nil || login.gate == nil ||
			login.completion == nil || login.landing == nil || login.slots == nil {
			return nil, ErrInvalidLoginDispatcher
		}
		reader := login.reader
		connector := reader.route.ConnectorID()
		_, taken := routes[connector]
		sameEdge := reader.path == base.path && reader.host == base.host && reader.origin == base.origin &&
			reader.route.DeploymentID() == base.route.DeploymentID() && reader.route.Issuer() == base.route.Issuer()
		if taken || connector == "" || !sameEdge {
			return nil, ErrInvalidLoginDispatcher
		}
		routes[connector] = login
	}
	copied := *dispatcher
	copied.routes = routes
	return copied.WithLoginOptions(options)
}

// WithLoginOptions sets the public connector list: every route's connector,
// the default first, each once.
func (dispatcher *LoginDispatcher) WithLoginOptions(options []LoginRouteOption) (*LoginDispatcher, error) {
	if dispatcher == nil || dispatcher.metrics == nil {
		return nil, ErrInvalidLoginDispatcher
	}
	routes := dispatcher.routes
	if routes == nil {
		routes = map[string]*BrowserLogin{dispatcher.browser.reader.route.ConnectorID(): dispatcher.browser}
	}
	listed := make(map[string]struct{}, len(options))
	for index, option := range options {
		_, known := routes[option.Connector]
		_, twice := listed[option.Connector]
		if !known || twice || (index == 0 && option.Connector != dispatcher.browser.reader.route.ConnectorID()) {
			return nil, ErrInvalidLoginDispatcher
		}
		listed[option.Connector] = struct{}{}
	}
	if len(listed) != len(routes) {
		return nil, ErrInvalidLoginDispatcher
	}
	copied := *dispatcher
	copied.connectors = slices.Clone(options)
	encoded, err := copied.encodeLoginOptions()
	if err != nil {
		return nil, ErrInvalidLoginDispatcher
	}
	copied.options = encoded
	return &copied, nil
}

// LoginSignupTerms is what the sign-up pages need from Core before a
// sign-in: the terms version a sign-up accepts (empty when the deployment
// publishes none) and whether a person may sign up at all.
type LoginSignupTerms struct {
	TermsVersion string
	Open         bool
}

// WithSignupTerms adds the sign-up terms to login/options.
func (dispatcher *LoginDispatcher) WithSignupTerms(terms LoginSignupTerms) (*LoginDispatcher, error) {
	if dispatcher == nil || dispatcher.metrics == nil ||
		terms.TermsVersion != "" && !oidcauth.ValidConsentVersion(terms.TermsVersion) {
		return nil, ErrInvalidLoginDispatcher
	}
	copied := *dispatcher
	copied.signup = &terms
	encoded, err := copied.encodeLoginOptions()
	if err != nil {
		return nil, ErrInvalidLoginDispatcher
	}
	copied.options = encoded
	return &copied, nil
}

// encodeLoginOptions writes the public list: the connectors (the default
// alone when none were listed) and, when set, the sign-up terms.
func (dispatcher *LoginDispatcher) encodeLoginOptions() ([]byte, error) {
	connectors := dispatcher.connectors
	if len(connectors) == 0 {
		connectors = []LoginRouteOption{{Connector: dispatcher.browser.reader.route.ConnectorID()}}
	}
	body := struct {
		Connectors   []LoginRouteOption `json:"connectors"`
		TermsVersion string             `json:"terms_version,omitempty"`
		SignupOpen   *bool              `json:"signup_open,omitempty"`
	}{Connectors: connectors}
	if dispatcher.signup != nil {
		open := dispatcher.signup.Open
		body.TermsVersion, body.SignupOpen = dispatcher.signup.TermsVersion, &open
	}
	return json.Marshal(body)
}

// startLogin picks the route of a prepare or start request.
func (dispatcher *LoginDispatcher) startLogin(request *http.Request) (*BrowserLogin, bool) {
	values := request.Header.Values(LoginConnectorHeader)
	if len(values) == 0 {
		return dispatcher.browser, true
	}
	if len(values) != 1 {
		return nil, false
	}
	if dispatcher.routes == nil {
		// One route: the connector the options list names is accepted.
		return dispatcher.browser, values[0] != "" && values[0] == dispatcher.browser.reader.route.ConnectorID()
	}
	login, exists := dispatcher.routes[values[0]]
	return login, exists
}

// continuedLogin picks the route of a callback or continuation request.
func (dispatcher *LoginDispatcher) continuedLogin(request *http.Request) (*BrowserLogin, bool) {
	if dispatcher.routes == nil {
		return dispatcher.browser, true
	}
	// A step-up signs in again through the default route (schema 337, slice
	// 2a); its own cookie outranks a route hint left by an earlier sign-in.
	if _, err := request.Cookie(oidc.StepUpCookieName); err == nil {
		return dispatcher.browser, true
	}
	cookie, err := request.Cookie(LoginRouteCookie)
	if err != nil {
		return dispatcher.browser, true
	}
	login, exists := dispatcher.routes[cookie.Value]
	return login, exists
}

// rememberLoginRoute sets the route hint for the callback that follows.
func rememberLoginRoute(response http.ResponseWriter, login *BrowserLogin) {
	response.Header().Add("Set-Cookie", (&http.Cookie{
		Name: LoginRouteCookie, Value: login.reader.route.ConnectorID(), Path: "/",
		MaxAge: loginRouteCookieMaxAge, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	}).String())
}

// routeHintWriter adds the route hint to a successful start only: a refused
// start (another origin, no proof, a limit) sets nothing, so a cross-site
// post cannot replace a sign-in's hint.
type routeHintWriter struct {
	http.ResponseWriter
	login   *BrowserLogin
	decided bool
}

func (writer *routeHintWriter) WriteHeader(status int) {
	if !writer.decided {
		writer.decided = true
		if status == http.StatusOK {
			rememberLoginRoute(writer.ResponseWriter, writer.login)
		}
	}
	writer.ResponseWriter.WriteHeader(status)
}

func (writer *routeHintWriter) Write(body []byte) (int, error) {
	if !writer.decided {
		writer.WriteHeader(http.StatusOK)
	}
	return writer.ResponseWriter.Write(body)
}

// Unwrap lets http.ResponseController reach the connection.
func (writer *routeHintWriter) Unwrap() http.ResponseWriter { return writer.ResponseWriter }

// serveLoginOptions answers the public connector list.
func (dispatcher *LoginDispatcher) serveLoginOptions(response http.ResponseWriter) {
	body := dispatcher.options
	if body == nil {
		encoded, err := dispatcher.encodeLoginOptions()
		if err != nil {
			http.Error(response, "unavailable", http.StatusServiceUnavailable)
			return
		}
		body = encoded
	}
	response.Header().Set("Content-Type", "application/json")
	response.Header().Set("Cache-Control", "no-store")
	response.WriteHeader(http.StatusOK)
	_, _ = response.Write(body)
}
