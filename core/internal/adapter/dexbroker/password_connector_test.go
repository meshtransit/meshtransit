//go:build dexbroker

package dexbroker

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dexidp/dex/connector"
	"github.com/dexidp/dex/storage/memory"

	"meshtransit.net/core/internal/domain/identity/password"
)

// fakeCodes spends one known code.
type fakeCodes struct {
	mu    sync.Mutex
	want  PasswordCode
	spent []PasswordCode
	err   error
}

func (codes *fakeCodes) ConsumeLoginCode(_ context.Context, code PasswordCode, _ time.Time) (
	PasswordIdentity, bool, error) {
	codes.mu.Lock()
	defer codes.mu.Unlock()
	codes.spent = append(codes.spent, code)
	if codes.err != nil {
		return PasswordIdentity{}, false, codes.err
	}
	if code != codes.want {
		return PasswordIdentity{}, false, nil
	}
	return PasswordIdentity{ID: "01890f00-0000-7000-8000-0000000000a1", Email: "Ann@x.test",
		DisplayName: "Ann Lee"}, true, nil
}

// openPasswordConnector opens the connector the way Dex does: from its
// JSON configuration and the client the component built for it.
func openPasswordConnector(t *testing.T, codes PasswordCodes) connector.CallbackConnector {
	t.Helper()
	component := componentPasswordConnector{id: "password", codes: codes,
		loginURL: passwordLoginURL("https://id.example.test/dex")}
	config := new(passwordConnectorConfig)
	if err := json.Unmarshal([]byte(`{}`), config); err != nil {
		t.Fatal(err)
	}
	opened, err := config.OpenWithHTTPClient("password", slog.New(slog.DiscardHandler),
		newPasswordBackendClient(component))
	if err != nil {
		t.Fatal(err)
	}
	callback, ok := opened.(connector.CallbackConnector)
	if !ok {
		t.Fatal("not a callback connector")
	}
	return callback
}

func passwordCallback(ctx context.Context, code, state, binding string) *http.Request {
	query := url.Values{"code": {code}, "state": {state}}
	request := httptest.NewRequestWithContext(ctx, http.MethodGet,
		"https://id.example.test/dex/callback?"+query.Encode(), nil)
	if binding != "" {
		request.AddCookie(&http.Cookie{Name: password.BindingCookie, Value: binding, Secure: true, HttpOnly: true,
			SameSite: http.SameSiteLaxMode})
	}
	return request
}

func TestPasswordConnectorSpendsBoundCode(t *testing.T) {
	t.Parallel()
	code, _ := password.NewToken()
	binding, _ := password.NewToken()
	codes := &fakeCodes{want: PasswordCode{Code: code, Binding: binding, AuthRequest: "req1",
		ConnectorID: "password"}}
	opened := openPasswordConnector(t, codes)
	loginURL, data, err := opened.LoginURL(connector.Scopes{}, "https://id.example.test/dex/callback", "req1")
	if err != nil || data != nil || loginURL != "https://id.example.test/dex/password/login?state=req1" {
		t.Fatalf("login URL %q, %v", loginURL, err)
	}
	identity, err := opened.HandleCallback(connector.Scopes{}, nil, passwordCallback(t.Context(), code, "req1", binding))
	if err != nil || identity.UserID != "01890f00-0000-7000-8000-0000000000a1" || !identity.EmailVerified ||
		identity.Email != "Ann@x.test" || identity.Username != "Ann Lee" {
		t.Fatalf("identity %+v, %v", identity, err)
	}
	other, _ := password.NewToken()
	for name, request := range map[string]*http.Request{
		"another browser":  passwordCallback(t.Context(), code, "req1", other),
		"no browser":       passwordCallback(t.Context(), code, "req1", ""),
		"another request":  passwordCallback(t.Context(), code, "req2", binding),
		"malformed code":   passwordCallback(t.Context(), "short", "req1", binding),
		"malformed cookie": passwordCallback(t.Context(), code, "req1", "short"),
	} {
		if _, err := opened.HandleCallback(connector.Scopes{}, nil, request); !errors.Is(err, errPasswordCode) {
			t.Errorf("%s: %v", name, err)
		}
	}
	codes.err = errors.New("database down: ann@x.test")
	if _, err := opened.HandleCallback(connector.Scopes{}, nil, passwordCallback(t.Context(), code, "req1",
		binding)); !errors.Is(err, errPasswordUnavailable) || strings.Contains(err.Error(), "ann@x.test") {
		t.Fatalf("a store failure: %v", err)
	}
}

func TestPasswordConnectorOpensOnlyWithItsBackendClient(t *testing.T) {
	t.Parallel()
	logger := slog.New(slog.DiscardHandler)
	for name, client := range map[string]*http.Client{
		"no client":       nil,
		"a plain client":  {},
		"no code store":   newPasswordBackendClient(componentPasswordConnector{id: "password", loginURL: "https://x"}),
		"no login page":   newPasswordBackendClient(componentPasswordConnector{id: "password", codes: &fakeCodes{}}),
		"another backend": {Transport: http.DefaultTransport},
	} {
		if _, err := (&passwordConnectorConfig{}).OpenWithHTTPClient("password", logger, client); !errors.Is(err,
			errPasswordBackend) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := (&passwordConnectorConfig{}).Open("password", logger); err == nil {
		t.Fatal("opened without the broker client")
	}
	client := newPasswordBackendClient(componentPasswordConnector{id: "password", codes: &fakeCodes{},
		loginURL: "https://x"})
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.test/", nil)
	if response, err := client.Transport.RoundTrip(request); !errors.Is(err, errPasswordOutbound) || response != nil {
		t.Fatal("the backend client made a request")
	}
}

func TestPasswordConnectorJoinsTheFingerprint(t *testing.T) {
	t.Parallel()
	options := ServiceOptions{Issuer: "https://id.example.test/dex"}
	plain := fingerprintConfiguration(options, componentConfiguration{})
	connector := componentPasswordConnector{id: "password", displayName: "Email", generation: 1,
		settings: []string{"open", "12", "pepper-1", "", "csrf", "digest", "mail", "pepper=pepper-1", "pepper"}}
	with := fingerprintConfiguration(options, componentConfiguration{password: &connector})
	renamed := connector
	renamed.displayName = "Email and password"
	withRenamed := fingerprintConfiguration(options, componentConfiguration{password: &renamed})
	for index := range connector.settings {
		changed := connector
		changed.settings = append([]string(nil), connector.settings...)
		changed.settings[index] += "x"
		if fingerprintConfiguration(options, componentConfiguration{password: &changed}) == with {
			t.Errorf("setting %d does not change the fingerprint", index)
		}
	}
	// The code store is a runtime dependency and never joins the fingerprint.
	handled := connector
	handled.codes = &fakeCodes{}
	withHandle := fingerprintConfiguration(options, componentConfiguration{password: &handled})
	if plain == with || with == withRenamed || with != withHandle {
		t.Fatal("the password connector does not change the fingerprint as it should")
	}
}

func TestPasswordConnectorSharesTheConnectorIDSpace(t *testing.T) {
	t.Parallel()
	valid := &PasswordConnectorOptions{ID: "password", DisplayName: "Email", Generation: 1, Registration: "open",
		MinimumLength: 12, Peppers: []PasswordPepperOptions{{ID: "pepper-1"}}, ActivePepper: "pepper-1"}
	if !validPasswordConnector(valid, map[string]struct{}{"google-v1": {}}) || !validPasswordConnector(nil, nil) {
		t.Fatal("valid password connector refused")
	}
	for name, connector := range map[string]*PasswordConnectorOptions{
		"the OIDC connector's ID": withPassword(valid, func(o *PasswordConnectorOptions) { o.ID = "google-v1" }),
		"generation zero":         withPassword(valid, func(o *PasswordConnectorOptions) { o.Generation = 0 }),
		"no display name":         withPassword(valid, func(o *PasswordConnectorOptions) { o.DisplayName = "" }),
		"bad ID":                  withPassword(valid, func(o *PasswordConnectorOptions) { o.ID = "Pass Word" }),
		"long ID":                 withPassword(valid, func(o *PasswordConnectorOptions) { o.ID = strings.Repeat("a", 64) }),
		"invitation mode":         withPassword(valid, func(o *PasswordConnectorOptions) { o.Registration = "invitation" }),
		"short minimum":           withPassword(valid, func(o *PasswordConnectorOptions) { o.MinimumLength = 6 }),
		"active pepper missing":   withPassword(valid, func(o *PasswordConnectorOptions) { o.ActivePepper = "pepper-2" }),
		"duplicate pepper": withPassword(valid, func(o *PasswordConnectorOptions) {
			o.Peppers = []PasswordPepperOptions{{ID: "pepper-1"}, {ID: "pepper-1"}}
		}),
	} {
		if validPasswordConnector(connector, map[string]struct{}{"google-v1": {}}) {
			t.Errorf("%s accepted", name)
		}
	}
	full := make(map[string]struct{}, maximumStaticConnectors)
	for index := range maximumStaticConnectors {
		full[strings.Repeat("a", index+1)] = struct{}{}
	}
	if validPasswordConnector(valid, full) {
		t.Fatal("more than the connector limit accepted")
	}
}

func TestPasswordServiceNeedsCodes(t *testing.T) {
	t.Parallel()
	options := ServiceOptions{PasswordConnector: &PasswordConnectorOptions{ID: "password", DisplayName: "Email",
		Generation: 1}}
	if (options.PasswordConnector == nil) == nilServiceDependency(options.PasswordCodes) {
		t.Fatal("a password connector without codes passes the service check")
	}
	options.PasswordCodes = &fakeCodes{}
	if (options.PasswordConnector == nil) != nilServiceDependency(options.PasswordCodes) {
		t.Fatal("a password connector with codes fails the service check")
	}
}

func TestImmutableConfigurationAddsThePasswordConnector(t *testing.T) {
	base := memory.New(componentTestLogger())
	configuration := componentConfiguration{
		connectors: []componentOIDCConnector{{
			id: "google-v1", displayName: "Google", generation: 7, issuer: "https://accounts.google.com",
			endpoints: GoogleOIDCProviderEndpoints(), clientID: "google-client.apps.googleusercontent.com",
			clientSecret: strings.Repeat("c", 48), prompt: PromptSelectAccount,
		}},
		clients: []componentClient{{id: "meshtransit-core", displayName: "MeshTransit Core", generation: 9,
			secret: strings.Repeat("b", 48), redirectURI: "https://app.example.test/auth/callback"}},
		password: &componentPasswordConnector{id: "password", displayName: "Email", generation: 2},
	}
	wrapped, err := withImmutableConfiguration(base, "https://id.example.test/dex", configuration)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := wrapped.GetConnector(t.Context(), "password")
	if err != nil || stored.Type != passwordConnectorType || stored.Name != "Email" || string(stored.Config) != `{}` {
		t.Fatalf("stored %+v, %v", stored, err)
	}
	clash := configuration
	clash.password = &componentPasswordConnector{id: "google-v1", displayName: "Email", generation: 2}
	if _, err := withImmutableConfiguration(base, "https://id.example.test/dex", clash); err == nil {
		t.Fatal("a password connector reused the OIDC connector's ID")
	}
}

// acceptingCodes spends any code it issued, for the sign-in request and
// browser it was issued for, once.
type acceptingCodes struct {
	mu     sync.Mutex
	issued map[string]PasswordCode
}

func (codes *acceptingCodes) issue(t *testing.T, authRequest, binding string) string {
	t.Helper()
	code, err := password.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	codes.mu.Lock()
	defer codes.mu.Unlock()
	codes.issued[code] = PasswordCode{Code: code, Binding: binding, AuthRequest: authRequest,
		ConnectorID: "password"}
	return code
}

func (codes *acceptingCodes) ConsumeLoginCode(_ context.Context, code PasswordCode, _ time.Time) (
	PasswordIdentity, bool, error) {
	codes.mu.Lock()
	defer codes.mu.Unlock()
	issued, ok := codes.issued[code.Code]
	if !ok || issued != code {
		return PasswordIdentity{}, false, nil
	}
	delete(codes.issued, code.Code)
	return PasswordIdentity{ID: "01890f00-0000-7000-8000-0000000000a1", Email: "ann@x.test",
		DisplayName: "Ann"}, true, nil
}

// TestPasswordConnectorSignsInThroughDex runs the pinned Dex server: the
// authorization request goes to the password pages, and the callback with a
// bound code ends at the client with an authorization code.
func TestPasswordConnectorSignsInThroughDex(t *testing.T) {
	logger := componentTestLogger()
	codes := &acceptingCodes{issued: map[string]PasswordCode{}}
	serverStorage := newComponentTestStorage(t, logger, false)
	options := validComponentTestOptions(logger)
	options.configuration = componentConfiguration{
		clients: []componentClient{{id: "core", displayName: "Core", generation: 1, secret: strings.Repeat("s", 48),
			redirectURI: "https://app.example/auth/callback"}},
		password: &componentPasswordConnector{id: "password", displayName: "Email", generation: 1,
			loginURL: passwordLoginURL(options.issuer), codes: codes},
	}
	runtime, err := newDexRuntime(t.Context(), options, componentResources{storage: serverStorage})
	if err != nil {
		t.Fatalf("construct runtime: %v", err)
	}
	registerRuntimeCleanup(t, runtime, serverStorage)

	state := passwordLoginState(t, runtime)
	binding, _ := password.NewToken()
	code := codes.issue(t, state, binding)
	other, _ := password.NewToken()
	if location := servePasswordCallback(t, runtime, code, state, other); strings.HasPrefix(location,
		"https://app.example/") {
		t.Fatal("a code from another browser signed in")
	}
	location := servePasswordCallback(t, runtime, code, state, binding)
	parsed, err := url.Parse(location)
	if err != nil || !strings.HasPrefix(location, "https://app.example/auth/callback?") ||
		parsed.Query().Get("code") == "" || parsed.Query().Get("state") != "client-state" {
		t.Fatalf("callback went to %q", location)
	}
	if again := servePasswordCallback(t, runtime, code, state, binding); strings.HasPrefix(again,
		"https://app.example/") {
		t.Fatal("a spent code signed in again")
	}
}

// passwordLoginState follows Dex from the authorization request to the
// password login page and returns the sign-in request it names.
func passwordLoginState(t *testing.T, runtime *Runtime) string {
	t.Helper()
	query := url.Values{"client_id": {"core"}, "redirect_uri": {"https://app.example/auth/callback"},
		"response_type": {"code"}, "scope": {"openid email profile"}, "state": {"client-state"},
		"connector_id": {"password"}, "nonce": {"n"}}
	target := "https://issuer.example/dex/auth?" + query.Encode()
	for range 4 {
		response := httptest.NewRecorder()
		runtime.ServeHTTP(response, httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil))
		location := response.Header().Get("Location")
		if location == "" {
			t.Fatalf("GET %s = %d without a redirect: %s", target, response.Code, response.Body.String())
		}
		if strings.HasPrefix(location, "https://issuer.example/dex/password/login?") {
			parsed, _ := url.Parse(location)
			return parsed.Query().Get("state")
		}
		target = location
		if !strings.HasPrefix(target, "https://") {
			target = "https://issuer.example" + target
		}
	}
	t.Fatal("Dex never sent the browser to the password pages")
	return ""
}

func servePasswordCallback(t *testing.T, runtime *Runtime, code, state, binding string) string {
	t.Helper()
	request := passwordCallback(t.Context(), code, state, binding)
	request.URL.Host, request.Host = "issuer.example", "issuer.example"
	response := httptest.NewRecorder()
	runtime.ServeHTTP(response, request)
	return response.Header().Get("Location")
}

func withPassword(base *PasswordConnectorOptions, change func(*PasswordConnectorOptions)) *PasswordConnectorOptions {
	copied := *base
	change(&copied)
	return &copied
}
