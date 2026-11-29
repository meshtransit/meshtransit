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
	if string(code.Digest) != string(codes.want.Digest) || code.AuthRequest != codes.want.AuthRequest ||
		code.ConnectorID != codes.want.ConnectorID ||
		string(code.BindingDigest) != string(codes.want.BindingDigest) {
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
	code, codeDigest, _ := password.NewToken()
	binding, bindingDigest, _ := password.NewToken()
	codes := &fakeCodes{want: PasswordCode{Digest: codeDigest[:], AuthRequest: "req1", ConnectorID: "password",
		BindingDigest: bindingDigest[:]}}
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
	other, _, _ := password.NewToken()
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
	connector := componentPasswordConnector{id: "password", displayName: "Email", generation: 1}
	with := fingerprintConfiguration(options, componentConfiguration{password: &connector})
	renamed := connector
	renamed.displayName = "Email and password"
	withRenamed := fingerprintConfiguration(options, componentConfiguration{password: &renamed})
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
	valid := &PasswordConnectorOptions{ID: "password", DisplayName: "Email", Generation: 1}
	if !validPasswordConnector(valid, map[string]struct{}{"google-v1": {}}) || !validPasswordConnector(nil, nil) {
		t.Fatal("valid password connector refused")
	}
	for name, connector := range map[string]*PasswordConnectorOptions{
		"the OIDC connector's ID": {ID: "google-v1", DisplayName: "Email", Generation: 1},
		"generation zero":         {ID: "password", DisplayName: "Email"},
		"no display name":         {ID: "password", Generation: 1},
		"bad ID":                  {ID: "Pass Word", DisplayName: "Email", Generation: 1},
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

func (codes *acceptingCodes) issue(t *testing.T, authRequest string, bindingDigest []byte) string {
	t.Helper()
	code, digest, err := password.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	codes.mu.Lock()
	defer codes.mu.Unlock()
	codes.issued[string(digest[:])] = PasswordCode{Digest: digest[:], AuthRequest: authRequest,
		ConnectorID: "password", BindingDigest: bindingDigest}
	return code
}

func (codes *acceptingCodes) ConsumeLoginCode(_ context.Context, code PasswordCode, _ time.Time) (
	PasswordIdentity, bool, error) {
	codes.mu.Lock()
	defer codes.mu.Unlock()
	issued, ok := codes.issued[string(code.Digest)]
	if !ok || issued.AuthRequest != code.AuthRequest || issued.ConnectorID != code.ConnectorID ||
		string(issued.BindingDigest) != string(code.BindingDigest) {
		return PasswordIdentity{}, false, nil
	}
	delete(codes.issued, string(code.Digest))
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
	binding, bindingDigest, _ := password.NewToken()
	code := codes.issue(t, state, bindingDigest[:])
	other, _, _ := password.NewToken()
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
