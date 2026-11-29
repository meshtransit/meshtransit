//go:build dexbroker

package dexbroker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/dexidp/dex/connector"
	dexgithub "github.com/dexidp/dex/connector/github"
	dexmicrosoft "github.com/dexidp/dex/connector/microsoft"
)

// fakeUpstream answers exact URLs and records every request it sees.
type fakeUpstream struct {
	mu        sync.Mutex
	responses map[string]string
	seen      []string
}

func (upstream *fakeUpstream) RoundTrip(request *http.Request) (*http.Response, error) {
	key := request.Method + " " + request.URL.String()
	upstream.mu.Lock()
	upstream.seen = append(upstream.seen, key)
	body, ok := upstream.responses[key]
	upstream.mu.Unlock()
	if !ok {
		return nil, errors.New("unexpected upstream request " + key)
	}
	return &http.Response{
		StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), Request: request,
	}, nil
}

// typedTestClient is the broker's client for kind, over a fake upstream.
func typedTestClient(t *testing.T, kind TypedConnectorKind, upstream http.RoundTripper) *http.Client {
	t.Helper()
	return &http.Client{
		Transport: &boundedOutboundRoundTripper{
			base: upstream, rules: typedOutboundRules(kind), lifetime: context.Background(),
		},
		Timeout:       outboundRequestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// refuseDefaultTransport fails the test if anything uses Go's default
// transport, which would bypass the broker's outbound policy.
func refuseDefaultTransport(t *testing.T) {
	t.Helper()
	original := http.DefaultTransport
	http.DefaultTransport = roundTripperFunc(func(request *http.Request) (*http.Response, error) {
		t.Errorf("request %s %s used the default transport", request.Method, request.URL)
		return nil, errors.New("default transport refused")
	})
	t.Cleanup(func() { http.DefaultTransport = original })
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (function roundTripperFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

func TestGitHubWrapperSignsInThroughTheBrokerClient(t *testing.T) {
	refuseDefaultTransport(t)
	upstream := &fakeUpstream{responses: map[string]string{
		"POST " + githubTokenURL: `{"access_token": "gho_test", "token_type": "bearer"}`,
		"GET " + githubUserURL:   `{"id": 12345, "login": "octo", "name": "Octo Cat", "email": ""}`,
		"GET " + githubEmailsURL: `[{"email": "old@x.test", "verified": false, "primary": false},
			{"email": "octo@x.test", "verified": true, "primary": true}]`,
	}}
	config := &githubConnectorConfig{Config: dexgithub.Config{
		ClientID: "client", ClientSecret: "secret", RedirectURI: "https://id.example.test/oauth2/callback",
	}}
	opened, err := config.OpenWithHTTPClient("github-v1", slog.New(slog.DiscardHandler),
		typedTestClient(t, TypedConnectorGitHub, upstream))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	callback := opened.(connector.CallbackConnector)
	login, _, err := callback.LoginURL(connector.Scopes{}, "https://id.example.test/oauth2/callback", "state-1")
	if err != nil {
		t.Fatalf("login URL: %v", err)
	}
	parsed, _ := url.Parse(login)
	if parsed.Host != "github.com" || parsed.Query().Get("prompt") != "select_account" ||
		parsed.Query().Get("state") != "state-1" {
		t.Fatalf("login URL = %s", login)
	}
	request := httptest.NewRequest(http.MethodGet, "https://id.example.test/oauth2/callback?code=c&state=state-1", nil)
	identity, err := callback.HandleCallback(connector.Scopes{}, nil, request)
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	if identity.UserID != "12345" || identity.Email != "octo@x.test" || identity.EmailVerified ||
		identity.Groups != nil || identity.ConnectorData != nil {
		t.Fatalf("identity = %+v", identity)
	}
}

func TestMicrosoftWrapperSignsInThroughTheBrokerClient(t *testing.T) {
	refuseDefaultTransport(t)
	upstream := &fakeUpstream{responses: map[string]string{
		"POST " + microsoftTokenURL: `{"access_token": "eyJ", "token_type": "Bearer", "expires_in": 3600}`,
		"GET " + microsoftUserURL: `{"id": "6f1c0000-0000-0000-0000-00000000000a", "displayName": "Ann",
			"userPrincipalName": "ann@contoso.test"}`,
	}}
	config := &microsoftConnectorConfig{Config: dexmicrosoft.Config{
		ClientID: "client", ClientSecret: "secret", RedirectURI: "https://id.example.test/oauth2/callback",
		Tenant: microsoftTenant, PromptType: upstreamAccountPrompt,
	}}
	opened, err := config.OpenWithHTTPClient("microsoft-v1", slog.New(slog.DiscardHandler),
		typedTestClient(t, TypedConnectorMicrosoft, upstream))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	callback := opened.(connector.CallbackConnector)
	login, _, err := callback.LoginURL(connector.Scopes{}, "https://id.example.test/oauth2/callback", "s")
	if err != nil || !strings.HasPrefix(login, microsoftAuthorizationURL+"?") ||
		!strings.Contains(login, "prompt=select_account") {
		t.Fatalf("login URL = %s, %v", login, err)
	}
	request := httptest.NewRequest(http.MethodGet, "https://id.example.test/oauth2/callback?code=c&state=s", nil)
	identity, err := callback.HandleCallback(connector.Scopes{}, nil, request)
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	if identity.UserID != "6f1c0000-0000-0000-0000-00000000000a" || identity.Email != "ann@contoso.test" ||
		identity.EmailVerified {
		t.Fatalf("identity = %+v", identity)
	}
}

func TestTypedWrappersRefuseUnsafeOptions(t *testing.T) {
	t.Parallel()
	client := &http.Client{}
	logger := slog.New(slog.DiscardHandler)
	github := map[string]dexgithub.Config{
		"GitHub Enterprise host": {HostName: "ghe.example.test"},
		"login as subject":       {UseLoginAsID: true},
		"organisation filter":    {Orgs: []dexgithub.Org{{Name: "x"}}},
		"preferred email domain": {PreferredEmailDomain: "x.test"},
		"all groups":             {LoadAllGroups: true},
	}
	for name, config := range github {
		if _, err := (&githubConnectorConfig{Config: config}).OpenWithHTTPClient("g", logger, client); err == nil {
			t.Errorf("GitHub %s: opened", name)
		}
	}
	safeMicrosoft := dexmicrosoft.Config{Tenant: microsoftTenant, PromptType: upstreamAccountPrompt}
	microsoft := map[string]func(*dexmicrosoft.Config){
		"another tenant":     func(config *dexmicrosoft.Config) { config.Tenant = "organizations" },
		"graph override":     func(config *dexmicrosoft.Config) { config.GraphURL = "https://graph.example.test" },
		"API override":       func(config *dexmicrosoft.Config) { config.APIURL = "https://login.example.test" },
		"groups":             func(config *dexmicrosoft.Config) { config.Groups = []string{"a"} },
		"no account chooser": func(config *dexmicrosoft.Config) { config.PromptType = "" },
		"extra scopes":       func(config *dexmicrosoft.Config) { config.Scopes = []string{"Mail.Read"} },
	}
	for name, change := range microsoft {
		config := safeMicrosoft
		change(&config)
		if _, err := (&microsoftConnectorConfig{Config: config}).OpenWithHTTPClient("m", logger, client); err == nil {
			t.Errorf("Microsoft %s: opened", name)
		}
	}
	if _, err := (&githubConnectorConfig{}).OpenWithHTTPClient("g", logger, nil); err == nil {
		t.Error("GitHub opened without the broker client")
	}
	if _, err := (&githubConnectorConfig{}).Open("g", logger); err == nil {
		t.Error("GitHub opened through Dex's default path")
	}
	if _, err := (&microsoftConnectorConfig{Config: safeMicrosoft}).Open("m", logger); err == nil {
		t.Error("Microsoft opened through Dex's default path")
	}
}

func TestTypedOutboundRulesAllowOnlyPinnedRequests(t *testing.T) {
	t.Parallel()
	upstream := roundTripperFunc(func(request *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader([]byte("[]"))),
			Request: request}, nil
	})
	client := typedTestClient(t, TypedConnectorGitHub, upstream)
	allowed := []string{githubUserURL, githubEmailsURL, githubEmailsURL + "?page=2", githubEmailsURL + "?page=5"}
	for _, target := range allowed {
		response, err := client.Get(target) //nolint:noctx // Test of the transport's rules.
		if err != nil {
			t.Errorf("GET %s refused: %v", target, err)
			continue
		}
		_ = response.Body.Close()
	}
	refused := []string{
		githubEmailsURL + "?page=6", githubEmailsURL + "?per_page=100", "https://api.github.com/user/orgs",
		"https://api.github.com:8443/user", "https://evil.example.test/user", "http://api.github.com/user",
		microsoftUserURL,
	}
	for _, target := range refused {
		if response, err := client.Get(target); err == nil { //nolint:noctx // Test of the transport's rules.
			_ = response.Body.Close()
			t.Errorf("GET %s allowed", target)
		}
	}
}

func TestTypedConnectorsJoinTheFingerprint(t *testing.T) {
	t.Parallel()
	base := componentConfiguration{}
	options := ServiceOptions{Issuer: "https://id.example.test/oauth2"}
	plain := fingerprintConfiguration(options, base)
	github := componentTypedConnector{id: "github-v1", kind: TypedConnectorGitHub, displayName: "GitHub",
		generation: 1, clientID: "c", clientSecret: "s"}
	microsoft := componentTypedConnector{id: "microsoft-v1", kind: TypedConnectorMicrosoft,
		displayName: "Microsoft", generation: 1, clientID: "c", clientSecret: "s"}
	withGitHub := fingerprintConfiguration(options, componentConfiguration{typed: []componentTypedConnector{github}})
	both := fingerprintConfiguration(options, componentConfiguration{
		typed: []componentTypedConnector{github, microsoft}})
	reordered := fingerprintConfiguration(options, componentConfiguration{
		typed: []componentTypedConnector{microsoft, github}})
	rotated := github
	rotated.clientSecret = "rotated"
	withRotated := fingerprintConfiguration(options, componentConfiguration{typed: []componentTypedConnector{rotated}})
	if plain == withGitHub || withGitHub == both || both != reordered || withGitHub == withRotated {
		t.Fatal("typed connectors do not change the fingerprint as they should")
	}
}

func TestTypedConnectorsShareTheConnectorIDSpace(t *testing.T) {
	t.Parallel()
	taken := map[string]struct{}{"google-v1": {}}
	valid := TypedConnectorOptions{ID: "github-v1", DisplayName: "GitHub", Kind: TypedConnectorGitHub,
		Generation: 1, ClientID: "c"}
	if !validTypedConnectors([]TypedConnectorOptions{valid}, taken) {
		t.Fatal("valid GitHub connector refused")
	}
	for name, connector := range map[string]TypedConnectorOptions{
		"the OIDC connector's ID": {ID: "google-v1", DisplayName: "G", Kind: TypedConnectorGitHub, Generation: 1, ClientID: "c"},
		"unknown kind":            {ID: "x-v1", DisplayName: "X", Kind: "gitlab", Generation: 1, ClientID: "c"},
		"generation zero":         {ID: "y-v1", DisplayName: "Y", Kind: TypedConnectorGitHub, ClientID: "c"},
	} {
		if validTypedConnectors([]TypedConnectorOptions{connector}, map[string]struct{}{"google-v1": {}}) {
			t.Errorf("%s accepted", name)
		}
	}
	many := make([]TypedConnectorOptions, 0, maximumStaticConnectors)
	for index := range maximumStaticConnectors {
		connector := valid
		connector.ID = "github-" + strconv.Itoa(index)
		many = append(many, connector)
	}
	if validTypedConnectors(many, map[string]struct{}{"google-v1": {}}) {
		t.Fatal("more than the connector limit accepted")
	}
}

// pagedEmails serves /user/emails over pages, each linking to the next one,
// with the verified primary email on the last page.
func pagedEmails(pages int) roundTripperFunc {
	return func(request *http.Request) (*http.Response, error) {
		header := http.Header{"Content-Type": {"application/json"}}
		body := `[]`
		switch request.Method + " " + request.URL.String() {
		case "POST " + githubTokenURL:
			body = `{"access_token": "gho_test", "token_type": "bearer"}`
		case "GET " + githubUserURL:
			body = `{"id": 7, "login": "many", "email": ""}`
		default:
			page := 1
			if value := request.URL.Query().Get("page"); value != "" {
				page, _ = strconv.Atoi(value)
			}
			if page < pages {
				// GitHub's header names the next and the last page.
				header.Set("Link", `<`+githubEmailsURL+`?page=`+strconv.Itoa(page+1)+`>; rel="next", <`+
					githubEmailsURL+`?page=`+strconv.Itoa(pages)+`>; rel="last"`)
			} else {
				body = `[{"email": "many@x.test", "verified": true, "primary": true}]`
			}
		}
		return &http.Response{StatusCode: http.StatusOK, Header: header,
			Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
	}
}

func TestGitHubWrapperFollowsAtMostFiveEmailPages(t *testing.T) {
	t.Parallel()
	for pages, wantOK := range map[int]bool{5: true, 6: false} {
		config := &githubConnectorConfig{Config: dexgithub.Config{
			ClientID: "client", ClientSecret: "secret", RedirectURI: "https://id.example.test/oauth2/callback",
		}}
		opened, err := config.OpenWithHTTPClient("github-v1", slog.New(slog.DiscardHandler),
			typedTestClient(t, TypedConnectorGitHub, pagedEmails(pages)))
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodGet, "https://id.example.test/oauth2/callback?code=c&state=s", nil)
		identity, err := opened.(connector.CallbackConnector).HandleCallback(connector.Scopes{}, nil, request)
		if (err == nil) != wantOK || (wantOK && identity.Email != "many@x.test") {
			t.Errorf("%d pages: identity %+v, err %v; want ok=%v", pages, identity, err, wantOK)
		}
	}
}

func TestTypedWrapperExposesOnlyTheCallbackFlow(t *testing.T) {
	t.Parallel()
	var wrapper connector.Connector = &typedCallbackConnector{}
	if _, refresh := wrapper.(connector.RefreshConnector); refresh {
		t.Error("the wrapper refreshes upstream tokens")
	}
	if _, token := wrapper.(connector.TokenIdentityConnector); token {
		t.Error("the wrapper accepts upstream tokens")
	}
	if _, password := wrapper.(connector.PasswordConnector); password {
		t.Error("the wrapper takes passwords")
	}
}

type fixedLoginURL string

func (url fixedLoginURL) LoginURL(connector.Scopes, string, string) (string, []byte, error) {
	return string(url), nil, nil
}

func (fixedLoginURL) HandleCallback(connector.Scopes, []byte, *http.Request) (connector.Identity, error) {
	return connector.Identity{}, errors.New("not used")
}

func TestTypedWrapperRefusesAnUnpinnedAuthorizationURL(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{
		"https://evil.example.test/login/oauth/authorize?client_id=c",
		githubAuthorizationURL + "?client_id=c#fragment",
		"http://github.com/login/oauth/authorize?client_id=c",
		":%",
	} {
		wrapper := &typedCallbackConnector{inner: fixedLoginURL(raw), authorizationURL: githubAuthorizationURL}
		if got, _, err := wrapper.LoginURL(connector.Scopes{}, "", "s"); err == nil {
			t.Errorf("%q passed as %q", raw, got)
		}
	}
	wrapper := &typedCallbackConnector{inner: fixedLoginURL(githubAuthorizationURL + "?client_id=c&prompt=consent"),
		authorizationURL: githubAuthorizationURL, loginParams: url.Values{"prompt": {"select_account"}}}
	got, _, err := wrapper.LoginURL(connector.Scopes{}, "", "s")
	if err != nil || !strings.Contains(got, "prompt=select_account") || strings.Contains(got, "consent") {
		t.Fatalf("pinned URL = %q, %v", got, err)
	}
}
