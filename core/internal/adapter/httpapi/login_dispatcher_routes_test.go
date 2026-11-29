package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"meshtransit.net/core/internal/adapter/oidc"
	"meshtransit.net/core/internal/domain/identity/oidcauth"
)

// routedDispatcherTestGraph is the default login plus a GitHub login behind
// the same broker and callback path.
func routedDispatcherTestGraph(t *testing.T) (*LoginDispatcher, *BrowserLogin) {
	t.Helper()
	dispatcher := brokerDispatcherTestGraph(t)
	github := brokerTestLogin(t, "github-v1", "01890f00-0000-7000-8000-0000000000ab", "")
	routed, err := dispatcher.WithRoutes([]*BrowserLogin{github}, []LoginRouteOption{
		{Connector: dispatcher.browser.reader.route.ConnectorID(), Kind: "google"},
		{Connector: "github-v1", Kind: "github"},
	})
	if err != nil {
		t.Fatalf("routes refused: %v", err)
	}
	return routed, github
}

func TestLoginDispatcherPicksTheConnectorsLogin(t *testing.T) {
	t.Parallel()
	dispatcher, github := routedDispatcherTestGraph(t)

	options := newLoginHTTPRecorder()
	optionsRequest := dispatcherTestInitiationRequest(t.Context(), LoginOptionsPath)
	optionsRequest.Method = http.MethodGet
	if err := dispatcher.Handle(options, optionsRequest); err != nil ||
		options.Code != http.StatusOK {
		t.Fatalf("options: %v, %d", err, options.Code)
	}
	var listed struct {
		Connectors []LoginRouteOption `json:"connectors"`
	}
	if err := json.Unmarshal(options.Body.Bytes(), &listed); err != nil || len(listed.Connectors) != 2 ||
		listed.Connectors[1] != (LoginRouteOption{Connector: "github-v1", Kind: "github"}) {
		t.Fatalf("options = %s", options.Body.String())
	}

	if login, ok := dispatcher.startLogin(dispatcherTestInitiationRequest(t.Context(), LoginStartPath)); !ok ||
		login != dispatcher.browser {
		t.Fatal("a start without a connector left the default login")
	}
	chosen := dispatcherTestInitiationRequest(t.Context(), LoginStartPath)
	chosen.Header.Set(LoginConnectorHeader, "github-v1")
	if login, ok := dispatcher.startLogin(chosen); !ok || login != github {
		t.Fatal("the GitHub start did not reach the GitHub login")
	}
	unknown := dispatcherTestInitiationRequest(t.Context(), LoginPreparePath)
	unknown.Header.Set(LoginConnectorHeader, "gitlab-v1")
	if err := dispatcher.Handle(newLoginHTTPRecorder(), unknown); !errors.Is(err, ErrInvalidLoginDispatcher) {
		t.Fatalf("unknown connector: %v", err)
	}
	twice := dispatcherTestInitiationRequest(t.Context(), LoginPreparePath)
	twice.Header.Add(LoginConnectorHeader, "github-v1")
	twice.Header.Add(LoginConnectorHeader, "github-v1")
	if _, ok := dispatcher.startLogin(twice); ok {
		t.Fatal("a repeated connector header was accepted")
	}
	prepare := newLoginHTTPRecorder()
	prepareRequest := dispatcherTestInitiationRequest(t.Context(), LoginPreparePath)
	prepareRequest.Header.Set(LoginConnectorHeader, "github-v1")
	if err := dispatcher.Handle(prepare, prepareRequest); err != nil || prepare.Code != http.StatusOK {
		t.Fatalf("GitHub prepare: %v, %d", err, prepare.Code)
	}
}

func TestLoginDispatcherContinuesWithTheRouteHint(t *testing.T) {
	t.Parallel()
	dispatcher, github := routedDispatcherTestGraph(t)
	request := callbackReaderRequest(t.Context(), github.reader.route)
	if login, ok := dispatcher.continuedLogin(request); !ok || login != dispatcher.browser {
		t.Fatal("a callback without a hint left the default login")
	}
	request.Header.Add("Cookie", LoginRouteCookie+"=github-v1")
	if login, ok := dispatcher.continuedLogin(request); !ok || login != github {
		t.Fatal("the hint did not pick the GitHub login")
	}
	stepUp := callbackReaderRequest(t.Context(), github.reader.route)
	stepUp.Header.Add("Cookie", LoginRouteCookie+"=github-v1; "+oidc.StepUpCookieName+"=v1")
	if login, ok := dispatcher.continuedLogin(stepUp); !ok || login != dispatcher.browser {
		t.Fatal("a step-up left the default login")
	}
	forged := callbackReaderRequest(t.Context(), github.reader.route)
	forged.Header.Add("Cookie", LoginRouteCookie+"=gitlab-v1")
	if err := dispatcher.Handle(newLoginHTTPRecorder(), forged); !errors.Is(err, ErrInvalidLoginDispatcher) {
		t.Fatalf("unknown hint: %v", err)
	}
	cookie := newLoginHTTPRecorder()
	rememberLoginRoute(cookie, github)
	parsed := cookie.Result().Cookies()
	if len(parsed) != 1 || parsed[0].Name != LoginRouteCookie || parsed[0].Value != "github-v1" ||
		!parsed[0].Secure || !parsed[0].HttpOnly || parsed[0].SameSite != http.SameSiteLaxMode || parsed[0].Path != "/" {
		t.Fatalf("route cookie = %+v", parsed)
	}
}

func TestLoginDispatcherRefusesIncoherentRoutes(t *testing.T) {
	t.Parallel()
	dispatcher := brokerDispatcherTestGraph(t)
	defaultConnector := dispatcher.browser.reader.route.ConnectorID()
	otherLogin := func(connector, redirect string) *BrowserLogin {
		return brokerTestLogin(t, connector, "01890f00-0000-7000-8000-0000000000ac", redirect)
	}
	direct, _, _, _ := dispatcherTestGraphWithManagement(t)
	if _, err := direct.WithRoutes([]*BrowserLogin{otherLogin("github-v1", "")},
		[]LoginRouteOption{{Connector: ""}, {Connector: "github-v1"}}); !errors.Is(err, ErrInvalidLoginDispatcher) {
		t.Errorf("a direct-OIDC default route took broker connectors: %v", err)
	}
	both := func(second string) []LoginRouteOption {
		return []LoginRouteOption{{Connector: defaultConnector}, {Connector: second}}
	}
	github := otherLogin("github-v1", "")
	for name, run := range map[string]func() error{
		"another callback path": func() error {
			_, err := dispatcher.WithRoutes([]*BrowserLogin{otherLogin("github-v1", "/auth/other")}, both("github-v1"))
			return err
		},
		"the default connector again": func() error {
			_, err := dispatcher.WithRoutes([]*BrowserLogin{otherLogin(defaultConnector, "")}, both(defaultConnector))
			return err
		},
		"options naming an unknown connector": func() error {
			_, err := dispatcher.WithRoutes([]*BrowserLogin{github}, both("gitlab-v1"))
			return err
		},
		"options without the default first": func() error {
			_, err := dispatcher.WithRoutes([]*BrowserLogin{github},
				[]LoginRouteOption{{Connector: "github-v1"}, {Connector: defaultConnector}})
			return err
		},
		"no other login": func() error {
			_, err := dispatcher.WithRoutes(nil, both("github-v1")[:1])
			return err
		},
	} {
		if err := run(); !errors.Is(err, ErrInvalidLoginDispatcher) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// brokerTestLogin is a broker connector's login: the test route with the
// connector, the federated:id scope, its own provider and maybe another
// callback path.
func brokerTestLogin(t *testing.T, connector, provider, redirect string) *BrowserLogin {
	t.Helper()
	options, _, _ := browserLoginTestOptions(t)
	options.Route = brokerTestRoute(t, options.Route, connector, provider, redirect)
	login, err := NewBrowserLogin(options)
	if err != nil {
		t.Fatal(err)
	}
	return login
}

func brokerTestRoute(t *testing.T, base oidcauth.Route, connector, provider, redirect string) oidcauth.Route {
	t.Helper()
	params := capsuleTestRouteParams(base)
	params.ConnectorID, params.Scopes = connector, []string{"openid", "federated:id"}
	if provider != "" {
		var err error
		if params.ProviderID, err = oidcauth.ParseProviderID(provider); err != nil {
			t.Fatal(err)
		}
	}
	if redirect != "" {
		params.RedirectURI = base.RedirectURI()[:len(base.RedirectURI())-len(callbackPathOf(base))] + redirect
	}
	route, err := oidcauth.NewRoute(params)
	if err != nil {
		t.Fatal(err)
	}
	return route
}

func callbackPathOf(route oidcauth.Route) string {
	for index := len("https://"); index < len(route.RedirectURI()); index++ {
		if route.RedirectURI()[index] == '/' {
			return route.RedirectURI()[index:]
		}
	}
	return ""
}

// brokerDispatcherTestGraph is the dispatcher test graph with a default
// route on the broker connector google-v1.
func brokerDispatcherTestGraph(t *testing.T) *LoginDispatcher {
	t.Helper()
	options, _, _ := browserLoginTestOptions(t)
	options.Route = brokerTestRoute(t, options.Route, "google-v1", "", "")
	browser, err := NewBrowserLogin(options)
	if err != nil {
		t.Fatal(err)
	}
	managementOptions, _ := browserManagementTestOptions(t)
	managementOptions.DeploymentID = options.Route.DeploymentID()
	managementOptions.Origin = options.Origin
	management, err := NewBrowserManagement(managementOptions)
	if err != nil {
		t.Fatal(err)
	}
	dispatcher, err := NewLoginDispatcher(browser, management)
	if err != nil {
		t.Fatal(err)
	}
	return dispatcher
}

func TestLoginDispatcherHintsTheRouteOnlyAfterASuccessfulStart(t *testing.T) {
	t.Parallel()
	dispatcher, _ := routedDispatcherTestGraph(t)
	prepare := &continuationStatusRecorder{loginHTTPRecorder: newLoginHTTPRecorder()}
	prepareRequest := dispatcherTestInitiationRequest(t.Context(), LoginPreparePath)
	prepareRequest.Header.Set(LoginConnectorHeader, "github-v1")
	if err := dispatcher.Handle(prepare, prepareRequest); err != nil || prepare.Code != http.StatusOK {
		t.Fatalf("prepare: %v, %d", err, prepare.Code)
	}
	var initiation struct {
		Token string `json:"csrf_token"`
	}
	if err := json.Unmarshal(prepare.Body.Bytes(), &initiation); err != nil {
		t.Fatal(err)
	}
	refused := &continuationStatusRecorder{loginHTTPRecorder: newLoginHTTPRecorder()}
	refusedRequest := dispatcherTestInitiationRequest(t.Context(), LoginStartPath)
	refusedRequest.Header.Set(LoginConnectorHeader, "github-v1")
	_ = dispatcher.Handle(refused, refusedRequest)
	for _, cookie := range refused.Result().Cookies() {
		if cookie.Name == LoginRouteCookie {
			t.Fatal("a refused start set the route hint")
		}
	}
	start := dispatcherTestInitiationRequest(t.Context(), LoginStartPath)
	start.Header.Set(LoginConnectorHeader, "github-v1")
	for _, cookie := range prepare.Result().Cookies() {
		start.AddCookie(cookie)
	}
	start.Header.Set(oidc.LoginCSRFHeader, initiation.Token)
	started := &continuationStatusRecorder{loginHTTPRecorder: newLoginHTTPRecorder()}
	if err := dispatcher.Handle(started, start); err != nil || started.Code != http.StatusOK {
		t.Fatalf("GitHub start: %v, %d", err, started.Code)
	}
	hinted := false
	for _, cookie := range started.Result().Cookies() {
		hinted = hinted || (cookie.Name == LoginRouteCookie && cookie.Value == "github-v1")
	}
	if !hinted {
		t.Fatal("a successful GitHub start left no route hint")
	}
}

func TestSingleRouteDispatcherAcceptsItsOwnConnector(t *testing.T) {
	t.Parallel()
	dispatcher := brokerDispatcherTestGraph(t)
	own := dispatcherTestInitiationRequest(t.Context(), LoginPreparePath)
	own.Header.Set(LoginConnectorHeader, "google-v1")
	if login, ok := dispatcher.startLogin(own); !ok || login != dispatcher.browser {
		t.Fatal("the single route refused its own connector")
	}
	other := dispatcherTestInitiationRequest(t.Context(), LoginPreparePath)
	other.Header.Set(LoginConnectorHeader, "github-v1")
	if _, ok := dispatcher.startLogin(other); ok {
		t.Fatal("the single route took another connector")
	}
	withOptions, err := dispatcher.WithLoginOptions([]LoginRouteOption{{Connector: "google-v1", Kind: "google"}})
	if err != nil {
		t.Fatal(err)
	}
	response := newLoginHTTPRecorder()
	withOptions.serveLoginOptions(response)
	if response.Body.String() != `{"connectors":[{"connector":"google-v1","kind":"google"}]}` {
		t.Fatalf("options = %s", response.Body.String())
	}
	if _, err := dispatcher.WithLoginOptions([]LoginRouteOption{{Connector: "github-v1"}}); err == nil {
		t.Fatal("options naming another connector accepted")
	}
}

func TestLoginOptionsPublishSignupTerms(t *testing.T) {
	t.Parallel()
	routed, _ := routedDispatcherTestGraph(t)
	read := func(dispatcher *LoginDispatcher) map[string]any {
		t.Helper()
		response := newLoginHTTPRecorder()
		request := dispatcherTestInitiationRequest(t.Context(), LoginOptionsPath)
		request.Method = http.MethodGet
		if err := dispatcher.Handle(response, request); err != nil || response.Code != http.StatusOK {
			t.Fatalf("options: %v, %d", err, response.Code)
		}
		var body map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body
	}
	if body := read(routed); body["terms_version"] != nil || body["signup_open"] != nil {
		t.Fatalf("no terms set, body = %v", body)
	}
	open, err := routed.WithSignupTerms(LoginSignupTerms{TermsVersion: "2026-11", Open: true})
	if err != nil {
		t.Fatal(err)
	}
	if body := read(open); body["terms_version"] != "2026-11" || body["signup_open"] != true ||
		len(body["connectors"].([]any)) != 2 {
		t.Fatalf("open body = %v", body)
	}
	closed, err := routed.WithSignupTerms(LoginSignupTerms{})
	if err != nil {
		t.Fatal(err)
	}
	if body := read(closed); body["terms_version"] != nil || body["signup_open"] != false {
		t.Fatalf("closed body = %v", body)
	}
	if _, err := routed.WithSignupTerms(LoginSignupTerms{TermsVersion: "not a version"}); err == nil {
		t.Fatal("a malformed terms version was accepted")
	}
}
