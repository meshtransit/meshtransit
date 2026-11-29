package passwordweb

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"meshtransit.net/core/internal/adapter/meshpass"
	"meshtransit.net/core/internal/domain/identity/password"
)

const testIssuer = "https://id.example.test/dex"

type noBreach struct{}

func (noBreach) Contains([]byte) bool { return false }

func testKeys() Keys {
	return Keys{CSRF: bytes.Repeat([]byte{1}, 32), Digest: bytes.Repeat([]byte{2}, 32),
		Mail: bytes.Repeat([]byte{3}, 32)}
}

func testOptions(t *testing.T, store Store) Options {
	t.Helper()
	pepper, err := password.NewPepper("p1", bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return Options{Issuer: testIssuer, ConnectorID: "password", Store: store, Keys: testKeys(),
		Peppers: map[string]*password.Pepper{"p1": pepper}, ActivePepper: "p1",
		Policy: password.Policy{MinimumLength: 12, Breached: noBreach{}}, Registration: RegistrationOpen,
		Now:    func() time.Time { return time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC) },
		Logger: slog.New(slog.DiscardHandler)}
}

// browser is one client with its own cookies, talking to the pages.
type browser struct {
	t      *testing.T
	server *httptest.Server
	client *http.Client
}

func newBrowser(t *testing.T, handler http.Handler) *browser {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	jar, _ := cookiejar.New(nil)
	client := server.Client()
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &browser{t: t, server: server, client: client}
}

func (b *browser) get(path string) (int, string) {
	b.t.Helper()
	request, err := http.NewRequestWithContext(b.t.Context(), http.MethodGet, b.server.URL+path, nil)
	if err != nil {
		b.t.Fatal(err)
	}
	response, body := b.do(request)
	return response.StatusCode, body
}

// reply is what a test reads of a response whose body is already read.
type reply struct {
	StatusCode int
	Header     http.Header
}

func (b *browser) post(path string, form url.Values) (reply, string) {
	b.t.Helper()
	request, err := http.NewRequestWithContext(b.t.Context(), http.MethodPost, b.server.URL+path,
		strings.NewReader(form.Encode()))
	if err != nil {
		b.t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return b.do(request)
}

func (b *browser) do(request *http.Request) (reply, string) {
	b.t.Helper()
	response, err := b.client.Do(request)
	if err != nil {
		b.t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	return reply{StatusCode: response.StatusCode, Header: response.Header}, string(body)
}

var proofPattern = regexp.MustCompile(`name="proof" value="([^"]+)"`)

// formProof opens a form page and returns its CSRF proof.
func (b *browser) formProof(path string) string {
	b.t.Helper()
	status, body := b.get(path)
	match := proofPattern.FindStringSubmatch(body)
	if status != http.StatusOK || match == nil {
		b.t.Fatalf("GET %s: %d without a proof", path, status)
	}
	return match[1]
}

func (b *browser) binding() string {
	b.t.Helper()
	target, _ := url.Parse(b.server.URL + "/")
	for _, cookie := range b.client.Jar.Cookies(target) {
		if cookie.Name == password.BindingCookie {
			return cookie.Value
		}
	}
	b.t.Fatal("no binding cookie")
	return ""
}

func mustHandler(t *testing.T, options Options) *Handler {
	t.Helper()
	handler, err := NewHandler(options)
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func TestNewHandlerRefusesBadOptions(t *testing.T) {
	cases := map[string]func(*Options){
		"http issuer":      func(o *Options) { o.Issuer = "http://id.example.test" },
		"no connector":     func(o *Options) { o.ConnectorID = "" },
		"no store":         func(o *Options) { o.Store = nil },
		"short key":        func(o *Options) { o.Keys.Mail = []byte{1} },
		"same keys":        func(o *Options) { o.Keys.Mail = o.Keys.CSRF },
		"unknown pepper":   func(o *Options) { o.ActivePepper = "p2" },
		"no breached list": func(o *Options) { o.Policy.Breached = nil },
		"unknown mode":     func(o *Options) { o.Registration = "invite" },
		"no clock":         func(o *Options) { o.Now = nil },
		"site key alone":   func(o *Options) { o.SiteKey = "site" },
		"turnstile alone":  func(o *Options) { o.Turnstile = fakeTurnstile{} },
		"nil pepper":       func(o *Options) { o.Peppers = map[string]*password.Pepper{"p1": nil} },
		"short minimum":    func(o *Options) { o.Policy.MinimumLength = 4 },
		"no logger":        func(o *Options) { o.Logger = nil },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			options := testOptions(t, newFakeStore())
			change(&options)
			if _, err := NewHandler(options); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestPagesRouteAndHeaders(t *testing.T) {
	b := newBrowser(t, mustHandler(t, testOptions(t, newFakeStore())))
	forgot, err := http.NewRequestWithContext(t.Context(), http.MethodGet, b.server.URL+"/dex/password/forgot", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, _ := b.do(forgot)
	for _, header := range []string{"Content-Security-Policy", "Cache-Control", "Referrer-Policy",
		"X-Frame-Options", "X-Content-Type-Options"} {
		if response.Header.Get(header) == "" {
			t.Errorf("missing %s", header)
		}
	}
	for _, path := range []string{"/dex/password/other", "/password/login", "/dex/passwordx/login"} {
		if status, _ := b.get(path); status != http.StatusNotFound {
			t.Errorf("GET %s = %d", path, status)
		}
	}
	put, err := http.NewRequestWithContext(t.Context(), http.MethodPut, b.server.URL+"/dex/password/login?state=abc", nil)
	if err != nil {
		t.Fatal(err)
	}
	if response, _ := b.do(put); response.StatusCode != http.StatusNotFound {
		t.Fatalf("PUT = %d", response.StatusCode)
	}
	big := url.Values{"email": {strings.Repeat("a", maximumFormBytes)}}
	if response, _ := b.post("/dex/password/forgot", big); response.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized form = %d", response.StatusCode)
	}
}

func TestIssuerPath(t *testing.T) {
	for issuer, want := range map[string]string{
		"https://id.example.test":       "",
		"https://id.example.test/dex":   "/dex",
		"https://id.example.test/a/b/c": "/a/b/c",
	} {
		if got, ok := issuerPathOf(issuer); !ok || got != want {
			t.Errorf("%q: %q %v, want %q", issuer, got, ok, want)
		}
	}
	for _, issuer := range []string{"https://id.example.test/", "https://id.example.test/dex/",
		"http://id.example.test/dex", "id.example.test/dex", "https://u@id.example.test/dex",
		"https://id.example.test/dex?x=1", "https://id.example.test/dex#f", "https:///dex",
		"https://id.example.test/d%2Fx"} {
		if _, ok := issuerPathOf(issuer); ok {
			t.Errorf("%q accepted", issuer)
		}
	}
}

func TestDisplayName(t *testing.T) {
	for typed, want := range map[string]string{
		"  Ann Lee ":                 "Ann Lee",
		"Nguyễn Văn A":               "Nguyễn Văn A",
		"":                           "",
		"   ":                        "",
		"Ann\u202eeL":                "",
		"Ann\x00":                    "",
		"Ann\nLee":                   "",
		strings.Repeat("a", 81):      "",
		strings.Repeat("ễ", 80):      strings.Repeat("ễ", 80),
		string([]byte{0xff, 'a'}):    "",
		"Ann\u200b":                  "",
		"Ann" + string(rune(0xe000)): "",
	} {
		got, ok := displayName(typed)
		if got != want || ok != (want != "") {
			t.Errorf("%q: %q %v, want %q", typed, got, ok, want)
		}
	}
}

func TestPolicyMessage(t *testing.T) {
	if got := policyMessage(password.ErrTooShort); got != "The password is too short." {
		t.Fatal(got)
	}
	if got := policyMessage(password.ErrBadPolicy); strings.Contains(got, "policy") {
		t.Fatal(got)
	}
}

func TestMailSealRoundTrip(t *testing.T) {
	keys := testKeys()
	recipient := RecipientDigest(keys.Digest, "ann@x.test")
	sealed, err := sealMail(keys.Mail, recipient, mailPayload{Token: "tok", Recipient: "Ann@x.test"})
	if err != nil {
		t.Fatal(err)
	}
	token, address, err := OpenMail(keys.Mail, recipient, sealed)
	if err != nil || token != "tok" || address != "Ann@x.test" {
		t.Fatalf("%q %q %v", token, address, err)
	}
	if _, _, err := OpenMail(keys.Mail, RecipientDigest(keys.Digest, "bob@x.test"), sealed); err == nil {
		t.Fatal("a payload opened for another recipient")
	}
	if _, _, err := OpenMail(keys.Mail, recipient, sealed[:5]); err == nil {
		t.Fatal("a short payload opened")
	}
}

func TestCSRFProof(t *testing.T) {
	keys := testKeys()
	proof := keys.csrfProof("binding", "login")
	if !keys.validProof("binding", "login", proof) || keys.validProof("binding", "reset", proof) ||
		keys.validProof("other", "login", proof) || keys.validProof("", "login", keys.csrfProof("", "login")) {
		t.Fatal("proof is not bound to browser and page")
	}
}

func knownLink(store *fakeStore, purpose, email string) string {
	token, err := password.NewToken()
	if err != nil {
		panic(err)
	}
	sum, err := password.KeyedDigest(testKeys().Digest, password.PurposeEmailLink, token)
	if err != nil {
		panic(err)
	}
	account := ""
	if purpose == meshpass.PurposeReset {
		account = "acct-" + strings.ToLower(email)
	}
	store.links[string(sum[:])] = fakeLink{purpose: purpose, email: email, normalized: strings.ToLower(email),
		accountID: account}
	return token
}

func TestRegisteredPageLinksToTheConsoleSignUp(t *testing.T) {
	t.Parallel()
	options := testOptions(t, newFakeStore())
	options.SignupURL = "https://console.example.test/signup?connector=password"
	handler, err := NewHandler(options)
	if err != nil {
		t.Fatal(err)
	}
	content := handler.registeredPage()
	if len(content.Links) != 1 || content.Links[0].Href != options.SignupURL {
		t.Fatalf("links = %+v", content.Links)
	}
	for _, bad := range []string{"http://console.example.test/signup", "https://user@console.example.test/",
		"https://console.example.test/signup#x", "javascript:alert(1)"} {
		options.SignupURL = bad
		if _, err := NewHandler(options); err == nil {
			t.Errorf("SignupURL %q accepted", bad)
		}
	}
}
