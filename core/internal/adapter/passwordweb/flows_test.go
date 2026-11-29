package passwordweb

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"meshtransit.net/core/internal/adapter/meshpass"
	"meshtransit.net/core/internal/domain/identity/password"
)

const goodPassword = "violet-harbour-lantern-42"

func TestRegisterQueuesSealedLink(t *testing.T) {
	store := newFakeStore()
	options := testOptions(t, store)
	b := newBrowser(t, mustHandler(t, options))
	proof := b.formProof("/dex/password/register")
	if response, _ := b.post("/dex/password/register", url.Values{"email": {"Ann@X.test"}}); response.StatusCode !=
		http.StatusForbidden || len(store.registrations) != 0 {
		t.Fatalf("no proof = %d", response.StatusCode)
	}
	if response, _ := b.post("/dex/password/register", url.Values{"proof": {proof}, "email": {"not an email"}}); response.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad email = %d", response.StatusCode)
	}
	response, body := b.post("/dex/password/register", url.Values{"proof": {proof}, "email": {"Ann@X.test"}})
	if response.StatusCode != http.StatusOK || !strings.Contains(body, "Check your inbox") ||
		len(store.registrations) != 1 {
		t.Fatalf("register = %d", response.StatusCode)
	}
	request := store.registrations[0]
	recipient := RecipientDigest(options.Keys.Digest, "ann@x.test")
	if request.Normalized != "ann@x.test" || string(request.RecipientDigest) != string(recipient) ||
		request.Caps.HourCap != mailHourCap || request.Caps.DayCap != mailDayCap ||
		string(request.Caps.HourKey) == string(request.Caps.DayKey) {
		t.Fatalf("request = %+v", request)
	}
	token, address, err := OpenMail(options.Keys.Mail, recipient, request.PayloadEnc)
	sum, digestErr := password.KeyedDigest(options.Keys.Digest, password.PurposeEmailLink, token)
	if err != nil || digestErr != nil || address != request.Email || string(sum[:]) != string(request.TokenDigest) {
		t.Fatalf("payload: %q %v %v", address, err, digestErr)
	}
}

func TestRegisterClosed(t *testing.T) {
	options := testOptions(t, newFakeStore())
	options.Registration = RegistrationDisabled
	b := newBrowser(t, mustHandler(t, options))
	if status, body := b.get("/dex/password/register"); status != http.StatusForbidden ||
		!strings.Contains(body, "closed") {
		t.Fatalf("closed = %d", status)
	}
	if status, body := b.get("/dex/password/login?state=abc"); status != http.StatusOK ||
		strings.Contains(body, "Create an account") {
		t.Fatalf("login page offers registration: %d", status)
	}
}

func TestRegisterNeedsTurnstileWhenConfigured(t *testing.T) {
	store := newFakeStore()
	options := testOptions(t, store)
	options.Turnstile, options.SiteKey = fakeTurnstile{pass: true}, "site"
	b := newBrowser(t, mustHandler(t, options))
	proof := b.formProof("/dex/password/register")
	if response, _ := b.post("/dex/password/register", url.Values{"proof": {proof}, "email": {"a@x.test"}}); response.StatusCode != http.StatusForbidden {
		t.Fatalf("no answer = %d", response.StatusCode)
	}
	if response, _ := b.post("/dex/password/register", url.Values{"proof": {proof}, "email": {"a@x.test"},
		"cf-turnstile-response": {"ok"}}); response.StatusCode != http.StatusOK || len(store.registrations) != 1 {
		t.Fatalf("answered = %d", response.StatusCode)
	}
}

func TestVerifyCreatesAccount(t *testing.T) {
	store := newFakeStore()
	options := testOptions(t, store)
	b := newBrowser(t, mustHandler(t, options))
	if status, _ := b.get("/dex/password/verify?t=" + strings.Repeat("A", 43)); status != http.StatusGone {
		t.Fatalf("unknown link = %d", status)
	}
	if status, _ := b.get("/dex/password/verify?t=short"); status != http.StatusGone {
		t.Fatalf("malformed link = %d", status)
	}
	token := knownLink(store, meshpass.PurposeRegister, "Annabel@x.test")
	resetToken := knownLink(store, meshpass.PurposeReset, "Annabel@x.test")
	if status, _ := b.get("/dex/password/verify?t=" + resetToken); status != http.StatusGone {
		t.Fatalf("a reset link opened the register page: %d", status)
	}
	path := "/dex/password/verify?t=" + token
	status, body := b.get(path)
	if status != http.StatusOK || !strings.Contains(body, "For Annabel@x.test.") {
		t.Fatalf("verify page = %d", status)
	}
	proof := proofPattern.FindStringSubmatch(body)[1]
	form := func(name, secret string) url.Values {
		return url.Values{"proof": {proof}, "t": {token}, "name": {name}, "password": {secret}}
	}
	for name, values := range map[string]url.Values{
		"bidi name":      form("Ann\u202e", goodPassword),
		"short":          form("Ann", "short"),
		"email in it":    form("Ann", "annabel-is-my-password-1"),
		"name in it":     form("Bartholomew", "bartholomew-secret-99"),
		"common":         form("Ann", "password1234"),
		"wrong proof":    {"proof": {"x"}, "t": {token}, "name": {"Ann"}, "password": {goodPassword}},
		"no proof (GET)": {"t": {token}, "name": {"Ann"}, "password": {goodPassword}},
	} {
		if response, _ := b.post("/dex/password/verify", values); response.StatusCode == http.StatusOK {
			t.Errorf("%s accepted", name)
		}
	}
	if len(store.created) != 0 {
		t.Fatal("a refused form created an account")
	}
	response, body := b.post("/dex/password/verify", form("  Ann Lee ", goodPassword))
	if response.StatusCode != http.StatusOK || !strings.Contains(body, "Your email is verified") ||
		len(store.created) != 1 {
		t.Fatalf("verify = %d %s", response.StatusCode, body)
	}
	created := store.created[0]
	matched, err := password.Verify(created.PasswordHash, []byte(goodPassword), options.Peppers["p1"], created.ID)
	if err != nil || !matched || created.DisplayName != "Ann Lee" || created.PepperID != "p1" || created.ID == "" {
		t.Fatalf("created %+v: %v %v", created, matched, err)
	}
	if response, _ := b.post("/dex/password/verify", form("Ann", goodPassword)); response.StatusCode !=
		http.StatusGone {
		t.Fatalf("a spent link = %d", response.StatusCode)
	}
}

func TestVerifyEmailTaken(t *testing.T) {
	store := newFakeStore()
	store.completeErr = meshpass.ErrEmailTaken
	b := newBrowser(t, mustHandler(t, testOptions(t, store)))
	token := knownLink(store, meshpass.PurposeRegister, "ann@x.test")
	proof := b.formProof("/dex/password/verify?t=" + token)
	response, body := b.post("/dex/password/verify", url.Values{"proof": {proof}, "t": {token}, "name": {"Ann"},
		"password": {goodPassword}})
	if response.StatusCode != http.StatusConflict || !strings.Contains(body, "already have an account") {
		t.Fatalf("taken = %d", response.StatusCode)
	}
}

func TestForgotAnswersTheSame(t *testing.T) {
	store := newFakeStore()
	b := newBrowser(t, mustHandler(t, testOptions(t, store)))
	proof := b.formProof("/dex/password/forgot")
	_, known := b.post("/dex/password/forgot", url.Values{"proof": {proof}, "email": {"ann@x.test"}})
	_, invalid := b.post("/dex/password/forgot", url.Values{"proof": {proof}, "email": {"not-an-email"}})
	if known != invalid || !strings.Contains(known, "Check your inbox") {
		t.Fatal("forgot answers differ")
	}
	if len(store.resets) != 1 || store.resets[0].Normalized != "ann@x.test" {
		t.Fatalf("resets = %+v", store.resets)
	}
}

func TestResetSetsPassword(t *testing.T) {
	store := newFakeStore()
	options := testOptions(t, store)
	b := newBrowser(t, mustHandler(t, options))
	token := knownLink(store, meshpass.PurposeReset, "annabel@x.test")
	registerToken := knownLink(store, meshpass.PurposeRegister, "bob@x.test")
	if status, _ := b.get("/dex/password/reset?t=" + registerToken); status != http.StatusGone {
		t.Fatalf("a register link opened the reset page: %d", status)
	}
	proof := b.formProof("/dex/password/reset?t=" + token)
	if response, _ := b.post("/dex/password/reset", url.Values{"proof": {proof}, "t": {token},
		"password": {"annabel-new-password-1"}}); response.StatusCode != http.StatusBadRequest {
		t.Fatalf("personal password = %d", response.StatusCode)
	}
	response, body := b.post("/dex/password/reset", url.Values{"proof": {proof}, "t": {token},
		"password": {goodPassword}})
	if response.StatusCode != http.StatusOK || !strings.Contains(body, "sign in with your new password") ||
		len(store.resetHashes) != 1 {
		t.Fatalf("reset = %d", response.StatusCode)
	}
	if matched, err := password.Verify(store.resetHashes[0], []byte(goodPassword), options.Peppers["p1"],
		"acct-annabel@x.test"); err != nil ||
		!matched {
		t.Fatal("stored hash does not match")
	}
}

func TestResetRaceLost(t *testing.T) {
	store := newFakeStore()
	b := newBrowser(t, mustHandler(t, testOptions(t, store)))
	token := knownLink(store, meshpass.PurposeReset, "ann@x.test")
	proof := b.formProof("/dex/password/reset?t=" + token)
	store.completeErr = meshpass.ErrLinkInvalid
	if response, _ := b.post("/dex/password/reset", url.Values{"proof": {proof}, "t": {token},
		"password": {goodPassword}}); response.StatusCode != http.StatusGone {
		t.Fatalf("lost race = %d", response.StatusCode)
	}
	store.completeErr = errors.New("database down")
	if response, body := b.post("/dex/password/reset", url.Values{"proof": {proof}, "t": {token},
		"password": {goodPassword}}); response.StatusCode != http.StatusServiceUnavailable ||
		strings.Contains(body, "database") {
		t.Fatalf("store failure = %d %q", response.StatusCode, body)
	}
}

func TestVerifyRefusedWhenRegistrationCloses(t *testing.T) {
	store := newFakeStore()
	options := testOptions(t, store)
	options.Registration = RegistrationDisabled
	b := newBrowser(t, mustHandler(t, options))
	token := knownLink(store, meshpass.PurposeRegister, "ann@x.test")
	if status, _ := b.get("/dex/password/verify?t=" + token); status != http.StatusForbidden {
		t.Fatalf("verify GET = %d", status)
	}
	if response, _ := b.post("/dex/password/verify", url.Values{"t": {token}, "name": {"Ann"},
		"password": {goodPassword}}); response.StatusCode != http.StatusForbidden || len(store.created) != 0 {
		t.Fatalf("verify POST = %d", response.StatusCode)
	}
}

func TestBindingCookieRenewedOnEveryPage(t *testing.T) {
	b := newBrowser(t, mustHandler(t, testOptions(t, newFakeStore())))
	b.formProof("/dex/password/forgot")
	first := b.binding()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, b.server.URL+"/dex/password/forgot", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, _ := b.do(request)
	renewed := false
	for _, cookie := range (&http.Response{Header: response.Header}).Cookies() {
		renewed = renewed || (cookie.Name == password.BindingCookie && cookie.Value == first &&
			cookie.MaxAge == bindingLifetime)
	}
	if !renewed {
		t.Fatal("the binding cookie was not renewed")
	}
}

// A link row written around the pages (a bare hash of a token, as anyone
// holding only the database credential could write) never opens.
func TestLinkWithABareDigestDoesNotOpen(t *testing.T) {
	t.Parallel()
	store := newFakeStore()
	b := newBrowser(t, mustHandler(t, testOptions(t, store)))
	token, err := password.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(token)
	bare := sha256.Sum256(raw)
	store.links[string(bare[:])] = fakeLink{purpose: meshpass.PurposeReset, email: "ann@x.test",
		normalized: "ann@x.test"}
	if status, _ := b.get("/dex/password/reset?t=" + token); status != http.StatusGone {
		t.Fatalf("a bare-digest link opened: %d", status)
	}
}
