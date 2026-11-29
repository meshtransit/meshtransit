package passwordweb

import (
	"errors"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"meshtransit.net/core/internal/adapter/meshpass"
	"meshtransit.net/core/internal/domain/identity/password"
)

func storeWithAccount(t *testing.T, options Options, store *fakeStore, record meshpass.LoginRecord) {
	t.Helper()
	encoded, err := password.Hash([]byte(goodPassword), options.Peppers["p1"], record.ID)
	if err != nil {
		t.Fatal(err)
	}
	record.PasswordHash, record.PepperID = encoded, "p1"
	store.accounts["ann@x.test"] = record
}

func loginForm(proof, email, secret string) url.Values {
	return url.Values{"proof": {proof}, "state": {"req1"}, "email": {email}, "password": {secret}}
}

func TestLoginIssuesBoundCode(t *testing.T) {
	store := newFakeStore()
	options := testOptions(t, store)
	storeWithAccount(t, options, store, meshpass.LoginRecord{ID: "acct", State: "active"})
	b := newBrowser(t, mustHandler(t, options))
	for _, state := range []string{"", "UPPER", "a/b", strings.Repeat("a", 129)} {
		if status, _ := b.get("/dex/password/login?state=" + url.QueryEscape(state)); status != http.StatusBadRequest {
			t.Errorf("state %q = %d", state, status)
		}
	}
	proof := b.formProof("/dex/password/login?state=req1")
	if response, _ := b.post("/dex/password/login", loginForm("bad", "ann@x.test", goodPassword)); response.StatusCode != http.StatusForbidden {
		t.Fatalf("bad proof = %d", response.StatusCode)
	}
	response, body := b.post("/dex/password/login", loginForm(proof, "Ann@X.test", goodPassword))
	if response.StatusCode != http.StatusOK || len(store.codes) != 1 || response.Header.Get("Location") != "" {
		t.Fatalf("login = %d", response.StatusCode)
	}
	location, err := url.Parse(continueTarget(t, body))
	if err != nil || location.Scheme+"://"+location.Host+location.Path != testIssuer+"/callback" ||
		location.Query().Get("state") != "req1" {
		t.Fatalf("continue to %q", continueTarget(t, body))
	}
	code := store.codes[0]
	codeDigest, bindingDigest, err := LoginCodeDigests(options.Keys.Digest, location.Query().Get("code"), b.binding())
	if err != nil || string(codeDigest) != string(code.Digest) || code.AuthRequest != "req1" ||
		code.ConnectorID != "password" || string(code.BindingDigest) != string(bindingDigest) {
		t.Fatalf("code %+v: %v", code, err)
	}
}

func TestLoginRefusesTheSameWay(t *testing.T) {
	store := newFakeStore()
	options := testOptions(t, store)
	storeWithAccount(t, options, store, meshpass.LoginRecord{ID: "acct", State: "active"})
	b := newBrowser(t, mustHandler(t, options))
	proof := b.formProof("/dex/password/login?state=req1")
	wrong, wrongBody := b.post("/dex/password/login", loginForm(proof, "ann@x.test", "not-the-password-1"))
	unknown, unknownBody := b.post("/dex/password/login", loginForm(proof, "zed@x.test", goodPassword))
	invalid, _ := b.post("/dex/password/login", loginForm(proof, "no email", goodPassword))
	for _, response := range []reply{wrong, unknown, invalid} {
		if response.StatusCode != http.StatusUnauthorized {
			t.Fatalf("refusal = %d", response.StatusCode)
		}
	}
	if !strings.Contains(wrongBody, loginRefused) || !strings.Contains(unknownBody, loginRefused) {
		t.Fatal("refusals differ")
	}
	if len(store.codes) != 0 {
		t.Fatal("a refused sign-in issued a code")
	}
}

func TestLoginRefusesInactiveAndTOTP(t *testing.T) {
	for name, record := range map[string]meshpass.LoginRecord{
		"disabled": {ID: "acct", State: "disabled"},
		"totp":     {ID: "acct", State: "active", TOTPEnabled: true},
	} {
		t.Run(name, func(t *testing.T) {
			store := newFakeStore()
			options := testOptions(t, store)
			storeWithAccount(t, options, store, record)
			b := newBrowser(t, mustHandler(t, options))
			proof := b.formProof("/dex/password/login?state=req1")
			if response, _ := b.post("/dex/password/login", loginForm(proof, "ann@x.test", goodPassword)); response.StatusCode != http.StatusUnauthorized || len(store.codes) != 0 {
				t.Fatalf("= %d", response.StatusCode)
			}
		})
	}
}

func TestLoginThrottle(t *testing.T) {
	store := newFakeStore()
	options := testOptions(t, store)
	storeWithAccount(t, options, store, meshpass.LoginRecord{ID: "acct", State: "active"})
	b := newBrowser(t, mustHandler(t, options))
	proof := b.formProof("/dex/password/login?state=req1")
	for range failuresBeforeCheck {
		_, _ = b.post("/dex/password/login", loginForm(proof, "ann@x.test", "not-the-password-1"))
	}
	// Without Turnstile the right password now waits for the next window.
	if response, _ := b.post("/dex/password/login", loginForm(proof, "ann@x.test", goodPassword)); response.StatusCode != http.StatusTooManyRequests || len(store.codes) != 0 {
		t.Fatalf("throttled = %d", response.StatusCode)
	}
	// Another email is not held back.
	if response, _ := b.post("/dex/password/login", loginForm(proof, "zed@x.test", goodPassword)); response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("other email = %d", response.StatusCode)
	}
}

func TestLoginThrottleWithTurnstile(t *testing.T) {
	store := newFakeStore()
	options := testOptions(t, store)
	options.Turnstile, options.SiteKey = fakeTurnstile{pass: true}, "site"
	storeWithAccount(t, options, store, meshpass.LoginRecord{ID: "acct", State: "active"})
	b := newBrowser(t, mustHandler(t, options))
	proof := b.formProof("/dex/password/login?state=req1")
	for range failuresBeforeCheck {
		_, _ = b.post("/dex/password/login", loginForm(proof, "ann@x.test", "not-the-password-1"))
	}
	response, body := b.post("/dex/password/login", loginForm(proof, "ann@x.test", goodPassword))
	if response.StatusCode != http.StatusTooManyRequests || !strings.Contains(body, `data-sitekey="site"`) {
		t.Fatalf("challenge = %d", response.StatusCode)
	}
	answered := loginForm(proof, "ann@x.test", goodPassword)
	answered.Set("cf-turnstile-response", "ok")
	if response, body := b.post("/dex/password/login", answered); response.StatusCode != http.StatusOK ||
		continueTarget(t, body) == "" {
		t.Fatalf("answered = %d", response.StatusCode)
	}
}

func TestLoginBusy(t *testing.T) {
	store := newFakeStore()
	options := testOptions(t, store)
	storeWithAccount(t, options, store, meshpass.LoginRecord{ID: "acct", State: "active"})
	handler := mustHandler(t, options)
	b := newBrowser(t, handler)
	proof := b.formProof("/dex/password/login?state=req1")
	for range maximumConcurrent {
		handler.slots <- struct{}{}
	}
	response, _ := b.post("/dex/password/login", loginForm(proof, "ann@x.test", goodPassword))
	if response.StatusCode != http.StatusServiceUnavailable || response.Header.Get("Retry-After") == "" {
		t.Fatalf("busy = %d", response.StatusCode)
	}
}

var refreshPattern = regexp.MustCompile(`<meta http-equiv="refresh" content="0;url=([^"]+)">`)

// continueTarget is where a signed-in page moves the browser.
func continueTarget(t *testing.T, body string) string {
	t.Helper()
	match := refreshPattern.FindStringSubmatch(body)
	if match == nil {
		t.Fatalf("no refresh in %s", body)
	}
	return html.UnescapeString(match[1])
}

func TestLoginForgivesSuccess(t *testing.T) {
	store := newFakeStore()
	options := testOptions(t, store)
	storeWithAccount(t, options, store, meshpass.LoginRecord{ID: "acct", State: "active"})
	b := newBrowser(t, mustHandler(t, options))
	proof := b.formProof("/dex/password/login?state=req1")
	for index := range failuresBeforeCheck + 3 {
		if response, _ := b.post("/dex/password/login", loginForm(proof, "ann@x.test", goodPassword)); response.StatusCode != http.StatusOK {
			t.Fatalf("sign-in %d = %d", index, response.StatusCode)
		}
	}
}

func TestLoginRehashesUnderTheActivePepper(t *testing.T) {
	store := newFakeStore()
	options := testOptions(t, store)
	old, err := password.NewPepper("p0", []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	options.Peppers["p0"] = old
	encoded, err := password.Hash([]byte(goodPassword), old, "acct")
	if err != nil {
		t.Fatal(err)
	}
	store.accounts["ann@x.test"] = meshpass.LoginRecord{ID: "acct", State: "active", PasswordHash: encoded,
		PepperID: "p0"}
	b := newBrowser(t, mustHandler(t, options))
	proof := b.formProof("/dex/password/login?state=req1")
	if response, _ := b.post("/dex/password/login", loginForm(proof, "ann@x.test", goodPassword)); response.StatusCode != http.StatusOK || len(store.rehashes) != 1 {
		t.Fatalf("login = %d, rehashes %v", response.StatusCode, store.rehashes)
	}
	pepperID, rehashed, _ := strings.Cut(store.rehashes[0], " ")
	if matched, err := password.Verify(rehashed, []byte(goodPassword), options.Peppers["p1"], "acct"); pepperID != "p1" ||
		err != nil || !matched {
		t.Fatalf("rehash under %s: %v %v", pepperID, matched, err)
	}
}

func TestLoginStoreFailureIsNotARefusal(t *testing.T) {
	for name, fail := range map[string]func(*fakeStore){
		"read":     func(store *fakeStore) { store.readErr = errors.New("database down: ann@x.test") },
		"throttle": func(store *fakeStore) { store.throttleErr = errors.New("database down") },
	} {
		t.Run(name, func(t *testing.T) {
			store := newFakeStore()
			options := testOptions(t, store)
			storeWithAccount(t, options, store, meshpass.LoginRecord{ID: "acct", State: "active"})
			b := newBrowser(t, mustHandler(t, options))
			proof := b.formProof("/dex/password/login?state=req1")
			fail(store)
			response, body := b.post("/dex/password/login", loginForm(proof, "ann@x.test", goodPassword))
			if response.StatusCode != http.StatusServiceUnavailable || strings.Contains(body, "ann@x.test") ||
				strings.Contains(body, loginRefused) {
				t.Fatalf("= %d %q", response.StatusCode, body)
			}
		})
	}
}

func TestLoginEscapesTypedEmail(t *testing.T) {
	store := newFakeStore()
	b := newBrowser(t, mustHandler(t, testOptions(t, store)))
	proof := b.formProof("/dex/password/login?state=req1")
	_, body := b.post("/dex/password/login", loginForm(proof, `"><script>alert(1)</script>`, "x"))
	if strings.Contains(body, "<script>alert") {
		t.Fatal("a typed email was not escaped")
	}
}

// A throttled email stays throttled while attempts go on, says so, and a
// password reset (which proves the mailbox) lifts the limit.
func TestLoginThrottleLiftedByReset(t *testing.T) {
	store := newFakeStore()
	options := testOptions(t, store)
	storeWithAccount(t, options, store, meshpass.LoginRecord{ID: "acct", State: "active"})
	b := newBrowser(t, mustHandler(t, options))
	proof := b.formProof("/dex/password/login?state=req1")
	for range failuresBeforeCheck + 2 {
		_, _ = b.post("/dex/password/login", loginForm(proof, "ann@x.test", "not-the-password-1"))
	}
	response, body := b.post("/dex/password/login", loginForm(proof, "ann@x.test", goodPassword))
	if response.StatusCode != http.StatusTooManyRequests || !strings.Contains(body, "reset your password") {
		t.Fatalf("throttled = %d", response.StatusCode)
	}
	token := knownLink(store, meshpass.PurposeReset, "ann@x.test")
	resetProof := b.formProof("/dex/password/reset?t=" + token)
	if response, _ := b.post("/dex/password/reset", url.Values{"proof": {resetProof}, "t": {token},
		"password": {"violet-harbour-lantern-43"}}); response.StatusCode != http.StatusOK {
		t.Fatalf("reset = %d", response.StatusCode)
	}
	storeWithAccount(t, options, store, meshpass.LoginRecord{ID: "acct", State: "active"})
	if response, _ := b.post("/dex/password/login", loginForm(proof, "ann@x.test", goodPassword)); response.StatusCode != http.StatusOK {
		t.Fatalf("after the reset = %d", response.StatusCode)
	}
}

// A hash copied onto this account from another one (rows written around
// the pages) signs no one in.
func TestLoginRefusesATransplantedHash(t *testing.T) {
	store := newFakeStore()
	options := testOptions(t, store)
	foreign, err := password.Hash([]byte(goodPassword), options.Peppers["p1"], "attacker-account")
	if err != nil {
		t.Fatal(err)
	}
	store.accounts["ann@x.test"] = meshpass.LoginRecord{ID: "victim-account", State: "active",
		PasswordHash: foreign, PepperID: "p1"}
	b := newBrowser(t, mustHandler(t, options))
	proof := b.formProof("/dex/password/login?state=req1")
	if response, _ := b.post("/dex/password/login", loginForm(proof, "ann@x.test", goodPassword)); response.StatusCode != http.StatusUnauthorized || len(store.codes) != 0 {
		t.Fatalf("transplanted hash = %d", response.StatusCode)
	}
}
