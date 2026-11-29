package oidc

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"meshtransit.net/core/internal/domain/identity/oidcauth"
)

func intentPreAuth(t *testing.T, fill byte) oidcauth.PreAuthCookie {
	t.Helper()
	cookie, err := oidcauth.ParsePreAuthCookie(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{fill}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return cookie
}

func intentHeaders(preAuth oidcauth.PreAuthCookie, cookie *http.Cookie) http.Header {
	return http.Header{"Cookie": {PreAuthCookieName + "=" + preAuth.Encoded() + "; " + cookie.Name + "=" + cookie.Value}}
}

func TestParseLoginIntentHeaders(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		headers   http.Header
		signup    bool
		marketing bool
		refused   bool
	}{
		"none":                {headers: http.Header{}},
		"signin":              {headers: http.Header{LoginIntentHeader: {"signin"}}},
		"signup":              {headers: http.Header{LoginIntentHeader: {"signup"}}, signup: true},
		"signup no mail":      {headers: http.Header{LoginIntentHeader: {"signup"}, LoginMarketingHeader: {"0"}}, signup: true},
		"signup mail":         {headers: http.Header{LoginIntentHeader: {"signup"}, LoginMarketingHeader: {"1"}}, signup: true, marketing: true},
		"unknown intent":      {headers: http.Header{LoginIntentHeader: {"register"}}, refused: true},
		"duplicate intent":    {headers: http.Header{LoginIntentHeader: {"signup", "signin"}}, refused: true},
		"mail with signin":    {headers: http.Header{LoginIntentHeader: {"signin"}, LoginMarketingHeader: {"1"}}, refused: true},
		"mail without intent": {headers: http.Header{LoginMarketingHeader: {"0"}}, refused: true},
		"unknown mail":        {headers: http.Header{LoginIntentHeader: {"signup"}, LoginMarketingHeader: {"yes"}}, refused: true},
		"duplicate mail": {headers: http.Header{LoginIntentHeader: {"signup"},
			LoginMarketingHeader: {"1", "1"}}, refused: true},
	} {
		intent, err := ParseLoginIntentHeaders(test.headers)
		if (err != nil) != test.refused || intent.Signup() != test.signup || intent.Marketing() != test.marketing {
			t.Errorf("%s: intent=%+v err=%v", name, intent, err)
		}
	}
}

func TestLoginIntentCookieRoundTripsOnlyForItsSignIn(t *testing.T) {
	t.Parallel()
	guard, now := initiationFixture(t)
	preAuth := intentPreAuth(t, 0x41)
	cookie, err := guard.LoginIntentCookie(oidcauth.SignupIntent(true), preAuth, now.Add(10*time.Minute), now)
	if err != nil {
		t.Fatal(err)
	}
	if cookie.Name != LoginIntentCookieName || !cookie.HttpOnly || !cookie.Secure || cookie.Path != "/" ||
		cookie.SameSite != http.SameSiteLaxMode || cookie.MaxAge != 600 {
		t.Fatalf("cookie attributes = %+v", cookie)
	}
	if intent := guard.ReadLoginIntent(intentHeaders(preAuth, cookie), now.Add(time.Minute)); !intent.Signup() ||
		!intent.Marketing() {
		t.Fatalf("read = %+v, want sign-up with mail", intent)
	}
	// Another sign-in's handle, an expired cookie, a tampered value, another
	// key or no cookie all read as a plain sign-in.
	other := intentPreAuth(t, 0x42)
	if guard.ReadLoginIntent(intentHeaders(other, cookie), now).Signup() {
		t.Fatal("a cookie of another sign-in must not count")
	}
	if guard.ReadLoginIntent(intentHeaders(preAuth, cookie), now.Add(10*time.Minute)).Signup() {
		t.Fatal("an expired cookie must not count")
	}
	raw, _ := base64.RawURLEncoding.DecodeString(cookie.Value)
	raw[0] = intentFlagSignup // drop the mail flag
	forged := &http.Cookie{Name: cookie.Name, Value: base64.RawURLEncoding.EncodeToString(raw), Secure: true,
		HttpOnly: true, SameSite: http.SameSiteLaxMode}
	if guard.ReadLoginIntent(intentHeaders(preAuth, forged), now).Signup() {
		t.Fatal("a changed choice must not verify")
	}
	otherGuard, err := NewLoginInitiationGuard(LoginInitiationOptions{
		Origin: "https://console.example.test", Route: discoveryRoute(t),
		KeyID: "login-init-v1", KeyMaterial: bytes.Repeat([]byte{0x32}, 32), Lifetime: 5 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if otherGuard.ReadLoginIntent(intentHeaders(preAuth, cookie), now).Signup() {
		t.Fatal("another key must not verify")
	}
	noCookie := http.Header{"Cookie": {PreAuthCookieName + "=" + preAuth.Encoded()}}
	if guard.ReadLoginIntent(noCookie, now).Signup() {
		t.Fatal("no cookie is a sign-in")
	}
	twice := intentHeaders(preAuth, cookie)
	twice.Add("Cookie", cookie.Name+"="+cookie.Value)
	if guard.ReadLoginIntent(twice, now).Signup() {
		t.Fatal("a duplicate cookie must not count")
	}
}

func TestLoginIntentCookieFollowsThePreAuthExpiry(t *testing.T) {
	t.Parallel()
	guard, now := initiationFixture(t)
	preAuth := intentPreAuth(t, 0x41)
	cookie, err := guard.LoginIntentCookie(oidcauth.SignupIntent(false), preAuth, now.Add(90*time.Second), now)
	if err != nil || cookie.MaxAge != 90 {
		t.Fatalf("cookie = %+v, %v", cookie, err)
	}
	if intent := guard.ReadLoginIntent(intentHeaders(preAuth, cookie), now); !intent.Signup() || intent.Marketing() {
		t.Fatalf("read = %+v, want sign-up without mail", intent)
	}
	if _, err := guard.LoginIntentCookie(oidcauth.SignupIntent(false), preAuth, now, now); err == nil {
		t.Fatal("an expired pre-auth handle must not get a choice")
	}
	if _, err := guard.LoginIntentCookie(oidcauth.SignupIntent(false), oidcauth.PreAuthCookie{}, now.Add(time.Minute),
		now); err == nil {
		t.Fatal("no pre-auth handle must not get a choice")
	}
}

func TestSignInStartClearsTheChoice(t *testing.T) {
	t.Parallel()
	guard, now := initiationFixture(t)
	cookie, err := guard.LoginIntentCookie(oidcauth.LoginIntent{}, oidcauth.PreAuthCookie{}, time.Time{}, now)
	if err != nil || cookie.MaxAge != -1 || cookie.Value != "" ||
		!strings.Contains(cookie.String(), LoginIntentCookieName+"=;") {
		t.Fatalf("cookie = %v, %v", cookie, err)
	}
}
