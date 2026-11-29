package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"meshtransit.net/core/internal/adapter/oidc"
	"meshtransit.net/core/internal/domain/identity/oidcauth"
)

type intentTestReader struct{ intent oidcauth.LoginIntent }

func (reader intentTestReader) ReadLoginIntent(http.Header, time.Time) oidcauth.LoginIntent {
	return reader.intent
}

type intentRecordingPort struct{ intents []oidcauth.LoginIntent }

func (port *intentRecordingPort) CompleteBrowser(_ context.Context, command oidcauth.CallbackCommand) (
	oidcauth.CallbackResult, error) {
	port.intents = append(port.intents, command.Intent())
	return oidcauth.CallbackResult{}, oidcauth.ErrCallbackRejected
}

func TestLoginCompletionPassesTheVerifiedChoiceOnly(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		reader LoginIntentReader
		want   oidcauth.LoginIntent
	}{
		"no reader": {},
		"sign-in":   {reader: intentTestReader{}},
		"sign-up":   {reader: intentTestReader{intent: oidcauth.SignupIntent(true)}, want: oidcauth.SignupIntent(true)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			options, fixture, _ := completionTestOptions(t)
			port := &intentRecordingPort{}
			options.Callback, options.Intent = port, test.reader
			completion, err := NewLoginCompletion(options)
			if err != nil {
				t.Fatal(err)
			}
			response := &continuationStatusRecorder{loginHTTPRecorder: newLoginHTTPRecorder()}
			if err := completion.Complete(response, preparedContinuationRequest(t, fixture,
				options.Admission)); err == nil {
				t.Fatal("a refused completion must report an error")
			}
			if !slices.Equal(port.intents, []oidcauth.LoginIntent{test.want}) {
				t.Fatalf("intents = %+v, want %+v", port.intents, test.want)
			}
		})
	}
}

func TestNoAccountBodyKeepsOnlySafeDetails(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		found oidcauth.NoAccount
		want  string
	}{
		"full": {found: oidcauth.NewNoAccount("github-v1", "an.person@example.test", true),
			want: `{"outcome":"no_account","connector":"github-v1","email":"an.person@example.test","signup_open":true}`},
		"closed, direct OIDC": {found: oidcauth.NewNoAccount("", "", false),
			want: `{"outcome":"no_account","signup_open":false}`},
		"unicode address": {found: oidcauth.NewNoAccount("google", "nguyễn@example.test", true),
			want: `{"outcome":"no_account","connector":"google","signup_open":true}`},
		"markup": {found: oidcauth.NewNoAccount("<x>", "\"a\"@example.test", true),
			want: `{"outcome":"no_account","signup_open":true}`},
	} {
		body, err := noAccountBody(test.found)
		if err != nil || string(body) != test.want {
			t.Errorf("%s: body = %s, %v", name, body, err)
		}
		if !json.Valid(body) || bytes.Contains(body, []byte("<")) {
			t.Errorf("%s: unsafe body %s", name, body)
		}
	}
	long := strings.Repeat("a", 64) + "@" + strings.Repeat("b", 190)
	if body, _ := noAccountBody(oidcauth.NewNoAccount("", long, true)); bytes.Contains(body, []byte("email")) {
		t.Fatal("an address over 254 bytes must be left out")
	}
	if LoginCompletionNoAccount.String() != "no_account" {
		t.Fatal("the outcome label must be no_account")
	}
}

func TestLoginStartSealsASignUpChoice(t *testing.T) {
	t.Parallel()
	f := newLoginHTTPFixture(t)
	handler, err := NewLoginStartHandler(f.options)
	if err != nil {
		t.Fatal(err)
	}
	request := f.startRequest(t)
	request.Header.Set(oidc.LoginIntentHeader, "signup")
	request.Header.Set(oidc.LoginMarketingHeader, "1")
	started := newLoginHTTPRecorder()
	handler.ServeHTTP(started, request)
	cookies := started.Result().Cookies()
	if started.Code != http.StatusOK || len(cookies) != 3 || cookies[2].Name != oidc.LoginIntentCookieName ||
		cookies[2].MaxAge < 1 {
		t.Fatalf("status=%d cookies=%d", started.Code, len(cookies))
	}
	continued := http.Header{"Cookie": {cookies[0].Name + "=" + cookies[0].Value + "; " +
		cookies[2].Name + "=" + cookies[2].Value}}
	if intent := f.options.Initiation.ReadLoginIntent(continued, f.now); !intent.Signup() || !intent.Marketing() {
		t.Fatalf("read back = %+v", intent)
	}
}

func TestLoginStartRefusesAMalformedChoiceBeforeEffects(t *testing.T) {
	t.Parallel()
	for name, headers := range map[string]map[string][]string{
		"unknown":       {oidc.LoginIntentHeader: {"register"}},
		"duplicate":     {oidc.LoginIntentHeader: {"signup", "signup"}},
		"mail, sign-in": {oidc.LoginIntentHeader: {"signin"}, oidc.LoginMarketingHeader: {"1"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newLoginHTTPFixture(t)
			handler, err := NewLoginStartHandler(f.options)
			if err != nil {
				t.Fatal(err)
			}
			request := f.startRequest(t)
			for header, values := range headers {
				request.Header[header] = values
			}
			response := newLoginHTTPRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusForbidden || len(f.calls) != 0 || len(response.Result().Cookies()) != 0 {
				t.Fatalf("status=%d effects=%v", response.Code, f.calls)
			}
		})
	}
}

func TestLoginStartForSignInClearsAnOlderChoice(t *testing.T) {
	t.Parallel()
	f := newLoginHTTPFixture(t)
	handler, err := NewLoginStartHandler(f.options)
	if err != nil {
		t.Fatal(err)
	}
	request := f.startRequest(t)
	request.AddCookie(&http.Cookie{Name: oidc.LoginIntentCookieName, Value: "older", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode})
	started := newLoginHTTPRecorder()
	handler.ServeHTTP(started, request)
	cookies := started.Result().Cookies()
	if started.Code != http.StatusOK || len(cookies) != 3 || cookies[2].Name != oidc.LoginIntentCookieName ||
		cookies[2].MaxAge != -1 {
		t.Fatalf("status=%d cookies=%v", started.Code, cookies)
	}
}
