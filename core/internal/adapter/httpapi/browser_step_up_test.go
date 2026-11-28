package httpapi

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"meshtransit.net/core/internal/adapter/oidc"
	"meshtransit.net/core/internal/domain/identity/oidcauth"
	"meshtransit.net/core/internal/domain/publicid"
)

func TestValidBrowserStepUpStartResponseGate(t *testing.T) {
	t.Parallel()
	const goodAttrs = "; Path=/; Max-Age=300; HttpOnly; Secure; SameSite=Lax"
	valid := http.Header{
		"Content-Type": {"application/json"},
		"Set-Cookie": {
			oidc.PreAuthCookieName + "=abc" + goodAttrs,
			oidc.StepUpCookieName + "=v1" + goodAttrs,
		},
	}
	if !validBrowserStepUpStartResponse(valid) {
		t.Fatal("valid step-up start response rejected")
	}
	for name, header := range map[string]http.Header{
		"missing cookies": {},
		"only pre-auth":   {"Set-Cookie": {oidc.PreAuthCookieName + "=abc" + goodAttrs}},
		"duplicate pre":   {"Set-Cookie": {oidc.PreAuthCookieName + "=a" + goodAttrs, oidc.PreAuthCookieName + "=b" + goodAttrs}},
		"missing secure":  {"Set-Cookie": {oidc.PreAuthCookieName + "=abc; Path=/; Max-Age=300; HttpOnly; SameSite=Lax", oidc.StepUpCookieName + "=v1" + goodAttrs}},
		"domain attr":     {"Set-Cookie": {oidc.PreAuthCookieName + "=abc" + goodAttrs, oidc.StepUpCookieName + "=v1; Domain=evil.example" + goodAttrs}},
		"excess max-age":  {"Set-Cookie": {oidc.PreAuthCookieName + "=abc; Path=/; Max-Age=999; HttpOnly; Secure; SameSite=Lax", oidc.StepUpCookieName + "=v1" + goodAttrs}},
		"wrong value":     {"Set-Cookie": {oidc.PreAuthCookieName + "=abc" + goodAttrs, oidc.StepUpCookieName + "=v2" + goodAttrs}},
		"session cookie":  {"Set-Cookie": {AccountSessionCookieName + "=mtas1.evil" + goodAttrs, oidc.StepUpCookieName + "=v1" + goodAttrs}},
		"extra cors header": {
			"Access-Control-Allow-Origin": {"https://evil.example"},
			"Set-Cookie":                  {oidc.PreAuthCookieName + "=abc" + goodAttrs, oidc.StepUpCookieName + "=v1" + goodAttrs},
		},
	} {
		if validBrowserStepUpStartResponse(header) {
			t.Errorf("%s: unexpectedly accepted", name)
		}
	}
}

func TestDecodeStepUpStartBodyStrict(t *testing.T) {
	t.Parallel()
	wsID, _ := publicid.New()
	validBody := `{"operation":"create_api_key","workspace_id":"` + wsID.String() + `"}`
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, AccountSessionStepUpStartPath, strings.NewReader(validBody))
	op, gotWS, err := decodeStepUpStartBody(httptest.NewRecorder(), req)
	if err != nil || op != oidcauth.StepUpCreateAPIKey || gotWS.String() != wsID.String() {
		t.Fatalf("decode valid = (%q, %v, %v)", op, gotWS, err)
	}
	for name, raw := range map[string]string{
		"unknown field": `{"operation":"create_api_key","workspace_id":"` + wsID.String() + `","extra":1}`,
		"trailing json": validBody + `{}`,
		"bad operation": `{"operation":"delete_workspace","workspace_id":"` + wsID.String() + `"}`,
		"bad workspace": `{"operation":"create_api_key","workspace_id":"not-a-uuid"}`,
		"oversized":     `{"operation":"create_api_key","workspace_id":"` + strings.Repeat("a", 300) + `"}`,
	} {
		badReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, AccountSessionStepUpStartPath, strings.NewReader(raw))
		if _, _, err := decodeStepUpStartBody(httptest.NewRecorder(), badReq); err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
}

func TestLoginCompletionStepUpFailsClosedWhenUnwired(t *testing.T) {
	t.Parallel()
	completion := &LoginCompletion{}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, LoginCallbackContinuePath, nil)
	req.Header.Set("Cookie", oidc.StepUpCookieName+"=v1")
	outcome, err := completion.completeStepUp(t.Context(), httptest.NewRecorder(), req, oidcauth.CallbackCommand{})
	if !errors.Is(err, ErrInvalidLoginCompletion) || outcome != LoginCompletionInvalid {
		t.Fatalf("unwired completeStepUp = (%v, %v), want (invalid, ErrInvalidLoginCompletion)", outcome, err)
	}
	if got := safeStepUpCompletionError(oidcauth.ErrCommitOutcomeUnknown); !errors.Is(got, ErrLoginCompletionUnavailable) {
		t.Fatalf("safeStepUpCompletionError(commit unknown) = %v, want ErrLoginCompletionUnavailable", got)
	}
	if got := safeStepUpCompletionError(oidcauth.ErrStepUpRejected); !errors.Is(got, ErrInvalidLoginCompletion) {
		t.Fatalf("safeStepUpCompletionError(rejected) = %v, want ErrInvalidLoginCompletion", got)
	}
}
