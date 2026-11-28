package oidc

import (
	"errors"
	"net/http"
	"testing"
)

func TestReadStepUpCookieStrictBoundsAndFailClosed(t *testing.T) {
	t.Parallel()
	if present, err := ReadStepUpCookie(http.Header{}); err != nil || present {
		t.Fatalf("absent cookie = (%v, %v), want (false, nil)", present, err)
	}
	if present, err := ReadStepUpCookie(http.Header{"Cookie": {"other=1"}}); err != nil || present {
		t.Fatalf("unrelated cookie = (%v, %v), want (false, nil)", present, err)
	}
	if present, err := ReadStepUpCookie(http.Header{"Cookie": {"other=1; " + StepUpCookieName + "=v1"}}); err != nil || !present {
		t.Fatalf("valid step-up cookie = (%v, %v), want (true, nil)", present, err)
	}
	for name, headers := range map[string]http.Header{
		"wrong value":       {"Cookie": {StepUpCookieName + "=v2"}},
		"empty value":       {"Cookie": {StepUpCookieName + "="}},
		"case variant":      {"Cookie": {"__host-mt_step_up=v1"}},
		"duplicate same":    {"Cookie": {StepUpCookieName + "=v1; " + StepUpCookieName + "=v1"}},
		"duplicate headers": {"Cookie": {StepUpCookieName + "=v1", StepUpCookieName + "=v1"}},
		"control char":      {"Cookie": {StepUpCookieName + "=v1\r\n"}},
		"too many fields":   {"Cookie": {"a=1", "b=2", "c=3", "d=4", "e=5", "f=6", "g=7", "h=8", "i=9"}},
	} {
		present, err := ReadStepUpCookie(headers)
		if present || !errors.Is(err, ErrStepUpCookie) {
			t.Errorf("%s: got (%v, %v), want (false, ErrStepUpCookie)", name, present, err)
		}
	}
}
