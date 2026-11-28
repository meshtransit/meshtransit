package oidc

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"meshtransit.net/core/internal/domain/identity/oidcauth"
)

const (
	// StepUpCookieName marks a browser flow as step-up re-authentication,
	// never an Account Session or grant.
	StepUpCookieName  = "__Host-mt_step_up"
	stepUpCookieValue = "v1"
)

// ErrStepUpCookie reports duplicate, malformed, or unexpected step-up cookie headers.
var ErrStepUpCookie = errors.New("oidc: invalid step-up cookie")

// StepUpResponseCookie issues the short-lived host-only step-up mode cookie
// bound to the confirmed step-up transaction lifetime (<= 5 minutes).
func StepUpResponseCookie(result oidcauth.StartResult, now time.Time) (*http.Cookie, error) {
	if !result.IsValid() || !result.AuthorizationRequest().IsStepUp() ||
		now.IsZero() || now.Before(result.Created().CreatedAt()) {
		return nil, ErrStepUpCookie
	}
	expiresAt := result.Created().ExpiresAt().UTC().Truncate(time.Second)
	remaining := expiresAt.Sub(now.UTC()) / time.Second
	if remaining < 1 || remaining > 300 {
		return nil, ErrStepUpCookie
	}
	return &http.Cookie{
		Name: StepUpCookieName, Value: stepUpCookieValue,
		Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Expires: expiresAt, MaxAge: int(remaining),
	}, nil
}

// ExpiredStepUpCookie clears the host-only step-up mode cookie.
func ExpiredStepUpCookie() *http.Cookie {
	return &http.Cookie{
		Name: StepUpCookieName, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Expires: time.Unix(1, 0).UTC(), MaxAge: -1,
	}
}

// ReadStepUpCookie inspects Cookie headers within strict bounds.
// It returns (false, nil) when absent, (true, nil) when present once with value "v1",
// and (false, ErrStepUpCookie) on duplicates, wrong values, or oversized/malformed headers.
func ReadStepUpCookie(headers http.Header) (bool, error) {
	fields := headers.Values("Cookie")
	if len(fields) == 0 {
		return false, nil
	}
	if len(fields) > maximumCookieHeaderFields {
		return false, ErrStepUpCookie
	}
	var headerBytes, pairs, matches int
	var matchedValue string
	for _, field := range fields {
		if len(field) > maximumCookieHeaderBytes-headerBytes {
			return false, ErrStepUpCookie
		}
		headerBytes += len(field)
		if !validCookieHeaderASCII(field) {
			return false, ErrStepUpCookie
		}
		for pair := range strings.SplitSeq(field, ";") {
			pairs++
			if pairs > maximumCookiePairs {
				return false, ErrStepUpCookie
			}
			name, value, ok := strings.Cut(strings.Trim(pair, " \t"), "=")
			trimmedName := strings.Trim(name, " \t")
			if !strings.EqualFold(trimmedName, StepUpCookieName) {
				continue
			}
			matches++
			if !ok || name != StepUpCookieName || matches > 1 {
				return false, ErrStepUpCookie
			}
			matchedValue = value
		}
	}
	if matches == 0 {
		return false, nil
	}
	if matchedValue != stepUpCookieValue {
		return false, ErrStepUpCookie
	}
	return true, nil
}

func validCookieHeaderASCII(field string) bool {
	for _, character := range field {
		if character > 0x7e || (character < 0x20 && character != '\t') {
			return false
		}
	}
	return true
}
