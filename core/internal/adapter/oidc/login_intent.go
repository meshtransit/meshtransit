package oidc

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math"
	"net/http"
	"time"

	"meshtransit.net/core/internal/domain/identity/oidcauth"
)

// The person's sign-in or sign-up choice travels from login/start to the
// continuation in a cookie bound to that one sign-in (design
// federated-signup-confirm §9.1): its MAC covers the pre-auth handle the
// start issued, the route and the expiry, under a key derived only for it.
const (
	// LoginIntentCookieName carries a sign-up choice; absent means sign-in.
	LoginIntentCookieName = "__Host-mt_login_intent"
	// LoginIntentHeader is the choice at start: signin or signup.
	LoginIntentHeader = "X-Meshtransit-Login-Intent"
	// LoginMarketingHeader is the product-mail choice of a sign-up: 0 or 1.
	LoginMarketingHeader = "X-Meshtransit-Marketing"
	loginIntentPurpose   = "meshtransit/login-intent/v1\x00"
	loginIntentKeyInfo   = "meshtransit/login-intent/v1 key"
	loginIntentMaxAge    = 10 * 60
	loginIntentBytes     = 1 + 8 + sha256.Size
	intentFlagSignup     = 1
	intentFlagMarketing  = 2
)

// ErrLoginIntent reports a malformed sign-in choice at start.
var ErrLoginIntent = errors.New("oidc: invalid login intent")

// ParseLoginIntentHeaders reads the choice a start request names. No header
// is a sign-in; anything else than one known value per header is refused, and
// a product-mail choice is valid only with a sign-up.
func ParseLoginIntentHeaders(headers http.Header) (oidcauth.LoginIntent, error) {
	intent, marketing := headers.Values(LoginIntentHeader), headers.Values(LoginMarketingHeader)
	if len(intent) > 1 || len(marketing) > 1 {
		return oidcauth.LoginIntent{}, ErrLoginIntent
	}
	switch {
	case len(intent) == 0 || intent[0] == "signin":
		if len(marketing) != 0 {
			return oidcauth.LoginIntent{}, ErrLoginIntent
		}
		return oidcauth.LoginIntent{}, nil
	case intent[0] != "signup":
		return oidcauth.LoginIntent{}, ErrLoginIntent
	case len(marketing) == 0 || marketing[0] == "0":
		return oidcauth.SignupIntent(false), nil
	case marketing[0] == "1":
		return oidcauth.SignupIntent(true), nil
	default:
		return oidcauth.LoginIntent{}, ErrLoginIntent
	}
}

// LoginIntentCookie seals a sign-up choice to the pre-auth handle this start
// issued; it expires with that handle and never after ten minutes. For a
// sign-in it returns the expired cookie that clears an older choice.
func (guard *LoginInitiationGuard) LoginIntentCookie(intent oidcauth.LoginIntent, preAuth oidcauth.PreAuthCookie,
	preAuthExpiry time.Time, now time.Time) (*http.Cookie, error) {
	if !intent.Signup() {
		return ExpiredLoginIntentCookie(), nil
	}
	if !guard.IsValid() || !preAuth.IsValid() || now.IsZero() {
		return nil, ErrLoginIntent
	}
	expiresAt := preAuthExpiry.UTC()
	if limit := now.UTC().Add(loginIntentMaxAge * time.Second); limit.Before(expiresAt) {
		expiresAt = limit
	}
	expiresAt = expiresAt.Truncate(time.Second)
	remaining := expiresAt.Sub(now.UTC()) / time.Second
	if remaining < 1 || remaining > loginIntentMaxAge {
		return nil, ErrLoginIntent
	}
	flags := byte(intentFlagSignup)
	if intent.Marketing() {
		flags |= intentFlagMarketing
	}
	unix := expiresAt.Unix()
	if unix <= 0 {
		return nil, ErrLoginIntent
	}
	value := make([]byte, 0, loginIntentBytes)
	value = append(value, flags)
	value = binary.BigEndian.AppendUint64(value, uint64(unix))
	mac, err := guard.intentMAC(preAuth.Encoded(), value)
	if err != nil {
		return nil, ErrLoginIntent
	}
	return &http.Cookie{Name: LoginIntentCookieName, Value: base64.RawURLEncoding.EncodeToString(append(value, mac...)),
		Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, Expires: expiresAt,
		MaxAge: int(remaining)}, nil
}

// ReadLoginIntent returns the choice sealed to the pre-auth handle the browser
// presents. A missing, duplicate, expired, foreign or forged cookie reads as a
// sign-in: the worst a lost cookie does is ask the person to choose again.
func (guard *LoginInitiationGuard) ReadLoginIntent(headers http.Header, now time.Time) oidcauth.LoginIntent {
	if !guard.IsValid() || now.IsZero() {
		return oidcauth.LoginIntent{}
	}
	preAuth, err := ReadPreAuthCookie(headers)
	if err != nil {
		return oidcauth.LoginIntent{}
	}
	encoded, err := boundedCookieValue(headers, LoginIntentCookieName)
	if err != nil {
		return oidcauth.LoginIntent{}
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(raw) != loginIntentBytes {
		return oidcauth.LoginIntent{}
	}
	value, presented := raw[:1+8], raw[1+8:]
	expected, err := guard.intentMAC(preAuth.Encoded(), value)
	if err != nil || !hmac.Equal(expected, presented) {
		return oidcauth.LoginIntent{}
	}
	flags, encodedExpiry := value[0], binary.BigEndian.Uint64(value[1:])
	if encodedExpiry > math.MaxInt64 {
		return oidcauth.LoginIntent{}
	}
	expiry := int64(encodedExpiry)
	if expiry > now.Unix()+loginIntentMaxAge || !now.Before(time.Unix(expiry, 0)) ||
		flags&^(intentFlagSignup|intentFlagMarketing) != 0 || flags&intentFlagSignup == 0 {
		return oidcauth.LoginIntent{}
	}
	return oidcauth.SignupIntent(flags&intentFlagMarketing != 0)
}

// ExpiredLoginIntentCookie clears the choice after every completion and at a
// sign-in start.
func ExpiredLoginIntentCookie() *http.Cookie {
	return &http.Cookie{Name: LoginIntentCookieName, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Expires: time.Unix(1, 0).UTC(), MaxAge: -1}
}

func (guard *LoginInitiationGuard) intentMAC(preAuth string, value []byte) ([]byte, error) {
	key, err := hkdf.Key(sha256.New, guard.key[:], nil, loginIntentKeyInfo, sha256.Size)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(loginIntentPurpose))
	_, _ = mac.Write(guard.binding[:])
	_, _ = mac.Write([]byte(preAuth))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write(value)
	return mac.Sum(nil), nil
}
