package oidcauth

import (
	"errors"
	"regexp"
)

// ErrNoAccount reports a sign-in by an identity with no Account whose person
// did not choose to sign up: nothing is created and no Session is issued.
var ErrNoAccount = errors.New("oidcauth: no account for this identity")

// MarketingTextVersion names the wording of the product-mail choice the
// sign-up pages show. Change it whenever that wording changes.
const MarketingTextVersion = "2026-11"

// consentVersionPattern bounds a terms or wording version (schema 339).
var consentVersionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)

// ValidConsentVersion reports a version the database accepts.
func ValidConsentVersion(version string) bool { return consentVersionPattern.MatchString(version) }

// LoginIntent is what the person chose before leaving for the provider. The
// zero value is a sign-in: an identity with no Account then gets none.
type LoginIntent struct {
	signup    bool
	marketing bool
}

// SignupIntent is a chosen sign-up, with or without product mail.
func SignupIntent(marketing bool) LoginIntent { return LoginIntent{signup: true, marketing: marketing} }

// Signup reports a chosen sign-up.
func (intent LoginIntent) Signup() bool { return intent.signup }

// Marketing reports the product-mail choice; only a sign-up carries one.
func (intent LoginIntent) Marketing() bool { return intent.signup && intent.marketing }

// SignupConsent is what an Account records when it is created: the terms
// version the deployment published (empty when it publishes none) and the
// product-mail choice with the wording version shown.
type SignupConsent struct {
	TermsVersion         string
	Marketing            bool
	MarketingTextVersion string
}

// IsValid reports a consent the database accepts.
func (consent SignupConsent) IsValid() bool {
	return (consent.TermsVersion == "" || ValidConsentVersion(consent.TermsVersion)) &&
		ValidConsentVersion(consent.MarketingTextVersion)
}

// consentFor is the consent a sign-in with this intent records. Only a
// chosen sign-up saw the terms, so only it records them as accepted.
func consentFor(termsVersion string, intent LoginIntent) SignupConsent {
	consent := SignupConsent{Marketing: intent.Marketing(), MarketingTextVersion: MarketingTextVersion}
	if intent.Signup() {
		consent.TermsVersion = termsVersion
	}
	return consent
}

// NoAccount tells the browser which sign-in found no Account: the connector
// and, when the provider verified one, the address. Nothing of it is stored.
type NoAccount struct {
	connector  string
	email      string
	signupOpen bool
}

// NewNoAccount builds the browser detail of a sign-in that found no Account.
func NewNoAccount(connector, email string, signupOpen bool) NoAccount {
	return NoAccount{connector: connector, email: email, signupOpen: signupOpen}
}

// Connector names the broker connector of the sign-in; empty for direct OIDC.
func (result NoAccount) Connector() string { return result.connector }

// Email is the verified address of the sign-in, or empty.
func (result NoAccount) Email() string { return result.email }

// SignupOpen reports whether this deployment lets a person sign up.
func (result NoAccount) SignupOpen() bool { return result.signupOpen }
