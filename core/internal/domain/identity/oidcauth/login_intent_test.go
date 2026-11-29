package oidcauth

import (
	"errors"
	"slices"
	"testing"
)

func TestLoginIntentCarriesMarketingOnlyWithSignup(t *testing.T) {
	t.Parallel()
	if (LoginIntent{}).Signup() || (LoginIntent{marketing: true}).Marketing() {
		t.Fatal("the zero intent is a sign-in with no product mail")
	}
	if intent := SignupIntent(true); !intent.Signup() || !intent.Marketing() {
		t.Fatal("a sign-up keeps its product-mail choice")
	}
	if SignupIntent(false).Marketing() {
		t.Fatal("a sign-up without product mail must say so")
	}
}

func TestConsentVersions(t *testing.T) {
	t.Parallel()
	for version, want := range map[string]bool{
		"2026-11": true, "v1.2_a": true, "": false, "-2026": false, "2026 11": false,
		"a234567890123456789012345678901234": false, "é": false,
	} {
		if got := ValidConsentVersion(version); got != want {
			t.Errorf("ValidConsentVersion(%q) = %t", version, got)
		}
	}
	if !(SignupConsent{MarketingTextVersion: MarketingTextVersion}).IsValid() {
		t.Fatal("no terms version is valid: the deployment publishes none")
	}
	if (SignupConsent{TermsVersion: "bad version", MarketingTextVersion: MarketingTextVersion}).IsValid() {
		t.Fatal("a malformed terms version must be refused")
	}
}

func TestCallbackServiceRefusesAMalformedTermsVersion(t *testing.T) {
	t.Parallel()
	fixture := newCallbackFixture(t)
	fixture.deps.TermsVersion = "not a version"
	if _, err := NewCallbackService(fixture.options, fixture.deps); err == nil {
		t.Fatal("a malformed terms version must fail construction")
	}
}

func TestProviderErrorCarriesNoIntent(t *testing.T) {
	t.Parallel()
	fixture := newCallbackFixture(t)
	params := fixture.command.params
	params.Kind, params.Code = CallbackProviderErrorReceived, Code{}
	command, err := NewCallbackCommand(params)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := command.WithIntent(SignupIntent(true)); err == nil {
		t.Fatal("a provider error must not carry a sign-up choice")
	}
}

func TestCallbackSignUpPassesTheChoiceAndConsent(t *testing.T) {
	t.Parallel()
	fixture := newCallbackFixture(t)
	fixture.deps.TermsVersion = "2026-11"
	store := &signupTestStore{fixture: fixture}
	withSignups(t, fixture, store, nil)
	command, err := fixture.command.WithSignupSource(NewSignupSource([32]byte{9}))
	if err == nil {
		command, err = command.WithIntent(SignupIntent(true))
	}
	if err != nil {
		t.Fatal(err)
	}
	if result, err := fixture.service.CompleteBrowser(t.Context(), command); err != nil || !result.Issued().IsValid() {
		t.Fatalf("CompleteBrowser() = %v", err)
	}
	want := SignupConsent{TermsVersion: "2026-11", Marketing: true, MarketingTextVersion: MarketingTextVersion}
	if !store.signup.Create || store.signup.Consent != want {
		t.Fatalf("signup = create %t consent %+v", store.signup.Create, store.signup.Consent)
	}
}

func TestCallbackSignInWithoutAccountEndsWithNoAccount(t *testing.T) {
	t.Parallel()
	fixture := newCallbackFixture(t)
	fixture.providerEmail = "new.person@example.test"
	store := &signupTestStore{fixture: fixture, err: ErrNoAccount}
	withSignups(t, fixture, store, nil)
	command, err := fixture.command.WithSignupSource(NewSignupSource([32]byte{9}))
	if err != nil {
		t.Fatal(err)
	}
	result, err := fixture.service.CompleteBrowser(t.Context(), command)
	if err != nil || result.Issued().IsValid() || !result.Failure().IsValid() {
		t.Fatalf("CompleteBrowser() = %v, want a confirmed no-grant result", err)
	}
	if store.signup.Create || store.signup.Consent.Marketing {
		t.Fatalf("a sign-in asked to create: %+v", store.signup)
	}
	found, ok := result.NoAccount()
	if !ok || found.Email() != "new.person@example.test" || !found.SignupOpen() ||
		found.Connector() != fixture.command.params.Route.ConnectorID() {
		t.Fatalf("NoAccount() = %+v, %t", found, ok)
	}
	for _, effect := range []string{"email", "resolve", "issue"} {
		if slices.Contains(fixture.effects, effect) {
			t.Fatalf("effects = %v: a sign-in without an Account must stop before %s", fixture.effects, effect)
		}
	}
	if !slices.Contains(fixture.effects, "fail") {
		t.Fatalf("effects = %v: the transaction must be failed", fixture.effects)
	}
	if fixture.observer.outcome != CallbackNoAccount || CallbackNoAccount.String() != "no_account" {
		t.Fatalf("outcome = %v", fixture.observer.outcome)
	}
}

func TestNoAccountNeedsAFailureResult(t *testing.T) {
	t.Parallel()
	if _, ok := (CallbackResult{hasNoAccount: true}).NoAccount(); ok {
		t.Fatal("an invalid result has no no-account detail")
	}
}

func TestInvitationRecordsTheConsentOfTheIntent(t *testing.T) {
	t.Parallel()
	fixture := newCallbackFixture(t)
	fixture.providerEmail = "invited@example.test"
	acceptor := &invitationTestAcceptor{fixture: fixture}
	command := withInvitation(t, fixture, acceptor)
	command, err := command.WithIntent(SignupIntent(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.CompleteBrowser(t.Context(), command); err != nil {
		t.Fatalf("CompleteBrowser() = %v", err)
	}
	if !acceptor.acceptance.Consent.Marketing || acceptor.acceptance.Consent.MarketingTextVersion != MarketingTextVersion {
		t.Fatalf("consent = %+v", acceptor.acceptance.Consent)
	}
	if errors.Is(ErrNoAccount, ErrSignupRejected) {
		t.Fatal("no account is not a refused sign-up")
	}
}

func TestInvitationWithoutSignUpRecordsNoTerms(t *testing.T) {
	t.Parallel()
	fixture := newCallbackFixture(t)
	fixture.deps.TermsVersion = "2026-11"
	fixture.providerEmail = "invited@example.test"
	acceptor := &invitationTestAcceptor{fixture: fixture}
	command := withInvitation(t, fixture, acceptor)
	if _, err := fixture.service.CompleteBrowser(t.Context(), command); err != nil {
		t.Fatalf("CompleteBrowser() = %v", err)
	}
	if consent := acceptor.acceptance.Consent; consent.TermsVersion != "" || consent.Marketing {
		t.Fatalf("a sign-in that never saw the terms recorded %+v", consent)
	}
	signup := newCallbackFixture(t)
	signup.deps.TermsVersion = "2026-11"
	signup.providerEmail = "invited@example.test"
	chosen := &invitationTestAcceptor{fixture: signup}
	command, err := withInvitation(t, signup, chosen).WithIntent(SignupIntent(false))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signup.service.CompleteBrowser(t.Context(), command); err != nil {
		t.Fatalf("CompleteBrowser() = %v", err)
	}
	if chosen.acceptance.Consent.TermsVersion != "2026-11" {
		t.Fatalf("a chosen sign-up lost its terms: %+v", chosen.acceptance.Consent)
	}
}
