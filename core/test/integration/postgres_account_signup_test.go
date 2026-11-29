//go:build integration

package integration

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	adapteroidc "meshtransit.net/core/internal/adapter/oidc"
	postgresadapter "meshtransit.net/core/internal/adapter/postgres"
	"meshtransit.net/core/internal/domain/identity/oidcauth"
)

// assertPostgreSQLAccountSignup qualifies schemas 131 and 339 through the
// production store and real claimed, exchanged sign-ins on the Cloud fixture:
// a never-seen identity that only signs in gets no Account (ErrNoAccount,
// nothing written); one that chose to sign up gets an Account, a Workspace it
// owns and its consent, and then resolves into it; signing in again creates
// nothing; and another new identity from the same source network is refused
// once the daily limit is reached.
func assertPostgreSQLAccountSignup(ctx context.Context, t *testing.T, admin *pgx.Conn,
	runtimePool *postgresadapter.Pool) {
	t.Helper()
	authStore, err := postgresadapter.NewAuthTransactionStore(runtimePool, postgresadapter.AuthTransactionOptions{
		StatementTimeout: 10 * time.Second, LockTimeout: 5 * time.Second, IdleTimeout: 15 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	signups, err := postgresadapter.NewAccountSignupStore(runtimePool,
		postgresadapter.AccountSessionOptions{StatementTimeout: 3 * time.Second, IdleTimeout: 5 * time.Second},
		postgresadapter.SignupLimits{SourcePerDay: 1, DeploymentPerHour: 100})
	if err != nil {
		t.Fatal(err)
	}
	source := oidcauth.NewSignupSource([32]byte{0x81, 0x81})
	signUp := func(keys *oidcauth.SubjectKeyring, suffix string, create bool) (oidcauth.ExchangeResult, error) {
		exchange, route := integrationSubjectExchangeWithProfile(ctx, t, authStore, suffix, integrationSubjectProfile{})
		digests, err := keys.Digests(route, exchange.Identity())
		if err != nil {
			t.Fatal(err)
		}
		lookup, err := oidcauth.NewSubjectLookup(exchange.Claimed(), digests)
		if err != nil {
			t.Fatal(err)
		}
		return exchange, signups.SignUp(ctx, oidcauth.AccountSignup{
			Lookup: lookup, Source: source, DisplayName: "Signup Person", Create: create,
			Consent: oidcauth.SignupConsent{Marketing: true, MarketingTextVersion: oidcauth.MarketingTextVersion},
		})
	}
	first, err := oidcauth.NewSubjectKeyring(integrationSubjectKey(t, "signup-subject-v1", 0x81))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signUp(first, "e80", false); !errors.Is(err, oidcauth.ErrNoAccount) {
		t.Fatalf("a sign-in by an unknown identity = %v, want ErrNoAccount", err)
	}
	if count := countSignups(ctx, t, admin); count != 0 {
		t.Fatalf("a sign-in without sign-up created %d sign-ups", count)
	}
	exchange, err := signUp(first, "e81", true)
	if err != nil {
		t.Fatalf("sign up: %v", err)
	}
	assertAccountConsent(ctx, t, admin, `SELECT principal_id FROM mesh.account_signup ORDER BY id DESC LIMIT 1`,
		"signup", "", true)
	var displayName, workspaceName string
	var owned, routes, signupRows int64
	if err := admin.QueryRow(ctx, `SELECT account.display_name, workspace.display_name,
    (SELECT count(*) FROM mesh.workspace AS w WHERE w.owner_principal_id = account.principal_id),
    (SELECT count(*) FROM mesh.workspace_identity_provider AS r WHERE r.workspace_id = workspace.id
       AND r.state = 'active'),
    (SELECT count(*) FROM mesh.account_signup AS s WHERE s.principal_id = account.principal_id)
FROM mesh.account_signup AS signup
JOIN mesh.account AS account ON account.principal_id = signup.principal_id
JOIN mesh.workspace AS workspace ON workspace.id = signup.workspace_id
ORDER BY signup.id DESC LIMIT 1`).Scan(&displayName, &workspaceName, &owned, &routes, &signupRows); err != nil {
		t.Fatal(err)
	}
	if displayName != "Signup Person" || workspaceName != "Default" || owned != 1 || routes != 1 ||
		signupRows != 1 {
		t.Fatalf("signed up = %q %q owned=%d routes=%d rows=%d", displayName, workspaceName, owned, routes, signupRows)
	}
	resolver, err := oidcauth.NewSubjectResolutionService(
		oidcauth.SubjectResolutionOptions{RequestTimeout: 10 * time.Second, MaxConcurrent: 1},
		oidcauth.SubjectResolutionDependencies{Subjects: authStore, Keys: first, Clock: oidcauth.SystemStartClock{},
			Observer: adapteroidc.NewSubjectTelemetry()})
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := resolver.ResolveBrowser(ctx, exchange)
	if err != nil || resolved.WorkspaceID().String() == integrationLoginWorkspacePublicID {
		t.Fatalf("the new Account must resolve into its own Workspace: %v", err)
	}
	if _, err := signUp(first, "e82", false); err != nil {
		t.Fatalf("signing in again must not sign up: %v", err)
	}
	if count := countSignups(ctx, t, admin); count != 1 {
		t.Fatalf("a repeated sign-in created %d sign-ups, want 1", count)
	}
	second, err := oidcauth.NewSubjectKeyring(integrationSubjectKey(t, "signup-subject-v2", 0x82))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signUp(second, "e83", true); !errors.Is(err, oidcauth.ErrSignupRejected) {
		t.Fatalf("a second sign-up from the same network must be refused: %v", err)
	}
	if count := countSignups(ctx, t, admin); count != 1 {
		t.Fatalf("a refused sign-up left %d sign-ups, want 1", count)
	}
	var events int64
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM mesh_audit.audit_event WHERE action = 'account.signed_up'
    AND payload -> 'consent' ->> 'marketing_opt_in' = 'true'
    AND payload -> 'consent' ->> 'marketing_text_version' = $1`, oidcauth.MarketingTextVersion).
		Scan(&events); err != nil || events != 1 {
		t.Fatalf("sign-up evidence with consent = %d, %v; want 1", events, err)
	}
}

func countSignups(ctx context.Context, t *testing.T, admin *pgx.Conn) int64 {
	t.Helper()
	var count int64
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM mesh.account_signup`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

// assertAccountConsent checks the consent row of the Account whose principal
// the query names (schema 339).
func assertAccountConsent(ctx context.Context, t *testing.T, admin *pgx.Conn, principalQuery, source,
	terms string, marketing bool) {
	t.Helper()
	var gotSource, gotTerms, wording string
	var gotMarketing, accepted bool
	if err := admin.QueryRow(ctx, `SELECT consent.source, COALESCE(consent.terms_version, ''),
    consent.terms_accepted_at IS NOT NULL, consent.marketing_opt_in, COALESCE(consent.marketing_text_version, '')
FROM mesh.account_consent AS consent
JOIN mesh.account AS account ON account.deployment_id = consent.deployment_id AND account.id = consent.account_id
WHERE account.principal_id = (`+principalQuery+`)`).Scan(&gotSource, &gotTerms, &accepted, &gotMarketing,
		&wording); err != nil {
		t.Fatalf("consent: %v", err)
	}
	if gotSource != source || gotTerms != terms || accepted != (terms != "") || gotMarketing != marketing ||
		wording != oidcauth.MarketingTextVersion {
		t.Fatalf("consent = %s %q accepted=%t marketing=%t %q", gotSource, gotTerms, accepted, gotMarketing, wording)
	}
}
