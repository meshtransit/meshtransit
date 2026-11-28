package accountsession_test

import (
	"context"
	"testing"
	"time"

	"meshtransit.net/core/internal/domain/deployment"
	"meshtransit.net/core/internal/domain/identity"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/publicid"
	"meshtransit.net/core/internal/domain/workspace"
)

func TestSessionOwnsAuthorityEvidence(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 9, 16, 1, 0, 0, 0, time.UTC)
	params := validSessionParams(t, now)
	session, err := accountsession.NewSession(params)
	if err != nil {
		t.Fatalf("NewSession() error = %v", err)
	}
	params.AMR[0] = "changed"
	if got := session.AMR(); len(got) != 2 || got[0] != "pwd" {
		t.Fatalf("AMR() = %v, want defensive copy", got)
	}
	gotAMR := session.AMR()
	gotAMR[0] = "changed"
	if session.AMR()[0] != "pwd" {
		t.Fatal("AMR() exposed mutable storage")
	}
	if !session.IsValid() || !session.IsActiveAt(now) ||
		session.IsActiveAt(session.IdleExpiresAt()) ||
		session.IsActiveAt(session.AbsoluteExpiresAt()) {
		t.Fatal("Session active-window contract is invalid")
	}
	workspaceID, ok := session.LoginWorkspaceID()
	if !ok || workspaceID != params.LoginWorkspaceID {
		t.Fatal("Session lost login Workspace qualifier")
	}
}

func TestSessionRejectsMalformedAuthority(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 9, 16, 1, 0, 0, 0, time.UTC)
	tests := []struct {
		name   string
		mutate func(*accountsession.Params)
	}{
		{name: "missing session", mutate: func(params *accountsession.Params) { params.ID = accountsession.ID{} }},
		{name: "missing workspace", mutate: func(params *accountsession.Params) { params.LoginWorkspaceID = workspace.ID{} }},
		{name: "unexpected workspace", mutate: func(params *accountsession.Params) { params.HasLoginWorkspace = false }},
		{name: "zero generation", mutate: func(params *accountsession.Params) { params.PrincipalAuthorityGeneration = 0 }},
		{name: "idle after absolute", mutate: func(params *accountsession.Params) { params.IdleExpiresAt = params.AbsoluteExpiresAt.Add(time.Second) }},
		{name: "invalid acr", mutate: func(params *accountsession.Params) { params.ACR = " mfa" }},
		{name: "empty amr", mutate: func(params *accountsession.Params) { params.AMR = []string{""} }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			params := validSessionParams(t, now)
			test.mutate(&params)
			if _, err := accountsession.NewSession(params); err == nil {
				t.Fatal("NewSession() error = nil")
			}
		})
	}
}

func validSessionParams(t *testing.T, now time.Time) accountsession.Params {
	t.Helper()
	sessionID, err := accountsession.ParseID("01890f00-0000-7000-8000-000000000811")
	if err != nil {
		t.Fatalf("ParseID() error = %v", err)
	}
	deploymentID, err := deployment.ParseID("01890f00-0000-7000-8000-000000000001")
	if err != nil {
		t.Fatalf("deployment.ParseID() error = %v", err)
	}
	principalID, err := identity.ParsePrincipalID("01890f00-0000-7000-8000-000000000011")
	if err != nil {
		t.Fatalf("identity.ParsePrincipalID() error = %v", err)
	}
	subjectID, err := accountsession.ParseIdentitySubjectID("01890f00-0000-7000-8000-000000000711")
	if err != nil {
		t.Fatalf("ParseIdentitySubjectID() error = %v", err)
	}
	workspaceID, err := workspace.ParseID("01890f00-0000-7000-8000-000000000101")
	if err != nil {
		t.Fatalf("workspace.ParseID() error = %v", err)
	}
	return accountsession.Params{
		ID:                           sessionID,
		DeploymentID:                 deploymentID,
		PrincipalID:                  principalID,
		IdentitySubjectID:            subjectID,
		LoginWorkspaceID:             workspaceID,
		HasLoginWorkspace:            true,
		AuthenticationTime:           now.Add(-time.Minute),
		ACR:                          "urn:meshtransit:assurance:mfa",
		AMR:                          []string{"pwd", "mfa"},
		Version:                      3,
		PrincipalAuthorityGeneration: 4,
		AccountSessionGeneration:     5,
		ProviderGeneration:           6,
		DeploymentRecoveryEpoch:      7,
		IdleExpiresAt:                now.Add(time.Hour),
		AbsoluteExpiresAt:            now.Add(8 * time.Hour),
	}
}

func TestSessionKindAndActorCredentialContext(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	keyID, err := publicid.Parse("01890f00-0000-7000-8000-000000000901")
	if err != nil {
		t.Fatalf("publicid.Parse() error = %v", err)
	}
	interactive, err := accountsession.NewSession(validSessionParams(t, now))
	if err != nil {
		t.Fatalf("NewSession(interactive) error = %v", err)
	}
	if interactive.Kind() != accountsession.KindInteractive || interactive.IsAPIKey() {
		t.Fatalf("interactive session kind = %q", interactive.Kind())
	}
	if _, ok := interactive.APIKeyID(); ok {
		t.Fatal("interactive session must not expose APIKeyID")
	}
	if _, _, ok := accountsession.ActorCredential(accountsession.WithActorCredential(context.Background(), interactive)); ok {
		t.Fatal("interactive session must not attach actor credential")
	}

	params := validSessionParams(t, now)
	params.Kind = accountsession.KindAPIKey
	params.APIKeyID = keyID
	params.IdleExpiresAt = params.AbsoluteExpiresAt
	keySession, err := accountsession.NewSession(params)
	if err != nil {
		t.Fatalf("NewSession(api_key) error = %v", err)
	}
	gotKeyID, ok := keySession.APIKeyID()
	if !keySession.IsAPIKey() || !ok || gotKeyID != keyID {
		t.Fatalf("APIKeyID() = (%v, %t), want (%v, true)", gotKeyID, ok, keyID)
	}
	ctx := accountsession.WithActorCredential(context.Background(), keySession)
	kind, credID, hasCred := accountsession.ActorCredential(ctx)
	if !hasCred || kind != accountsession.KindAPIKey || credID != keyID {
		t.Fatalf("ActorCredential() = (%q, %v, %t)", kind, credID, hasCred)
	}
	cleared := accountsession.WithActorCredential(ctx, interactive)
	if _, _, stillHas := accountsession.ActorCredential(cleared); stillHas {
		t.Fatal("WithActorCredential(interactive) did not clear stale API key credential")
	}
}

func TestSessionRejectsInvalidKinds(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	keyID, _ := publicid.Parse("01890f00-0000-7000-8000-000000000902")
	tests := []struct {
		name   string
		mutate func(*accountsession.Params)
	}{
		{name: "unknown kind", mutate: func(p *accountsession.Params) { p.Kind = "service" }},
		{name: "interactive with key id", mutate: func(p *accountsession.Params) { p.APIKeyID = keyID }},
		{name: "api key without key id", mutate: func(p *accountsession.Params) {
			p.Kind = accountsession.KindAPIKey
			p.IdleExpiresAt = p.AbsoluteExpiresAt
		}},
		{name: "api key without workspace", mutate: func(p *accountsession.Params) {
			p.Kind = accountsession.KindAPIKey
			p.APIKeyID = keyID
			p.HasLoginWorkspace = false
			p.LoginWorkspaceID = workspace.ID{}
			p.IdleExpiresAt = p.AbsoluteExpiresAt
		}},
		{name: "api key idle differs from absolute", mutate: func(p *accountsession.Params) {
			p.Kind = accountsession.KindAPIKey
			p.APIKeyID = keyID
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			params := validSessionParams(t, now)
			tc.mutate(&params)
			if _, err := accountsession.NewSession(params); err == nil {
				t.Fatal("NewSession() error = nil, want error")
			}
		})
	}
}
