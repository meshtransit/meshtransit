package signin

import "testing"

func TestUpstreamDigestNamesTheUpstreamOnly(t *testing.T) {
	t.Parallel()
	google, err := NewOIDC("google-v1", "Google", GoogleIssuer)
	if err != nil || google.Kind() != Google {
		t.Fatalf("Google: %v, %v", google.Kind(), err)
	}
	googleRenamed, _ := NewOIDC("google-v2", "Sign in with Google", GoogleIssuer)
	keycloak, _ := NewOIDC("corp", "Corp", "https://sso.example.test/realms/corp")
	github, _ := NewTyped("github-v1", GitHub, "GitHub")
	githubAgain, _ := NewTyped("github-v2", GitHub, "GitHub")
	microsoft, _ := NewTyped("microsoft-v1", Microsoft, "Microsoft")
	password, _ := NewTyped("password", Password, "Email")
	if google.UpstreamDigest() != googleRenamed.UpstreamDigest() || github.UpstreamDigest() != githubAgain.UpstreamDigest() {
		t.Fatal("the connector ID or label changed the upstream digest")
	}
	digests := map[[32]byte]string{}
	for name, connector := range map[string]Connector{"google": google, "keycloak": keycloak, "github": github,
		"microsoft": microsoft, "password": password} {
		if other, taken := digests[connector.UpstreamDigest()]; taken {
			t.Fatalf("%s and %s share an upstream digest", name, other)
		}
		digests[connector.UpstreamDigest()] = name
	}
	if keycloak.Kind() != OIDC {
		t.Fatalf("Keycloak kind = %s", keycloak.Kind())
	}
}

func TestConnectorsCoreCannotStoreAreRefused(t *testing.T) {
	t.Parallel()
	for _, id := range []string{"", "GitHub", "github_v1", "1github", "a.b"} {
		if _, err := NewTyped(id, GitHub, "GitHub"); err == nil {
			t.Errorf("ID %q accepted", id)
		}
	}
	if _, err := NewTyped("gitlab", "gitlab", "GitLab"); err == nil {
		t.Error("unknown kind accepted")
	}
	if _, err := NewTyped("google", Google, "Google"); err == nil {
		t.Error("Google as a typed connector accepted")
	}
	if _, err := NewOIDC("corp", "Corp", ""); err == nil {
		t.Error("OIDC without issuer accepted")
	}
	if (Connector{}).IsValid() {
		t.Error("zero connector valid")
	}
}
