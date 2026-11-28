package config

import (
	"errors"
	"strings"
	"testing"
)

func TestLoadAPIKeyDigestConfigOptionalAndMultiKey(t *testing.T) {
	t.Parallel()

	// Unset -> nil (fails closed at runtime without breaking existing deployments).
	got, err := Load(mapLookup(validProcessValues(map[string]string{envRole: "api"})))
	if err != nil {
		t.Fatalf("Load() without api key digest error = %v", err)
	}
	if got.API.APIKeyDigest != nil {
		t.Fatalf("APIKeyDigest = %+v, want nil when unset", got.API.APIKeyDigest)
	}

	// Active + 2 verify-only keys.
	// #nosec G101 -- test fixture file paths, not credentials.
	got, err = Load(mapLookup(validProcessValues(map[string]string{
		envRole:                      "api",
		envAPIKeyDigestActiveKeyID:   "ak-v3",
		envAPIKeyDigestActiveKeyFile: "/run/secrets/api-key-digest-v3",
		envAPIKeyDigestVerifyKeys:    "ak-v2=/run/secrets/api-key-digest-v2,ak-v1=/run/secrets/api-key-digest-v1",
	})))
	if err != nil {
		t.Fatalf("Load() with multi-key api key digest error = %v", err)
	}
	if got.API.APIKeyDigest == nil || got.API.APIKeyDigest.Active.ID.String() != "ak-v3" ||
		len(got.API.APIKeyDigest.VerifyOnly) != 2 ||
		got.API.APIKeyDigest.VerifyOnly[0].ID.String() != "ak-v2" ||
		got.API.APIKeyDigest.VerifyOnly[1].ID.String() != "ak-v1" {
		t.Fatalf("unexpected APIKeyDigest: %+v", got.API.APIKeyDigest)
	}
}

func TestLoadAPIKeyDigestConfigRejectsInvalidSettings(t *testing.T) {
	t.Parallel()

	// #nosec G101 -- test fixture paths, not credentials.
	cases := []struct {
		name      string
		overrides map[string]string
		wantEnv   string
	}{
		{"active id without file", map[string]string{envAPIKeyDigestActiveKeyID: "ak-v1"}, envAPIKeyDigestActiveKeyFile},
		{"verify keys without active", map[string]string{envAPIKeyDigestVerifyKeys: "ak-v0=/run/secrets/ak0"}, envAPIKeyDigestActiveKeyID}, // #nosec G101
		{"duplicate verify key id", map[string]string{ // #nosec G101
			envAPIKeyDigestActiveKeyID: "ak-v1", envAPIKeyDigestActiveKeyFile: "/run/secrets/ak1",
			envAPIKeyDigestVerifyKeys: "ak-v1=/run/secrets/ak2",
		}, envAPIKeyDigestVerifyKeys},
		{"shared file with session key", map[string]string{
			envAPIKeyDigestActiveKeyID: "ak-v1", envAPIKeyDigestActiveKeyFile: "/run/secrets/account-session-digest-active-key",
		}, envAPIKeyDigestActiveKeyFile},
		{"relative verify key path", map[string]string{
			envAPIKeyDigestActiveKeyID: "ak-v1", envAPIKeyDigestActiveKeyFile: "/run/secrets/ak1",
			envAPIKeyDigestVerifyKeys: "ak-v0=relative/ak0",
		}, envAPIKeyDigestVerifyKeys},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			overrides := map[string]string{envRole: "api"}
			for k, v := range tc.overrides {
				overrides[k] = v
			}
			_, err := Load(mapLookup(validProcessValues(overrides)))
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.wantEnv) {
				t.Fatalf("Load() error = %v, want ErrInvalid naming %s", err, tc.wantEnv)
			}
		})
	}
}
