package config

import (
	"strings"

	"meshtransit.net/core/internal/domain/identity/apikey"
)

const (
	// #nosec G101 -- environment variable name, not a credential.
	envAPIKeyDigestActiveKeyID = "MESHTRANSIT_API_KEY_DIGEST_ACTIVE_KEY_ID"
	// #nosec G101 -- environment variable name, not a credential.
	envAPIKeyDigestActiveKeyFile = "MESHTRANSIT_API_KEY_DIGEST_ACTIVE_KEY_FILE"
	// #nosec G101 -- environment variable name, not a credential.
	envAPIKeyDigestVerifyKeys = "MESHTRANSIT_API_KEY_DIGEST_VERIFY_KEYS"
	maximumAPIKeyDigestVerify = 64
)

// APIKeyDigestConfig defines one active API key HMAC key and optional
// verify-only keys kept resident while older long-lived API keys remain active.
type APIKeyDigestConfig struct {
	Active     APIKeyDigestKeyConfig
	VerifyOnly []APIKeyDigestKeyConfig
}

// APIKeyDigestKeyConfig references one versioned API key HMAC key file.
type APIKeyDigestKeyConfig struct {
	ID           apikey.DigestKeyID
	MaterialFile SecretFile
}

func loadAPIKeyDigestConfig(lookup LookupFunc) (*APIKeyDigestConfig, error) {
	_, hasID := lookup(envAPIKeyDigestActiveKeyID)
	_, hasFile := lookup(envAPIKeyDigestActiveKeyFile)
	rawVerify, hasVerify := lookup(envAPIKeyDigestVerifyKeys)
	if !hasID && !hasFile && (!hasVerify || rawVerify == "") {
		return nil, nil
	}
	if !hasID {
		return nil, settingError(envAPIKeyDigestActiveKeyID)
	}
	if !hasFile {
		return nil, settingError(envAPIKeyDigestActiveKeyFile)
	}
	active, err := loadAPIKeyDigestKey(lookup, envAPIKeyDigestActiveKeyID, envAPIKeyDigestActiveKeyFile)
	if err != nil {
		return nil, err
	}
	verifyOnly, err := parseAPIKeyVerifyKeys(rawVerify, active)
	if err != nil {
		return nil, err
	}
	return &APIKeyDigestConfig{Active: active, VerifyOnly: verifyOnly}, nil
}

func loadAPIKeyDigestKey(lookup LookupFunc, idSetting, fileSetting string) (APIKeyDigestKeyConfig, error) {
	idValue, err := requiredValue(lookup, idSetting, func(value string) error {
		_, keyErr := apikey.NewDigestKeyID(value)
		return keyErr
	})
	if err != nil {
		return APIKeyDigestKeyConfig{}, err
	}
	id, err := apikey.NewDigestKeyID(idValue)
	if err != nil {
		return APIKeyDigestKeyConfig{}, settingError(idSetting)
	}
	path, err := requiredFile(lookup, fileSetting)
	if err != nil {
		return APIKeyDigestKeyConfig{}, err
	}
	return APIKeyDigestKeyConfig{ID: id, MaterialFile: SecretFile{path: path}}, nil
}

func parseAPIKeyVerifyKeys(raw string, active APIKeyDigestKeyConfig) ([]APIKeyDigestKeyConfig, error) {
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	if len(parts) > maximumAPIKeyDigestVerify {
		return nil, settingError(envAPIKeyDigestVerifyKeys)
	}
	seenIDs := map[apikey.DigestKeyID]struct{}{active.ID: {}}
	seenPaths := map[string]struct{}{active.MaterialFile.path: {}}
	result := make([]APIKeyDigestKeyConfig, 0, len(parts))
	for _, entry := range parts {
		if strings.TrimSpace(entry) != entry {
			return nil, settingError(envAPIKeyDigestVerifyKeys)
		}
		idPart, pathPart, ok := strings.Cut(entry, "=")
		if !ok || strings.Contains(pathPart, "=") {
			return nil, settingError(envAPIKeyDigestVerifyKeys)
		}
		id, err := apikey.NewDigestKeyID(idPart)
		if err != nil {
			return nil, settingError(envAPIKeyDigestVerifyKeys)
		}
		if err := validateFilePath(pathPart); err != nil {
			return nil, settingError(envAPIKeyDigestVerifyKeys)
		}
		if _, dupID := seenIDs[id]; dupID {
			return nil, settingError(envAPIKeyDigestVerifyKeys)
		}
		if _, dupPath := seenPaths[pathPart]; dupPath {
			return nil, settingError(envAPIKeyDigestVerifyKeys)
		}
		seenIDs[id] = struct{}{}
		seenPaths[pathPart] = struct{}{}
		result = append(result, APIKeyDigestKeyConfig{ID: id, MaterialFile: SecretFile{path: pathPart}})
	}
	return result, nil
}

func appendAPIKeyDigestSecretPaths(
	paths []struct {
		setting string
		path    string
	},
	digest *APIKeyDigestConfig,
) []struct {
	setting string
	path    string
} {
	if digest == nil {
		return paths
	}
	paths = append(paths, struct {
		setting string
		path    string
	}{setting: envAPIKeyDigestActiveKeyFile, path: digest.Active.MaterialFile.path})
	for _, verifyKey := range digest.VerifyOnly {
		paths = append(paths, struct {
			setting string
			path    string
		}{setting: envAPIKeyDigestVerifyKeys, path: verifyKey.MaterialFile.path})
	}
	return paths
}
