package config

import (
	"net/url"
	"regexp"

	"meshtransit.net/core/internal/domain/publicid"
)

// The identity broker tells Core about password changes (design §17.1):
// Core's operator listener URL, Core's deployment ID (it joins the signed
// text), and the signing key. Required with the password connector.
const (
	envIdentityCoreEventsURL        = "MESHTRANSIT_IDENTITY_CORE_EVENTS_URL"
	envIdentityCoreEventsDeployment = "MESHTRANSIT_IDENTITY_CORE_EVENTS_DEPLOYMENT"
	envIdentityCoreEventsKeyID      = "MESHTRANSIT_IDENTITY_CORE_EVENTS_KEY_ID"
	envIdentityCoreEventsKeyFile    = "MESHTRANSIT_IDENTITY_CORE_EVENTS_KEY_FILE"
)

var identityCoreEventsKeyIDPattern = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)

// IdentityCoreEventsConfig is where and how the broker sends credential
// events.
type IdentityCoreEventsConfig struct {
	URL        string
	Deployment string
	KeyID      string
	KeyFile    SecretFile
}

func loadIdentityCoreEventsConfig(lookup LookupFunc) (*IdentityCoreEventsConfig, error) {
	address, present := lookup(envIdentityCoreEventsURL)
	if !present {
		for _, setting := range []string{envIdentityCoreEventsDeployment, envIdentityCoreEventsKeyID,
			envIdentityCoreEventsKeyFile} {
			if _, ok := lookup(setting); ok {
				return nil, settingError(setting)
			}
		}
		return nil, nil
	}
	parsed, err := url.Parse(address)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		(parsed.Path != "" && parsed.Path != "/") {
		return nil, settingError(envIdentityCoreEventsURL)
	}
	deployment, _ := lookup(envIdentityCoreEventsDeployment)
	parsedDeployment, err := publicid.Parse(deployment)
	if err != nil {
		return nil, settingError(envIdentityCoreEventsDeployment)
	}
	// The signed text names it as Core does: the canonical form.
	deployment = parsedDeployment.String()
	keyID, _ := lookup(envIdentityCoreEventsKeyID)
	if !identityCoreEventsKeyIDPattern.MatchString(keyID) {
		return nil, settingError(envIdentityCoreEventsKeyID)
	}
	keyPath, _ := lookup(envIdentityCoreEventsKeyFile)
	keyFile, err := NewSecretFile(keyPath)
	if err != nil {
		return nil, settingError(envIdentityCoreEventsKeyFile)
	}
	return &IdentityCoreEventsConfig{URL: address, Deployment: deployment, KeyID: keyID, KeyFile: keyFile}, nil
}
