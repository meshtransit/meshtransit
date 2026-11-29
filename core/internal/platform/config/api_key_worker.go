package config

import (
	"log/slog"
	"strconv"
	"time"

	"meshtransit.net/core/internal/domain/deployment"
	"meshtransit.net/core/internal/platform/app"
)

// Environment variable names, not credentials.
const (
	envAPIKeyWorkerEnabled = "MESHTRANSIT_API_KEY_WORKER_ENABLED" // #nosec G101
	// #nosec G101 -- environment variable name, not a credential.
	envAPIKeyWorkerDeployment = "MESHTRANSIT_API_KEY_WORKER_DEPLOYMENT_PUBLIC_ID"
	// #nosec G101 -- environment variable name, not a credential.
	envAPIKeyWorkerPoll = "MESHTRANSIT_API_KEY_WORKER_POLL_INTERVAL"
	// #nosec G101 -- environment variable name, not a credential.
	envAPIKeyWorkerTimeout = "MESHTRANSIT_API_KEY_WORKER_OPERATION_TIMEOUT"
)

// APIKeyWorkerConfig assigns the API key worker to one installation: it
// ends expired and lapsed keys (schema 330) and removes the Devices of keys
// revoked on purpose (schema 331).
type APIKeyWorkerConfig struct {
	DeploymentID                   deployment.ID
	PollInterval, OperationTimeout time.Duration
}

// String redacts the trusted assignment in generic formatting.
func (APIKeyWorkerConfig) String() string { return redactedValue }

// GoString redacts detailed formatting.
func (APIKeyWorkerConfig) GoString() string {
	return "config.APIKeyWorkerConfig([REDACTED])"
}

// LogValue redacts structured formatting.
func (APIKeyWorkerConfig) LogValue() slog.Value { return slog.StringValue(redactedValue) }

// apiKeyWorkerEnabled is the setting, or by default on for a worker that
// knows its installation: a key revoked on purpose must lose its Devices,
// and a lapsed key must stay ended, without an operator remembering a flag.
func apiKeyWorkerEnabled(lookup LookupFunc, role app.Role) string {
	if value, present := lookup(envAPIKeyWorkerEnabled); present {
		return value
	}
	_, ownID := lookup(envAPIKeyWorkerDeployment)
	_, baseID := lookup(envDeploymentPublicID)
	return strconv.FormatBool((role == app.RoleAll || role == app.RoleWorker) && (ownID || baseID))
}

func loadAPIKeyWorkerConfig(lookup LookupFunc, role app.Role) (*APIKeyWorkerConfig, error) {
	enabled := apiKeyWorkerEnabled(lookup, role)
	lookup, err := withDeploymentID(lookup, envAPIKeyWorkerDeployment, func() bool { return enabled == "true" })
	if err != nil {
		return nil, err
	}
	if enabled != "true" && enabled != "false" {
		return nil, settingError(envAPIKeyWorkerEnabled)
	}
	settings := []string{envAPIKeyWorkerDeployment, envAPIKeyWorkerPoll,
		envAPIKeyWorkerTimeout}
	if enabled == "false" {
		for _, name := range settings {
			if _, present := lookup(name); present {
				return nil, settingError(name)
			}
		}
		return nil, nil
	}
	if role != app.RoleAll && role != app.RoleWorker {
		return nil, settingError(envAPIKeyWorkerEnabled)
	}
	installation, err := deployment.ParseID(valueOrDefault(lookup, envAPIKeyWorkerDeployment, ""))
	if err != nil {
		return nil, settingError(envAPIKeyWorkerDeployment)
	}
	// The resolver already refuses such keys; the worker only makes it final.
	poll, err := parseDurationInRange(valueOrDefault(lookup, envAPIKeyWorkerPoll, "30s"),
		time.Second, time.Hour)
	if err != nil {
		return nil, settingError(envAPIKeyWorkerPoll)
	}
	timeout, err := parseDurationInRange(valueOrDefault(lookup, envAPIKeyWorkerTimeout, "30s"),
		time.Second, time.Minute)
	if err != nil {
		return nil, settingError(envAPIKeyWorkerTimeout)
	}
	return &APIKeyWorkerConfig{DeploymentID: installation, PollInterval: poll,
		OperationTimeout: timeout}, nil
}
