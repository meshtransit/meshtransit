package config

import (
	"testing"
	"time"

	"meshtransit.net/core/internal/platform/app"
)

func TestLoadAPIKeyWorkerConfig(t *testing.T) {
	t.Parallel()
	lookup := func(values map[string]string) LookupFunc {
		return func(name string) (string, bool) {
			value, ok := values[name]
			return value, ok
		}
	}
	if settings, err := loadAPIKeyWorkerConfig(lookup(nil), app.RoleWorker); err != nil || settings != nil {
		t.Fatalf("off without an installation = %+v, %v", settings, err)
	}
	// On by default on a worker that knows its installation, off elsewhere
	// unless asked, and off when switched off.
	base := map[string]string{envDeploymentPublicID: "01890f00-0000-7000-8000-000000000001"}
	if settings, err := loadAPIKeyWorkerConfig(lookup(base), app.RoleWorker); err != nil || settings == nil ||
		settings.DeploymentID.String() != base[envDeploymentPublicID] {
		t.Fatalf("worker with an installation = %+v, %v", settings, err)
	}
	if settings, err := loadAPIKeyWorkerConfig(lookup(base), app.RoleAPI); err != nil || settings != nil {
		t.Fatalf("api role with an installation = %+v, %v", settings, err)
	}
	off := map[string]string{envDeploymentPublicID: base[envDeploymentPublicID], envAPIKeyWorkerEnabled: "false"}
	if settings, err := loadAPIKeyWorkerConfig(lookup(off), app.RoleWorker); err != nil || settings != nil {
		t.Fatalf("switched off = %+v, %v", settings, err)
	}
	// #nosec G101 -- environment variable names and a public ID, not credentials.
	on := map[string]string{envAPIKeyWorkerEnabled: "true",
		envAPIKeyWorkerDeployment: "01890f00-0000-7000-8000-000000000001"}
	settings, err := loadAPIKeyWorkerConfig(lookup(on), app.RoleWorker)
	if err != nil || settings == nil || settings.PollInterval != 30*time.Second ||
		settings.OperationTimeout != 30*time.Second {
		t.Fatalf("defaults = %+v, %v", settings, err)
	}
	for name, values := range map[string]map[string]string{
		"api role":           on,
		"off with a setting": {envAPIKeyWorkerPoll: "10s"},
		"bad poll": {envAPIKeyWorkerEnabled: "true",
			envAPIKeyWorkerDeployment: on[envAPIKeyWorkerDeployment], envAPIKeyWorkerPoll: "2h"},
		"no deployment": {envAPIKeyWorkerEnabled: "true"},
	} {
		role := app.RoleWorker
		if name == "api role" {
			role = app.RoleAPI
		}
		if _, err := loadAPIKeyWorkerConfig(lookup(values), role); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
