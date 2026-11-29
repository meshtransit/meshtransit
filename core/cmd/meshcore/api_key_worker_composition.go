package main

import (
	"errors"
	"log/slog"

	"github.com/prometheus/client_golang/prometheus"
	"meshtransit.net/core/internal/adapter/httpapi"
	postgresadapter "meshtransit.net/core/internal/adapter/postgres"
	"meshtransit.net/core/internal/domain/network/deletion"
	"meshtransit.net/core/internal/platform/app"
	"meshtransit.net/core/internal/platform/config"
)

var errInvalidAPIKeyWorkerComposition = errors.New("invalid API key worker composition")

// composeAPIKeyWorkers runs the two API key loops in separate transactions,
// so ending keys never holds a Session lock while Devices are removed:
// expired and lapsed keys end (schema 330), and the Devices of keys revoked
// on purpose are removed (schema 331), one a step.
func composeAPIKeyWorkers(settings config.APIKeyWorkerConfig, pool *postgresadapter.Pool,
	logger *slog.Logger) ([]app.OwnedService, []prometheus.Collector, error) {
	if pool == nil || logger == nil {
		return nil, nil, errInvalidAPIKeyWorkerComposition
	}
	sweepStore, err := postgresadapter.NewAPIKeySweepWorkerStore(pool)
	if err != nil {
		return nil, nil, errors.Join(errInvalidAPIKeyWorkerComposition, err)
	}
	deviceStore, err := postgresadapter.NewAPIKeyDeviceRevocationWorkerStore(pool)
	if err != nil {
		return nil, nil, errors.Join(errInvalidAPIKeyWorkerComposition, err)
	}
	options := func(name string) deletion.WorkerOptions {
		return deletion.WorkerOptions{Name: name, DeploymentID: settings.DeploymentID, BatchSize: 1,
			PollInterval: settings.PollInterval, OperationTimeout: settings.OperationTimeout}
	}
	sweep, err := deletion.NewWorker(options("API key sweep"), sweepStore, logger)
	if err != nil {
		return nil, nil, errors.Join(errInvalidAPIKeyWorkerComposition, err)
	}
	devices, err := deletion.NewWorker(options("API key Device removal"), deviceStore, logger)
	if err != nil {
		return nil, nil, errors.Join(errInvalidAPIKeyWorkerComposition, err)
	}
	sweepMetrics, err := httpapi.NewAPIKeySweepWorkerMetricsCollector(sweep)
	if err != nil {
		return nil, nil, errors.Join(errInvalidAPIKeyWorkerComposition, err)
	}
	deviceMetrics, err := httpapi.NewAPIKeyDeviceRevocationWorkerMetricsCollector(devices)
	if err != nil {
		return nil, nil, errors.Join(errInvalidAPIKeyWorkerComposition, err)
	}
	return []app.OwnedService{
			{Name: "api-key-sweep-worker", Service: sweep},
			{Name: "api-key-device-worker", Service: devices},
		}, []prometheus.Collector{sweepMetrics, deviceMetrics},
		nil
}
