package httpapi

import (
	"github.com/prometheus/client_golang/prometheus"
	"meshtransit.net/core/internal/domain/network/deletion"
)

// NewAPIKeySweepWorkerMetricsCollector exposes the loop that ends expired and
// lapsed API keys (schema 330). The resolver refuses such keys already; a
// growing lag means the live-key gauge and limits count dead keys.
func NewAPIKeySweepWorkerMetricsCollector(worker *deletion.Worker) (prometheus.Collector, error) {
	if worker == nil {
		return nil, ErrInvalidNetworkDeletionWorkerMetrics
	}
	describe := func(name, help string) *prometheus.Desc { return prometheus.NewDesc(name, help, nil, nil) }
	return &networkDeletionWorkerMetricsCollector{worker: worker,
		running: describe("meshtransit_api_key_sweep_worker_running",
			"Whether the configured API key sweep worker is running."),
		pending: describe("meshtransit_api_keys_due", "API keys past their expiry or lapsed for good, not ended yet."),
		lag: describe("meshtransit_api_keys_due_lag_seconds",
			"How long the longest-expired API key has waited to be ended."),
		steps: describe("meshtransit_api_key_sweep_worker_steps_total", "Total API key sweep steps committed."),
		revoked: describe("meshtransit_api_key_sweep_worker_keys_ended_total",
			"Total API keys ended because they expired or lapsed for good."),
		completed: describe("meshtransit_api_key_sweep_worker_completed_total",
			"Unused by this worker; always zero."),
		failure: describe("meshtransit_api_key_sweep_worker_failures_total", "Total failed API key sweep steps."),
	}, nil
}

// NewAPIKeyDeviceRevocationWorkerMetricsCollector exposes the loop that
// removes the Devices of API keys revoked on purpose (schema 331). Alert when
// the lag passes ten minutes: such Devices still reach the Network.
func NewAPIKeyDeviceRevocationWorkerMetricsCollector(worker *deletion.Worker) (prometheus.Collector, error) {
	if worker == nil {
		return nil, ErrInvalidNetworkDeletionWorkerMetrics
	}
	describe := func(name, help string) *prometheus.Desc { return prometheus.NewDesc(name, help, nil, nil) }
	return &networkDeletionWorkerMetricsCollector{worker: worker,
		running: describe("meshtransit_api_key_device_worker_running",
			"Whether the configured API key Device removal worker is running."),
		pending: describe("meshtransit_api_key_devices_due", "Devices of revoked API keys, not removed yet."),
		lag: describe("meshtransit_api_key_devices_due_lag_seconds",
			"How long since the earliest revoked API key with Devices left was revoked."),
		steps: describe("meshtransit_api_key_device_worker_steps_total", "Total Device removal steps committed."),
		revoked: describe("meshtransit_api_key_device_worker_devices_revoked_total",
			"Total Devices removed because the API key that enrolled them was revoked."),
		completed: describe("meshtransit_api_key_device_worker_completed_total",
			"Unused by this worker; always zero."),
		failure: describe("meshtransit_api_key_device_worker_failures_total", "Total failed Device removal steps."),
	}, nil
}
