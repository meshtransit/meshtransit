package main

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	postgresadapter "meshtransit.net/core/internal/adapter/postgres"
	"meshtransit.net/core/internal/domain/deployment"
	"meshtransit.net/core/internal/platform/config"
)

const (
	liveAPIKeyRefresh = 15 * time.Second
	liveAPIKeyTimeout = 3 * time.Second
)

var liveAPIKeysDesc = prometheus.NewDesc("meshtransit_api_keys_active",
	"Live personal API keys of the Deployment, read at most every 15 s. Every worker replica reports the "+
		"same Deployment-wide value: aggregate with max().", nil, nil)

var liveAPIKeysByDigestKeyDesc = prometheus.NewDesc("meshtransit_api_keys_active_by_digest_key",
	"Live personal API keys per digest key ID that verifies them (TD-OPS-38). A key ID with no series while "+
		"meshtransit_api_keys_active is present verifies no live key: it may leave the keyring. Same refresh "+
		"and aggregation as meshtransit_api_keys_active.",
	[]string{"digest_key_id"}, nil)

type liveAPIKeyCounter interface {
	CountLive(context.Context, deployment.ID) (int64, error)
	CountLiveByDigestKey(context.Context, deployment.ID) (map[string]int64, error)
}

// liveAPIKeyGauge reads the live key count when scraped, at most every 15 s;
// no lock is held across the read. Nothing is exported while the last read
// failed.
type liveAPIKeyGauge struct {
	counter    liveAPIKeyCounter
	deployment deployment.ID
	now        func() time.Time

	mu         sync.Mutex
	readAt     time.Time
	value      int64
	byKey      map[string]int64
	known      bool
	refreshing bool
}

func composeLiveAPIKeyGauge(deploymentID deployment.ID, pool *postgresadapter.Pool) (*liveAPIKeyGauge, error) {
	if !deploymentID.IsValid() {
		return nil, errors.New("live API key gauge: invalid Deployment")
	}
	store, err := postgresadapter.NewAPIKeyCountStore(pool)
	if err != nil {
		return nil, err
	}
	return &liveAPIKeyGauge{counter: store, deployment: deploymentID, now: time.Now}, nil
}

func (gauge *liveAPIKeyGauge) Describe(descs chan<- *prometheus.Desc) {
	descs <- liveAPIKeysDesc
	descs <- liveAPIKeysByDigestKeyDesc
}

func (gauge *liveAPIKeyGauge) Collect(metrics chan<- prometheus.Metric) {
	gauge.refresh()
	gauge.mu.Lock()
	value, byKey, known := gauge.value, gauge.byKey, gauge.known
	gauge.mu.Unlock()
	if !known {
		return
	}
	metrics <- prometheus.MustNewConstMetric(liveAPIKeysDesc, prometheus.GaugeValue, float64(value))
	for keyID, count := range byKey {
		metrics <- prometheus.MustNewConstMetric(liveAPIKeysByDigestKeyDesc, prometheus.GaugeValue, float64(count), keyID)
	}
}

// refresh reads once when the last read is older than the refresh period; a
// concurrent scrape reports the previous value meanwhile.
func (gauge *liveAPIKeyGauge) refresh() {
	now := gauge.now()
	gauge.mu.Lock()
	if gauge.refreshing || (!gauge.readAt.IsZero() && now.Sub(gauge.readAt) < liveAPIKeyRefresh) {
		gauge.mu.Unlock()
		return
	}
	gauge.refreshing = true
	gauge.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), liveAPIKeyTimeout)
	count, err := gauge.counter.CountLive(ctx, gauge.deployment)
	// A second read, in its own transaction: the per-key counts may differ
	// from the total by keys made or ended between the two.
	var byKey map[string]int64
	if err == nil {
		byKey, err = gauge.counter.CountLiveByDigestKey(ctx, gauge.deployment)
	}
	cancel()
	gauge.mu.Lock()
	defer gauge.mu.Unlock()
	gauge.refreshing, gauge.readAt = false, now
	// A failed read stops the export rather than repeat an old value.
	gauge.value, gauge.byKey, gauge.known = count, byKey, err == nil
}

// workerDeploymentID is the Deployment a worker process serves, from any of
// its workers' settings (each carries the Deployment it works for).
func workerDeploymentID(processConfig config.Config) (deployment.ID, bool) {
	candidates := []deployment.ID{}
	if processConfig.NetworkSummaryWorker != nil {
		candidates = append(candidates, processConfig.NetworkSummaryWorker.DeploymentID)
	}
	if processConfig.AuthExpiry != nil {
		candidates = append(candidates, processConfig.AuthExpiry.DeploymentID)
	}
	if processConfig.DeviceAliasWorker != nil {
		candidates = append(candidates, processConfig.DeviceAliasWorker.DeploymentID)
	}
	if processConfig.ContractExpiryWorker != nil {
		candidates = append(candidates, processConfig.ContractExpiryWorker.DeploymentID)
	}
	if processConfig.NetworkDeletionWorker != nil {
		candidates = append(candidates, processConfig.NetworkDeletionWorker.DeploymentID)
	}
	if processConfig.KubernetesCAWorker != nil {
		candidates = append(candidates, processConfig.KubernetesCAWorker.DeploymentID)
	}
	for _, candidate := range candidates {
		if candidate.IsValid() {
			return candidate, true
		}
	}
	return deployment.ID{}, false
}
