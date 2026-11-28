package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"meshtransit.net/core/internal/domain/deployment"
)

type countStub struct {
	count int64
	err   error
	reads int
}

func (stub *countStub) CountLive(context.Context, deployment.ID) (int64, error) {
	stub.reads++
	return stub.count, stub.err
}

// gatherLiveAPIKeys scrapes the gauge once: its value, and whether it was exported.
func gatherLiveAPIKeys(t *testing.T, registry *prometheus.Registry) (float64, bool) {
	t.Helper()
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() == "meshtransit_api_keys_active" && len(family.GetMetric()) == 1 {
			return family.GetMetric()[0].GetGauge().GetValue(), true
		}
	}
	return 0, false
}

func TestLiveAPIKeyGaugeReadsAtMostEveryRefresh(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, time.November, 29, 9, 0, 0, 0, time.UTC)
	stub := &countStub{err: errors.New("down")}
	registry := prometheus.NewRegistry()
	registry.MustRegister(&liveAPIKeyGauge{counter: stub, now: func() time.Time { return now }})
	if _, exported := gatherLiveAPIKeys(t, registry); exported || stub.reads != 1 {
		t.Fatalf("exported before a successful read (reads %d)", stub.reads)
	}
	stub.err, stub.count = nil, 7
	now = now.Add(liveAPIKeyRefresh)
	if value, exported := gatherLiveAPIKeys(t, registry); !exported || value != 7 || stub.reads != 2 {
		t.Fatalf("gauge = %v (exported %v) after %d reads, want 7 after 2", value, exported, stub.reads)
	}
	stub.count = 9
	now = now.Add(liveAPIKeyRefresh / 2)
	if value, _ := gatherLiveAPIKeys(t, registry); value != 7 || stub.reads != 2 {
		t.Fatalf("gauge re-read inside the refresh period: %v after %d reads", value, stub.reads)
	}
	stub.err = errors.New("down again")
	now = now.Add(liveAPIKeyRefresh)
	if _, exported := gatherLiveAPIKeys(t, registry); exported || stub.reads != 3 {
		t.Fatalf("a failed read kept exporting the old value (reads %d)", stub.reads)
	}
}

// blockingCounter holds its read until released, to overlap two scrapes.
type blockingCounter struct {
	started chan struct{}
	release chan struct{}
	reads   atomic.Int32
}

func (counter *blockingCounter) CountLive(context.Context, deployment.ID) (int64, error) {
	counter.reads.Add(1)
	counter.started <- struct{}{}
	<-counter.release
	return 3, nil
}

// A scrape during a read never starts a second read.
func TestLiveAPIKeyGaugeReadsOnceAtATime(t *testing.T) {
	t.Parallel()
	counter := &blockingCounter{started: make(chan struct{}, 1), release: make(chan struct{})}
	gauge := &liveAPIKeyGauge{counter: counter, now: time.Now}
	done := make(chan struct{})
	go func() {
		gauge.refresh()
		close(done)
	}()
	<-counter.started
	gauge.refresh()
	close(counter.release)
	<-done
	if reads := counter.reads.Load(); reads != 1 {
		t.Fatalf("overlapping scrapes read %d times, want once", reads)
	}
}
