package passwordweb

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"meshtransit.net/core/internal/adapter/httpapi"
	"meshtransit.net/core/internal/adapter/meshpass"
	"meshtransit.net/core/internal/domain/identity/credentialchange"
	"meshtransit.net/core/internal/domain/publicid"
)

type fakeEventStore struct {
	mu        sync.Mutex
	events    []meshpass.CredentialEvent
	delivered []int64
	failed    map[int64]bool
}

func (store *fakeEventStore) ClaimCredentialEvents(context.Context, time.Time, time.Duration, int) (
	[]meshpass.CredentialEvent, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	events := store.events
	store.events = nil
	return events, nil
}

func (store *fakeEventStore) MarkCredentialEventDelivered(_ context.Context, id int64, _ time.Time) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.delivered = append(store.delivered, id)
	return nil
}

func (store *fakeEventStore) MarkCredentialEventFailed(_ context.Context, event meshpass.CredentialEvent,
	_ time.Time, giveUp bool, _ time.Time) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.failed[event.ID] = giveUp
	return nil
}

type recordingApplier struct {
	mu     sync.Mutex
	events []credentialchange.Event
}

func (applier *recordingApplier) Apply(_ context.Context, event credentialchange.Event, _ publicid.ID) (
	credentialchange.Result, error) {
	applier.mu.Lock()
	defer applier.mu.Unlock()
	applier.events = append(applier.events, event)
	return credentialchange.Result{Outcome: credentialchange.Applied}, nil
}

const eventTestDeployment = "01890f00-0000-7000-8000-000000000001"

func TestEventWorkerDeliversSignedEventsToCore(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	key := bytes.Repeat([]byte{5}, 32)
	applier := &recordingApplier{}
	handler, err := httpapi.NewCredentialEventsHandler(httpapi.CredentialEventsOptions{
		Keys: map[string][]byte{"events-1": key}, Deployment: eventTestDeployment, Applier: applier,
		Logger: slog.New(slog.DiscardHandler), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	core := httptest.NewServer(handler)
	t.Cleanup(core.Close)
	store := &fakeEventStore{failed: map[int64]bool{}, events: []meshpass.CredentialEvent{{ID: 1,
		EventID: "0b6f3c2e-5d1a-4c3e-9f2a-1d2e3f4a5b6c", AccountID: "1c7a9e2b-3d4f-4a5b-8c6d-7e8f9a0b1c2d",
		Kind: "password_reset", CredentialsChangedAt: now.Add(-time.Minute), Attempts: 1}}}
	worker := newEventWorker(t, core.URL, "events-1", key, store, now)
	worker.pass(t.Context())
	if len(store.delivered) != 1 || len(applier.events) != 1 || applier.events[0].Connector != "password" ||
		applier.events[0].Kind != credentialchange.PasswordReset {
		t.Fatalf("delivered %v, applied %+v", store.delivered, applier.events)
	}
	// A wrong key: Core refuses, the event is kept for a retry, never given up.
	store.events = []meshpass.CredentialEvent{{ID: 2, EventID: "0b6f3c2e-5d1a-4c3e-9f2a-1d2e3f4a5b6d",
		AccountID: "1c7a9e2b-3d4f-4a5b-8c6d-7e8f9a0b1c2d", Kind: "password_reset",
		CredentialsChangedAt: now, Attempts: 30}}
	newEventWorker(t, core.URL, "events-1", bytes.Repeat([]byte{6}, 32), store, now).pass(t.Context())
	if giveUp, ok := store.failed[2]; !ok || giveUp {
		t.Fatalf("a refused event: recorded %v, given up %v", ok, giveUp)
	}
}

func newEventWorker(t *testing.T, coreURL, keyID string, key []byte, store EventStore, now time.Time) *EventWorker {
	t.Helper()
	worker, err := NewEventWorker(EventWorkerOptions{CoreURL: coreURL, Deployment: eventTestDeployment,
		KeyID: keyID, Key: key, ConnectorID: "password", Store: store, Client: &http.Client{},
		Logger: slog.New(slog.DiscardHandler), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	return worker
}
