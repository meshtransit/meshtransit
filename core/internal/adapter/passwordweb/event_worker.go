package passwordweb

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"meshtransit.net/core/internal/adapter/meshpass"
	"meshtransit.net/core/internal/domain/identity/credentialchange"
)

// EventStore is the credential-event side of the store (meshpass.Store).
type EventStore interface {
	ClaimCredentialEvents(ctx context.Context, now time.Time, lease time.Duration, limit int) (
		[]meshpass.CredentialEvent, error)
	MarkCredentialEventDelivered(ctx context.Context, id int64, now time.Time) error
	MarkCredentialEventFailed(ctx context.Context, event meshpass.CredentialEvent, next time.Time, giveUp bool,
		now time.Time) error
}

const (
	eventPollInterval = 2 * time.Second
	eventLease        = time.Minute
	eventBatch        = 20
	eventSendTimeout  = 10 * time.Second
	eventMaximumWait  = time.Hour
)

var errInvalidEventWorker = errors.New("passwordweb: invalid credential event worker")

// EventWorkerOptions configure the worker that tells Core about credential
// changes (design §17.1).
type EventWorkerOptions struct {
	// CoreURL is Core's operator listener base URL (in-cluster).
	CoreURL     string
	Deployment  string
	KeyID       string
	Key         []byte
	ConnectorID string
	Store       EventStore
	Client      *http.Client
	Logger      *slog.Logger
	Now         func() time.Time
}

// EventWorker delivers credential events to Core and never gives one up: a
// change Core does not hear about leaves the old sessions signed in. Several
// replicas may run it: claims are leased and Core dedupes on the event ID.
type EventWorker struct {
	options EventWorkerOptions
	target  string
	mu      sync.Mutex
	started bool
	cancel  context.CancelFunc
	done    chan error
}

// NewEventWorker checks the options without I/O.
func NewEventWorker(options EventWorkerOptions) (*EventWorker, error) {
	base, err := url.Parse(options.CoreURL)
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" || base.RawQuery != "" ||
		len(options.Key) < credentialchange.MinimumKeyBytes || options.KeyID == "" || options.Deployment == "" ||
		options.ConnectorID == "" || nilDependency(options.Store) || options.Client == nil || options.Logger == nil ||
		options.Now == nil {
		return nil, errInvalidEventWorker
	}
	return &EventWorker{options: options, target: base.JoinPath(credentialchange.Path).String()}, nil
}

// Start runs the worker until Shutdown, apart from the caller's context.
func (worker *EventWorker) Start(ctx context.Context) error {
	if worker == nil || ctx == nil {
		return errInvalidEventWorker
	}
	worker.mu.Lock()
	defer worker.mu.Unlock()
	if worker.started {
		return errInvalidEventWorker
	}
	owned, cancel := context.WithCancel(context.WithoutCancel(ctx))
	worker.started, worker.cancel, worker.done = true, cancel, make(chan error, 1)
	go func() {
		worker.run(owned)
		worker.done <- nil
		close(worker.done)
	}()
	return nil
}

// Done joins the worker after Start.
func (worker *EventWorker) Done() <-chan error {
	worker.mu.Lock()
	defer worker.mu.Unlock()
	return worker.done
}

// Shutdown stops the worker; Done reports when it has.
func (worker *EventWorker) Shutdown(context.Context) error {
	worker.mu.Lock()
	defer worker.mu.Unlock()
	if worker.cancel != nil {
		worker.cancel()
	}
	return nil
}

func (worker *EventWorker) run(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			worker.pass(ctx)
			timer.Reset(eventPollInterval)
		}
	}
}

func (worker *EventWorker) pass(ctx context.Context) {
	storeCtx, cancel := context.WithTimeout(ctx, mailStoreDeadline)
	events, err := worker.options.Store.ClaimCredentialEvents(storeCtx, worker.options.Now(), eventLease, eventBatch)
	cancel()
	if err != nil {
		worker.options.Logger.Error("credential event worker failed", "step", "claim",
			"store", errors.Is(err, meshpass.ErrStore))
		return
	}
	for _, event := range events {
		if ctx.Err() != nil {
			return
		}
		// Core unreachable: the rest of the batch would only wait too; their
		// lease runs out and they come back.
		if !worker.deliver(ctx, event) {
			return
		}
	}
}

// deliver sends one event and records the outcome; a failure retries with a
// backoff that ends at an hour, forever. It reports whether Core answered.
func (worker *EventWorker) deliver(ctx context.Context, event meshpass.CredentialEvent) bool {
	status, err := worker.send(ctx, event)
	now := worker.options.Now()
	storeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mailStoreDeadline)
	defer cancel()
	if err == nil && status == http.StatusOK {
		if markErr := worker.options.Store.MarkCredentialEventDelivered(storeCtx, event.ID, now); markErr != nil {
			worker.options.Logger.Error("credential event worker failed", "step", "mark-delivered")
		}
		return true
	}
	level := slog.LevelWarn
	if status >= 400 && status < 500 {
		// Core refuses the event, the signature or the path: a setting is wrong.
		level = slog.LevelError
	}
	worker.options.Logger.Log(ctx, level, "credential event not delivered", "kind", event.Kind, "status", status,
		"attempt", event.Attempts, "transport", transportFailure(err))
	next := now.Add(min(time.Duration(1<<min(event.Attempts, 12))*time.Second, eventMaximumWait))
	if markErr := worker.options.Store.MarkCredentialEventFailed(storeCtx, event, next, false, now); markErr != nil {
		worker.options.Logger.Error("credential event worker failed", "step", "mark-failed")
	}
	return status != 0
}

// transportFailure names the class of a failed request (no URL, no body).
func transportFailure(err error) string {
	var network *net.OpError
	var timeout interface{ Timeout() bool }
	switch {
	case err == nil:
		return ""
	case errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	case errors.As(err, &network):
		return network.Op
	default:
		return "request"
	}
}

func (worker *EventWorker) send(ctx context.Context, event meshpass.CredentialEvent) (int, error) {
	body, err := json.Marshal(map[string]string{
		"event_id": event.EventID, "connector": worker.options.ConnectorID, "user_id": event.AccountID,
		"kind": event.Kind, "changed_at": event.CredentialsChangedAt.UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		return 0, err
	}
	timestamp := worker.options.Now().Unix()
	signature, err := credentialchange.Sign(worker.options.Key, credentialchange.Request{
		KeyID: worker.options.KeyID, Method: http.MethodPost, Path: credentialchange.Path,
		Deployment: worker.options.Deployment, Timestamp: timestamp, Body: body,
	})
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, eventSendTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, worker.target, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("MeshTransit-Key-Id", worker.options.KeyID)
	request.Header.Set("MeshTransit-Timestamp", strconv.FormatInt(timestamp, 10))
	request.Header.Set("MeshTransit-Signature", signature)
	response, err := worker.options.Client.Do(request)
	if err != nil {
		return 0, err
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	return response.StatusCode, nil
}
