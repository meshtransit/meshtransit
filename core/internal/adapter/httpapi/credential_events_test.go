package httpapi

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"meshtransit.net/core/internal/domain/identity/credentialchange"
	"meshtransit.net/core/internal/domain/publicid"
)

type fakeApplier struct {
	events []credentialchange.Event
	result credentialchange.Result
	err    error
}

func (applier *fakeApplier) Apply(_ context.Context, event credentialchange.Event, _ publicid.ID) (
	credentialchange.Result, error) {
	applier.events = append(applier.events, event)
	return applier.result, applier.err
}

const eventsTestDeployment = "01890f00-0000-7000-8000-000000000001"

var credentialTestNow = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

func credentialEventsServer(t *testing.T, applier *fakeApplier) http.Handler {
	t.Helper()
	handler, err := NewCredentialEventsHandler(CredentialEventsOptions{
		Keys: map[string][]byte{"events-1": bytes.Repeat([]byte{1}, 32)}, Deployment: eventsTestDeployment,
		Applier: applier, Logger: discardLogger(), Now: func() time.Time { return credentialTestNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func signedEvent(t *testing.T, body string, key []byte) *http.Request {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, credentialchange.Path,
		strings.NewReader(body))
	timestamp := credentialTestNow.Unix()
	signature, err := credentialchange.Sign(key, credentialchange.Request{KeyID: "events-1", Method: http.MethodPost,
		Path: credentialchange.Path, Deployment: eventsTestDeployment, Timestamp: timestamp, Body: []byte(body)})
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("MeshTransit-Key-Id", "events-1")
	request.Header.Set("MeshTransit-Timestamp", strconv.FormatInt(timestamp, 10))
	request.Header.Set("MeshTransit-Signature", signature)
	return request
}

const credentialTestBody = `{"event_id":"0b6f3c2e-5d1a-4c3e-9f2a-1d2e3f4a5b6c","connector":"password",` +
	`"user_id":"1c7a9e2b-3d4f-4a5b-8c6d-7e8f9a0b1c2d","kind":"password_reset","changed_at":"2026-12-01T08:59:00Z"}`

func TestCredentialEventsApplySignedEvents(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{1}, 32)
	applier := &fakeApplier{result: credentialchange.Result{Outcome: credentialchange.Applied, SessionsEnded: 2}}
	server := credentialEventsServer(t, applier)
	response := httptest.NewRecorder()
	server.ServeHTTP(response, signedEvent(t, credentialTestBody, key))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"result":"applied"`) ||
		len(applier.events) != 1 || applier.events[0].Kind != credentialchange.PasswordReset {
		t.Fatalf("= %d %s", response.Code, response.Body.String())
	}
	for name, test := range map[string]struct {
		request *http.Request
		want    int
	}{
		"wrong key":      {signedEvent(t, credentialTestBody, bytes.Repeat([]byte{2}, 32)), http.StatusUnauthorized},
		"unknown field":  {signedEvent(t, strings.Replace(credentialTestBody, `"kind"`, `"x":1,"kind"`, 1), key), 400},
		"two objects":    {signedEvent(t, credentialTestBody+"{}", key), http.StatusBadRequest},
		"bad time":       {signedEvent(t, strings.Replace(credentialTestBody, "2026-12-01T08:59:00Z", "yesterday", 1), key), 400},
		"oversized body": {signedEvent(t, credentialTestBody+strings.Repeat(" ", credentialchange.MaximumBodyBytes), key), 400},
	} {
		response := httptest.NewRecorder()
		server.ServeHTTP(response, test.request)
		if response.Code != test.want {
			t.Errorf("%s = %d, want %d", name, response.Code, test.want)
		}
	}
	unsigned := signedEvent(t, credentialTestBody, key)
	unsigned.Header.Del("MeshTransit-Signature")
	response = httptest.NewRecorder()
	server.ServeHTTP(response, unsigned)
	if response.Code != http.StatusUnauthorized || len(applier.events) != 1 {
		t.Fatalf("unsigned = %d", response.Code)
	}
}

func TestCredentialEventsMapErrors(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{1}, 32)
	for err, want := range map[error]int{
		credentialchange.ErrInvalidEvent:                           http.StatusBadRequest,
		credentialchange.ErrUnknownConnector:                       http.StatusBadRequest,
		errors.Join(credentialchange.ErrRefused, errors.New("db")): http.StatusBadRequest,
		errors.New("database down"):                                http.StatusServiceUnavailable,
	} {
		server := credentialEventsServer(t, &fakeApplier{err: err})
		response := httptest.NewRecorder()
		server.ServeHTTP(response, signedEvent(t, credentialTestBody, key))
		if response.Code != want {
			t.Errorf("%v = %d, want %d", err, response.Code, want)
		}
	}
	if _, err := NewCredentialEventsHandler(CredentialEventsOptions{Keys: map[string][]byte{"k": {1}},
		Deployment: eventsTestDeployment, Applier: &fakeApplier{}, Logger: discardLogger(),
		Now: time.Now}); err == nil {
		t.Fatal("a short key was accepted")
	}
}
