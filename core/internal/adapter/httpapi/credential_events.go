package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"meshtransit.net/core/internal/domain/identity/credentialchange"
	"meshtransit.net/core/internal/domain/publicid"
)

// CredentialChangeApplier applies one authenticated broker event.
type CredentialChangeApplier interface {
	Apply(ctx context.Context, event credentialchange.Event, correlationID publicid.ID) (credentialchange.Result,
		error)
}

// CredentialEventsOptions build the handler of POST credentialchange.Path.
type CredentialEventsOptions struct {
	// Keys are the signing keys by ID (the current one and, while rotating,
	// the next one).
	Keys       map[string][]byte
	Deployment string
	Applier    CredentialChangeApplier
	Logger     *slog.Logger
	Now        func() time.Time
}

var errInvalidCredentialEvents = errors.New("httpapi: invalid credential events handler")

type credentialEventsHandler struct{ options CredentialEventsOptions }

// NewCredentialEventsHandler receives the identity broker's signed
// credential changes (design §17.1). Answers:
//   - 200 {"result": ...} for every final outcome;
//   - 400 for an event Core will never apply;
//   - 401 for a bad signature;
//   - 503 otherwise (the broker retries).
func NewCredentialEventsHandler(options CredentialEventsOptions) (http.Handler, error) {
	if len(options.Keys) == 0 || options.Applier == nil || options.Logger == nil || options.Now == nil {
		return nil, errInvalidCredentialEvents
	}
	if _, err := publicid.Parse(options.Deployment); err != nil {
		return nil, errInvalidCredentialEvents
	}
	for _, key := range options.Keys {
		if len(key) < credentialchange.MinimumKeyBytes {
			return nil, errInvalidCredentialEvents
		}
	}
	return &credentialEventsHandler{options: options}, nil
}

type credentialEventBody struct {
	EventID   string `json:"event_id"`
	Connector string `json:"connector"`
	UserID    string `json:"user_id"`
	Kind      string `json:"kind"`
	ChangedAt string `json:"changed_at"`
}

func (handler *credentialEventsHandler) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	response.Header().Set("Cache-Control", "no-store")
	if request.Method != http.MethodPost {
		response.Header().Set("Allow", http.MethodPost)
		http.Error(response, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(response, request.Body, credentialchange.MaximumBodyBytes))
	if err != nil {
		http.Error(response, "bad request", http.StatusBadRequest)
		return
	}
	if !handler.signed(request, body) {
		// A wrong key or clock: the broker retries, so this repeats until fixed.
		handler.options.Logger.Warn("credential event signature refused",
			"key_id", boundedLogValue(request.Header.Get("MeshTransit-Key-Id")))
		http.Error(response, "unauthorized", http.StatusUnauthorized)
		return
	}
	event, err := parseCredentialEvent(body)
	if err != nil {
		http.Error(response, "bad request", http.StatusBadRequest)
		return
	}
	handler.apply(response, request, event)
}

func (handler *credentialEventsHandler) signed(request *http.Request, body []byte) bool {
	timestamp, err := strconv.ParseInt(request.Header.Get("MeshTransit-Timestamp"), 10, 64)
	if err != nil {
		return false
	}
	return credentialchange.Verify(handler.options.Keys, credentialchange.Request{
		KeyID: request.Header.Get("MeshTransit-Key-Id"), Method: request.Method, Path: request.URL.Path,
		Deployment: handler.options.Deployment, Timestamp: timestamp, Body: body,
	}, request.Header.Get("MeshTransit-Signature"), handler.options.Now()) == nil
}

// parseCredentialEvent reads exactly one object with the known fields.
func parseCredentialEvent(body []byte) (credentialchange.Event, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var parsed credentialEventBody
	if err := decoder.Decode(&parsed); err != nil || decoder.More() {
		return credentialchange.Event{}, credentialchange.ErrInvalidEvent
	}
	changedAt, err := time.Parse(time.RFC3339Nano, parsed.ChangedAt)
	if err != nil {
		return credentialchange.Event{}, credentialchange.ErrInvalidEvent
	}
	return credentialchange.Event{ID: parsed.EventID, Connector: parsed.Connector, UserID: parsed.UserID,
		Kind: credentialchange.Kind(parsed.Kind), ChangedAt: changedAt}, nil
}

func (handler *credentialEventsHandler) apply(response http.ResponseWriter, request *http.Request,
	event credentialchange.Event) {
	correlationID, err := publicid.New()
	if err != nil {
		http.Error(response, "unavailable", http.StatusServiceUnavailable)
		return
	}
	result, err := handler.options.Applier.Apply(request.Context(), event, correlationID)
	switch {
	case errors.Is(err, credentialchange.ErrInvalidEvent), errors.Is(err, credentialchange.ErrUnknownConnector),
		errors.Is(err, credentialchange.ErrRefused):
		handler.options.Logger.Error("credential event refused", "event_id", event.ID,
			"connector", event.Connector, "kind", string(event.Kind))
		http.Error(response, "bad request", http.StatusBadRequest)
	case err != nil:
		handler.options.Logger.Warn("credential event not applied", "event_id", event.ID,
			"connector", event.Connector)
		http.Error(response, "unavailable", http.StatusServiceUnavailable)
	default:
		response.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(response).Encode(map[string]any{"result": string(result.Outcome),
			"sessions_ended": result.SessionsEnded})
	}
}

// boundedLogValue keeps a caller-chosen header short and printable in logs.
func boundedLogValue(value string) string {
	if len(value) > 64 {
		value = value[:64]
	}
	return strings.Map(func(character rune) rune {
		if character < 0x20 || character > 0x7e {
			return '?'
		}
		return character
	}, value)
}
