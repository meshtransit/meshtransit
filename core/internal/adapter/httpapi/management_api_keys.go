package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"meshtransit.net/core/internal/domain/identity"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/identity/apikey"
	"meshtransit.net/core/internal/domain/publicid"
	"meshtransit.net/core/internal/domain/workspace"
	"meshtransit.net/core/internal/platform/ratelimit"
)

const (
	apiKeyCreateBurst      = 10
	apiKeyCreateRefill     = 6 * time.Minute
	apiKeyPageTokenVersion = 1
	maximumAPIKeyPageToken = 512
	// #nosec G101 -- HTTP header name, not a credential.
	apiKeyReplayHeader = "Idempotent-Replayed"
)

// APIKeyManager is the personal API key management a handler needs.
type APIKeyManager interface {
	Create(context.Context, accountsession.Session, apikey.CreateRequest) (apikey.Created, error)
	List(context.Context, accountsession.Session, apikey.ListRequest) (apikey.Page, error)
	Read(context.Context, accountsession.Session, workspace.ID, apikey.ID) (apikey.Key, error)
	Revoke(context.Context, accountsession.Session, apikey.RevokeRequest) (apikey.Key, error)
}

type apiKeyPath struct {
	workspaceID workspace.ID
	memberID    *identity.PrincipalID
	keyID       apikey.ID
	item        bool
	methods     restMethods
}

// parseAPIKeyPath matches
//
//	GET|POST   /api/v1/workspaces/{ws}/api-keys                          own list, create
//	GET|DELETE /api/v1/workspaces/{ws}/api-keys/{key}                    own read, revoke
//	GET        /api/v1/workspaces/{ws}/members/{principal}/api-keys       a member's list
//	DELETE     /api/v1/workspaces/{ws}/members/{principal}/api-keys/{key} a member's revoke
//
// Only the two lists take a query (page_token), checked by the handler.
func parseAPIKeyPath(request *http.Request) (apiKeyPath, bool) {
	if request == nil || request.URL == nil || request.URL.RawPath != "" {
		return apiKeyPath{}, false
	}
	segments := strings.Split(strings.TrimPrefix(request.URL.Path, "/"), "/")
	if len(segments) < 5 || segments[0] != "api" || segments[1] != "v1" || segments[2] != "workspaces" {
		return apiKeyPath{}, false
	}
	workspaceID, ok := canonicalPublicID(segments[3])
	if !ok {
		return apiKeyPath{}, false
	}
	path := apiKeyPath{workspaceID: workspace.ID(workspaceID)}
	rest := segments[4:]
	if len(rest) >= 3 && rest[0] == "members" {
		memberID, memberOK := canonicalPublicID(rest[1])
		if !memberOK {
			return apiKeyPath{}, false
		}
		member := identity.PrincipalID(memberID)
		path.memberID, rest = &member, rest[2:]
	}
	if len(rest) == 0 || len(rest) > 2 || rest[0] != "api-keys" {
		return apiKeyPath{}, false
	}
	if len(rest) == 2 {
		keyID, keyOK := canonicalPublicID(rest[1])
		if !keyOK {
			return apiKeyPath{}, false
		}
		path.keyID, path.item = apikey.ID(keyID), true
	}
	path.methods = apiKeyPathMethods(path)
	return path, true
}

func apiKeyPathMethods(path apiKeyPath) restMethods {
	switch {
	case path.memberID != nil && path.item:
		return restMethods{http.MethodDelete}
	case path.memberID != nil:
		return restMethods{http.MethodGet}
	case path.item:
		return restMethods{http.MethodGet, http.MethodDelete}
	default:
		return collectionMethods
	}
}

func (path apiKeyPath) operation(method string) string {
	prefix := "api_key"
	if path.memberID != nil {
		prefix = "member_api_key"
	}
	switch {
	case method == http.MethodPost:
		return prefix + "_create"
	case method == http.MethodDelete:
		return prefix + "_revoke"
	case path.item:
		return prefix + "_read"
	default:
		return prefix + "s_read"
	}
}

// isAPIKeyOperation admits only the methods each path accepts.
func isAPIKeyOperation(request *http.Request) bool {
	path, ok := parseAPIKeyPath(request)
	return ok && path.methods.allows(request.Method) &&
		(request.URL.RawQuery == "" || (request.Method == http.MethodGet && !path.item))
}

// isAPIKeyRead admits the two lists (with their page_token) and own reads.
func isAPIKeyRead(request *http.Request) bool {
	return request != nil && request.Method == http.MethodGet && isAPIKeyOperation(request)
}

func (handler *ManagementHandler) handleAPIKeys(ctx context.Context, response http.ResponseWriter,
	request *http.Request, correlationID publicid.ID, path apiKeyPath, session accountsession.Session,
	viaConsole bool) string {
	fail := func(failure managementError) string {
		writeManagementError(ctx, handler.logger, response, correlationID, failure)
		return failure.Code
	}
	response.Header().Set("Cache-Control", "no-store")
	if nilContinuationDependency(handler.apiKeyManager) {
		return fail(managementError{Status: http.StatusServiceUnavailable, Code: "temporarily_unavailable",
			Message: "API keys are temporarily unavailable", Retryable: true})
	}
	if !path.methods.allows(request.Method) {
		response.Header().Set("Allow", path.methods.header())
		return fail(managementError{Status: http.StatusMethodNotAllowed, Code: "method_not_allowed",
			Message: "the method is not allowed"})
	}
	if !isAPIKeyOperation(request) {
		// Only the two lists take a query.
		return fail(*invalidManagementRequest())
	}
	switch request.Method {
	case http.MethodPost:
		return handler.createAPIKey(ctx, response, request, correlationID, path, session, viaConsole, fail)
	case http.MethodDelete:
		return handler.revokeAPIKey(ctx, response, request, correlationID, path, session, fail)
	}
	if path.item {
		key, err := handler.apiKeyManager.Read(ctx, session, path.workspaceID, path.keyID)
		if err != nil {
			return fail(handler.apiKeyFailure(ctx, err))
		}
		writeAPIKeyData(ctx, handler, response, http.StatusOK, correlationID, newAPIKeyBody(key))
		return "success"
	}
	return handler.listAPIKeys(ctx, response, request, correlationID, path, session, fail)
}

func (handler *ManagementHandler) listAPIKeys(ctx context.Context, response http.ResponseWriter,
	request *http.Request, correlationID publicid.ID, path apiKeyPath, session accountsession.Session,
	fail func(managementError) string) string {
	after, ok := apiKeyListCursor(request.URL.RawQuery, path)
	if !ok {
		return fail(*invalidManagementRequest())
	}
	page, err := handler.apiKeyManager.List(ctx, session, apikey.ListRequest{
		WorkspaceID: path.workspaceID, MemberID: path.memberID, After: after,
	})
	if err != nil {
		return fail(handler.apiKeyFailure(ctx, err))
	}
	body := apiKeyPageBody{Keys: make([]apiKeyBody, 0, len(page.Keys))}
	for _, key := range page.Keys {
		body.Keys = append(body.Keys, newAPIKeyBody(key))
	}
	if page.Next != nil {
		token, err := encodeAPIKeyPageToken(path, *page.Next)
		if err != nil {
			return fail(managementError{Status: http.StatusInternalServerError, Code: "internal_failure",
				Message: "the request could not be completed"})
		}
		body.NextPageToken = &token
	}
	writeAPIKeyData(ctx, handler, response, http.StatusOK, correlationID, body)
	return "success"
}

// createAPIKey is the Console's, through the cookie, after a step-up sign-in:
// a Bearer caller (a person's CLI session or a key) never creates keys.
func (handler *ManagementHandler) createAPIKey(ctx context.Context, response http.ResponseWriter,
	request *http.Request, correlationID publicid.ID, path apiKeyPath, session accountsession.Session,
	viaConsole bool, fail func(managementError) string) string {
	if !viaConsole || path.memberID != nil || session.IsAPIKey() {
		return fail(managementError{Status: http.StatusForbidden, Code: "api_key_not_allowed",
			Message: "API keys are created in the Console"})
	}
	if _, present := request.Header["Idempotency-Key"]; present {
		return fail(*invalidManagementRequest())
	}
	var body struct {
		Name          *string `json:"name"`
		ExpiresInDays *int    `json:"expires_in_days"`
		StepUpID      *string `json:"step_up_id"`
	}
	if !readDeviceGroupBody(response, request, &body) || body.Name == nil || body.StepUpID == nil {
		return fail(*invalidManagementRequest())
	}
	stepUpID, ok := canonicalPublicID(*body.StepUpID)
	days := apikey.DefaultLifetimeDays
	if body.ExpiresInDays != nil {
		days = *body.ExpiresInDays
	}
	if !ok {
		return fail(*invalidManagementRequest())
	}
	if limitErr := handler.limitAPIKeyCreation(ctx, response, path, session); limitErr != nil {
		return fail(*limitErr)
	}
	created, err := handler.apiKeyManager.Create(ctx, session, apikey.CreateRequest{
		WorkspaceID: path.workspaceID, StepUpID: stepUpID, Name: *body.Name, LifetimeDays: days,
		CorrelationID: correlationID,
	})
	if err != nil {
		return fail(handler.apiKeyFailure(ctx, err))
	}
	if created.Replayed {
		response.Header().Set(apiKeyReplayHeader, "true")
		writeAPIKeyData(ctx, handler, response, http.StatusOK, correlationID,
			apiKeyCreatedBody{Key: newAPIKeyBody(created.Key)})
		return "success"
	}
	token := created.Token.Encoded()
	writeAPIKeyData(ctx, handler, response, http.StatusCreated, correlationID,
		apiKeyCreatedBody{Key: newAPIKeyBody(created.Key), Token: &token})
	return "success"
}

func (handler *ManagementHandler) limitAPIKeyCreation(ctx context.Context, response http.ResponseWriter,
	path apiKeyPath, session accountsession.Session) *managementError {
	policy, err := ratelimit.NewPolicy(apiKeyCreateBurst, apiKeyCreateRefill)
	if err != nil {
		return &managementError{Status: http.StatusInternalServerError, Code: "internal_failure",
			Message: "the request could not be completed"}
	}
	// Its own kind: creating keys never spends, nor shares, the budget of
	// calls made with them.
	return handler.enforceRateLimit(ctx, response, ratelimit.SubjectAPIKeyCreation,
		path.workspaceID.String()+":"+session.PrincipalID().String(), policy)
}

func (handler *ManagementHandler) revokeAPIKey(ctx context.Context, response http.ResponseWriter,
	request *http.Request, correlationID publicid.ID, path apiKeyPath, session accountsession.Session,
	fail func(managementError) string) string {
	// A DELETE names its key in the path and carries nothing else.
	if _, typed := request.Header["Content-Type"]; request.ContentLength != 0 || typed ||
		len(request.TransferEncoding) != 0 {
		return fail(*invalidManagementRequest())
	}
	if path.memberID != nil && session.IsAPIKey() {
		return fail(classifyAPIKeyError(apikey.ErrNotFound))
	}
	key, err := handler.apiKeyManager.Revoke(ctx, session, apikey.RevokeRequest{
		WorkspaceID: path.workspaceID, MemberID: path.memberID, KeyID: path.keyID, CorrelationID: correlationID,
	})
	if err != nil {
		return fail(handler.apiKeyFailure(ctx, err))
	}
	writeAPIKeyData(ctx, handler, response, http.StatusOK, correlationID, newAPIKeyBody(key))
	return "success"
}

func writeAPIKeyData(ctx context.Context, handler *ManagementHandler, response http.ResponseWriter, status int,
	correlationID publicid.ID, data any) {
	writeManagementJSON(ctx, handler.logger, response, status, struct {
		Data          any    `json:"data"`
		CorrelationID string `json:"correlation_id"`
	}{data, correlationID.String()})
}

type apiKeyBody struct {
	ID            string  `json:"id"`
	DisplayPrefix string  `json:"display_prefix"`
	WorkspaceID   string  `json:"workspace_id"`
	PrincipalID   string  `json:"principal_id"`
	Name          string  `json:"name"`
	State         string  `json:"state"`
	CreatedAt     string  `json:"created_at"`
	ExpiresAt     string  `json:"expires_at"`
	LastUsedAt    *string `json:"last_used_at"`
	EndedAt       *string `json:"ended_at"`
	EndReason     *string `json:"end_reason"`
}

type apiKeyPageBody struct {
	Keys          []apiKeyBody `json:"keys"`
	NextPageToken *string      `json:"next_page_token"`
}

type apiKeyCreatedBody struct {
	Key   apiKeyBody `json:"key"`
	Token *string    `json:"token,omitempty"`
}

func newAPIKeyBody(key apikey.Key) apiKeyBody {
	formatted := func(value *time.Time) *string {
		if value == nil {
			return nil
		}
		text := value.UTC().Format(time.RFC3339)
		return &text
	}
	body := apiKeyBody{
		ID: key.ID.String(), DisplayPrefix: key.ID.DisplayPrefix(), WorkspaceID: key.WorkspaceID.String(),
		PrincipalID: key.PrincipalID.String(), Name: key.Name, State: string(key.State),
		CreatedAt: key.CreatedAt.UTC().Format(time.RFC3339), ExpiresAt: key.ExpiresAt.UTC().Format(time.RFC3339),
		LastUsedAt: formatted(key.LastUsedAt), EndedAt: formatted(key.EndedAt),
	}
	if key.EndReason != "" {
		reason := key.EndReason
		body.EndReason = &reason
	}
	return body
}

type apiKeyPageToken struct {
	Version     int    `json:"v"`
	WorkspaceID string `json:"workspace_id"`
	MemberID    string `json:"member_id,omitempty"`
	CreatedAt   string `json:"created_at"`
	After       string `json:"after"`
}

func encodeAPIKeyPageToken(path apiKeyPath, cursor apikey.Cursor) (string, error) {
	wire := apiKeyPageToken{Version: apiKeyPageTokenVersion, WorkspaceID: path.workspaceID.String(),
		CreatedAt: cursor.CreatedAt.UTC().Format(time.RFC3339Nano), After: cursor.ID.String()}
	if path.memberID != nil {
		wire.MemberID = path.memberID.String()
	}
	payload, err := json.Marshal(wire)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(payload), nil
}

// apiKeyListCursor reads the only list query, page_token, bound to the
// Workspace and member it was issued for.
func apiKeyListCursor(rawQuery string, path apiKeyPath) (*apikey.Cursor, bool) {
	if rawQuery == "" {
		return nil, true
	}
	values, err := url.ParseQuery(rawQuery)
	encoded := values.Get("page_token")
	if err != nil || len(values) != 1 || len(values["page_token"]) != 1 || encoded == "" ||
		len(encoded) > maximumAPIKeyPageToken {
		return nil, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || base64.RawURLEncoding.EncodeToString(payload) != encoded {
		return nil, false
	}
	var wire apiKeyPageToken
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.DisallowUnknownFields()
	wantMember := ""
	if path.memberID != nil {
		wantMember = path.memberID.String()
	}
	if decoder.Decode(&wire) != nil || ensureJSONEnd(decoder) != nil || wire.Version != apiKeyPageTokenVersion ||
		wire.WorkspaceID != path.workspaceID.String() || wire.MemberID != wantMember {
		return nil, false
	}
	createdAt, timeErr := time.Parse(time.RFC3339Nano, wire.CreatedAt)
	after, idErr := apikey.ParseID(wire.After)
	if timeErr != nil || idErr != nil {
		return nil, false
	}
	return &apikey.Cursor{CreatedAt: createdAt, ID: after}, true
}

func classifyAPIKeyError(err error) managementError {
	switch {
	case errors.Is(err, apikey.ErrNotFound):
		return managementError{Status: http.StatusNotFound, Code: "not_found",
			Message: "the requested resource is unavailable"}
	case errors.Is(err, apikey.ErrForbidden):
		return managementError{Status: http.StatusForbidden, Code: "permission_denied",
			Message: "You cannot manage these API keys"}
	case errors.Is(err, apikey.ErrReauthenticationRequired):
		return managementError{Status: http.StatusForbidden, Code: "api_key_reauthentication_required",
			Message: "Sign in again to create an API key"}
	case errors.Is(err, apikey.ErrLimitReached):
		return managementError{Status: http.StatusConflict, Code: "api_key_limit_reached",
			Message: "The API key limit is reached: 20 per person and 500 per Workspace"}
	case errors.Is(err, apikey.ErrEnded):
		return managementError{Status: http.StatusConflict, Code: "api_key_ended",
			Message: "The API key has already ended"}
	case errors.Is(err, apikey.ErrReplayConflict):
		return managementError{Status: http.StatusConflict, Code: "idempotency_conflict",
			Message: "This sign-in already created a different API key"}
	case errors.Is(err, apikey.ErrDisabled):
		return managementError{Status: http.StatusServiceUnavailable, Code: "api_keys_disabled",
			Message: "API keys are not enabled on this server"}
	case errors.Is(err, apikey.ErrInvalid):
		return *invalidManagementRequest()
	default:
		return managementError{Status: http.StatusServiceUnavailable, Code: "temporarily_unavailable",
			Message: "API keys are temporarily unavailable", Retryable: true}
	}
}

// apiKeyFailure classifies a management error and logs a server fault with
// its cause; the answer itself never carries the cause.
func (handler *ManagementHandler) apiKeyFailure(ctx context.Context, err error) managementError {
	failure := classifyAPIKeyError(err)
	if failure.Status >= http.StatusInternalServerError {
		handler.logger.WarnContext(ctx, "API key management failed", "code", failure.Code, "error", err)
	}
	return failure
}
