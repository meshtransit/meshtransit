package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"meshtransit.net/core/internal/domain/identity"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/identity/apikey"
	"meshtransit.net/core/internal/domain/publicid"
	"meshtransit.net/core/internal/domain/workspace"
)

// #nosec G101 -- synthetic public IDs, not credentials.
const (
	apiKeyTestKey    = "01890f00-0000-7000-8000-000000000b01"
	apiKeyTestMember = "01890f00-0000-7000-8000-000000000412"
	apiKeyTestStepUp = "01890f00-0000-7000-8000-000000000f01"
)

func apiKeysTestPath(rest string) string {
	return "/api/v1/workspaces/" + managementWorkspaceID() + rest
}

type apiKeyManagerStub struct {
	created []apikey.CreateRequest
	listed  []apikey.ListRequest
	reads   int
	revoked []apikey.RevokeRequest
	failure error
	replay  bool
	more    bool
}

func apiKeyStubKey(state apikey.State) apikey.Key {
	id, _ := apikey.ParseID(apiKeyTestKey)
	wsID, _ := workspace.ParseID(managementWorkspaceID())
	principal, _ := identity.ParsePrincipalID("01890f00-0000-7000-8000-000000000011")
	created := time.Date(2026, time.November, 28, 9, 0, 0, 0, time.UTC)
	return apikey.Key{ID: id, WorkspaceID: wsID, PrincipalID: principal, Name: "ci", CreatedAt: created,
		ExpiresAt: created.Add(90 * 24 * time.Hour), State: state}
}

func (stub *apiKeyManagerStub) Create(_ context.Context, _ accountsession.Session,
	request apikey.CreateRequest) (apikey.Created, error) {
	stub.created = append(stub.created, request)
	if stub.failure != nil {
		return apikey.Created{}, stub.failure
	}
	if stub.replay {
		return apikey.Created{Key: apiKeyStubKey(apikey.StateActive), Replayed: true}, nil
	}
	key := apiKeyStubKey(apikey.StateActive)
	token, _ := apikey.GenerateToken(key.ID)
	return apikey.Created{Key: key, Token: token}, nil
}

func (stub *apiKeyManagerStub) List(_ context.Context, _ accountsession.Session,
	request apikey.ListRequest) (apikey.Page, error) {
	stub.listed = append(stub.listed, request)
	if stub.failure != nil {
		return apikey.Page{}, stub.failure
	}
	key := apiKeyStubKey(apikey.StateActive)
	page := apikey.Page{Keys: []apikey.Key{key}}
	if stub.more {
		page.Next = &apikey.Cursor{CreatedAt: key.CreatedAt, ID: key.ID}
	}
	return page, nil
}

func (stub *apiKeyManagerStub) Read(context.Context, accountsession.Session, workspace.ID,
	apikey.ID) (apikey.Key, error) {
	stub.reads++
	if stub.failure != nil {
		return apikey.Key{}, stub.failure
	}
	return apiKeyStubKey(apikey.StateActive), nil
}

func (stub *apiKeyManagerStub) Revoke(_ context.Context, _ accountsession.Session,
	request apikey.RevokeRequest) (apikey.Key, error) {
	stub.revoked = append(stub.revoked, request)
	if stub.failure != nil {
		return apikey.Key{}, stub.failure
	}
	return apiKeyStubKey(apikey.StateRevoked), nil
}

func (stub *apiKeyManagerStub) calls() int {
	return len(stub.created) + len(stub.listed) + stub.reads + len(stub.revoked)
}

func TestParseAPIKeyPath(t *testing.T) {
	t.Parallel()
	own, member := apiKeysTestPath("/api-keys"), apiKeysTestPath("/members/"+apiKeyTestMember+"/api-keys")
	for _, test := range []struct {
		method, path  string
		valid, admit  bool
		item, isOwner bool
	}{
		{http.MethodGet, own, true, true, false, true},
		{http.MethodPost, own, true, true, false, true},
		{http.MethodDelete, own, true, false, false, true},
		{http.MethodGet, own + "?page_token=abc", true, true, false, true},
		{http.MethodPost, own + "?x=1", true, false, false, true},
		{http.MethodGet, own + "/" + apiKeyTestKey, true, true, true, true},
		{http.MethodDelete, own + "/" + apiKeyTestKey, true, true, true, true},
		{http.MethodGet, own + "/" + apiKeyTestKey + "?page_token=abc", true, false, true, true},
		{http.MethodPost, own + "/" + apiKeyTestKey, true, false, true, true},
		{http.MethodGet, member, true, true, false, false},
		{http.MethodPost, member, true, false, false, false},
		{http.MethodDelete, member + "/" + apiKeyTestKey, true, true, true, false},
		{http.MethodGet, member + "/" + apiKeyTestKey, true, false, true, false},
		{http.MethodGet, own + "/" + strings.ToUpper(apiKeyTestKey), false, false, false, false},
		{http.MethodGet, own + "/" + apiKeyTestKey + "/extra", false, false, false, false},
		{http.MethodGet, apiKeysTestPath("/members/not-an-id/api-keys"), false, false, false, false},
		{http.MethodGet, apiKeysTestPath("/members/" + apiKeyTestMember + "/actions/suspend"), false, false, false, false},
	} {
		request := httptest.NewRequestWithContext(t.Context(), test.method, test.path, nil)
		path, ok := parseAPIKeyPath(request)
		if ok != test.valid || isAPIKeyOperation(request) != test.admit ||
			(ok && (path.item != test.item || (path.memberID == nil) != test.isOwner)) {
			t.Errorf("%s %s: parsed %+v %t, admitted %t", test.method, test.path, path, ok, isAPIKeyOperation(request))
		}
	}
}

func serveAPIKeyRequest(t *testing.T, stub *apiKeyManagerStub, request *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	options := validManagementHandlerOptions(t)
	options.APIKeyManagement = stub
	handler, err := NewManagementHandler(options)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func bearerAPIKeyRequest(t *testing.T, method, path, body string) *http.Request {
	t.Helper()
	request := newManagementRequest(t, method, path, body)
	request.Header.Del("If-Match")
	request.Header.Del("Idempotency-Key")
	if body == "" {
		request.Header.Del("Content-Type")
	}
	return request
}

func TestAPIKeyHTTPBoundary(t *testing.T) {
	t.Parallel()
	own, item := apiKeysTestPath("/api-keys"), apiKeysTestPath("/api-keys/"+apiKeyTestKey)
	memberItem := apiKeysTestPath("/members/" + apiKeyTestMember + "/api-keys/" + apiKeyTestKey)
	for _, test := range []struct {
		name, method, path, body string
		failure                  error
		status, calls            int
		want                     string
	}{
		{"list", http.MethodGet, own, "", nil, 200, 1, `"display_prefix":"mtak1_`},
		{"read", http.MethodGet, item, "", nil, 200, 1, `"state":"active"`},
		{"read elsewhere", http.MethodGet, item, "", apikey.ErrNotFound, 404, 1, `"code":"not_found"`},
		{"revoke", http.MethodDelete, item, "", nil, 200, 1, `"state":"revoked"`},
		{"revoke ended", http.MethodDelete, memberItem, "", apikey.ErrEnded, 409, 1, "api_key_ended"},
		{"manager forbidden", http.MethodDelete, memberItem, "", apikey.ErrForbidden, 403, 1, "permission_denied"},
		{"member list", http.MethodGet, apiKeysTestPath("/members/" + apiKeyTestMember + "/api-keys"), "", nil, 200, 1,
			`"keys":[`},
		{"create over Bearer", http.MethodPost, own, `{"name":"ci","step_up_id":"` + apiKeyTestStepUp + `"}`, nil, 403, 0,
			"api_key_not_allowed"},
		{"revoke with a body", http.MethodDelete, item, `{"x":1}`, nil, 400, 0, "invalid_request"},
		{"wrong method", http.MethodPut, item, "", nil, 405, 0, "method_not_allowed"},
		{"unknown query", http.MethodGet, own + "?state=active", "", nil, 400, 0, "invalid_request"},
		{"query on an item", http.MethodGet, item + "?x=1", "", nil, 400, 0, "invalid_request"},
		{"query on a revoke", http.MethodDelete, item + "?x=1", "", nil, 400, 0, "invalid_request"},
		{"unavailable", http.MethodGet, own, "", apikey.ErrUnavailable, 503, 1, "temporarily_unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			stub := &apiKeyManagerStub{failure: test.failure}
			response := serveAPIKeyRequest(t, stub, bearerAPIKeyRequest(t, test.method, test.path, test.body))
			body := response.Body.String()
			if response.Code != test.status || stub.calls() != test.calls || !strings.Contains(body, test.want) {
				t.Fatalf("status/calls %d/%d, want %d/%d; %s", response.Code, stub.calls(), test.status, test.calls, body)
			}
			if response.Header().Get("Cache-Control") != "no-store" || strings.Contains(body, `"token"`) {
				t.Fatalf("an API key response may be cached or carries a token: %s", body)
			}
		})
	}
}

func TestAPIKeyListPageTokenIsBoundToItsList(t *testing.T) {
	t.Parallel()
	stub := &apiKeyManagerStub{more: true}
	first := serveAPIKeyRequest(t, stub, bearerAPIKeyRequest(t, http.MethodGet, apiKeysTestPath("/api-keys"), ""))
	var page struct {
		Data struct {
			NextPageToken *string `json:"next_page_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(first.Body.Bytes(), &page); err != nil || page.Data.NextPageToken == nil {
		t.Fatalf("first page = %s (%v)", first.Body, err)
	}
	token := *page.Data.NextPageToken
	next := serveAPIKeyRequest(t, stub,
		bearerAPIKeyRequest(t, http.MethodGet, apiKeysTestPath("/api-keys?page_token="+token), ""))
	if next.Code != http.StatusOK || len(stub.listed) != 2 || stub.listed[1].After == nil ||
		stub.listed[1].After.ID.String() != apiKeyTestKey {
		t.Fatalf("next page = %d, %+v", next.Code, stub.listed)
	}
	memberList := apiKeysTestPath("/members/" + apiKeyTestMember + "/api-keys?page_token=" + token)
	if crossed := serveAPIKeyRequest(t, stub, bearerAPIKeyRequest(t, http.MethodGet, memberList, "")); crossed.Code !=
		http.StatusBadRequest || len(stub.listed) != 2 {
		t.Fatalf("own-list token reused on a member's list = %d", crossed.Code)
	}
}

func TestClassifyAPIKeyError(t *testing.T) {
	t.Parallel()
	for err, want := range map[error]struct {
		code   string
		status int
	}{
		apikey.ErrNotFound:                 {"not_found", 404},
		apikey.ErrForbidden:                {"permission_denied", 403},
		apikey.ErrReauthenticationRequired: {"api_key_reauthentication_required", 403},
		apikey.ErrLimitReached:             {"api_key_limit_reached", 409},
		apikey.ErrEnded:                    {"api_key_ended", 409},
		apikey.ErrReplayConflict:           {"idempotency_conflict", 409},
		apikey.ErrDisabled:                 {"api_keys_disabled", 503},
		apikey.ErrInvalid:                  {"invalid_request", 400},
		apikey.ErrUnavailable:              {"temporarily_unavailable", 503},
	} {
		if got := classifyAPIKeyError(err); got.Code != want.code || got.Status != want.status {
			t.Errorf("%v = %s/%d, want %s/%d", err, got.Code, got.Status, want.code, want.status)
		}
	}
}

func TestBrowserManagementCreatesAPIKeys(t *testing.T) {
	t.Parallel()
	browser, fixture := newBrowserManagementFixture(t)
	if !browser.validRequest(browserManagementReadRequest(t, apiKeysTestPath("/api-keys?page_token=abc"))) {
		t.Fatal("the browser cannot read the next page of its keys")
	}
	create := func(body string, idempotency bool) *continuationStatusRecorder {
		request := browserManagementRequest(t, apiKeysTestPath("/api-keys"), body)
		request.Header.Del("If-Match")
		if !idempotency {
			request.Header.Del("Idempotency-Key")
		}
		request.Header.Set("X-MeshTransit-CSRF", preparedBrowserProof(t, browser))
		response := &continuationStatusRecorder{loginHTTPRecorder: newLoginHTTPRecorder()}
		if err := browser.Handle(response, request); err != nil {
			t.Fatal(err)
		}
		return response
	}
	body := `{"name":"ci","expires_in_days":30,"step_up_id":"` + apiKeyTestStepUp + `"}`
	created := create(body, false)
	if created.Code != http.StatusCreated || !strings.Contains(created.Body.String(), `"token":"mtak1_`) ||
		created.Header().Get("Cache-Control") != "no-store" || len(fixture.apiKeys.created) != 1 ||
		fixture.apiKeys.created[0].LifetimeDays != 30 {
		t.Fatalf("create = %d; %s", created.Code, created.Body)
	}
	fixture.apiKeys.replay = true
	replayed := create(body, false)
	if replayed.Code != http.StatusOK || strings.Contains(replayed.Body.String(), `"token"`) ||
		replayed.Header().Get(apiKeyReplayHeader) != "true" {
		t.Fatalf("replay = %d %v; %s", replayed.Code, replayed.Header(), replayed.Body)
	}
	if refused := create(body, true); refused.Code != http.StatusBadRequest || len(fixture.apiKeys.created) != 2 {
		t.Fatalf("Idempotency-Key accepted: %d", refused.Code)
	}
	if defaulted := create(`{"name":"ci","step_up_id":"`+apiKeyTestStepUp+`"}`, false); defaulted.Code != http.StatusOK ||
		fixture.apiKeys.created[2].LifetimeDays != apikey.DefaultLifetimeDays {
		t.Fatalf("default lifetime = %+v", fixture.apiKeys.created)
	}
}

// keyRevocationStore records revocations reaching storage.
type keyRevocationStore struct{ revoked []apikey.RevokeRequest }

func (*keyRevocationStore) CreateKey(context.Context, accountsession.Session, apikey.NewKeyRecord) (apikey.Key, error) {
	return apikey.Key{}, apikey.ErrUnavailable
}

func (*keyRevocationStore) ReadKeyByStepUp(context.Context, accountsession.Session, workspace.ID,
	publicid.ID) (apikey.Key, bool, error) {
	return apikey.Key{}, false, apikey.ErrUnavailable
}

func (*keyRevocationStore) ListKeys(context.Context, accountsession.Session, apikey.ListRequest, int) (apikey.Page, error) {
	return apikey.Page{}, apikey.ErrUnavailable
}

func (*keyRevocationStore) ReadKey(context.Context, accountsession.Session, workspace.ID, apikey.ID) (apikey.Key, error) {
	return apikey.Key{}, apikey.ErrUnavailable
}

func (store *keyRevocationStore) RevokeKey(_ context.Context, _ accountsession.Session,
	request apikey.RevokeRequest) (apikey.Key, error) {
	store.revoked = append(store.revoked, request)
	return apiKeyStubKey(apikey.StateRevoked), nil
}

// A key reaches DELETE /api-keys/{key_id} through the compiled allowlist and
// ends itself; any other key ID, or a member path, is not found and never
// reaches storage.
func TestAPIKeyRevokesOnlyItself(t *testing.T) {
	t.Parallel()
	keyID, _ := apikey.ParseID(apiKeyTestKey)
	token, _ := apikey.GenerateToken(keyID)
	session := apiKeySessionFixture(t, keyID, managementWorkspaceID(), "01890f00-0000-7000-8000-000000000401")
	store := &keyRevocationStore{}
	manager, err := apikey.NewManager(store, nil)
	if err != nil {
		t.Fatal(err)
	}
	handler := buildAPIKeyTestHandler(t, apiKeyTestHandlerConfig{
		apiKeys: apiKeyAuthFunc(func(context.Context, apikey.Token) (accountsession.Session, error) {
			return session, nil
		}),
		management: manager,
	})
	call := func(method, path string) *httptest.ResponseRecorder {
		request := bearerAPIKeyRequest(t, method, path, "")
		request.Header.Set("Authorization", "Bearer "+token.Encoded())
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	other := "01890f00-0000-7000-8000-000000000b09"
	if response := call(http.MethodDelete, apiKeysTestPath("/api-keys/"+other)); response.Code != http.StatusNotFound ||
		len(store.revoked) != 0 {
		t.Fatalf("a key revoking another key = %d (store calls %d)", response.Code, len(store.revoked))
	}
	if response := call(http.MethodGet, apiKeysTestPath("/api-keys")); response.Code != http.StatusForbidden ||
		!strings.Contains(response.Body.String(), "api_key_not_allowed") {
		t.Fatalf("a key listed keys = %d %s", response.Code, response.Body)
	}
	memberPath := apiKeysTestPath("/members/" + apiKeyTestMember + "/api-keys/" + apiKeyTestKey)
	if response := call(http.MethodDelete, memberPath); response.Code != http.StatusForbidden {
		t.Fatalf("a key used the member path = %d", response.Code)
	}
	if response := call(http.MethodDelete, apiKeysTestPath("/api-keys/"+apiKeyTestKey)); response.Code != http.StatusOK ||
		len(store.revoked) != 1 || store.revoked[0].KeyID != keyID {
		t.Fatalf("a key revoking itself = %d %s (store %+v)", response.Code, response.Body, store.revoked)
	}
}
