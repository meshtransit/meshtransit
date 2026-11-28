package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"meshtransit.net/api/openapi"
	"meshtransit.net/core/internal/domain/audit"
	"meshtransit.net/core/internal/domain/audit/history"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/identity/apikey"
)

type auditPageStub struct{ page history.Page }

func (stub auditPageStub) List(context.Context, accountsession.Session, history.Query) (history.Page, error) {
	return stub.page, nil
}

// The audit list names the API key behind an event, and always carries the
// credentials object, empty when no key made any event of the page.
func TestAuditListSerializesCredentials(t *testing.T) {
	t.Parallel()
	const event = "01890f00-0000-7000-8000-00000000e111"
	now := time.Date(2026, time.November, 29, 9, 0, 0, 0, time.UTC)
	for _, credentials := range []map[string]history.Credential{
		nil,
		{event: {Kind: "api_key", ID: "01890f00-0000-7000-8000-00000000e101", Name: "ci"}},
	} {
		options := validManagementHandlerOptions(t)
		options.AuditHistory = auditPageStub{page: history.Page{Records: []audit.Record{}, Credentials: credentials,
			Since: now.Add(-time.Hour), Until: now}}
		handler, err := NewManagementHandler(options)
		if err != nil {
			t.Fatal(err)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, bearerAPIKeyRequest(t, http.MethodGet,
			"/api/v1/workspaces/"+managementWorkspaceID()+"/audit-events", ""))
		var body struct {
			Data struct {
				Credentials map[string]map[string]string `json:"credentials"`
			} `json:"data"`
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil ||
			body.Data.Credentials == nil || len(body.Data.Credentials) != len(credentials) {
			t.Fatalf("audit list = %d %s", response.Code, response.Body)
		}
		if credentials != nil && body.Data.Credentials[event]["name"] != "ci" {
			t.Fatalf("credential not named: %s", response.Body)
		}
	}
}

// Each operation of the compiled allowlist admits a key of its own
// Workspace and answers a key of another Workspace like a stranger.
func TestCompiledAPIKeyOperationsAdmitOnlyTheirWorkspace(t *testing.T) {
	t.Parallel()
	operations, err := openapi.APIKeyAllowedOperations()
	if err != nil || len(operations) != 10 {
		t.Fatalf("compiled operations = %d, %v", len(operations), err)
	}
	keyID, _ := apikey.ParseID("01890f00-0000-7000-8000-000000000971")
	token, _ := apikey.GenerateToken(keyID)
	session := apiKeySessionFixture(t, keyID, managementWorkspaceID(), "01890f00-0000-7000-8000-000000000401")
	handler := buildAPIKeyTestHandler(t, apiKeyTestHandlerConfig{
		apiKeys: apiKeyAuthFunc(func(context.Context, apikey.Token) (accountsession.Session, error) {
			return session, nil
		}),
	})
	for _, operation := range operations {
		for _, workspaceID := range []string{managementWorkspaceID(), "01890f00-0000-7000-8000-000000000199"} {
			path := strings.NewReplacer("{workspace_id}", workspaceID, "{network_id}", managementNetworkID(),
				"{device_id}", managementDeviceID(), "{key_id}", keyID.String()).Replace(operation.PathTemplate)
			request := newManagementRequest(t, operation.Method, path, `{}`)
			request.Header.Set("Authorization", "Bearer "+token.Encoded())
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			body := response.Body.String()
			if workspaceID != managementWorkspaceID() {
				if response.Code != http.StatusNotFound || !strings.Contains(body, `"code":"not_found"`) {
					t.Errorf("%s from another Workspace = %d %s", operation.OperationID, response.Code, body)
				}
				continue
			}
			if strings.Contains(body, "api_key_not_allowed") || strings.Contains(body, `"code":"not_found"`) {
				t.Errorf("%s refused its own key: %d %s", operation.OperationID, response.Code, body)
			}
		}
	}
}
