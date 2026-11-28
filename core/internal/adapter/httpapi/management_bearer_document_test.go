package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// The public bearer server answers only its document's routes: the Console's
// overview, one Network's summary, deleting a Network and role changes are
// not found there, before any store is read.
func TestBearerDocumentOnlyRefusesConsoleRoutes(t *testing.T) {
	t.Parallel()
	ws := "/api/v1/workspaces/" + managementWorkspaceID()
	network := ws + "/networks/" + managementNetworkID()
	for _, documentOnly := range []bool{true, false} {
		options := validManagementHandlerOptions(t)
		stub := &workspaceRoleManagerStub{}
		options.WorkspaceRoles = stub
		options.BearerDocumentOnly = documentOnly
		handler, err := NewManagementHandler(options)
		if err != nil {
			t.Fatal(err)
		}
		serve := func(method, path, body string) int {
			request := newManagementRequest(t, method, path, body)
			request.Header.Del("If-Match")
			if body == "" {
				request.Header.Del("Content-Type")
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			return response.Code
		}
		for _, route := range []struct{ method, path, body string }{
			{http.MethodGet, ws + "/overview", ""},
			{http.MethodGet, network + "/summary", ""},
			{http.MethodDelete, network, ""},
			{http.MethodPost, ws + "/role-assignments", `{"principal_id":"` + testPrincipalID + `","role":"auditor"}`},
			{http.MethodDelete, ws + "/role-assignments/" + testAssignmentID, ""},
		} {
			code := serve(route.method, route.path, route.body)
			if documentOnly && code != http.StatusNotFound {
				t.Errorf("document only: %s %s = %d, want 404", route.method, route.path, code)
			}
			if !documentOnly && code == http.StatusNotFound {
				t.Errorf("baseline: %s %s answered 404 without the option", route.method, route.path)
			}
		}
		if documentOnly && stub.calls != 0 {
			t.Fatalf("a refused Console route reached the store %d times", stub.calls)
		}
		before := stub.calls
		if code := serve(http.MethodGet, ws+"/members", ""); code == http.StatusNotFound || stub.calls != before+1 {
			t.Fatalf("documented member list = %d (store calls %d)", code, stub.calls-before)
		}
	}
}
