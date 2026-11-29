package openapi_test

import (
	"errors"
	"net/http"
	"slices"
	"testing"

	"meshtransit.net/api/openapi"
)

func TestAPIKeyAllowedOperationsFromCompiledContract(t *testing.T) {
	t.Parallel()

	ops, err := openapi.APIKeyAllowedOperations()
	if err != nil {
		t.Fatalf("APIKeyAllowedOperations() error = %v", err)
	}
	for _, op := range ops {
		if op.OperationID == "" || op.Method == "" || op.PathTemplate == "" {
			t.Fatalf("malformed allowed operation: %+v", op)
		}
	}
}

const either = `[{"accountSessionBearer": []}, {"apiKeyBearer": []}]`

func TestAPIKeyAllowedOperationsFromDocument(t *testing.T) {
	t.Parallel()

	validDoc := `{
	  "openapi": "3.1.0",
	  "paths": {
	    "/api/v1/workspaces/{workspace_id}/networks/{network_id}/enrollment-keys": {
	      "get":  {"operationId": "listEnrollmentKeys", "x-meshtransit-api-key": true, "security": ` + either + `},
	      "post": {"operationId": "createEnrollmentKey", "x-meshtransit-api-key": false}
	    },
	    "/api/v1/workspaces/{workspace_id}/networks/{network_id}/policy": {
	      "get":  {"operationId": "getActivePolicy", "x-meshtransit-api-key": true, "security": ` + either + `}
	    },
	    "/api/v1/workspaces": {
	      "post": {"operationId": "createWorkspace"}
	    }
	  }
	}`
	ops, err := openapi.APIKeyAllowedOperationsFromDocument([]byte(validDoc))
	if err != nil {
		t.Fatalf("APIKeyAllowedOperationsFromDocument() error = %v", err)
	}
	if len(ops) != 2 ||
		ops[0].OperationID != "listEnrollmentKeys" || ops[0].Method != http.MethodGet ||
		ops[1].OperationID != "getActivePolicy" || ops[1].Method != http.MethodGet {
		t.Fatalf("unexpected operations: %+v", ops)
	}
}

func TestAPIKeyAllowedOperationsRejectsUnsafeDocuments(t *testing.T) {
	t.Parallel()

	nonWorkspaceDoc := `{
	  "openapi": "3.1.0",
	  "paths": {
	    "/api/v1/workspaces": {
	      "post": {"operationId": "createWorkspace", "x-meshtransit-api-key": true}
	    }
	  }
	}`
	if _, err := openapi.APIKeyAllowedOperationsFromDocument([]byte(nonWorkspaceDoc)); !errors.Is(err, openapi.ErrInvalidManagementProfile) {
		t.Fatalf("non-workspace marked op err = %v, want ErrInvalidManagementProfile", err)
	}
	nonBoolDoc := `{
	  "openapi": "3.1.0",
	  "paths": {
	    "/api/v1/workspaces/{workspace_id}/networks": {
	      "get": {"operationId": "listNetworks", "x-meshtransit-api-key": "yes"}
	    }
	  }
	}`
	if _, err := openapi.APIKeyAllowedOperationsFromDocument([]byte(nonBoolDoc)); !errors.Is(err, openapi.ErrInvalidManagementProfile) {
		t.Fatalf("non-bool extension err = %v, want ErrInvalidManagementProfile", err)
	}
	nullFlagDoc := `{
	  "openapi": "3.1.0",
	  "paths": {
	    "/api/v1/workspaces/{workspace_id}/networks": {
	      "get": {"operationId": "listNetworks", "x-meshtransit-api-key": null}
	    }
	  }
	}`
	if _, err := openapi.APIKeyAllowedOperationsFromDocument([]byte(nullFlagDoc)); !errors.Is(err, openapi.ErrInvalidManagementProfile) {
		t.Fatalf("null extension err = %v, want ErrInvalidManagementProfile", err)
	}
}

// The flag and the API key bearer travel together: a marked operation that
// does not name the scheme, or a scheme on an unmarked one, is drift.
func TestAPIKeyAllowlistRequiresFlagAndSchemeTogether(t *testing.T) {
	t.Parallel()
	for name, operation := range map[string]string{
		"flag without scheme": `{"operationId": "op", "x-meshtransit-api-key": true, "security": [{"accountSessionBearer": []}]}`,
		"scheme without flag": `{"operationId": "op", "security": ` + either + `}`,
		"scheme, flag false":  `{"operationId": "op", "x-meshtransit-api-key": false, "security": ` + either + `}`,
	} {
		doc := `{"openapi": "3.1.0", "paths": {"/api/v1/workspaces/{workspace_id}/x": {"get": ` + operation + `}}}`
		if _, err := openapi.APIKeyAllowedOperationsFromDocument([]byte(doc)); !errors.Is(err, openapi.ErrInvalidManagementProfile) {
			t.Errorf("%s: error = %v, want ErrInvalidManagementProfile", name, err)
		}
	}
}

// The released contract opens exactly the operations reviewed for keys.
func TestAPIKeyAllowlistOfTheCompiledContract(t *testing.T) {
	t.Parallel()
	ops, err := openapi.APIKeyAllowedOperations()
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(ops))
	for _, op := range ops {
		got = append(got, op.OperationID)
	}
	want := []string{
		"revokeAPIKey", "listWorkspaceAuditEvents", "exportWorkspaceAuditEvents", "listWorkspaceMembers", "listConsoleNetworkSummaries",
		"getConsoleNetwork", "listAccessGraph", "explainActivePolicy", "listConsoleDevices", "getConsoleDevice",
		"listEnrollmentKeys", "createEnrollmentKey", "revokeEnrollmentKey", "getActivePolicy",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("operations open to API keys = %v, want %v", got, want)
	}
}

// Exactly the two Enrollment key writes need a key that may write; a write
// mark on an operation not open to keys is refused.
func TestAPIKeyWriteOperationsOfTheCompiledContract(t *testing.T) {
	t.Parallel()
	ops, err := openapi.APIKeyAllowedOperations()
	if err != nil {
		t.Fatal(err)
	}
	var writes []string
	for _, op := range ops {
		if op.Write {
			writes = append(writes, op.OperationID)
		}
	}
	if !slices.Equal(writes, []string{"createEnrollmentKey", "revokeEnrollmentKey"}) {
		t.Fatalf("operations a read-only key may not use = %v", writes)
	}
	for name, operation := range map[string]string{
		"write without the key mark": `{"operationId": "op", "x-meshtransit-api-key-write": true, ` +
			`"security": [{"accountSessionBearer": []}]}`,
		"write not a boolean": `{"operationId": "op", "x-meshtransit-api-key": true, ` +
			`"x-meshtransit-api-key-write": "yes", "security": ` + either + `}`,
	} {
		doc := `{"openapi": "3.1.0", "paths": {"/api/v1/workspaces/{workspace_id}/x": {"post": ` + operation + `}}}`
		if _, err := openapi.APIKeyAllowedOperationsFromDocument([]byte(doc)); !errors.Is(err, openapi.ErrInvalidManagementProfile) {
			t.Errorf("%s: error = %v, want ErrInvalidManagementProfile", name, err)
		}
	}
}
