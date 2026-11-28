package openapi_test

import (
	"errors"
	"net/http"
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

func TestAPIKeyAllowedOperationsFromDocument(t *testing.T) {
	t.Parallel()

	validDoc := `{
	  "openapi": "3.1.0",
	  "paths": {
	    "/api/v1/workspaces/{workspace_id}/networks/{network_id}/enrollment-keys": {
	      "get":  {"operationId": "listEnrollmentKeys", "x-meshtransit-api-key": true},
	      "post": {"operationId": "createEnrollmentKey", "x-meshtransit-api-key": false}
	    },
	    "/api/v1/workspaces/{workspace_id}/networks/{network_id}/policy": {
	      "get":  {"operationId": "getActivePolicy", "x-meshtransit-api-key": true}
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
