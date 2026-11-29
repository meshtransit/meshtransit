package openapi_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"meshtransit.net/api/openapi"
)

func TestBearerRoutesOfTheCompiledContract(t *testing.T) {
	t.Parallel()
	routes, err := openapi.BearerRoutes()
	if err != nil {
		t.Fatal(err)
	}
	has := func(method, path string) bool {
		return slices.Contains(routes, openapi.BearerRoute{Method: method, PathTemplate: path})
	}
	// The audit export is public since V1-80 T3; Console-only routes are not.
	if !has("GET", "/api/v1/workspaces/{workspace_id}/audit-exports") ||
		!has("GET", "/api/v1/workspaces/{workspace_id}/audit-events") {
		t.Fatal("the bearer contract lacks the audit reads")
	}
	if has("POST", "/api/v1/workspaces/{workspace_id}/api-keys") {
		t.Fatal("creating an API key is Console-only, yet in the bearer contract")
	}
	for _, route := range routes {
		if route.Method == "" || route.PathTemplate == "" {
			t.Fatalf("incomplete route %+v", route)
		}
	}
}

func TestBearerRoutesRefuseMalformedDocuments(t *testing.T) {
	t.Parallel()
	for name, document := range map[string]string{
		"not OpenAPI 3.1": `{"openapi":"3.0.0","paths":{"/api/v1/x":{"get":{}}}}`,
		"no routes":       `{"openapi":"3.1.0","paths":{}}`,
		"outside the API": `{"openapi":"3.1.0","paths":{"/auth/v1/x":{"get":{}}}}`,
		"dot segment":     `{"openapi":"3.1.0","paths":{"/api/v1/../x":{"get":{}}}}`,
		"open brace":      `{"openapi":"3.1.0","paths":{"/api/v1/{x":{"get":{}}}}`,
	} {
		if _, err := openapi.BearerRoutesFromDocument([]byte(document)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// Record version 3 names its API key as record fields, beside integrity,
// in both the list and the export (schema 332).
func TestAuditRecordSchemasCarryTheSealedCredential(t *testing.T) {
	t.Parallel()
	raw, err := openapi.ManagementDocument(openapi.ManagementProfileBearerV1)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Count(text, `"actor_credential_id": {`) != 2 {
		t.Fatal("the audit record schemas do not both carry actor_credential_id")
	}
	var document struct {
		Paths map[string]map[string]struct {
			Responses map[string]struct {
				Content map[string]struct {
					Schema json.RawMessage `json:"schema"`
				} `json:"content"`
			} `json:"responses"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	for path, key := range map[string]string{
		"/api/v1/workspaces/{workspace_id}/audit-events":  "records",
		"/api/v1/workspaces/{workspace_id}/audit-exports": "Records",
	} {
		schema := string(document.Paths[path]["get"].Responses["200"].Content["application/json"].Schema)
		var record struct {
			Properties map[string]json.RawMessage `json:"properties"`
		}
		if err := json.Unmarshal([]byte(recordItems(t, schema, key)), &record); err != nil {
			t.Fatal(err)
		}
		if record.Properties["actor_credential_id"] == nil || record.Properties["integrity"] == nil ||
			strings.Contains(string(record.Properties["integrity"]), "actor_credential") {
			t.Errorf("%s: the credential is not a record field", path)
		}
	}
}

// recordItems finds the items schema of the array property named key.
func recordItems(t *testing.T, schema, key string) string {
	t.Helper()
	var node map[string]json.RawMessage
	if err := json.Unmarshal([]byte(schema), &node); err != nil {
		return ""
	}
	var properties map[string]struct {
		Items json.RawMessage `json:"items"`
	}
	if raw, ok := node["properties"]; ok && json.Unmarshal(raw, &properties) == nil {
		if property, ok := properties[key]; ok && property.Items != nil {
			return string(property.Items)
		}
	}
	for _, child := range node {
		if found := recordItems(t, string(child), key); found != "" {
			return found
		}
	}
	return ""
}
