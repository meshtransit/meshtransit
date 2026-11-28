package openapi

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
)

const (
	// #nosec G101 -- OpenAPI extension property name, not a credential.
	apiKeyExtensionName       = "x-meshtransit-api-key"
	workspaceScopedPathPrefix = "/api/v1/workspaces/{workspace_id}/"
	maximumAPIKeyAllowedOps   = 512
)

// APIKeyOperation identifies one OpenAPI operation explicitly marked
// "x-meshtransit-api-key": true in the compiled management contract.
type APIKeyOperation struct {
	Method       string
	PathTemplate string
	OperationID  string
}

var apiKeyContractMethods = map[string]string{
	"get":    http.MethodGet,
	"post":   http.MethodPost,
	"put":    http.MethodPut,
	"patch":  http.MethodPatch,
	"delete": http.MethodDelete,
}

// APIKeyAllowedOperations returns the deterministic allowlist derived from the
// compiled bearer management contract. Operations without "x-meshtransit-api-key": true
// are denied by default.
func APIKeyAllowedOperations() ([]APIKeyOperation, error) {
	return APIKeyAllowedOperationsFromDocument([]byte(managementV1Contract))
}

// APIKeyAllowedOperationsFromDocument extracts and validates every operation
// marked "x-meshtransit-api-key": true from a bearer OpenAPI document.
func APIKeyAllowedOperationsFromDocument(raw []byte) ([]APIKeyOperation, error) {
	document, err := managementObject(raw)
	if err != nil || string(document["openapi"]) != `"3.1.0"` {
		return nil, ErrInvalidManagementProfile
	}
	paths, err := managementObject(document["paths"])
	if err != nil {
		return nil, ErrInvalidManagementProfile
	}
	allowed := make([]APIKeyOperation, 0, 16)
	for pathTemplate, rawItem := range paths {
		ops, err := extractPathAPIKeyOperations(pathTemplate, rawItem)
		if err != nil {
			return nil, err
		}
		allowed = append(allowed, ops...)
	}
	if len(allowed) > maximumAPIKeyAllowedOps {
		return nil, ErrInvalidManagementProfile
	}
	sort.Slice(allowed, func(left, right int) bool {
		if allowed[left].PathTemplate != allowed[right].PathTemplate {
			return allowed[left].PathTemplate < allowed[right].PathTemplate
		}
		return allowed[left].Method < allowed[right].Method
	})
	return allowed, nil
}

func extractPathAPIKeyOperations(pathTemplate string, rawItem json.RawMessage) ([]APIKeyOperation, error) {
	item, err := managementObject(rawItem)
	if err != nil {
		return nil, ErrInvalidManagementProfile
	}
	var allowed []APIKeyOperation
	for lowerMethod, rawOperation := range item {
		httpMethod, ok := apiKeyContractMethods[lowerMethod]
		if !ok {
			continue
		}
		operation, err := managementObject(rawOperation)
		if err != nil {
			return nil, ErrInvalidManagementProfile
		}
		rawFlag, present := operation[apiKeyExtensionName]
		if !present {
			continue
		}
		if strings.TrimSpace(string(rawFlag)) == "null" {
			return nil, ErrInvalidManagementProfile
		}
		var enabled bool
		if err := json.Unmarshal(rawFlag, &enabled); err != nil {
			return nil, ErrInvalidManagementProfile
		}
		if !enabled {
			continue
		}
		var operationID string
		if err := json.Unmarshal(operation["operationId"], &operationID); err != nil || operationID == "" {
			return nil, ErrInvalidManagementProfile
		}
		if !validAPIKeyPathTemplate(pathTemplate) {
			return nil, ErrInvalidManagementProfile
		}
		allowed = append(allowed, APIKeyOperation{
			Method:       httpMethod,
			PathTemplate: pathTemplate,
			OperationID:  operationID,
		})
	}
	return allowed, nil
}

func validAPIKeyPathTemplate(pathTemplate string) bool {
	if !strings.HasPrefix(pathTemplate, workspaceScopedPathPrefix) {
		return false
	}
	for _, seg := range strings.Split(strings.TrimPrefix(pathTemplate, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}
