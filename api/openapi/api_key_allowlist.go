package openapi

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
)

const (
	// #nosec G101 -- OpenAPI extension property name, not a credential.
	apiKeyExtensionName = "x-meshtransit-api-key"
	// apiKeyWriteExtensionName marks an operation open to keys that changes
	// things: only a key that may write uses it (schema 329).
	// #nosec G101 -- OpenAPI extension property name, not a credential.
	apiKeyWriteExtensionName  = "x-meshtransit-api-key-write"
	apiKeyBearerScheme        = "apiKeyBearer"
	workspaceScopedPathPrefix = "/api/v1/workspaces/{workspace_id}/"
	maximumAPIKeyAllowedOps   = 512
)

// APIKeyOperation identifies one OpenAPI operation explicitly marked
// "x-meshtransit-api-key": true in the compiled management contract.
type APIKeyOperation struct {
	Method       string
	PathTemplate string
	OperationID  string
	// Write: only a key that may write uses this operation.
	Write bool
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
		enabled, err := apiKeyMarked(operation)
		if err != nil || enabled != operationAllowsAPIKeyBearer(operation) {
			return nil, ErrInvalidManagementProfile
		}
		write, err := apiKeyFlag(operation, apiKeyWriteExtensionName)
		if err != nil || (write && !enabled) {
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
			Write:        write,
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

// apiKeyMarked reads "x-meshtransit-api-key": absent is false; anything but
// a JSON boolean is an error.
func apiKeyMarked(operation map[string]json.RawMessage) (bool, error) {
	return apiKeyFlag(operation, apiKeyExtensionName)
}

// apiKeyFlag reads one boolean extension: absent is false; anything but a
// JSON boolean is an error.
func apiKeyFlag(operation map[string]json.RawMessage, name string) (bool, error) {
	rawFlag, present := operation[name]
	if !present {
		return false, nil
	}
	if strings.TrimSpace(string(rawFlag)) == "null" {
		return false, ErrInvalidManagementProfile
	}
	var enabled bool
	if err := json.Unmarshal(rawFlag, &enabled); err != nil {
		return false, ErrInvalidManagementProfile
	}
	return enabled, nil
}

// operationAllowsAPIKeyBearer reports whether the operation's security names
// the API key bearer; the allowlist requires it exactly on marked operations.
func operationAllowsAPIKeyBearer(operation map[string]json.RawMessage) bool {
	var security []map[string]json.RawMessage
	if json.Unmarshal(operation["security"], &security) != nil {
		return false
	}
	for _, requirement := range security {
		if _, present := requirement[apiKeyBearerScheme]; present {
			return true
		}
	}
	return false
}
