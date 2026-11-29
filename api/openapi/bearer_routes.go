package openapi

import (
	"sort"
	"strings"
)

// maximumBearerRoutes bounds the compiled bearer contract.
const maximumBearerRoutes = 512

// BearerRoute is one operation of the compiled bearer management contract.
type BearerRoute struct {
	Method       string
	PathTemplate string
}

// BearerRoutes returns every operation of the compiled bearer management
// contract: the public bearer API serves these and nothing else.
func BearerRoutes() ([]BearerRoute, error) {
	return BearerRoutesFromDocument([]byte(managementV1Contract))
}

// BearerRoutesFromDocument lists and validates every operation of a bearer
// OpenAPI document, sorted by path then method.
func BearerRoutesFromDocument(raw []byte) ([]BearerRoute, error) {
	document, err := managementObject(raw)
	if err != nil || string(document["openapi"]) != `"3.1.0"` {
		return nil, ErrInvalidManagementProfile
	}
	paths, err := managementObject(document["paths"])
	if err != nil {
		return nil, ErrInvalidManagementProfile
	}
	routes := make([]BearerRoute, 0, len(paths)*2)
	for pathTemplate, rawItem := range paths {
		if !validBearerPathTemplate(pathTemplate) {
			return nil, ErrInvalidManagementProfile
		}
		item, err := managementObject(rawItem)
		if err != nil {
			return nil, ErrInvalidManagementProfile
		}
		for lowerMethod := range item {
			if method, ok := apiKeyContractMethods[lowerMethod]; ok {
				routes = append(routes, BearerRoute{Method: method, PathTemplate: pathTemplate})
			}
		}
	}
	if len(routes) == 0 || len(routes) > maximumBearerRoutes {
		return nil, ErrInvalidManagementProfile
	}
	sort.Slice(routes, func(left, right int) bool {
		if routes[left].PathTemplate != routes[right].PathTemplate {
			return routes[left].PathTemplate < routes[right].PathTemplate
		}
		return routes[left].Method < routes[right].Method
	})
	return routes, nil
}

func validBearerPathTemplate(pathTemplate string) bool {
	if !strings.HasPrefix(pathTemplate, "/api/v1/") {
		return false
	}
	for _, segment := range strings.Split(strings.TrimPrefix(pathTemplate, "/"), "/") {
		placeholder := strings.HasPrefix(segment, "{") || strings.HasSuffix(segment, "}")
		if segment == "" || segment == "." || segment == ".." ||
			(placeholder && (len(segment) < 3 || !strings.HasPrefix(segment, "{") || !strings.HasSuffix(segment, "}"))) {
			return false
		}
	}
	return true
}
