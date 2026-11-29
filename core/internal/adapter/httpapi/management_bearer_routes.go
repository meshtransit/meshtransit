package httpapi

import (
	"strings"

	"meshtransit.net/api/openapi"
)

// bearerRouteTable is every operation of the compiled bearer management
// contract (TD-CORE-166): the public bearer entry point serves these and
// answers 404 to any other route, so a Console-only route added to the
// handler never leaks onto it.
type bearerRouteTable struct {
	rules []apiKeyAllowlistRule
}

func newBearerRouteTable() (*bearerRouteTable, error) {
	routes, err := openapi.BearerRoutes()
	if err != nil {
		return nil, err
	}
	rules := make([]apiKeyAllowlistRule, 0, len(routes))
	for _, route := range routes {
		rules = append(rules, apiKeyAllowlistRule{method: route.Method,
			segments: strings.Split(strings.TrimPrefix(route.PathTemplate, "/"), "/")})
	}
	return &bearerRouteTable{rules: rules}, nil
}

// serves reports whether method and the escaped path name a contract
// operation; malformed or encoded traversal paths never do.
func (table *bearerRouteTable) serves(method, escapedPath string) bool {
	if table == nil || method == "" || !strings.HasPrefix(escapedPath, "/") ||
		containsUnsafePathEncoding(escapedPath) {
		return false
	}
	segments := strings.Split(strings.TrimPrefix(escapedPath, "/"), "/")
	for _, rule := range table.rules {
		if rule.method == method && len(rule.segments) == len(segments) &&
			matchAllowlistSegments(rule.segments, segments) {
			return true
		}
	}
	return false
}
