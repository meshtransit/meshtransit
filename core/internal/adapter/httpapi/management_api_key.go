package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"meshtransit.net/api/openapi"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/identity/apikey"
	"meshtransit.net/core/internal/domain/workspace"
	"meshtransit.net/core/internal/platform/ratelimit"
)

const (
	apiKeyAuthResultAuthenticated   = "authenticated"
	apiKeyAuthResultUnauthenticated = "unauthenticated"
	apiKeyAuthResultUnavailable     = "unavailable"
	apiKeyWorkspaceBudgetMultiplier = 4
	minimumAPIKeyRefillInterval     = 10 * time.Millisecond
	maximumAPIKeyWorkspaceCapacity  = 1_000_000
)

// APIKeyAuthenticator authenticates one opaque personal API key bearer.
type APIKeyAuthenticator interface {
	Authenticate(context.Context, apikey.Token) (accountsession.Session, error)
}

type apiKeyAllowlistRule struct {
	method   string
	segments []string
	write    bool
}

// APIKeyAllowlist matches HTTP requests against operations explicitly marked
// "x-meshtransit-api-key": true in the compiled OpenAPI management contract.
type APIKeyAllowlist struct {
	rules []apiKeyAllowlistRule
}

// NewAPIKeyAllowlist compiles a validated slice of OpenAPI operations into an
// immutable fail-closed matcher.
func NewAPIKeyAllowlist(operations []openapi.APIKeyOperation) (*APIKeyAllowlist, error) {
	rules := make([]apiKeyAllowlistRule, 0, len(operations))
	for _, op := range operations {
		if op.Method == "" || !strings.HasPrefix(op.PathTemplate, "/api/v1/workspaces/{workspace_id}/") {
			return nil, ErrInvalidManagementHandler
		}
		segments := strings.Split(strings.TrimPrefix(op.PathTemplate, "/"), "/")
		for _, segment := range segments {
			// Every placeholder of an operation open to keys is an ID, so it
			// matches a canonical public ID only (fail closed otherwise).
			placeholder := strings.HasPrefix(segment, "{") || strings.HasSuffix(segment, "}")
			if segment == "" || segment == "." || segment == ".." ||
				(placeholder && (!strings.HasPrefix(segment, "{") || !strings.HasSuffix(segment, "_id}"))) {
				return nil, ErrInvalidManagementHandler
			}
		}
		rules = append(rules, apiKeyAllowlistRule{method: op.Method, segments: segments, write: op.Write})
	}
	return &APIKeyAllowlist{rules: rules}, nil
}

func defaultAPIKeyAllowlist() (*APIKeyAllowlist, error) {
	operations, err := openapi.APIKeyAllowedOperations()
	if err != nil {
		return nil, err
	}
	return NewAPIKeyAllowlist(operations)
}

// Allows reports whether method and canonical escaped path match an explicitly
// marked contract operation. Rejects dot-segments, empty segments, and encoded
// path separators or traversal sequences.
func (allowlist *APIKeyAllowlist) Allows(method, escapedPath string) bool {
	allowed, _ := allowlist.Lookup(method, escapedPath)
	return allowed
}

// Lookup is Allows that also reports whether the matched operation writes.
func (allowlist *APIKeyAllowlist) Lookup(method, escapedPath string) (allowed, write bool) {
	if allowlist == nil || len(allowlist.rules) == 0 || method == "" ||
		!strings.HasPrefix(escapedPath, "/") || containsUnsafePathEncoding(escapedPath) {
		return false, false
	}
	segments := strings.Split(strings.TrimPrefix(escapedPath, "/"), "/")
	for _, segment := range segments {
		if segment == "" || segment == "." || segment == ".." {
			return false, false
		}
	}
	for _, rule := range allowlist.rules {
		if rule.method != method || len(rule.segments) != len(segments) {
			continue
		}
		if matchAllowlistSegments(rule.segments, segments) {
			return true, rule.write
		}
	}
	return false, false
}

func containsUnsafePathEncoding(escapedPath string) bool {
	lower := strings.ToLower(escapedPath)
	return strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") ||
		strings.Contains(lower, "%2e") || strings.Contains(lower, "\\")
}

func matchAllowlistSegments(template, actual []string) bool {
	for index, pattern := range template {
		segment := actual[index]
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
		if len(pattern) > 2 && pattern[0] == '{' && pattern[len(pattern)-1] == '}' {
			// An ID placeholder takes only a canonical public ID, so a literal
			// sibling route added later never matches it.
			if strings.HasSuffix(pattern, "_id}") {
				if _, ok := canonicalPublicID(segment); !ok {
					return false
				}
			}
			continue
		}
		if pattern != segment {
			return false
		}
	}
	return true
}

func resolveAPIKeyRatePolicies(
	sessionPolicy, keyPolicy, principalPolicy, workspacePolicy ratelimit.Policy,
) (ratelimit.Policy, ratelimit.Policy, ratelimit.Policy, error) {
	if keyPolicy == (ratelimit.Policy{}) {
		keyPolicy = sessionPolicy
	}
	if principalPolicy == (ratelimit.Policy{}) {
		principalPolicy = sessionPolicy
	}
	if workspacePolicy == (ratelimit.Policy{}) {
		var err error
		workspacePolicy, err = deriveWorkspaceAPIKeyPolicy(sessionPolicy)
		if err != nil {
			return ratelimit.Policy{}, ratelimit.Policy{}, ratelimit.Policy{}, err
		}
	}
	if !keyPolicy.IsValid() || !principalPolicy.IsValid() || !workspacePolicy.IsValid() {
		return ratelimit.Policy{}, ratelimit.Policy{}, ratelimit.Policy{}, ErrInvalidManagementHandler
	}
	return keyPolicy, principalPolicy, workspacePolicy, nil
}

func deriveWorkspaceAPIKeyPolicy(base ratelimit.Policy) (ratelimit.Policy, error) {
	if !base.IsValid() {
		return ratelimit.Policy{}, ErrInvalidManagementHandler
	}
	capacity := maximumAPIKeyWorkspaceCapacity
	if base.Capacity() < maximumAPIKeyWorkspaceCapacity/apiKeyWorkspaceBudgetMultiplier {
		capacity = int(base.Capacity()) * apiKeyWorkspaceBudgetMultiplier
	}
	interval := base.RefillInterval() / apiKeyWorkspaceBudgetMultiplier
	interval = interval.Truncate(time.Millisecond)
	if interval < minimumAPIKeyRefillInterval {
		interval = minimumAPIKeyRefillInterval
	}
	return ratelimit.NewPolicy(capacity, interval)
}

func (handler *ManagementHandler) authenticateAPIKey(
	ctx context.Context,
	rawToken string,
) (accountsession.Session, error) {
	if handler.apiKeys == nil {
		handler.telemetry.observeAPIKeyAuthentication(apiKeyAuthResultUnauthenticated)
		return accountsession.Session{}, accountsession.ErrUnauthenticated
	}
	token, err := apikey.ParseToken(rawToken)
	if err != nil {
		handler.telemetry.observeAPIKeyAuthentication(apiKeyAuthResultUnauthenticated)
		return accountsession.Session{}, accountsession.ErrUnauthenticated
	}
	session, err := handler.apiKeys.Authenticate(ctx, token)
	if err != nil {
		if errors.Is(err, apikey.ErrAuthenticationUnavailable) {
			handler.telemetry.observeAPIKeyAuthentication(apiKeyAuthResultUnavailable)
			return accountsession.Session{}, accountsession.ErrAuthenticationUnavailable
		}
		handler.telemetry.observeAPIKeyAuthentication(apiKeyAuthResultUnauthenticated)
		return accountsession.Session{}, accountsession.ErrUnauthenticated
	}
	if !session.IsAPIKey() {
		handler.telemetry.observeAPIKeyAuthentication(apiKeyAuthResultUnauthenticated)
		return accountsession.Session{}, accountsession.ErrUnauthenticated
	}
	handler.telemetry.observeAPIKeyAuthentication(apiKeyAuthResultAuthenticated)
	return session, nil
}

// enforceAPIKeyAdmission enforces multi-tier rate limiting (key + principal +
// Workspace) before path checks, Workspace isolation (404 on mismatch or
// malformed Workspace segment), and the OpenAPI-driven operation allowlist.
func (handler *ManagementHandler) enforceAPIKeyAdmission(
	ctx context.Context,
	response http.ResponseWriter,
	request *http.Request,
	browser *browserManagementAdmission,
	session accountsession.Session,
) *managementError {
	if browser != nil {
		return &managementError{
			Status: http.StatusUnauthorized, Code: "unauthenticated",
			Message: "authentication is required",
		}
	}
	keyID, hasKeyID := session.APIKeyID()
	loginWorkspaceID, hasLoginWorkspace := session.LoginWorkspaceID()
	if !hasKeyID || !hasLoginWorkspace {
		return &managementError{
			Status: http.StatusUnauthorized, Code: "unauthenticated",
			Message: "authentication is required",
		}
	}
	// Rate-limit on the session's own key/principal/Workspace BEFORE 404/403
	// path checks so probing cannot amplify PostgreSQL lookups unboundedly.
	if limitErr := handler.enforceAPIKeyRateLimits(ctx, response, keyID.String(),
		loginWorkspaceID.String(), session.PrincipalID().String()); limitErr != nil {
		return limitErr
	}
	escapedPath := request.URL.EscapedPath()
	if request.URL.RawPath != "" || !strings.HasPrefix(escapedPath, "/") || containsUnsafePathEncoding(escapedPath) {
		return &managementError{
			Status: http.StatusNotFound, Code: "not_found",
			Message: "the requested resource is unavailable",
		}
	}
	wsScope, pathWorkspaceID, hasValidWorkspace := inspectManagementWorkspacePath(escapedPath)
	if wsScope && (!hasValidWorkspace || pathWorkspaceID != loginWorkspaceID) {
		return &managementError{
			Status: http.StatusNotFound, Code: "not_found",
			Message: "the requested resource is unavailable",
		}
	}
	allowed, write := handler.apiKeyAllowlist.Lookup(request.Method, escapedPath)
	if !wsScope || !hasValidWorkspace || pathWorkspaceID != loginWorkspaceID || !allowed {
		return &managementError{
			Status: http.StatusForbidden, Code: "api_key_not_allowed",
			Message: "API keys are not allowed for this operation",
		}
	}
	// A key made to read only never changes anything; SQL refuses it again.
	if write && !session.APIKeyMayWrite() {
		return &managementError{
			Status: http.StatusForbidden, Code: "api_key_read_only",
			Message: "this API key may only read",
		}
	}
	return nil
}

func (handler *ManagementHandler) enforceAPIKeyRateLimits(
	ctx context.Context,
	response http.ResponseWriter,
	keyID, workspaceID, principalID string,
) *managementError {
	tiers := []continuationBudget{
		{response: response, kind: ratelimit.SubjectAPIKey, raw: keyID, policy: handler.apiKeyPolicy},
		{
			response: response, kind: ratelimit.SubjectAPIKeyPrincipal,
			raw: workspaceID + "\x00" + principalID, policy: handler.apiKeyPrincipalPolicy,
		},
		{
			response: response, kind: ratelimit.SubjectAPIKeyWorkspace,
			raw: workspaceID, policy: handler.apiKeyWorkspacePolicy,
		},
	}
	spent := make([]continuationBudget, 0, len(tiers))
	for _, tier := range tiers {
		if limitErr := handler.applyRateLimit(ctx, tier.response, tier.kind, tier.raw, tier.policy); limitErr != nil {
			for index := len(spent) - 1; index >= 0; index-- {
				handler.refundAuthenticated(ctx, spent[index])
			}
			return limitErr
		}
		spent = append(spent, tier)
	}
	return nil
}

// inspectManagementWorkspacePath reports whether escapedPath targets
// /api/v1/workspaces/{segment}... and whether {segment} is a canonical UUIDv7.
func inspectManagementWorkspacePath(escapedPath string) (isWorkspaceScoped bool, id workspace.ID, validID bool) {
	segments := strings.Split(strings.TrimPrefix(escapedPath, "/"), "/")
	if len(segments) < 4 || segments[0] != "api" || segments[1] != "v1" || segments[2] != "workspaces" {
		return false, workspace.ID{}, false
	}
	parsed, err := workspace.ParseID(segments[3])
	if err != nil || parsed.String() != segments[3] {
		return true, workspace.ID{}, false
	}
	return true, parsed, true
}
