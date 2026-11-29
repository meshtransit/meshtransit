package httpapi

import (
	"bytes"
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"meshtransit.net/api/openapi"
	"meshtransit.net/core/internal/domain/deployment"
	"meshtransit.net/core/internal/domain/identity"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/identity/apikey"
	"meshtransit.net/core/internal/domain/node/revocation"
	"meshtransit.net/core/internal/domain/publicid"
	"meshtransit.net/core/internal/domain/workspace"
	"meshtransit.net/core/internal/platform/ratelimit"
)

type apiKeyAuthFunc func(context.Context, apikey.Token) (accountsession.Session, error)

func (fn apiKeyAuthFunc) Authenticate(ctx context.Context, token apikey.Token) (accountsession.Session, error) {
	return fn(ctx, token)
}

func apiKeySessionFixture(t *testing.T, keyID apikey.ID, wsID, principalID string) accountsession.Session {
	t.Helper()
	return apiKeySessionWithAccess(t, keyID, wsID, principalID, true)
}

func apiKeySessionWithAccess(t *testing.T, keyID apikey.ID, wsID, principalID string,
	mayWrite bool) accountsession.Session {
	t.Helper()
	depID, _ := deployment.ParseID("01890f00-0000-7000-8000-000000000001")
	pID, _ := identity.ParsePrincipalID(principalID)
	sessID, _ := accountsession.ParseID("01890f00-0000-7000-8000-000000000841")
	subID, _ := accountsession.ParseIdentitySubjectID("01890f00-0000-7000-8000-000000000611")
	wID, _ := workspace.ParseID(wsID)
	now := time.Date(2026, time.November, 28, 12, 0, 0, 0, time.UTC)
	exp := now.Add(24 * time.Hour)
	sess, err := accountsession.NewSession(accountsession.Params{
		ID: sessID, Kind: accountsession.KindAPIKey, APIKeyID: publicid.ID(keyID), APIKeyMayWrite: mayWrite,
		DeploymentID: depID, PrincipalID: pID, IdentitySubjectID: subID,
		LoginWorkspaceID: wID, HasLoginWorkspace: true,
		AuthenticationTime: now.Add(-time.Minute), ACR: "urn:meshtransit:test", AMR: []string{"pwd"},
		Version: 1, PrincipalAuthorityGeneration: 1, AccountSessionGeneration: 1,
		ProviderGeneration: 1, DeploymentRecoveryEpoch: 7,
		IdleExpiresAt: exp, AbsoluteExpiresAt: exp,
	})
	if err != nil {
		t.Fatalf("NewSession(api_key) error = %v", err)
	}
	return sess
}

func TestManagementHandlerAPIKeyAuthAndAuditContext(t *testing.T) {
	t.Parallel()

	keyID, _ := apikey.ParseID("01890f00-0000-7000-8000-000000000950")
	tok, _ := apikey.GenerateToken(keyID)
	rawToken := tok.Encoded()
	sess := apiKeySessionFixture(t, keyID, managementWorkspaceID(), "01890f00-0000-7000-8000-000000000401")
	allowlist, err := NewAPIKeyAllowlist([]openapi.APIKeyOperation{{
		Method:       http.MethodPost,
		PathTemplate: "/api/v1/workspaces/{workspace_id}/networks/{network_id}/devices/{device_id}/actions/revoke",
		OperationID:  "revokeDevice",
	}})
	if err != nil {
		t.Fatalf("NewAPIKeyAllowlist() error = %v", err)
	}
	var logBuf bytes.Buffer
	var gotCredKind accountsession.Kind
	var gotCredID publicid.ID
	var hasCred bool
	handler := buildAPIKeyTestHandler(t, apiKeyTestHandlerConfig{
		apiKeys:   apiKeyAuthFunc(func(context.Context, apikey.Token) (accountsession.Session, error) { return sess, nil }),
		allowlist: allowlist,
		logger:    slog.New(slog.NewJSONHandler(&logBuf, nil)),
		revoke: func(ctx context.Context, cmd revocation.Command) (revocation.Result, error) {
			gotCredKind, gotCredID, hasCred = accountsession.ActorCredential(ctx)
			return managementResultFixture(t, cmd), nil
		},
	})
	req := newManagementRequest(t, http.MethodPost, validManagementPath(), `{"reason":"compromised"}`)
	req.Header.Set("Authorization", "Bearer "+rawToken)
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK || !hasCred || gotCredKind != accountsession.KindAPIKey || gotCredID != publicid.ID(keyID) {
		t.Fatalf("status=%d hasCred=%t kind=%q id=%v body=%s", resp.Code, hasCred, gotCredKind, gotCredID, resp.Body.String())
	}
	secretPart := strings.Split(rawToken, "_")[2]
	if !strings.Contains(logBuf.String(), keyID.String()) || strings.Contains(logBuf.String(), secretPart) {
		t.Fatalf("log line missing key ID or leaked secret: %s", logBuf.String())
	}
	if count := counterMetricValue(t, handler.MetricsCollector(), "meshtransit_api_key_authentications_total", "authenticated"); count != 1 {
		t.Fatalf("authenticated metric = %v, want 1", count)
	}
}

func TestManagementHandlerAPIKeyAuthFailures(t *testing.T) {
	t.Parallel()

	keyID, _ := apikey.ParseID("01890f00-0000-7000-8000-000000000951")
	tok, _ := apikey.GenerateToken(keyID)
	cases := []struct {
		name       string
		auth       APIKeyAuthenticator
		bearer     string
		wantStatus int
		wantMetric string
	}{
		{name: "nil authenticator fails closed", auth: nil, bearer: tok.Encoded(), wantStatus: http.StatusUnauthorized, wantMetric: "unauthenticated"},
		{name: "malformed mtak1 token", auth: apiKeyAuthFunc(func(context.Context, apikey.Token) (accountsession.Session, error) {
			t.Fatal("authenticator must not be called for malformed token")
			return accountsession.Session{}, nil
		}), bearer: "mtak1_bad", wantStatus: http.StatusUnauthorized, wantMetric: "unauthenticated"},
		{name: "store unavailable", auth: apiKeyAuthFunc(func(context.Context, apikey.Token) (accountsession.Session, error) {
			return accountsession.Session{}, apikey.ErrAuthenticationUnavailable
		}), bearer: tok.Encoded(), wantStatus: http.StatusServiceUnavailable, wantMetric: "unavailable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			handler := buildAPIKeyTestHandler(t, apiKeyTestHandlerConfig{apiKeys: tc.auth})
			req := newManagementRequest(t, http.MethodPost, validManagementPath(), `{"reason":"test"}`)
			req.Header.Set("Authorization", "Bearer "+tc.bearer)
			resp := httptest.NewRecorder()
			handler.ServeHTTP(resp, req)
			if resp.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", resp.Code, tc.wantStatus)
			}
			if got := counterMetricValue(t, handler.MetricsCollector(), "meshtransit_api_key_authentications_total", tc.wantMetric); got != 1 {
				t.Fatalf("metric[%s] = %v, want 1", tc.wantMetric, got)
			}
		})
	}
}

func TestManagementHandlerAPIKeyWorkspaceIsolation(t *testing.T) {
	t.Parallel()

	keyID, _ := apikey.ParseID("01890f00-0000-7000-8000-000000000952")
	tok, _ := apikey.GenerateToken(keyID)
	foreignWS := "01890f00-0000-7000-8000-000000000199"
	sess := apiKeySessionFixture(t, keyID, managementWorkspaceID(), "01890f00-0000-7000-8000-000000000401")
	allowlist, _ := NewAPIKeyAllowlist([]openapi.APIKeyOperation{{
		Method:       http.MethodPost,
		PathTemplate: "/api/v1/workspaces/{workspace_id}/networks/{network_id}/devices/{device_id}/actions/revoke",
		OperationID:  "revokeDevice",
	}})
	revoked := false
	handler := buildAPIKeyTestHandler(t, apiKeyTestHandlerConfig{
		apiKeys:   apiKeyAuthFunc(func(context.Context, apikey.Token) (accountsession.Session, error) { return sess, nil }),
		allowlist: allowlist,
		revoke: func(context.Context, revocation.Command) (revocation.Result, error) {
			revoked = true
			return revocation.Result{}, errors.New("must not be called")
		},
	})
	// Both an allowed operation and a disallowed operation on Workspace B must return 404 (zero IDOR oracle).
	for _, path := range []string{
		"/api/v1/workspaces/" + foreignWS + "/networks/" + managementNetworkID() + "/devices/" + managementDeviceID() + "/actions/revoke",
		"/api/v1/workspaces/" + foreignWS + "/networks/" + managementNetworkID() + "/policy",
	} {
		method := http.MethodPost
		if strings.HasSuffix(path, "/policy") {
			method = http.MethodGet
		}
		req := newManagementRequest(t, method, path, `{"reason":"idor"}`)
		req.Header.Set("Authorization", "Bearer "+tok.Encoded())
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		if resp.Code != http.StatusNotFound || !strings.Contains(resp.Body.String(), `"code":"not_found"`) {
			t.Fatalf("path %s: status=%d body=%s, want 404 not_found", path, resp.Code, resp.Body.String())
		}
	}
	if revoked {
		t.Fatal("downstream handler was called on cross-Workspace API key request")
	}
}

func TestManagementHandlerAPIKeyMultiTierRateLimit(t *testing.T) {
	t.Parallel()

	keyA1, _ := apikey.ParseID("01890f00-0000-7000-8000-000000000961")
	keyA2, _ := apikey.ParseID("01890f00-0000-7000-8000-000000000962")
	keyB1, _ := apikey.ParseID("01890f00-0000-7000-8000-000000000963")
	tokA1, _ := apikey.GenerateToken(keyA1)
	tokA2, _ := apikey.GenerateToken(keyA2)
	tokB1, _ := apikey.GenerateToken(keyB1)
	handler, limiter := buildMultiTierRateLimitHandler(t, map[apikey.ID]accountsession.Session{
		keyA1: apiKeySessionFixture(t, keyA1, managementWorkspaceID(), "01890f00-0000-7000-8000-000000000401"),
		keyA2: apiKeySessionFixture(t, keyA2, managementWorkspaceID(), "01890f00-0000-7000-8000-000000000401"),
		keyB1: apiKeySessionFixture(t, keyB1, managementWorkspaceID(), "01890f00-0000-7000-8000-000000000402"),
	})
	call := func(tok apikey.Token) int {
		req := newManagementRequest(t, http.MethodPost, validManagementPath(), `{"reason":"rate"}`)
		req.Header.Set("Authorization", "Bearer "+tok.Encoded())
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		return resp.Code
	}
	firstA1, secondA1, firstA2 := call(tokA1), call(tokA1), call(tokA2)
	if firstA1 != http.StatusOK || secondA1 != http.StatusOK || firstA2 != http.StatusTooManyRequests {
		t.Fatalf("principal tier statuses = (%d,%d,%d), want (200,200,429)", firstA1, secondA1, firstA2)
	}
	firstB1, secondB1 := call(tokB1), call(tokB1)
	if firstB1 != http.StatusOK || secondB1 != http.StatusTooManyRequests {
		t.Fatalf("workspace tier statuses = (%d,%d), want (200,429)", firstB1, secondB1)
	}
	if limiter.refunds < 3 {
		t.Fatalf("refunds = %d, want >= 3 (earlier tiers refunded on later-tier denial)", limiter.refunds)
	}
}

func buildMultiTierRateLimitHandler(
	t *testing.T,
	sessions map[apikey.ID]accountsession.Session,
) (*ManagementHandler, *multiTierFakeLimiter) {
	t.Helper()
	limiter := newMultiTierFakeLimiter()
	allowlist, _ := NewAPIKeyAllowlist([]openapi.APIKeyOperation{{
		Method:       http.MethodPost,
		PathTemplate: "/api/v1/workspaces/{workspace_id}/networks/{network_id}/devices/{device_id}/actions/revoke",
		OperationID:  "revokeDevice",
	}})
	keyPol, _ := ratelimit.NewPolicy(5, time.Second)
	principalPol, _ := ratelimit.NewPolicy(2, time.Second)
	wsPol, _ := ratelimit.NewPolicy(3, time.Second)
	return buildAPIKeyTestHandler(t, apiKeyTestHandlerConfig{
		apiKeys: apiKeyAuthFunc(func(_ context.Context, tok apikey.Token) (accountsession.Session, error) {
			return sessions[tok.KeyID()], nil
		}),
		allowlist: allowlist, limiter: limiter,
		keyPolicy: keyPol, principalPol: principalPol, workspacePol: wsPol,
		revoke: func(_ context.Context, cmd revocation.Command) (revocation.Result, error) {
			return managementResultFixture(t, cmd), nil
		},
	}), limiter
}

func TestManagementHandlerAPIKeyRouteCatalogExhaustive(t *testing.T) {
	t.Parallel()

	keyID, _ := apikey.ParseID("01890f00-0000-7000-8000-000000000970")
	tok, _ := apikey.GenerateToken(keyID)
	sess := apiKeySessionFixture(t, keyID, managementWorkspaceID(), "01890f00-0000-7000-8000-000000000401")
	handler := buildAPIKeyTestHandler(t, apiKeyTestHandlerConfig{
		apiKeys: apiKeyAuthFunc(func(context.Context, apikey.Token) (accountsession.Session, error) { return sess, nil }),
	})
	ws, netID, itemID := managementWorkspaceID(), managementNetworkID(), managementDeviceID()
	catalog := managementRouteCatalogEntries(ws, netID, itemID)
	assertEveryServeHTTPRouteParserCovered(t, catalog)

	compiled, err := defaultAPIKeyAllowlist()
	if err != nil {
		t.Fatal(err)
	}
	marked := 0
	for _, entry := range catalog {
		req := newManagementRequest(t, entry.method, entry.path, `{}`)
		req.Header.Set("Authorization", "Bearer "+tok.Encoded())
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		refused := resp.Code == http.StatusForbidden && strings.Contains(resp.Body.String(), `"code":"api_key_not_allowed"`)
		escaped := strings.SplitN(entry.path, "?", 2)[0]
		if compiled.Allows(entry.method, escaped) {
			// A marked operation passes admission; its own handler decides.
			marked++
			if refused {
				t.Fatalf("marked route %s (%s %s) refused API keys", entry.parser, entry.method, entry.path)
			}
			continue
		}
		if !refused {
			t.Fatalf("catalog route %s (%s %s): status=%d body=%s, want 403 api_key_not_allowed",
				entry.parser, entry.method, entry.path, resp.Code, resp.Body.String())
		}
	}
	if marked == 0 {
		t.Fatal("no catalog route exercised a marked operation")
	}
}

type routeCatalogEntry struct {
	parser string
	method string
	path   string
}

func managementRouteCatalogEntries(ws, netID, id string) []routeCatalogEntry {
	wsBase := "/api/v1/workspaces/" + ws
	netBase := wsBase + "/networks/" + netID
	return []routeCatalogEntry{
		{parser: "parseWorkspaceRenamePath", method: http.MethodPatch, path: wsBase},
		{parser: "parseDeviceRevokePath", method: http.MethodPost, path: netBase + "/devices/" + id + "/actions/revoke"},
		{parser: "parsePolicyPublishPath", method: http.MethodPost, path: netBase + "/policy/actions/publish"},
		{parser: "parsePolicySimulationPath", method: http.MethodPost, path: netBase + "/policy/actions/simulate"},
		{parser: "parseActivePolicyPath", method: http.MethodGet, path: netBase + "/policy"},
		{parser: "parsePolicyKubernetesAccessPath", method: http.MethodGet, path: netBase + "/policy/kubernetes-access?policy_revision=1"},
		{parser: "parsePolicyApprovalPath", method: http.MethodGet, path: netBase + "/policy/approval-requests"},
		{parser: "parseAccessGraphExplainPath", method: http.MethodPost, path: netBase + "/access-graph/actions/explain"},
		{parser: "parseAccessGraphListPath", method: http.MethodGet, path: netBase + "/access-graph"},
		{parser: "parseResourceManagementPath", method: http.MethodGet, path: netBase + "/resources"},
		{parser: "parseResourceSharingPath", method: http.MethodGet, path: netBase + "/share-offers"},
		{parser: "parseWorkspaceRolePath", method: http.MethodGet, path: wsBase + "/members"},
		{parser: "parseAPIKeyPath", method: http.MethodGet, path: wsBase + "/api-keys"},
		{parser: "parseDeviceReadPath", method: http.MethodGet, path: netBase + "/devices"},
		{parser: "parseDeviceReadPath", method: http.MethodGet, path: netBase + "/devices/" + id},
		{parser: "parseAPIKeyPath", method: http.MethodDelete, path: wsBase + "/api-keys/" + id},
		{parser: "parseAPIKeyPath", method: http.MethodGet, path: wsBase + "/members/" + id + "/api-keys"},
		{parser: "isWorkspaceCollectionPath", method: http.MethodPost, path: "/api/v1/workspaces"},
		{parser: "parseNetworkCollectionPath", method: http.MethodPost, path: wsBase + "/networks"},
		{parser: "sessionWorkspaceRoute", method: http.MethodGet, path: SessionWorkspacesPath},
		{parser: "sessionWorkspaceRoute", method: http.MethodPost, path: SessionWorkspacePath},
		{parser: "parseShareTargetPath", method: http.MethodGet, path: netBase + "/share-targets/code"},
		{parser: "parseNetworkAliasRangePath", method: http.MethodGet, path: netBase + "/alias-ranges"},
		{parser: "parseNetworkDeviceLifetimePath", method: http.MethodGet, path: netBase + "/device-lifetime"},
		{parser: "parseNetworkAddressUsagePath", method: http.MethodGet, path: netBase + "/address-usage"},
		{parser: "parseNetworkSummaryPath", method: http.MethodGet, path: wsBase + "/overview"},
		{parser: "parseNetworkItemPath", method: http.MethodGet, path: netBase},
		{parser: "parseAuditEventListPath", method: http.MethodGet, path: wsBase + "/audit-events"},
		{parser: "parseAuditEventExportPath", method: http.MethodGet, path: wsBase + "/audit-exports"},
		{parser: "parseGuardrailPath", method: http.MethodGet, path: wsBase + "/guardrails"},
		{parser: "parseInterchangePath", method: http.MethodGet, path: wsBase + "/interchanges"},
		{parser: "parseConnectionLogPath", method: http.MethodGet, path: wsBase + "/storage-credentials"},
		{parser: "parseDeviceGroupPath", method: http.MethodGet, path: netBase + "/device-groups"},
		{parser: "parseSitePath", method: http.MethodGet, path: netBase + "/sites"},
		{parser: "parseExitPoolPath", method: http.MethodGet, path: netBase + "/exit-pools"},
		{parser: "parseKubernetesClusterPath", method: http.MethodGet, path: netBase + "/kubernetes-clusters"},
		{parser: "parseDNSZonePath", method: http.MethodGet, path: netBase + "/dns/zones"},
		{parser: "parseIdentityCatalogPath", method: http.MethodGet, path: netBase + "/identity-groups"},
		{parser: "parseDeviceLifecyclePath", method: http.MethodPost, path: netBase + "/devices/" + id + "/actions/suspend"},
		{parser: "parseMemberLifecyclePath", method: http.MethodPost, path: wsBase + "/members/" + id + "/actions/suspend"},
		{parser: "parseNetworkMemberPath", method: http.MethodGet, path: netBase + "/members"},
		{parser: "parseEnrollmentKeyPath", method: http.MethodGet, path: netBase + "/enrollment-keys"},
		{parser: "parseInvitationPath", method: http.MethodGet, path: wsBase + "/invitations"},
	}
}

func assertEveryServeHTTPRouteParserCovered(t *testing.T, catalog []routeCatalogEntry) {
	t.Helper()
	covered := make(map[string]bool, len(catalog))
	for _, entry := range catalog {
		covered[entry.parser] = true
	}
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, "management_handler.go", nil, 0)
	if err != nil {
		t.Fatalf("parser.ParseFile() error = %v", err)
	}
	found := map[string]bool{}
	for _, decl := range parsed.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "serveHTTP" {
			continue
		}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			ident, ok := call.Fun.(*ast.Ident)
			if !ok {
				return true
			}
			if (strings.HasPrefix(ident.Name, "parse") && strings.HasSuffix(ident.Name, "Path")) ||
				ident.Name == "isWorkspaceCollectionPath" || ident.Name == "sessionWorkspaceRoute" {
				found[ident.Name] = true
			}
			return true
		})
	}
	if len(found) == 0 {
		t.Fatal("AST scan found zero route parsers in serveHTTP")
	}
	for name := range found {
		if !covered[name] {
			t.Errorf("serveHTTP route parser %s is missing from API key catalog test", name)
		}
	}
}

type apiKeyTestHandlerConfig struct {
	apiKeys      APIKeyAuthenticator
	allowlist    *APIKeyAllowlist
	logger       *slog.Logger
	limiter      ManagementRateLimiter
	keyPolicy    ratelimit.Policy
	principalPol ratelimit.Policy
	workspacePol ratelimit.Policy
	revoke       func(context.Context, revocation.Command) (revocation.Result, error)
	management   APIKeyManager
}

func buildAPIKeyTestHandler(t *testing.T, cfg apiKeyTestHandlerConfig) *ManagementHandler {
	t.Helper()
	opts := validManagementHandlerOptions(t)
	opts.APIKeys = cfg.apiKeys
	opts.APIKeyAllowlist = cfg.allowlist
	opts.APIKeyManagement = cfg.management
	if cfg.logger != nil {
		opts.Logger = cfg.logger
	}
	if cfg.limiter != nil {
		opts.RateLimiter = cfg.limiter
	}
	if cfg.keyPolicy.IsValid() {
		opts.APIKeyRateLimit = cfg.keyPolicy
	}
	if cfg.principalPol.IsValid() {
		opts.APIKeyPrincipalRateLimit = cfg.principalPol
	}
	if cfg.workspacePol.IsValid() {
		opts.APIKeyWorkspaceRateLimit = cfg.workspacePol
	}
	if cfg.revoke != nil {
		opts.Revocations = managementDeviceRevokerFunc(cfg.revoke)
	}
	handler, err := NewManagementHandler(opts)
	if err != nil {
		t.Fatalf("NewManagementHandler() error = %v", err)
	}
	return handler
}

type multiTierFakeLimiter struct {
	mu      sync.Mutex
	used    map[string]int64
	refunds int
}

func newMultiTierFakeLimiter() *multiTierFakeLimiter {
	return &multiTierFakeLimiter{used: map[string]int64{}}
}

func (limiter *multiTierFakeLimiter) Allow(
	_ context.Context, subject ratelimit.Subject, policy ratelimit.Policy,
) (ratelimit.Decision, error) {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	key := string(subject.Kind()) + ":" + subject.DigestString()
	if limiter.used[key] >= policy.Capacity() {
		return ratelimit.NewDecision(false, policy.Capacity(), 0, time.Second)
	}
	limiter.used[key]++
	return ratelimit.NewDecision(true, policy.Capacity(), policy.Capacity()-limiter.used[key], 0)
}

func (limiter *multiTierFakeLimiter) Refund(
	_ context.Context, subject ratelimit.Subject, _ ratelimit.Policy,
) error {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	key := string(subject.Kind()) + ":" + subject.DigestString()
	if limiter.used[key] > 0 {
		limiter.used[key]--
	}
	limiter.refunds++
	return nil
}

func counterMetricValue(t *testing.T, collector prometheus.Collector, metricName, resultLabel string) float64 {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	if err := reg.Register(collector); err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather() error = %v", err)
	}
	for _, family := range families {
		if family.GetName() != metricName {
			continue
		}
		for _, metric := range family.GetMetric() {
			if hasMetricLabel(metric, "result", resultLabel) {
				return metric.GetCounter().GetValue()
			}
		}
	}
	return 0
}

func hasMetricLabel(metric *dto.Metric, name, want string) bool {
	for _, pair := range metric.GetLabel() {
		if pair.GetName() == name && pair.GetValue() == want {
			return true
		}
	}
	return false
}

func TestBrowserCookieRejectsAPIKeyToken(t *testing.T) {
	t.Parallel()

	keyID, _ := apikey.ParseID("01890f00-0000-7000-8000-000000000975")
	tok, _ := apikey.GenerateToken(keyID)
	header := http.Header{}
	header.Add("Cookie", "__Host-meshtransit_session="+tok.Encoded())
	if _, err := readBrowserSessionCookie(header); err == nil {
		t.Fatal("readBrowserSessionCookie accepted mtak1_ token")
	}
}

func TestAPIKeyAllowlistRejectsTraversalAndEncodedSeparators(t *testing.T) {
	t.Parallel()

	allowlist, err := NewAPIKeyAllowlist([]openapi.APIKeyOperation{{
		Method:       http.MethodGet,
		PathTemplate: "/api/v1/workspaces/{workspace_id}/networks/{network_id}/enrollment-keys",
		OperationID:  "listEnrollmentKeys",
	}})
	if err != nil {
		t.Fatalf("NewAPIKeyAllowlist() error = %v", err)
	}
	ws, netID := managementWorkspaceID(), managementNetworkID()
	if !allowlist.Allows(http.MethodGet, "/api/v1/workspaces/"+ws+"/networks/"+netID+"/enrollment-keys") {
		t.Fatal("canonical path was rejected")
	}
	for _, bad := range []string{
		"api/v1/workspaces/" + ws + "/networks/" + netID + "/enrollment-keys",
		"/api/v1/workspaces/" + ws + "/networks/../enrollment-keys",
		"/api/v1/workspaces/" + ws + "/networks/./enrollment-keys",
		"/api/v1/workspaces/" + ws + "%2Fnetworks/" + netID + "/enrollment-keys",
		"/api/v1/workspaces/" + ws + "/networks/" + netID + "%2fextra/enrollment-keys",
	} {
		if allowlist.Allows(http.MethodGet, bad) {
			t.Fatalf("Allows() accepted unsafe path %q", bad)
		}
	}
	if _, err := NewAPIKeyAllowlist([]openapi.APIKeyOperation{{
		Method: http.MethodGet, PathTemplate: "/api/v1/workspaces/{workspace_id}/", OperationID: "trailingSlash",
	}}); err == nil {
		t.Fatal("NewAPIKeyAllowlist() accepted trailing-slash empty segment")
	}
}

// An ID placeholder matches only a canonical public ID: a literal sibling
// such as /devices/summary never inherits the item's mark.
func TestAPIKeyAllowlistIDPlaceholdersTakeIDs(t *testing.T) {
	t.Parallel()
	allowlist, err := NewAPIKeyAllowlist([]openapi.APIKeyOperation{{
		Method: http.MethodGet, OperationID: "getConsoleDevice",
		PathTemplate: "/api/v1/workspaces/{workspace_id}/networks/{network_id}/devices/{device_id}",
	}})
	if err != nil {
		t.Fatal(err)
	}
	base := "/api/v1/workspaces/" + managementWorkspaceID() + "/networks/" + managementNetworkID() + "/devices/"
	if !allowlist.Allows(http.MethodGet, base+managementDeviceID()) {
		t.Fatal("baseline: the marked item is refused")
	}
	for _, segment := range []string{"summary", strings.ToUpper(managementDeviceID()), "01890f00-0000-4000-8000-000000000301"} {
		if allowlist.Allows(http.MethodGet, base+segment) {
			t.Errorf("placeholder matched %q", segment)
		}
	}
}

// A placeholder that is not an ID cannot be opened to keys.
func TestAPIKeyAllowlistRefusesNonIDPlaceholders(t *testing.T) {
	t.Parallel()
	for _, template := range []string{
		"/api/v1/workspaces/{workspace_id}/networks/{network_id}/resources/{resource_id}/actions/{lifecycle_action}",
		"/api/v1/workspaces/{workspace_id}/x/{name}",
		"/api/v1/workspaces/{workspace_id}/x/prefix{key_id}",
	} {
		if _, err := NewAPIKeyAllowlist([]openapi.APIKeyOperation{{Method: http.MethodGet, PathTemplate: template,
			OperationID: "op"}}); !errors.Is(err, ErrInvalidManagementHandler) {
			t.Errorf("%s compiled: %v", template, err)
		}
	}
}

// A key made to read only is refused an operation marked as a write before
// the handler runs; a key that may write gets past admission.
func TestManagementHandlerReadOnlyAPIKeyIsRefusedWrites(t *testing.T) {
	t.Parallel()
	keyID, _ := apikey.ParseID("01890f00-0000-7000-8000-000000000953")
	tok, _ := apikey.GenerateToken(keyID)
	allowlist, _ := NewAPIKeyAllowlist([]openapi.APIKeyOperation{{
		Method:       http.MethodPost,
		PathTemplate: "/api/v1/workspaces/{workspace_id}/networks/{network_id}/devices/{device_id}/actions/revoke",
		OperationID:  "revokeDevice", Write: true,
	}})
	path := "/api/v1/workspaces/" + managementWorkspaceID() + "/networks/" + managementNetworkID() +
		"/devices/" + managementDeviceID() + "/actions/revoke"
	for _, mayWrite := range []bool{false, true} {
		sess := apiKeySessionWithAccess(t, keyID, managementWorkspaceID(), "01890f00-0000-7000-8000-000000000401", mayWrite)
		called := false
		handler := buildAPIKeyTestHandler(t, apiKeyTestHandlerConfig{
			apiKeys:   apiKeyAuthFunc(func(context.Context, apikey.Token) (accountsession.Session, error) { return sess, nil }),
			allowlist: allowlist,
			revoke: func(context.Context, revocation.Command) (revocation.Result, error) {
				called = true
				return revocation.Result{}, errors.New("stub")
			},
		})
		req := newManagementRequest(t, http.MethodPost, path, `{"reason":"rotate"}`)
		req.Header.Set("Authorization", "Bearer "+tok.Encoded())
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		readOnly := resp.Code == http.StatusForbidden && strings.Contains(resp.Body.String(), `"code":"api_key_read_only"`)
		if readOnly == mayWrite || called == !mayWrite {
			t.Fatalf("may write %v: status=%d called=%v body=%s", mayWrite, resp.Code, called, resp.Body.String())
		}
	}
}
