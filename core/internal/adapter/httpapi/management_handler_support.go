package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"meshtransit.net/core/internal/domain/dnsname"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/identity/apikey"
	"meshtransit.net/core/internal/domain/network"
	"meshtransit.net/core/internal/domain/node"
	"meshtransit.net/core/internal/domain/node/revocation"
	"meshtransit.net/core/internal/domain/publicid"
	"meshtransit.net/core/internal/domain/workspace"
	"meshtransit.net/core/internal/platform/ratelimit"
)

func (handler *ManagementHandler) enforceAdmittedRateLimit(
	ctx context.Context,
	admission *browserManagementAdmission,
	budget continuationBudget,
) *managementError {
	if admission == nil {
		return handler.applyRateLimit(ctx, budget.response, budget.kind, budget.raw, budget.policy)
	}
	if err := admission.browser.budget(ctx, budget); err != nil {
		if errors.Is(err, ErrBrowserManagementLimited) {
			return &managementError{Status: http.StatusTooManyRequests, Code: "rate_limited",
				Message: "too many requests", Retryable: true}
		}
		return &managementError{Status: http.StatusServiceUnavailable, Code: "rate_limit_unavailable",
			Message: "request admission is temporarily unavailable", Retryable: true}
	}
	return nil
}

// refundAuthenticated gives back the source token a request spent before
// authenticating, once its session proved valid (TD-CORE-138). The source
// budget is spent first, atomically, so it bounds traffic without a valid
// session exactly as before; a valid session then spends only its own
// budget, so people behind one address (an office NAT) do not share one.
// The refund outlives the request (a client that goes away after being
// authenticated still gets the token back); a lost refund only leaves the
// token spent.
func (handler *ManagementHandler) refundAuthenticated(ctx context.Context, budget continuationBudget) {
	subject, err := handler.rateSubjects.Subject(budget.kind, budget.raw)
	if err != nil {
		return
	}
	refundCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rateLimitRefundTimeout)
	defer cancel()
	_ = handler.rateLimiter.Refund(refundCtx, subject, budget.policy)
}

// rateLimitRefundTimeout bounds giving back one source token.
const rateLimitRefundTimeout = time.Second

func (handler *ManagementHandler) enforceRateLimit(
	ctx context.Context,
	response http.ResponseWriter,
	kind ratelimit.SubjectKind,
	rawSubject string,
	policy ratelimit.Policy,
) *managementError {
	return handler.applyRateLimit(ctx, response, kind, rawSubject, policy)
}

// applyRateLimit spends one token.
func (handler *ManagementHandler) applyRateLimit(
	ctx context.Context,
	response http.ResponseWriter,
	kind ratelimit.SubjectKind,
	rawSubject string,
	policy ratelimit.Policy,
) *managementError {
	subject, err := handler.rateSubjects.Subject(kind, rawSubject)
	if err != nil {
		return &managementError{
			Status: http.StatusInternalServerError, Code: "internal_failure",
			Message: "the request could not be completed",
		}
	}
	decision, err := handler.rateLimiter.Allow(ctx, subject, policy)
	if err != nil || !decision.IsValid() {
		return &managementError{
			Status: http.StatusServiceUnavailable, Code: "rate_limit_unavailable",
			Message: "request admission is temporarily unavailable", Retryable: true,
		}
	}
	setRateLimitHeaders(response.Header(), decision)
	if decision.Allowed() {
		return nil
	}
	return &managementError{
		Status: http.StatusTooManyRequests, Code: "rate_limited",
		Message: "too many requests", Retryable: true,
	}
}

func setRateLimitHeaders(header http.Header, decision ratelimit.Decision) {
	header.Set("RateLimit-Limit", strconv.FormatInt(decision.Limit(), 10))
	header.Set("RateLimit-Remaining", strconv.FormatInt(decision.Remaining(), 10))
	if decision.RetryAfter() <= 0 {
		header.Del("RateLimit-Reset")
		return
	}
	retrySeconds := int64(math.Ceil(decision.RetryAfter().Seconds()))
	header.Set("RateLimit-Reset", strconv.FormatInt(retrySeconds, 10))
	header.Set("Retry-After", strconv.FormatInt(retrySeconds, 10))
}

func (handler *ManagementHandler) authenticate(
	ctx context.Context,
	request *http.Request,
) (accountsession.Session, error) {
	values := request.Header.Values("Authorization")
	if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") ||
		len(values[0]) <= len("Bearer ") || strings.TrimSpace(values[0]) != values[0] {
		return accountsession.Session{}, accountsession.ErrUnauthenticated
	}
	rawToken := strings.TrimPrefix(values[0], "Bearer ")
	if apikey.HasTokenPrefix(rawToken) {
		return handler.authenticateAPIKey(ctx, rawToken)
	}
	token, err := accountsession.ParseToken(rawToken)
	if err != nil {
		return accountsession.Session{}, accountsession.ErrUnauthenticated
	}
	return handler.sessions.Authenticate(ctx, token)
}

func (handler *ManagementHandler) decodeDeviceRevokeCommand(
	response http.ResponseWriter,
	request *http.Request,
	path deviceRevokePath,
	session accountsession.Session,
) (revocation.Command, *managementError) {
	workspaceID, err := workspace.ParseID(path.workspaceID)
	if err != nil {
		return revocation.Command{}, invalidManagementRequest()
	}
	networkID, err := network.ParseID(path.networkID)
	if err != nil {
		return revocation.Command{}, invalidManagementRequest()
	}
	scope, err := network.NewScope(workspaceID, networkID)
	if err != nil {
		return revocation.Command{}, invalidManagementRequest()
	}
	deviceID, err := node.ParseID(path.deviceID)
	if err != nil {
		return revocation.Command{}, invalidManagementRequest()
	}
	expectedVersion, preconditionErr := parseIfMatch(request.Header.Values("If-Match"))
	if preconditionErr != nil {
		return revocation.Command{}, preconditionErr
	}
	rawIdempotencyKey := singleHeader(request.Header, "Idempotency-Key")
	if rawIdempotencyKey == "" {
		return revocation.Command{}, invalidManagementRequest()
	}
	proof, err := handler.idempotency.Proof(rawIdempotencyKey)
	if err != nil {
		return revocation.Command{}, invalidManagementRequest()
	}
	if request.Body == nil || !validJSONContentType(singleHeader(request.Header, "Content-Type")) {
		return revocation.Command{}, invalidManagementRequest()
	}
	var body revokeDeviceRequest
	decoder := json.NewDecoder(http.MaxBytesReader(response, request.Body, maximumManagementBodyBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		return revocation.Command{}, invalidManagementRequest()
	}
	if err := ensureJSONEnd(decoder); err != nil {
		return revocation.Command{}, invalidManagementRequest()
	}
	reason, err := revocation.NewReason(body.Reason)
	if err != nil {
		return revocation.Command{}, invalidManagementRequest()
	}
	command, err := revocation.NewCommand(revocation.CommandParams{
		Scope: scope, NodeID: deviceID, ExpectedVersion: expectedVersion,
		AccountSession: session, Reason: reason, IdempotencyEvidence: proof,
	})
	if err != nil {
		return revocation.Command{}, invalidManagementRequest()
	}
	return command, nil
}

type deviceRevokePath struct {
	workspaceID string
	networkID   string
	deviceID    string
}

func parseDeviceRevokePath(request *http.Request) (deviceRevokePath, bool) {
	if request == nil || request.URL == nil || request.URL.RawQuery != "" || request.URL.RawPath != "" {
		return deviceRevokePath{}, false
	}
	segments := strings.Split(strings.TrimPrefix(request.URL.Path, "/"), "/")
	if len(segments) != 10 || segments[0] != "api" || segments[1] != "v1" ||
		segments[2] != "workspaces" || segments[4] != "networks" ||
		segments[6] != "devices" || segments[8] != "actions" || segments[9] != "revoke" {
		return deviceRevokePath{}, false
	}
	return deviceRevokePath{
		workspaceID: segments[3], networkID: segments[5], deviceID: segments[7],
	}, true
}

func parseIfMatch(values []string) (int64, *managementError) {
	if len(values) == 0 {
		return 0, &managementError{
			Status: http.StatusPreconditionRequired, Code: "precondition_required",
			Message: "a strong version precondition is required",
		}
	}
	if len(values) != 1 || len(values[0]) < 3 || values[0][0] != '"' ||
		values[0][len(values[0])-1] != '"' {
		return 0, invalidManagementRequest()
	}
	value := values[0][1 : len(values[0])-1]
	version, err := strconv.ParseInt(value, 10, 64)
	if err != nil || version <= 0 || version == math.MaxInt64 ||
		values[0] != strongVersionETag(version) {
		return 0, invalidManagementRequest()
	}
	return version, nil
}

func strongVersionETag(version int64) string { return `"` + strconv.FormatInt(version, 10) + `"` }

func singleHeader(header http.Header, name string) string {
	values := header.Values(name)
	if len(values) != 1 {
		return ""
	}
	return values[0]
}

func validJSONContentType(value string) bool {
	mediaType, parameters, err := mime.ParseMediaType(value)
	if err != nil || mediaType != "application/json" {
		return false
	}
	for name, parameter := range parameters {
		if name != "charset" || !strings.EqualFold(parameter, "utf-8") {
			return false
		}
	}
	return true
}

func ensureJSONEnd(decoder *json.Decoder) error {
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("management request contains trailing data")
	}
	return nil
}

func resultMatchesManagementCommand(result revocation.Result, command revocation.Command) bool {
	return result.IsValid() && result.Scope() == command.Scope() &&
		result.NodeID() == command.NodeID() &&
		result.DeviceVersion() == command.ExpectedVersion()+1
}

func invalidManagementRequest() *managementError {
	return &managementError{
		Status: http.StatusBadRequest, Code: "invalid_request",
		Message: "the request is invalid",
	}
}

// PublicCorrelationIDGenerator creates UUIDv7 correlation identities using OS entropy.
type PublicCorrelationIDGenerator struct{}

// NewID returns one server-owned correlation identity.
func (PublicCorrelationIDGenerator) NewID() (publicid.ID, error) {
	id, err := publicid.New()
	if err != nil {
		return publicid.ID{}, fmt.Errorf("generate management correlation id: %w", err)
	}
	return id, nil
}

// managementDNSSuffix is suffix, or the default for the zero value.
func managementDNSSuffix(suffix dnsname.Suffix) dnsname.Suffix {
	if suffix.IsValid() {
		return suffix
	}
	return dnsname.Default()
}
