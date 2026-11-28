package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"meshtransit.net/core/internal/adapter/oidc"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/identity/oidcauth"
	"meshtransit.net/core/internal/domain/publicid"
	"meshtransit.net/core/internal/domain/workspace"
	"meshtransit.net/core/internal/platform/ratelimit"
)

const (
	// AccountSessionStepUpStartPath begins forced interactive re-authentication.
	AccountSessionStepUpStartPath = "/auth/v1/session/step-up/start"
	maximumStepUpStartBodyBytes   = 256
)

// BrowserStepUpStarter initiates one forced interactive IdP re-authentication.
type BrowserStepUpStarter interface {
	StartStepUp(
		context.Context, oidcauth.Route, accountsession.Session,
		workspace.ID, oidcauth.StepUpOperationKind,
	) (oidcauth.StartResult, error)
}

// BrowserStepUpCompleter completes one step-up callback without minting a Session.
type BrowserStepUpCompleter interface {
	CompleteStepUp(
		context.Context, oidcauth.CallbackCommand,
		accountsession.Session, oidcauth.StepUpOperationKind,
	) (oidcauth.StepUpResult, error)
}

type stepUpStartRequest struct {
	Operation   string `json:"operation"`
	WorkspaceID string `json:"workspace_id"`
}

type stepUpStartData struct {
	AuthorizationURL string `json:"authorization_url"`
	StepUpID         string `json:"step_up_id"`
	ExpiresAt        string `json:"expires_at"`
}

type stepUpStartEnvelope struct {
	Data          stepUpStartData `json:"data"`
	CorrelationID string          `json:"correlation_id"`
}

// validBrowserStepUpStartResponse permits only __Host-mt_pre_auth and
// __Host-mt_step_up Set-Cookie headers with strict host-only attributes, never __Host-mt_session.
func validBrowserStepUpStartResponse(header http.Header) bool {
	if header == nil {
		return false
	}
	cookies := header.Values("Set-Cookie")
	if len(cookies) != 2 {
		return false
	}
	var sawPreAuth, sawStepUp bool
	for _, raw := range cookies {
		parsed, err := http.ParseSetCookie(raw)
		if err != nil || !validStepUpStartCookieAttrs(parsed) {
			return false
		}
		switch parsed.Name {
		case oidc.PreAuthCookieName:
			if sawPreAuth || parsed.Value == "" {
				return false
			}
			sawPreAuth = true
		case oidc.StepUpCookieName:
			if sawStepUp || parsed.Value != "v1" {
				return false
			}
			sawStepUp = true
		default:
			return false
		}
	}
	if !sawPreAuth || !sawStepUp {
		return false
	}
	withoutCookies := header.Clone()
	withoutCookies.Del("Set-Cookie")
	return pristineBrowserManagementResponse(withoutCookies)
}

func validStepUpStartCookieAttrs(cookie *http.Cookie) bool {
	return cookie != nil && cookie.Secure && cookie.HttpOnly &&
		cookie.Path == "/" && cookie.Domain == "" &&
		cookie.SameSite == http.SameSiteLaxMode &&
		cookie.MaxAge >= 1 && cookie.MaxAge <= 300
}

func (browser *BrowserManagement) startStepUp(
	ctx context.Context,
	response *browserManagementResponse,
	request *http.Request,
	admission *browserManagementAdmission,
) error {
	if nilContinuationDependency(browser.stepUpStarter) || !browser.stepUpRoute.IsValid() {
		return ErrBrowserManagementRefused
	}
	correlationID, err := browser.management.correlationIDs.NewID()
	if err != nil || !correlationID.IsValid() {
		return ErrBrowserManagementUnavailable
	}
	setManagementSecurityHeaders(response.header, correlationID)
	response.header.Set("Cache-Control", "no-store")
	if !validJSONContentType(singleHeader(request.Header, "Content-Type")) || request.URL.RawQuery != "" {
		writeManagementError(ctx, browser.management.logger, response, correlationID, *invalidManagementRequest())
		return nil
	}
	session, admitted, err := browser.admitStepUpStart(ctx, response, request, admission, correlationID)
	if err != nil || !admitted {
		return err
	}
	return browser.executeStepUpStart(ctx, response, request, session, correlationID)
}

func (browser *BrowserManagement) admitStepUpStart(
	ctx context.Context,
	response *browserManagementResponse,
	request *http.Request,
	admission *browserManagementAdmission,
	correlationID publicid.ID,
) (accountsession.Session, bool, error) {
	address, err := browser.management.clientIPs.Resolve(request)
	if err != nil {
		writeManagementError(ctx, browser.management.logger, response, correlationID, *invalidManagementRequest())
		return accountsession.Session{}, false, nil
	}
	sourceBudget := continuationBudget{
		response: response, kind: ratelimit.SubjectSource,
		raw:    "browser-session-step-up-start-source/v1\x00" + browser.deploymentID.String() + "\x00" + address.String(),
		policy: browser.management.sourcePolicy,
	}
	if limitErr := browser.management.enforceAdmittedRateLimit(ctx, admission, sourceBudget); limitErr != nil {
		writeManagementError(ctx, browser.management.logger, response, correlationID, *limitErr)
		return accountsession.Session{}, false, nil
	}
	session, err := admission.authenticate(ctx, request)
	if err != nil {
		admission.hasSession = false
		writeManagementError(ctx, browser.management.logger, response, correlationID, classifyAuthenticationError(err))
		return accountsession.Session{}, false, nil
	}
	if session.IsAPIKey() {
		admission.hasSession = false
		writeManagementError(ctx, browser.management.logger, response, correlationID, classifyAuthenticationError(accountsession.ErrUnauthenticated))
		return accountsession.Session{}, false, nil
	}
	browser.management.refundAuthenticated(ctx, sourceBudget)
	sessionBudget := continuationBudget{
		response: response, kind: ratelimit.SubjectAccountSession,
		raw:    "browser-session-step-up-start-session/v1\x00" + browser.deploymentID.String() + "\x00" + session.ID().String(),
		policy: browser.management.sessionPolicy,
	}
	if limitErr := browser.management.enforceAdmittedRateLimit(ctx, admission, sessionBudget); limitErr != nil {
		writeManagementError(ctx, browser.management.logger, response, correlationID, *limitErr)
		return accountsession.Session{}, false, nil
	}
	if err := admission.validateFresh(ctx, time.Second); err != nil {
		return accountsession.Session{}, false, ErrBrowserManagementUnavailable
	}
	return session, true, nil
}

func (browser *BrowserManagement) executeStepUpStart(
	ctx context.Context,
	response *browserManagementResponse,
	request *http.Request,
	session accountsession.Session,
	correlationID publicid.ID,
) error {
	opKind, workspaceID, err := decodeStepUpStartBody(response, request)
	if err != nil {
		writeManagementError(ctx, browser.management.logger, response, correlationID, *invalidManagementRequest())
		return nil
	}
	result, err := browser.stepUpStarter.StartStepUp(ctx, browser.stepUpRoute, session, workspaceID, opKind)
	if err != nil {
		writeManagementError(ctx, browser.management.logger, response, correlationID, classifyStepUpStartError(err))
		return nil
	}
	now := browser.clock.Now()
	if !result.IsValid() || !result.AuthorizationRequest().IsStepUp() ||
		!loginAuthorizationMatchesRoute(result.AuthorizationRequest().Location(), browser.stepUpRoute) {
		return ErrBrowserManagementUnavailable
	}
	preAuthCookie, err := oidc.PreAuthResponseCookie(result, now)
	stepUpCookie, err2 := oidc.StepUpResponseCookie(result, now)
	if err != nil || err2 != nil {
		return ErrBrowserManagementUnavailable
	}
	response.header.Add("Set-Cookie", preAuthCookie.String())
	response.header.Add("Set-Cookie", stepUpCookie.String())
	writeManagementJSON(ctx, browser.management.logger, response, http.StatusOK, stepUpStartEnvelope{
		Data: stepUpStartData{
			AuthorizationURL: result.AuthorizationRequest().Location(),
			StepUpID:         result.Created().TransactionID().String(),
			ExpiresAt:        result.Created().ExpiresAt().UTC().Format(time.RFC3339),
		},
		CorrelationID: correlationID.String(),
	})
	return nil
}

func decodeStepUpStartBody(
	response http.ResponseWriter,
	request *http.Request,
) (oidcauth.StepUpOperationKind, workspace.ID, error) {
	if request.Body == nil {
		return "", workspace.ID{}, ErrBrowserManagementRefused
	}
	limited := http.MaxBytesReader(response, request.Body, maximumStepUpStartBodyBytes)
	decoder := json.NewDecoder(limited)
	decoder.DisallowUnknownFields()
	var body stepUpStartRequest
	if err := decoder.Decode(&body); err != nil {
		return "", workspace.ID{}, ErrBrowserManagementRefused
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return "", workspace.ID{}, ErrBrowserManagementRefused
	}
	opKind, err := oidcauth.ParseStepUpOperationKind(body.Operation)
	wsID, err2 := workspace.ParseID(body.WorkspaceID)
	if err != nil || err2 != nil {
		return "", workspace.ID{}, ErrBrowserManagementRefused
	}
	return opKind, wsID, nil
}

func classifyStepUpStartError(err error) managementError {
	switch {
	case errors.Is(err, oidcauth.ErrStepUpRejected):
		return managementError{
			Status: http.StatusForbidden, Code: "forbidden",
			Message: "step-up authentication is not authorized",
		}
	case errors.Is(err, oidcauth.ErrInvalidStepUp):
		return *invalidManagementRequest()
	default:
		return managementError{
			Status: http.StatusServiceUnavailable, Code: "service_unavailable",
			Message: "step-up authentication is temporarily unavailable",
		}
	}
}

func (completion *LoginCompletion) completeStepUp(
	ctx context.Context,
	response http.ResponseWriter,
	request *http.Request,
	command oidcauth.CallbackCommand,
) (LoginCompletionOutcome, error) {
	if nilContinuationDependency(completion.options.StepUp) ||
		nilContinuationDependency(completion.options.StepUpSessions) {
		return LoginCompletionInvalid, ErrInvalidLoginCompletion
	}
	sessionToken, err := readBrowserSessionCookie(request.Header)
	if err != nil {
		return LoginCompletionInvalid, ErrInvalidLoginCompletion
	}
	session, err := completion.options.StepUpSessions.Authenticate(ctx, sessionToken)
	if err != nil || !session.IsValid() || session.IsAPIKey() ||
		session.DeploymentID() != completion.options.Admission.options.CSRF.Route().DeploymentID() {
		return LoginCompletionInvalid, ErrInvalidLoginCompletion
	}
	result, err := completion.options.StepUp.CompleteStepUp(ctx, command, session, oidcauth.StepUpCreateAPIKey)
	if err != nil || ctx.Err() != nil {
		safeErr := safeStepUpCompletionError(errors.Join(err, ctx.Err()))
		if errors.Is(safeErr, ErrInvalidLoginCompletion) {
			return LoginCompletionInvalid, safeErr
		}
		return LoginCompletionUnavailable, safeErr
	}
	gate := completion.options.Admission
	if !result.IsLiveAt(gate.options.Clock.Now()) {
		return LoginCompletionInvalid, ErrInvalidLoginCompletion
	}
	binding, err := callbackRouteFingerprint(result.Route())
	if err != nil || binding != gate.options.Capsule.binding {
		return LoginCompletionInvalid, ErrInvalidLoginCompletion
	}
	return completion.deliverStepUpResponse(ctx, response, request, result)
}

func (completion *LoginCompletion) deliverStepUpResponse(
	ctx context.Context,
	response http.ResponseWriter,
	request *http.Request,
	result oidcauth.StepUpResult,
) (LoginCompletionOutcome, error) {
	body := []byte(`{"error":{"code":"login_unavailable","message":"login could not be completed"}}`)
	status, outcome := http.StatusForbidden, LoginCompletionNoGrant
	if result.Completed().IsValid() {
		var err error
		body, err = json.Marshal(struct {
			ReturnPath string `json:"return_path"`
		}{ReturnPath: completion.options.ReturnPath})
		if err != nil {
			return LoginCompletionUnavailable, ErrLoginCompletionUnavailable
		}
		status, outcome = http.StatusOK, LoginCompletionIssued
	}
	gate := completion.options.Admission
	releaseAt := gate.options.Clock.Now()
	if gate.options.CSRF.Verify(request.Header, releaseAt) != nil {
		return LoginCompletionInvalid, ErrInvalidLoginCompletion
	}
	if _, err := gate.options.Capsule.Open(ctx, request.Header, releaseAt); err != nil {
		return LoginCompletionInvalid, safeCompletionError(continuationCapsuleError(err))
	}
	header := response.Header()
	if !pristineLoginResponse(header) || !result.IsLiveAt(releaseAt) {
		return LoginCompletionInvalid, ErrInvalidLoginCompletion
	}
	candidate := header.Clone()
	setLoginSecurityHeaders(candidate)
	for _, cookie := range []*http.Cookie{
		oidc.ExpiredPreAuthCookie(), oidc.ExpiredLoginCallbackCookie(), oidc.ExpiredStepUpCookie(),
	} {
		candidate.Add("Set-Cookie", cookie.String())
	}
	if !boundedLoginHeaders(candidate) || ctx.Err() != nil {
		return LoginCompletionInvalid, ErrInvalidLoginCompletion
	}
	clear(header)
	for name, values := range candidate {
		header[name] = values
	}
	response.WriteHeader(status)
	if written, err := response.Write(body); err != nil || written != len(body) {
		return LoginCompletionDeliveryFailed, ErrLoginCompletionDelivery
	}
	return outcome, nil
}

func safeStepUpCompletionError(err error) error {
	switch {
	case errors.Is(err, oidcauth.ErrCommitOutcomeUnknown),
		errors.Is(err, context.Canceled),
		errors.Is(err, context.DeadlineExceeded),
		errors.Is(err, oidcauth.ErrCallbackLimited),
		errors.Is(err, oidcauth.ErrCallbackCleanupFailed),
		errors.Is(err, oidcauth.ErrStepUpUnavailable):
		return safeCompletionError(err)
	case errors.Is(err, oidcauth.ErrStepUpRejected), errors.Is(err, oidcauth.ErrInvalidStepUp):
		return ErrInvalidLoginCompletion
	default:
		return safeCompletionError(err)
	}
}
