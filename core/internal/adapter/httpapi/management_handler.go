package httpapi

import (
	"context"
	"errors"
	"net/http"
	"time"

	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/platform/ratelimit"
)

const (
	workspaceRenameOperation                  = "workspace_rename"
	workspaceMembersReadOperation             = "workspace_members_read"
	workspaceRoleAssignOperation              = "workspace_role_assign"
	workspaceRoleRevokeOperation              = "workspace_role_revoke"
	workspaceCreateOperation                  = "workspace_create"
	sessionWorkspaceListOperation             = "session_workspace_list"
	sessionWorkspaceSwitchOperation           = "session_workspace_switch"
	shareTargetResolveOperation               = "share_target_resolve"
	networkCreateOperation                    = "network_create"
	deviceRevokeOperation                     = "device_revoke"
	policyPublishOperation                    = "policy_publish"
	policySimulateOperation                   = "policy_simulate"
	policyReadOperation                       = "policy_read"
	policyKubernetesAccessOperation           = "policy_kubernetes_access_read"
	policyExplainOperation                    = "policy_explain"
	accessGraphListOperation                  = "access_graph_list"
	policyApprovalRequestOperation            = "policy_approval_request"
	policyApprovalListOperation               = "policy_approval_list"
	policyApprovalGetOperation                = "policy_approval_get"
	policyApprovalApproveOperation            = "policy_approval_approve"
	resourceCreateOperation                   = "resource_create"
	resourceGetOperation                      = "resource_get"
	resourceListOperation                     = "resource_list"
	resourceGroupCreateOperation              = "resource_group_create"
	resourceGroupGetOperation                 = "resource_group_get"
	resourceGroupListOperation                = "resource_group_list"
	resourceSuspendOperation                  = "resource_suspend"
	resourceResumeOperation                   = "resource_resume"
	resourceDeleteOperation                   = "resource_delete"
	resourceGroupSuspendOperation             = "resource_group_suspend"
	resourceGroupResumeOperation              = "resource_group_resume"
	resourceGroupDeleteOperation              = "resource_group_delete"
	resourceRebindPreviewOperation            = "resource_rebind_preview"
	resourceRebindOperation                   = "resource_rebind"
	resourceGroupReplacePreviewOperation      = "resource_group_replace_preview"
	resourceGroupReplaceOperation             = "resource_group_replace"
	resourceAuthorityChangePreviewOperation   = "resource_authority_change_preview"
	resourceAuthorityChangeRequestOperation   = "resource_authority_change_request"
	resourceAuthorityChangeConfirmOperation   = "resource_authority_change_confirm"
	shareOfferCreateOperation                 = "share_offer_create"
	shareOfferGetOperation                    = "share_offer_get"
	shareOfferListOperation                   = "share_offer_list"
	shareOfferAcceptOperation                 = "share_offer_accept"
	shareOfferRejectOperation                 = "share_offer_reject"
	shareOfferRevokeOperation                 = "share_offer_revoke"
	shareContractRevokeOperation              = "share_contract_revoke"
	shareContractActivateOperation            = "share_contract_activate"
	shareContractGetOperation                 = "share_contract_get"
	shareContractServiceNamesGetOperation     = "share_contract_service_names_get"
	shareContractServiceNamesReplaceOperation = "share_contract_service_names_replace"
	shareContractServiceNameUseOperation      = "share_contract_service_name_use"
	unknownManagementOperation                = "unknown"
	maximumManagementBodyBytes                = 64 * 1024
	maximumManagementRequests                 = 4096
	minimumManagementTimeout                  = 100 * time.Millisecond
	maximumManagementTimeout                  = 30 * time.Second
)

var (
	// ErrInvalidManagementHandler reports missing dependencies or unsafe limits.
	ErrInvalidManagementHandler = errors.New("invalid management handler")
)

// ServeHTTP exposes the versioned management API without accepting browser cookies.
func (handler *ManagementHandler) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	if handler != nil && handler.displayCodes != nil {
		translated, err := handler.displayCodes.translate(request)
		if err != nil {
			handler.writeEntryUnavailable(response, err)
			return
		}
		request = translated
	}
	handler.serveHTTP(response, request, nil)
}

// writeEntryUnavailable answers a request that could not be read before
// routing, such as a failed display code lookup.
func (handler *ManagementHandler) writeEntryUnavailable(response http.ResponseWriter, cause error) {
	correlationID, err := handler.correlationIDs.NewID()
	if err != nil || !correlationID.IsValid() {
		http.Error(response, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	handler.logger.Warn("display code lookup failed", "error_code", "display_code_lookup_failure",
		"correlation_id", correlationID.String(), "busy", errors.Is(cause, errDisplayCodeBusy))
	setManagementSecurityHeaders(response.Header(), correlationID)
	writeManagementError(context.Background(), handler.logger, response, correlationID, managementError{
		Status: http.StatusServiceUnavailable, Code: "temporarily_unavailable",
		Message: "the request could not be routed; try again", Retryable: true,
	})
}

// A private browser admission verifies its own transport/proof and uses these
// same resource contracts. Nil preserves the existing Bearer-only entry point.
func (handler *ManagementHandler) serveHTTP(
	response http.ResponseWriter,
	request *http.Request,
	browser *browserManagementAdmission,
) {
	if handler == nil || response == nil || request == nil || request.URL == nil ||
		handler.sessions == nil || handler.revocations == nil || handler.policies == nil ||
		handler.policyCompiler == nil ||
		handler.policyExplainer == nil ||
		handler.policySimulator == nil ||
		handler.idempotency == nil ||
		handler.rateSubjects == nil || handler.rateLimiter == nil ||
		!handler.sourcePolicy.IsValid() || !handler.sessionPolicy.IsValid() ||
		handler.correlationIDs == nil || handler.logger == nil || handler.telemetry == nil {
		if response != nil {
			http.Error(response, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		}
		return
	}
	correlationID, err := handler.correlationIDs.NewID()
	if err != nil || !correlationID.IsValid() {
		http.Error(response, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	setManagementSecurityHeaders(response.Header(), correlationID)
	operation := unknownManagementOperation
	resultCode := "internal_failure"
	apiKeyID := ""
	startedAt := time.Now()
	defer func() {
		handler.telemetry.observe(operation, resultCode, time.Since(startedAt))
		attrs := []any{
			"operation", operation,
			"result", resultCode,
			"correlation_id", correlationID.String(),
			"duration_ms", time.Since(startedAt).Milliseconds(),
		}
		if apiKeyID != "" {
			attrs = append(attrs, "api_key_id", apiKeyID)
		}
		handler.logger.InfoContext(request.Context(), "management request completed", attrs...)
	}()

	select {
	case handler.slots <- struct{}{}:
		handler.telemetry.requestOpened()
		defer func() {
			<-handler.slots
			handler.telemetry.requestClosed()
		}()
	default:
		resultCode = "capacity_unavailable"
		writeManagementError(request.Context(), handler.logger, response, correlationID, managementError{
			Status: http.StatusServiceUnavailable, Code: resultCode,
			Message: "request capacity is temporarily unavailable", Retryable: true,
		})
		return
	}

	workspaceRenamePath, workspaceRenameMatched := parseWorkspaceRenamePath(request)
	devicePath, deviceMatched := parseDeviceRevokePath(request)
	policyPath, policyMatched := parsePolicyPublishPath(request)
	policySimulationPath, policySimulationMatched := parsePolicySimulationPath(request)
	policyReadPath, policyReadMatched := parseActivePolicyPath(request)
	policyKubernetesAccessPathValue, policyKubernetesAccessMatched := parsePolicyKubernetesAccessPath(request)
	policyApprovalPath, policyApprovalMatched := parsePolicyApprovalPath(request)
	accessGraphPath, accessGraphMatched := parseAccessGraphExplainPath(request)
	accessGraphListPath, accessGraphListMatched := parseAccessGraphListPath(request)
	resourcePath, resourceMatched := parseResourceManagementPath(request)
	sharingPath, sharingMatched := parseResourceSharingPath(request)
	workspaceRolePath, workspaceRoleMatched := parseWorkspaceRolePath(request)
	workspaceCollectionMatched := isWorkspaceCollectionPath(request)
	networkCollectionPath, networkCollectionMatched := parseNetworkCollectionPath(request)
	sessionWorkspaceMethod, sessionWorkspaceMatched := sessionWorkspaceRoute(request)
	shareTargetPath, shareTargetMatched := parseShareTargetPath(request)
	aliasRangePath, aliasRangeMatched := parseNetworkAliasRangePath(request)
	deviceLifetimePath, deviceLifetimeMatched := parseNetworkDeviceLifetimePath(request)
	addressUsageScope, addressUsageMatched := parseNetworkAddressUsagePath(request)
	summaryPath, summaryMatched := parseNetworkSummaryPath(request)
	networkItemScope, networkItemMatched := parseNetworkItemPath(request)
	auditEventPath, auditEventMatched := parseAuditEventListPath(request)
	auditExportPath, auditExportMatched := parseAuditEventExportPath(request)
	guardrailPathValue, guardrailMatched := parseGuardrailPath(request)
	interchangePathValue, interchangeMatched := parseInterchangePath(request)
	connectionLogPathValue, connectionLogMatched := parseConnectionLogPath(request)
	deviceGroupPathValue, deviceGroupMatched := parseDeviceGroupPath(request)
	sitePathValue, siteMatched := parseSitePath(request)
	exitPoolPathValue, exitPoolMatched := parseExitPoolPath(request)
	kubernetesPathValue, kubernetesMatched := parseKubernetesClusterPath(request)
	dnsZonePathValue, dnsZoneMatched := parseDNSZonePath(request)
	identityCatalogPathValue, identityCatalogMatched := parseIdentityCatalogPath(request)
	deviceLifecyclePathValue, deviceLifecycleMatched := parseDeviceLifecyclePath(request)
	memberLifecyclePathValue, memberLifecycleMatched := parseMemberLifecyclePath(request)
	networkMemberPathValue, networkMemberMatched := parseNetworkMemberPath(request)
	enrollmentKeyPathValue, enrollmentKeyMatched := parseEnrollmentKeyPath(request)
	apiKeyPathValue, apiKeyMatched := parseAPIKeyPath(request)
	deviceReadPathValue, deviceReadMatched := parseDeviceReadPath(request)
	// GET of one Device is a read, never the rename path's 405.
	deviceLifecycleMatched = deviceLifecycleMatched && !deviceReadMatched
	invitationPathValue, invitationMatched := parseInvitationPath(request)
	if !deviceMatched && !policyMatched && !policySimulationMatched && !policyApprovalMatched &&
		!accessGraphMatched && !accessGraphListMatched && !resourceMatched && !sharingMatched && !policyReadMatched && !policyKubernetesAccessMatched && !workspaceRenameMatched &&
		!workspaceRoleMatched && !workspaceCollectionMatched && !networkCollectionMatched && !sessionWorkspaceMatched &&
		!shareTargetMatched && !aliasRangeMatched && !deviceLifetimeMatched && !addressUsageMatched && !summaryMatched && !networkItemMatched && !auditEventMatched &&
		!auditExportMatched && !guardrailMatched && !interchangeMatched && !connectionLogMatched && !deviceGroupMatched && !siteMatched && !exitPoolMatched &&
		!kubernetesMatched && !dnsZoneMatched && !identityCatalogMatched &&
		!deviceLifecycleMatched && !memberLifecycleMatched && !networkMemberMatched && !invitationMatched &&
		!enrollmentKeyMatched && !apiKeyMatched && !deviceReadMatched {
		resultCode = "not_found"
		writeManagementError(request.Context(), handler.logger, response, correlationID, managementError{
			Status: http.StatusNotFound, Code: resultCode,
			Message: "the requested resource is unavailable",
		})
		return
	}
	if workspaceRenameMatched {
		operation = workspaceRenameOperation
	} else if workspaceRoleMatched {
		operation = workspaceRolePath.operation()
	} else if workspaceCollectionMatched {
		operation = workspaceCreateOperation
	} else if networkCollectionMatched {
		operation = networkCreateOperation
	} else if sessionWorkspaceMatched && sessionWorkspaceMethod == http.MethodGet {
		operation = sessionWorkspaceListOperation
	} else if sessionWorkspaceMatched {
		operation = sessionWorkspaceSwitchOperation
	} else if shareTargetMatched {
		operation = shareTargetResolveOperation
	} else if aliasRangeMatched {
		operation = aliasRangePath.operation()
	} else if deviceLifetimeMatched {
		operation = deviceLifetimePath.operation()
	} else if addressUsageMatched {
		operation = networkAddressUsageReadOperation
	} else if summaryMatched {
		operation = summaryPath.operation()
	} else if networkItemMatched {
		operation = networkItemOperation(request.Method)
	} else if auditEventMatched {
		operation = auditEventListOperation
	} else if auditExportMatched {
		operation = auditEventExportOperation
	} else if guardrailMatched {
		operation = guardrailPathValue.operation(request.Method)
	} else if interchangeMatched {
		operation = interchangePathValue.operation(request.Method)
	} else if connectionLogMatched {
		operation = connectionLogPathValue.operation
	} else if deviceGroupMatched {
		operation = deviceGroupPathValue.operation()
	} else if siteMatched {
		operation = sitePathValue.operation
	} else if exitPoolMatched {
		operation = exitPoolPathValue.operation
	} else if kubernetesMatched {
		operation = kubernetesPathValue.operation
	} else if dnsZoneMatched {
		operation = dnsZonePathValue.operation
	} else if identityCatalogMatched {
		operation = identityCatalogPathValue.operation()
	} else if deviceLifecycleMatched {
		operation = deviceLifecyclePathValue.operation()
	} else if memberLifecycleMatched {
		operation = memberLifecyclePathValue.operation()
	} else if networkMemberMatched {
		operation = networkMemberPathValue.operation()
	} else if enrollmentKeyMatched {
		operation = enrollmentKeyPathValue.operation()
	} else if apiKeyMatched {
		operation = apiKeyPathValue.operation(request.Method)
	} else if deviceReadMatched {
		operation = deviceReadPathValue.operation()
	} else if invitationMatched {
		operation = invitationPathValue.operation()
	} else if deviceMatched {
		operation = deviceRevokeOperation
	} else if policyMatched {
		operation = policyPublishOperation
	} else if policySimulationMatched {
		operation = policySimulateOperation
	} else if policyReadMatched {
		operation = policyReadOperation
	} else if policyKubernetesAccessMatched {
		operation = policyKubernetesAccessOperation
	} else if policyApprovalMatched {
		operation = policyApprovalPath.operation(request.Method)
	} else if accessGraphMatched {
		operation = policyExplainOperation
	} else if accessGraphListMatched {
		operation = accessGraphListOperation
	} else if sharingMatched {
		operation = sharingPath.operation(request.Method)
	} else {
		operation = resourcePath.operation(request.Method)
	}
	// The public bearer API serves only its compiled contract's operations;
	// every other route stays the Console's, answered before any
	// authentication or store read, and before a wrong method could name it.
	if browser == nil && handler.bearerDocumentOnly &&
		!handler.bearerRoutes.serves(request.Method, request.URL.EscapedPath()) {
		resultCode = "not_found"
		writeManagementError(request.Context(), handler.logger, response, correlationID, managementError{
			Status: http.StatusNotFound, Code: resultCode, Message: "the requested resource is unavailable",
		})
		return
	}
	allowedMethod := http.MethodPost
	if policyReadMatched || policyKubernetesAccessMatched || accessGraphListMatched || auditEventMatched ||
		auditExportMatched || deviceReadMatched {
		allowedMethod = http.MethodGet
	} else if policyApprovalMatched {
		allowedMethod = policyApprovalPath.allowedMethod(request.Method)
	} else if resourceMatched {
		allowedMethod = resourcePath.allowedMethod(request.Method)
	} else if sharingMatched {
		allowedMethod = sharingPath.allowedMethod(request.Method)
	} else if workspaceRoleMatched {
		allowedMethod = workspaceRolePath.allowedMethod()
	} else if sessionWorkspaceMatched {
		allowedMethod = sessionWorkspaceMethod
	} else if shareTargetMatched {
		allowedMethod = http.MethodGet
	} else if aliasRangeMatched {
		allowedMethod = aliasRangePath.allowedMethod(request.Method)
	} else if deviceLifetimeMatched {
		allowedMethod = deviceLifetimePath.allowedMethod(request.Method)
	} else if addressUsageMatched {
		allowedMethod = http.MethodGet
	} else if summaryMatched {
		allowedMethod = http.MethodGet
	} else if networkItemMatched {
		allowedMethod = networkItemMethods.allowedMethod(request.Method)
	} else if guardrailMatched {
		allowedMethod = guardrailPathValue.allowedMethod(request.Method)
	} else if interchangeMatched {
		allowedMethod = interchangePathValue.allowedMethod(request.Method)
	} else if connectionLogMatched {
		allowedMethod = connectionLogPathValue.methods.allowedMethod(request.Method)
	} else if deviceGroupMatched {
		allowedMethod = deviceGroupPathValue.methods.allowedMethod(request.Method)
	} else if siteMatched {
		allowedMethod = sitePathValue.methods.allowedMethod(request.Method)
	} else if exitPoolMatched {
		allowedMethod = exitPoolPathValue.methods.allowedMethod(request.Method)
	} else if kubernetesMatched {
		allowedMethod = kubernetesPathValue.methods.allowedMethod(request.Method)
	} else if dnsZoneMatched {
		allowedMethod = dnsZonePathValue.methods.allowedMethod(request.Method)
	} else if identityCatalogMatched {
		allowedMethod = identityCatalogPathValue.methods.allowedMethod(request.Method)
	} else if networkMemberMatched {
		allowedMethod = networkMemberPathValue.methods.allowedMethod(request.Method)
	} else if enrollmentKeyMatched {
		allowedMethod = enrollmentKeyPathValue.methods.allowedMethod(request.Method)
	} else if apiKeyMatched {
		allowedMethod = apiKeyPathValue.methods.allowedMethod(request.Method)
	} else if invitationMatched {
		allowedMethod = invitationPathValue.methods.allowedMethod(request.Method)
	} else if deviceLifecycleMatched {
		allowedMethod = deviceLifecyclePathValue.methods.allowedMethod(request.Method)
	} else if workspaceRenameMatched {
		allowedMethod = workspaceRenameMethods.allowedMethod(request.Method)
	}
	if allowedMethod == "" || request.Method != allowedMethod {
		if policyApprovalMatched && policyApprovalPath.isCollection() {
			response.Header().Set("Allow", http.MethodGet+", "+http.MethodPost)
		} else if policyApprovalMatched && policyApprovalPath.isAction() {
			response.Header().Set("Allow", http.MethodPost)
		} else if policyApprovalMatched {
			response.Header().Set("Allow", http.MethodGet)
		} else if resourceMatched && resourcePath.isCollection() {
			response.Header().Set("Allow", http.MethodGet+", "+http.MethodPost)
		} else if resourceMatched && resourcePath.isAction() {
			response.Header().Set("Allow", http.MethodPost)
		} else if sharingMatched && sharingPath.isCollection() {
			response.Header().Set("Allow", http.MethodGet+", "+http.MethodPost)
		} else if sharingMatched && sharingPath.isAction() {
			response.Header().Set("Allow", http.MethodPost)
		} else if sharingMatched {
			response.Header().Set("Allow", http.MethodGet)
		} else if identityCatalogMatched {
			response.Header().Set("Allow", identityCatalogPathValue.methods.header())
		} else if deviceGroupMatched {
			response.Header().Set("Allow", deviceGroupPathValue.methods.header())
		} else if siteMatched {
			response.Header().Set("Allow", sitePathValue.methods.header())
		} else if exitPoolMatched {
			response.Header().Set("Allow", exitPoolPathValue.methods.header())
		} else if kubernetesMatched {
			response.Header().Set("Allow", kubernetesPathValue.methods.header())
		} else if dnsZoneMatched {
			response.Header().Set("Allow", dnsZonePathValue.methods.header())
		} else if guardrailMatched {
			response.Header().Set("Allow", guardrailPathValue.methods.header())
		} else if interchangeMatched {
			response.Header().Set("Allow", interchangePathValue.methods.header())
		} else if connectionLogMatched {
			response.Header().Set("Allow", connectionLogPathValue.methods.header())
		} else if enrollmentKeyMatched {
			response.Header().Set("Allow", enrollmentKeyPathValue.methods.header())
		} else if apiKeyMatched {
			response.Header().Set("Allow", apiKeyPathValue.methods.header())
		} else if invitationMatched {
			response.Header().Set("Allow", invitationPathValue.methods.header())
		} else if networkMemberMatched {
			response.Header().Set("Allow", networkMemberPathValue.methods.header())
		} else if deviceLifecycleMatched {
			response.Header().Set("Allow", deviceLifecyclePathValue.methods.header())
		} else if workspaceRenameMatched {
			response.Header().Set("Allow", workspaceRenameMethods.header())
		} else if aliasRangeMatched {
			response.Header().Set("Allow", aliasRangeMethods.header())
		} else if deviceLifetimeMatched {
			response.Header().Set("Allow", deviceLifetimeMethods.header())
		} else {
			response.Header().Set("Allow", allowedMethodOrGet(resourceMatched, allowedMethod))
		}
		resultCode = "method_not_allowed"
		writeManagementError(request.Context(), handler.logger, response, correlationID, managementError{
			Status: http.StatusMethodNotAllowed, Code: resultCode,
			Message: "the request method is not allowed",
		})
		return
	}

	ctx, cancel := context.WithTimeout(request.Context(), handler.timeout)
	defer cancel()
	request = request.WithContext(ctx)
	source, sourceErr := handler.clientIPs.Resolve(request)
	if sourceErr != nil {
		resultCode = "invalid_request"
		writeManagementError(ctx, handler.logger, response, correlationID, *invalidManagementRequest())
		return
	}
	sourceBudget := continuationBudget{
		response: response, kind: ratelimit.SubjectSource, raw: source.String(), policy: handler.sourcePolicy,
	}
	if limitErr := handler.enforceAdmittedRateLimit(ctx, browser, sourceBudget); limitErr != nil {
		resultCode = limitErr.Code
		writeManagementError(ctx, handler.logger, response, correlationID, *limitErr)
		return
	}
	var session accountsession.Session
	var authenticationErr error
	if browser == nil {
		session, authenticationErr = handler.authenticate(ctx, request)
	} else {
		session, authenticationErr = browser.authenticate(ctx, request)
	}
	if authenticationErr != nil {
		classified := classifyAuthenticationError(authenticationErr)
		resultCode = classified.Code
		writeManagementError(ctx, handler.logger, response, correlationID, classified)
		return
	}
	handler.refundAuthenticated(ctx, sourceBudget)
	if session.IsAPIKey() {
		if id, ok := session.APIKeyID(); ok {
			apiKeyID = id.String()
		}
		if apiKeyErr := handler.enforceAPIKeyAdmission(ctx, response, request, browser, session); apiKeyErr != nil {
			resultCode = apiKeyErr.Code
			writeManagementError(ctx, handler.logger, response, correlationID, *apiKeyErr)
			return
		}
		ctx = accountsession.WithActorCredential(ctx, session)
		request = request.WithContext(ctx)
	} else if limitErr := handler.enforceAdmittedRateLimit(ctx, browser, continuationBudget{
		response: response, kind: ratelimit.SubjectAccountSession, raw: session.ID().String(), policy: handler.sessionPolicy,
	}); limitErr != nil {
		resultCode = limitErr.Code
		writeManagementError(ctx, handler.logger, response, correlationID, *limitErr)
		return
	}
	if workspaceRenameMatched {
		resultCode = handler.renameWorkspace(ctx, response, request, correlationID, workspaceRenamePath, session)
		return
	}
	if workspaceRoleMatched {
		resultCode = handler.handleWorkspaceRoles(ctx, response, request, correlationID, workspaceRolePath, session)
		return
	}
	if workspaceCollectionMatched {
		resultCode = handler.createWorkspace(ctx, response, request, correlationID, session)
		return
	}
	if networkCollectionMatched {
		resultCode = handler.createNetwork(ctx, response, request, correlationID, networkCollectionPath, session)
		return
	}
	if sessionWorkspaceMatched {
		resultCode = handler.handleSessionWorkspace(ctx, response, request, correlationID, session)
		return
	}
	if shareTargetMatched {
		resultCode = handler.resolveShareTarget(ctx, response, correlationID, shareTargetPath, session)
		return
	}
	if aliasRangeMatched {
		resultCode = handler.handleNetworkAliasRanges(ctx, response, request, correlationID, aliasRangePath, session)
		return
	}
	if deviceLifetimeMatched {
		resultCode = handler.handleNetworkDeviceLifetime(ctx, response, request, correlationID, deviceLifetimePath,
			session)
		return
	}
	if addressUsageMatched {
		resultCode = handler.readNetworkAddressUsage(ctx, response, correlationID, addressUsageScope, session)
		return
	}
	if summaryMatched {
		resultCode = handler.readNetworkSummaries(ctx, response, request, correlationID, summaryPath, session)
		return
	}
	if networkItemMatched {
		resultCode = handler.handleNetworkItem(ctx, response, request, correlationID, networkItemScope, session)
		return
	}
	if auditEventMatched {
		resultCode = handler.listAuditEvents(ctx, response, request, correlationID, auditEventPath, session)
		return
	}
	if auditExportMatched {
		resultCode = handler.exportAuditEvents(ctx, response, request, correlationID, auditExportPath, session)
		return
	}
	if guardrailMatched {
		resultCode = handler.handleGuardrails(ctx, response, request, correlationID, guardrailPathValue, session)
		return
	}
	if interchangeMatched {
		resultCode = handler.handleInterchanges(ctx, response, request, correlationID, interchangePathValue, session)
		return
	}
	if connectionLogMatched {
		resultCode = handler.handleConnectionLogs(ctx, response, request, correlationID, connectionLogPathValue, session)
		return
	}
	if deviceGroupMatched {
		resultCode = handler.handleDeviceGroups(ctx, response, request, correlationID, deviceGroupPathValue, session)
		return
	}
	if siteMatched {
		resultCode = handler.handleSites(ctx, response, request, correlationID, sitePathValue, session)
		return
	}
	if exitPoolMatched {
		resultCode = handler.handleExitPools(ctx, response, request, correlationID, exitPoolPathValue, session)
		return
	}
	if kubernetesMatched {
		resultCode = handler.handleKubernetesClusters(ctx, response, request, correlationID, kubernetesPathValue,
			session)
		return
	}
	if dnsZoneMatched {
		resultCode = handler.handleDNSZones(ctx, response, request, correlationID, dnsZonePathValue, session)
		return
	}
	if identityCatalogMatched {
		resultCode = handler.handleIdentityCatalog(ctx, response, request, correlationID, identityCatalogPathValue,
			session)
		return
	}
	if deviceLifecycleMatched {
		resultCode = handler.handleDeviceLifecycle(ctx, response, request, correlationID, deviceLifecyclePathValue,
			session)
		return
	}
	if memberLifecycleMatched {
		resultCode = handler.handleMemberLifecycle(ctx, response, request, correlationID, memberLifecyclePathValue,
			session)
		return
	}
	if networkMemberMatched {
		resultCode = handler.handleNetworkMembers(ctx, response, request, correlationID, networkMemberPathValue,
			session)
		return
	}
	if invitationMatched {
		resultCode = handler.handleInvitations(ctx, response, request, correlationID, invitationPathValue, session)
		return
	}
	if enrollmentKeyMatched {
		resultCode = handler.handleEnrollmentKeys(ctx, response, request, correlationID, enrollmentKeyPathValue,
			session)
		return
	}
	if deviceReadMatched {
		resultCode = handler.handleDeviceReads(ctx, response, request, correlationID, deviceReadPathValue, session)
		return
	}
	if apiKeyMatched {
		resultCode = handler.handleAPIKeys(ctx, response, request, correlationID, apiKeyPathValue, session,
			browser != nil)
		return
	}
	if policyMatched {
		resultCode = handler.publishPolicy(ctx, managementPolicyRequest{
			response: response, request: request, correlationID: correlationID,
			path: policyPath, session: session, browser: browser,
		})
		return
	}
	if policySimulationMatched {
		resultCode = handler.simulatePolicy(ctx, managementPolicySimulationRequest{
			response: response, request: request, correlationID: correlationID,
			path: policySimulationPath, session: session, browser: browser,
		})
		return
	}
	if policyReadMatched {
		resultCode = handler.readActivePolicy(ctx, response, correlationID, policyReadPath, session)
		return
	}
	if policyKubernetesAccessMatched {
		resultCode = handler.readPolicyKubernetesAccess(ctx, response, correlationID,
			policyKubernetesAccessPathValue, session)
		return
	}
	if policyApprovalMatched {
		resultCode = handler.handlePolicyApproval(
			ctx, response, request, correlationID, policyApprovalPath, session, browser,
		)
		return
	}
	if accessGraphListMatched {
		resultCode = handler.listAccessGraph(ctx, response, request, correlationID, accessGraphListPath, session)
		return
	}
	if accessGraphMatched {
		resultCode = handler.explainPolicy(ctx, managementAccessGraphRequest{
			response: response, request: request, correlationID: correlationID,
			path: accessGraphPath, session: session, browser: browser,
		})
		return
	}
	if resourceMatched {
		if browser != nil {
			admitted, _ := browserResourceSharingOperation(request)
			if !admitted {
				resultCode = "not_found"
				writeManagementError(ctx, handler.logger, response, correlationID, managementError{
					Status: http.StatusNotFound, Code: resultCode,
					Message: "the requested resource is unavailable",
				})
				return
			}
		}
		resultCode = handler.handleResourceManagement(
			ctx, response, request, correlationID, resourcePath, session, browser,
		)
		return
	}
	if sharingMatched {
		if browser != nil {
			admitted, _ := browserResourceSharingOperation(request)
			if !admitted {
				resultCode = "not_found"
				writeManagementError(ctx, handler.logger, response, correlationID, managementError{
					Status: http.StatusNotFound, Code: resultCode,
					Message: "the requested resource is unavailable",
				})
				return
			}
		}
		resultCode = handler.handleResourceSharing(
			ctx, response, request, correlationID, sharingPath, session, browser,
		)
		return
	}
	command, commandErr := handler.decodeDeviceRevokeCommand(response, request, devicePath, session)
	if commandErr != nil {
		resultCode = commandErr.Code
		writeManagementError(ctx, handler.logger, response, correlationID, *commandErr)
		return
	}
	if err := browser.validate(ctx); err != nil {
		classified := classifyAuthenticationError(err)
		resultCode = classified.Code
		writeManagementError(ctx, handler.logger, response, correlationID, classified)
		return
	}
	result, revokeErr := handler.revocations.Revoke(ctx, command)
	if revokeErr != nil {
		classified := classifyRevocationError(revokeErr)
		resultCode = classified.Code
		writeManagementError(ctx, handler.logger, response, correlationID, classified)
		return
	}
	if !resultMatchesManagementCommand(result, command) {
		resultCode = "internal_failure"
		writeManagementError(ctx, handler.logger, response, correlationID, managementError{
			Status: http.StatusInternalServerError, Code: resultCode,
			Message: "the request could not be completed",
		})
		return
	}

	resultCode = "success"
	response.Header().Set("ETag", strongVersionETag(result.DeviceVersion()))
	writeManagementJSON(ctx, handler.logger, response, http.StatusOK, revokeDeviceResponse{
		Data: revokedDevice{
			DeviceID:          result.NodeID().String(),
			State:             "revoked",
			DeviceVersion:     result.DeviceVersion(),
			SessionGeneration: result.SessionGeneration(),
			NetworkRevision:   result.NetworkRevision(),
			InventoryRevision: result.InventoryRevision(),
		},
		CorrelationID: correlationID.String(),
	})
}
