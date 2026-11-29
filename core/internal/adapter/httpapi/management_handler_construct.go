package httpapi

import (
	"errors"
	"log/slog"
	"time"

	"meshtransit.net/core/internal/domain/dnsname"
	"meshtransit.net/core/internal/domain/networksummary"
	"meshtransit.net/core/internal/domain/node/distribution"
	"meshtransit.net/core/internal/domain/policy/compilation"
	"meshtransit.net/core/internal/platform/ratelimit"
)

// ManagementHandler validates public management requests before application use cases.
type ManagementHandler struct {
	sessions                  AccountSessionAuthenticator
	apiKeys                   APIKeyAuthenticator
	apiKeyAllowlist           *APIKeyAllowlist
	apiKeyPolicy              ratelimit.Policy
	apiKeyPrincipalPolicy     ratelimit.Policy
	apiKeyWorkspacePolicy     ratelimit.Policy
	revocations               DeviceRevoker
	policies                  PolicyPublisher
	policyCompiler            PolicyCompiler
	policyExplainer           PolicyExplainer
	accessGraphs              AccessGraphLister
	policySimulator           PolicySimulator
	activePolicies            ActivePolicyReader
	policyKubernetesAccess    compilation.KubernetesAccessReader
	policyKubernetesClustered bool
	workspaceRenames          WorkspaceRenamer
	workspaceRoles            WorkspaceRoleManager
	workspaceCreations        WorkspaceCreator
	sessionWorkspaces         SessionWorkspaceSelector
	shareTargets              ShareTargetResolver
	networkCreations          NetworkCreator
	aliasRanges               NetworkAliasRanges
	deviceLifetimes           NetworkDeviceLifetimes
	addressUsage              NetworkAddressUsage
	networkSummaries          networksummary.Reader
	networkDeletion           NetworkDeletion
	auditHistory              AuditHistoryReader
	auditExports              AuditExporter
	guardrails                GuardrailManager
	interchanges              InterchangeManager
	connectionLogs            ConnectionLogManager
	interchangeTrust          InterchangeRelayTrust
	deviceGroups              DeviceGroupManager
	sites                     SiteManager
	exitPools                 ExitPoolManager
	kubernetesClusters        KubernetesClusterManager
	kubernetesExports         *kubernetesExportSlots
	dnsZones                  DNSZoneManager
	serviceNames              ServiceNameChecker
	offerServiceNames         OfferServiceNameReader
	contractServiceNames      ContractServiceNameManager
	siteRouterObservations    distribution.ObservationLoader
	siteRouterUse             SiteRouterUseCounter
	dnsZoneStatus             DNSZoneStatusCounter
	dnsResolverDevices        DNSResolverDeviceReader
	dnsZoneReceivers          DNSZoneReceiverReader
	exitNodeUse               ExitNodeUseCounter
	countries                 CountryLookup
	identityGroups            IdentityGroupManager
	deviceTags                DeviceTagManager
	deviceLifecycle           DeviceLifecycleManager
	memberLifecycle           MemberLifecycleManager
	networkMembers            NetworkMemberManager
	enrollmentKeys            EnrollmentKeyManager
	apiKeyManager             APIKeyManager
	deviceInventory           SessionDeviceInventory
	bearerDocumentOnly        bool
	bearerRoutes              *bearerRouteTable
	displayCodes              *displayCodeTranslator
	auditExportSlots          chan struct{}
	invitations               InvitationManager
	policyApprovals           PolicyApprovalWorkflow
	policyApprovalCatalog     PolicyApprovalCatalog
	resourceCreations         ResourceCreator
	resourceLifecycles        ResourceLifecycle
	resourceRebindings        ResourceRebinder
	resourceGroupReplacements ResourceGroupReplacer
	resourceAuthorityChanges  ResourceAuthorityChanger
	resourceCatalog           ResourceCatalog
	resourceSharing           ResourceSharingManagement
	idempotency               IdempotencyProver
	rateSubjects              RateLimitSubjectDigester
	rateLimiter               ManagementRateLimiter
	clientIPs                 clientIPResolver
	sourcePolicy              ratelimit.Policy
	sessionPolicy             ratelimit.Policy
	correlationIDs            PublicIDGenerator
	dnsSuffix                 dnsname.Suffix
	logger                    *slog.Logger
	timeout                   time.Duration
	slots                     chan struct{}
	telemetry                 *ManagementTelemetry
}

// NewManagementHandler constructs a bounded, fail-closed management API handler.
func NewManagementHandler(options ManagementHandlerOptions) (*ManagementHandler, error) {
	if options.Sessions == nil || options.Revocations == nil || options.PolicyPublications == nil ||
		options.PolicyCompilations == nil || options.PolicyExplanations == nil ||
		options.PolicySimulations == nil ||
		options.Idempotency == nil ||
		options.RateLimitSubjects == nil || options.RateLimiter == nil ||
		!options.SourceRateLimit.IsValid() || !options.SessionRateLimit.IsValid() ||
		options.CorrelationIDs == nil || options.Logger == nil ||
		options.RequestTimeout < minimumManagementTimeout ||
		options.RequestTimeout > maximumManagementTimeout ||
		options.MaxConcurrentRequests <= 0 ||
		options.MaxConcurrentRequests > maximumManagementRequests {
		return nil, ErrInvalidManagementHandler
	}
	clientIPs, err := newClientIPResolver(options.TrustedProxyPrefixes)
	if err != nil {
		return nil, errors.Join(ErrInvalidManagementHandler, err)
	}
	telemetry, err := NewManagementTelemetry(options.MaxConcurrentRequests)
	if err != nil {
		return nil, errors.Join(ErrInvalidManagementHandler, err)
	}
	allowlist := options.APIKeyAllowlist
	if allowlist == nil {
		allowlist, err = defaultAPIKeyAllowlist()
		if err != nil {
			return nil, errors.Join(ErrInvalidManagementHandler, err)
		}
	}
	apiKeyPolicy, apiKeyPrincipalPolicy, apiKeyWorkspacePolicy, err := resolveAPIKeyRatePolicies(
		options.SessionRateLimit,
		options.APIKeyRateLimit,
		options.APIKeyPrincipalRateLimit,
		options.APIKeyWorkspaceRateLimit,
	)
	if err != nil {
		return nil, errors.Join(ErrInvalidManagementHandler, err)
	}
	var bearerRoutes *bearerRouteTable
	var displayCodes *displayCodeTranslator
	if options.BearerDocumentOnly && options.DisplayCodes != nil {
		displayCodes = newDisplayCodeTranslator(options.DisplayCodes)
	}
	if options.BearerDocumentOnly {
		if bearerRoutes, err = newBearerRouteTable(); err != nil {
			return nil, errors.Join(ErrInvalidManagementHandler, err)
		}
	}
	return &ManagementHandler{
		sessions:                  options.Sessions,
		apiKeys:                   options.APIKeys,
		apiKeyAllowlist:           allowlist,
		apiKeyPolicy:              apiKeyPolicy,
		apiKeyPrincipalPolicy:     apiKeyPrincipalPolicy,
		apiKeyWorkspacePolicy:     apiKeyWorkspacePolicy,
		revocations:               options.Revocations,
		policies:                  options.PolicyPublications,
		policyCompiler:            options.PolicyCompilations,
		policyExplainer:           options.PolicyExplanations,
		accessGraphs:              options.AccessGraphs,
		policySimulator:           options.PolicySimulations,
		activePolicies:            options.ActivePolicies,
		policyKubernetesAccess:    options.PolicyKubernetesAccess,
		policyKubernetesClustered: options.PolicyKubernetesClusteredProfiles,
		workspaceRenames:          options.WorkspaceRenames,
		workspaceRoles:            options.WorkspaceRoles,
		workspaceCreations:        options.WorkspaceCreations,
		sessionWorkspaces:         options.SessionWorkspaces,
		shareTargets:              options.ShareTargets,
		networkCreations:          options.NetworkCreations,
		aliasRanges:               options.AliasRanges,
		deviceLifetimes:           options.DeviceLifetimes,
		addressUsage:              options.AddressUsage,
		networkSummaries:          options.NetworkSummaries,
		networkDeletion:           options.NetworkDeletion,
		auditHistory:              options.AuditHistory,
		auditExports:              options.AuditExports,
		guardrails:                options.Guardrails,
		interchanges:              options.Interchanges,
		connectionLogs:            options.ConnectionLogs,
		interchangeTrust:          options.InterchangeTrust,
		deviceGroups:              options.DeviceGroups,
		sites:                     options.Sites,
		exitPools:                 options.ExitPools,
		kubernetesClusters:        options.KubernetesClusters,
		kubernetesExports:         newKubernetesExportSlots(),
		dnsZones:                  options.DNSZones,
		serviceNames:              options.ServiceNames,
		offerServiceNames:         options.OfferServiceNames,
		contractServiceNames:      options.ContractServiceNames,
		siteRouterObservations:    options.SiteRouterObservations,
		siteRouterUse:             options.SiteRouterUse,
		dnsZoneStatus:             options.DNSZoneStatus,
		dnsResolverDevices:        options.DNSResolverDevices,
		dnsZoneReceivers:          options.DNSZoneReceivers,
		exitNodeUse:               options.ExitNodeUse,
		countries:                 options.Countries,
		identityGroups:            options.IdentityGroups,
		deviceTags:                options.DeviceTags,
		deviceLifecycle:           options.DeviceLifecycle,
		memberLifecycle:           options.MemberLifecycle,
		networkMembers:            options.NetworkMembers,
		enrollmentKeys:            options.EnrollmentKeys,
		apiKeyManager:             options.APIKeyManagement,
		deviceInventory:           options.DeviceInventory,
		bearerDocumentOnly:        options.BearerDocumentOnly,
		bearerRoutes:              bearerRoutes,
		displayCodes:              displayCodes,
		auditExportSlots:          make(chan struct{}, maxConcurrentAuditExports),
		invitations:               options.Invitations,
		policyApprovals:           options.PolicyApprovals,
		policyApprovalCatalog:     options.PolicyApprovalCatalog,
		resourceCreations:         options.ResourceCreations,
		resourceLifecycles:        options.ResourceLifecycles,
		resourceRebindings:        options.ResourceRebindings,
		resourceGroupReplacements: options.ResourceGroupReplacements,
		resourceAuthorityChanges:  options.ResourceAuthorityChanges,
		resourceCatalog:           options.ResourceCatalog,
		resourceSharing:           options.ResourceSharing,
		idempotency:               options.Idempotency,
		rateSubjects:              options.RateLimitSubjects,
		rateLimiter:               options.RateLimiter,
		clientIPs:                 clientIPs,
		sourcePolicy:              options.SourceRateLimit,
		sessionPolicy:             options.SessionRateLimit,
		correlationIDs:            options.CorrelationIDs,
		dnsSuffix:                 managementDNSSuffix(options.DNSSuffix),
		logger:                    options.Logger,
		timeout:                   options.RequestTimeout,
		slots:                     make(chan struct{}, options.MaxConcurrentRequests),
		telemetry:                 telemetry,
	}, nil
}
