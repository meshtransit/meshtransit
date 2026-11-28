package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"mime"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"meshtransit.net/core/internal/domain/accessgraph"
	"meshtransit.net/core/internal/domain/accessgraph/simulation"
	"meshtransit.net/core/internal/domain/dnsname"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/identity/apikey"
	"meshtransit.net/core/internal/domain/network"
	"meshtransit.net/core/internal/domain/networksummary"
	"meshtransit.net/core/internal/domain/node"
	"meshtransit.net/core/internal/domain/node/distribution"
	"meshtransit.net/core/internal/domain/node/revocation"
	policyapproval "meshtransit.net/core/internal/domain/policy/approval"
	policycatalog "meshtransit.net/core/internal/domain/policy/catalog"
	"meshtransit.net/core/internal/domain/policy/compilation"
	policypublication "meshtransit.net/core/internal/domain/policy/publication"
	"meshtransit.net/core/internal/domain/publicid"
	"meshtransit.net/core/internal/domain/resource"
	authority "meshtransit.net/core/internal/domain/resource/authority"
	"meshtransit.net/core/internal/domain/resource/catalog"
	"meshtransit.net/core/internal/domain/sharing"
	"meshtransit.net/core/internal/domain/workspace"
	"meshtransit.net/core/internal/platform/idempotency"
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

// AccountSessionAuthenticator authenticates one opaque Core Account Session bearer.
type AccountSessionAuthenticator interface {
	Authenticate(context.Context, accountsession.Token) (accountsession.Session, error)
}

// DeviceRevoker performs one exact-scope Device revocation command.
type DeviceRevoker interface {
	Revoke(context.Context, revocation.Command) (revocation.Result, error)
}

// PolicyPublisher atomically activates one Account-Session-bound compiled policy.
type PolicyPublisher interface {
	Publish(context.Context, policypublication.Command) (policypublication.Result, error)
}

// PolicyCompiler resolves typed destinations into an immutable compiled candidate.
type PolicyCompiler interface {
	Compile(
		context.Context,
		accountsession.Session,
		compilation.Request,
	) (policypublication.Candidate, error)
}

// PolicyExplainer derives revision-bound decisions from active compiled policy.
type PolicyExplainer interface {
	Explain(context.Context, accountsession.Session, accessgraph.Query) (accessgraph.Result, error)
}

// PolicySimulator derives a compiler-identical impact without publishing authority.
type PolicySimulator interface {
	Simulate(context.Context, accountsession.Session, compilation.Request) (simulation.Result, error)
}

// ActivePolicyReader returns complete compiled evidence after current policy.read.
type ActivePolicyReader interface {
	// ReadActivePolicy authorizes on the database clock.
	ReadActivePolicy(context.Context, accountsession.Session, network.Scope) (policycatalog.Snapshot, error)
}

// PolicyApprovalWorkflow persists proposals and independent human decisions.
type PolicyApprovalWorkflow interface {
	Request(context.Context, policyapproval.RequestIntent) (policyapproval.RequestResult, error)
	Approve(context.Context, policyapproval.Command) (policyapproval.Result, error)
}

// PolicyApprovalCatalog reads freshly authorized approval workflow projections.
type PolicyApprovalCatalog interface {
	Get(context.Context, accountsession.Session, network.Scope, policyapproval.RequestID) (policyapproval.Snapshot, error)
	List(context.Context, accountsession.Session, network.Scope, policyapproval.State, int, policyapproval.RequestID) (policyapproval.CatalogPage, error)
}

// ResourceCreator atomically creates Resource and Resource Group authority.
type ResourceCreator interface {
	Create(context.Context, authority.Command) (authority.Result, error)
}

// ResourceLifecycle transitions Resource and Resource Group authority state.
type ResourceLifecycle interface {
	Transition(context.Context, authority.LifecycleCommand) (authority.LifecycleResult, error)
}

// ResourceRebinder previews and atomically replaces Device target authority.
type ResourceRebinder interface {
	Preview(context.Context, authority.RebindPreview) (authority.RebindImpact, error)
	Rebind(context.Context, authority.RebindCommand) (authority.RebindResult, error)
}

// ResourceGroupReplacer previews and atomically activates immutable definitions.
type ResourceGroupReplacer interface {
	Preview(context.Context, authority.GroupReplacePreview) (authority.GroupReplaceImpact, error)
	Replace(context.Context, authority.GroupReplaceCommand) (authority.GroupReplaceResult, error)
}

// ResourceAuthorityChanger runs protected ownership and custody changes.
type ResourceAuthorityChanger interface {
	Preview(context.Context, authority.ChangePreview) (authority.ChangeImpact, error)
	Request(context.Context, authority.ChangeRequestCommand) (authority.ChangeRequestResult, error)
	Confirm(context.Context, authority.ChangeConfirmationCommand) (authority.ChangeConfirmationResult, error)
}

// ResourceCatalog reads freshly authorized Resource authority snapshots.
type ResourceCatalog interface {
	GetResource(context.Context, accountsession.Session, network.Scope, resource.ID) (catalog.Resource, error)
	ListResources(context.Context, accountsession.Session, network.Scope, resource.State, int, catalog.PageCursor) (catalog.ResourcePage, error)
	GetGroup(context.Context, accountsession.Session, network.Scope, resource.GroupID) (catalog.Group, error)
	ListGroups(context.Context, accountsession.Session, network.Scope, resource.State, int, catalog.PageCursor) (catalog.GroupPage, error)
}

// ResourceSharingManagement exposes bounded Resource-sharing commands and reads.
type ResourceSharingManagement interface {
	GetContract(context.Context, accountsession.Session, network.Scope, sharing.ContractID) (sharing.ContractSnapshot, error)
	CreateOffer(context.Context, sharing.CreateOffer) (sharing.MutationResult, error)
	DecideOffer(context.Context, sharing.DecideOffer) (sharing.MutationResult, error)
	ActivateContract(context.Context, sharing.ActivateContract) (sharing.MutationResult, error)
	RevokeContract(context.Context, sharing.RevokeContract) (sharing.MutationResult, error)
	GetOffer(
		context.Context,
		accountsession.Session,
		network.Scope,
		sharing.OfferID,
	) (sharing.OfferSnapshot, error)
	ListOffers(
		context.Context,
		accountsession.Session,
		network.Scope,
		sharing.Direction,
		sharing.OfferState,
		int,
		sharing.PageCursor,
	) (sharing.OfferPage, error)
}

// IdempotencyProver derives durable evidence without exposing the raw request key.
type IdempotencyProver interface {
	Proof(string) (idempotency.Proof, error)
}

// RateLimitSubjectDigester destroys raw source and session identities.
type RateLimitSubjectDigester interface {
	Subject(ratelimit.SubjectKind, string) (ratelimit.Subject, error)
}

// ManagementRateLimiter consumes one token from a distributed limiter, and
// can give one back.
type ManagementRateLimiter interface {
	Allow(context.Context, ratelimit.Subject, ratelimit.Policy) (ratelimit.Decision, error)
	Refund(context.Context, ratelimit.Subject, ratelimit.Policy) error
}

// PublicIDGenerator supplies server-owned correlation identities.
type PublicIDGenerator interface {
	NewID() (publicid.ID, error)
}

// ManagementHandlerOptions contains immutable management-boundary dependencies.
type ManagementHandlerOptions struct {
	Sessions AccountSessionAuthenticator
	// APIKeys authenticates personal API key bearers; nil fails closed for mtak1_.
	APIKeys APIKeyAuthenticator
	// APIKeyAllowlist overrides the contract allowlist when non-nil; nil loads
	// operations marked x-meshtransit-api-key in api/openapi/management_v1.json.
	APIKeyAllowlist          *APIKeyAllowlist
	APIKeyRateLimit          ratelimit.Policy
	APIKeyPrincipalRateLimit ratelimit.Policy
	APIKeyWorkspaceRateLimit ratelimit.Policy
	Revocations              DeviceRevoker
	PolicyPublications       PolicyPublisher
	PolicyCompilations       PolicyCompiler
	PolicyExplanations       PolicyExplainer
	// AccessGraphs lists the effective graph; nil answers that route 503.
	AccessGraphs      AccessGraphLister
	PolicySimulations PolicySimulator
	ActivePolicies    ActivePolicyReader
	// PolicyKubernetesAccess reads a release's access profiles and how its
	// rules to clusters grant their groups (K2f).
	PolicyKubernetesAccess compilation.KubernetesAccessReader
	// PolicyKubernetesClusteredProfiles tells readers of Kubernetes access
	// that permission sets of different clusters may share a name (K2h).
	PolicyKubernetesClusteredProfiles bool
	WorkspaceRenames                  WorkspaceRenamer
	WorkspaceRoles                    WorkspaceRoleManager
	WorkspaceCreations                WorkspaceCreator
	SessionWorkspaces                 SessionWorkspaceSelector
	ShareTargets                      ShareTargetResolver
	NetworkCreations                  NetworkCreator
	// AliasRanges reads and sets receiving-Network alias ranges; nil answers 503.
	AliasRanges NetworkAliasRanges
	// DeviceLifetimes reads and sets how long signed-in Devices live; nil answers 503.
	DeviceLifetimes NetworkDeviceLifetimes
	// AddressUsage reads how full a Network's address ranges are; nil answers 503.
	AddressUsage NetworkAddressUsage
	// NetworkSummaries reads the Network summaries; nil answers 503.
	NetworkSummaries networksummary.Reader
	// NetworkDeletion deletes and reads one Network; nil answers 503.
	NetworkDeletion NetworkDeletion
	// AuditHistory lists Workspace audit history; nil answers 503.
	AuditHistory AuditHistoryReader
	// AuditExports assembles audit exports; nil answers 503.
	AuditExports AuditExporter
	// Guardrails lists and changes Workspace guardrails; nil answers 503.
	Guardrails GuardrailManager
	// Interchanges lists and changes Private Interchange relays; nil answers 503.
	Interchanges InterchangeManager
	// ConnectionLogs keeps storage credentials and Networks' connection log
	// settings; nil answers 503.
	ConnectionLogs ConnectionLogManager
	// InterchangeTrust is shown with the command that starts a relay.
	InterchangeTrust InterchangeRelayTrust
	// DeviceGroups lists and changes Network Device Groups; nil answers 503.
	DeviceGroups DeviceGroupManager
	// Sites lists and changes Network Sites and their routers; nil answers 503.
	Sites SiteManager
	// ExitPools lists and changes Network Exit Pools and their exit nodes;
	// nil answers 503.
	ExitPools ExitPoolManager
	// KubernetesClusters manages Network Kubernetes clusters, their join
	// keys and replica requests; nil answers 503.
	KubernetesClusters KubernetesClusterManager
	// DNSZones lists and changes the DNS zones of a Network.
	DNSZones DNSZoneManager
	// ServiceNames checks the service names a share offer suggests (DNS
	// design D3); nil refuses an offer that suggests any.
	ServiceNames ServiceNameChecker
	// OfferServiceNames reads the service names of an offer; nil shows none.
	OfferServiceNames OfferServiceNameReader
	// ContractServiceNames reads, replaces and uses the service names of a
	// running share; nil answers those routes unavailable.
	ContractServiceNames ContractServiceNameManager
	// SiteRouterObservations, when set, adds each router's health of the
	// Site and its route enforcement to one Site's read.
	SiteRouterObservations distribution.ObservationLoader
	// SiteRouterUse, when set, adds how many Devices use each router to one
	// Site's read (mtcp-v1 §8.3).
	SiteRouterUse SiteRouterUseCounter
	// DNSZoneStatus counts how Devices apply a zone and see its resolvers;
	// DNSResolverDevices reads a resolver Device's mesh address. Without
	// either a zone's status is unavailable.
	DNSZoneStatus      DNSZoneStatusCounter
	DNSResolverDevices DNSResolverDeviceReader
	// DNSZoneReceivers leaves out of a zone's counts the Devices it is no
	// longer sent to; without it they count as before (TD-CORE-87).
	DNSZoneReceivers DNSZoneReceiverReader
	// ExitNodeUse, when set, adds how many Devices use each exit node to one
	// Exit Pool's read (mtcp-v1 §8.3).
	ExitNodeUse ExitNodeUseCounter
	// Countries, when set, places the public addresses of Device reads in
	// the country they are registered in.
	Countries CountryLookup
	// IdentityGroups lists and changes Workspace Identity Groups; nil answers 503.
	IdentityGroups IdentityGroupManager
	// DeviceTags lists and changes the device tag catalog and Device tags; nil answers 503.
	DeviceTags DeviceTagManager
	// DeviceLifecycle suspends, resumes, transfers and renames Devices; nil answers 503.
	DeviceLifecycle DeviceLifecycleManager
	// MemberLifecycle suspends, resumes and removes Workspace members; nil
	// answers 503.
	MemberLifecycle MemberLifecycleManager
	// NetworkMembers lists, adds and removes the members of a Network; nil
	// answers 503.
	NetworkMembers NetworkMemberManager
	// EnrollmentKeys issues, lists and revokes enrollment keys; nil reports
	// them unavailable.
	EnrollmentKeys EnrollmentKeyManager
	// APIKeyManagement creates (Console only), lists, reads and revokes
	// personal API keys; nil reports 503.
	APIKeyManagement APIKeyManager
	// DeviceInventory serves the bearer API's Device reads (the Console has
	// its own); nil reports them unavailable.
	DeviceInventory SessionDeviceInventory
	// BearerDocumentOnly answers 404 on the bearer entry point (ServeHTTP)
	// for the routes only the Console uses: the public bearer server sets it.
	BearerDocumentOnly bool
	// Invitations invite people by email; nil answers 503.
	Invitations               InvitationManager
	PolicyApprovals           PolicyApprovalWorkflow
	PolicyApprovalCatalog     PolicyApprovalCatalog
	ResourceCreations         ResourceCreator
	ResourceLifecycles        ResourceLifecycle
	ResourceRebindings        ResourceRebinder
	ResourceGroupReplacements ResourceGroupReplacer
	ResourceAuthorityChanges  ResourceAuthorityChanger
	ResourceCatalog           ResourceCatalog
	ResourceSharing           ResourceSharingManagement
	Idempotency               IdempotencyProver
	RateLimitSubjects         RateLimitSubjectDigester
	RateLimiter               ManagementRateLimiter
	TrustedProxyPrefixes      []netip.Prefix
	SourceRateLimit           ratelimit.Policy
	SessionRateLimit          ratelimit.Policy
	CorrelationIDs            PublicIDGenerator
	Logger                    *slog.Logger
	RequestTimeout            time.Duration
	MaxConcurrentRequests     int
	// DNSSuffix presents share access names under the deployment's suffix
	// (MESHTRANSIT_DNS_SUFFIX); the zero value is dnsname.DefaultSuffix.
	DNSSuffix dnsname.Suffix
}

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

// ServeHTTP exposes the versioned management API without accepting browser cookies.
func (handler *ManagementHandler) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	handler.serveHTTP(response, request, nil)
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
	// The public bearer API serves only its document's routes; these stay the
	// Console's, answered before any authentication or store read.
	if browser == nil && handler.bearerDocumentOnly && consoleOnlyRoute(summaryMatched, summaryPath, networkItemMatched, workspaceRoleMatched,
		workspaceRolePath, request.Method) {
		resultCode = "not_found"
		writeManagementError(request.Context(), handler.logger, response, correlationID, managementError{
			Status: http.StatusNotFound, Code: resultCode, Message: "the requested resource is unavailable",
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

// consoleOnlyRoute names the routes the handler serves only to the Console:
// the Workspace overview, one Network's summary, deleting a Network and
// changing role assignments.
func consoleOnlyRoute(summaryMatched bool, summary networkSummaryPath, networkItemMatched bool,
	workspaceRoleMatched bool, workspaceRole workspaceRolePath, method string) bool {
	return (summaryMatched && summary.kind != networkSummaryKindList) ||
		(networkItemMatched && method == http.MethodDelete) ||
		(workspaceRoleMatched && workspaceRole.kind != workspaceRolePathMembers)
}
