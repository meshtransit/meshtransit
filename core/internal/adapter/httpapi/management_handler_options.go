package httpapi

import (
	"context"
	"log/slog"
	"net/netip"
	"time"

	"meshtransit.net/core/internal/domain/accessgraph"
	"meshtransit.net/core/internal/domain/accessgraph/simulation"
	"meshtransit.net/core/internal/domain/dnsname"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/network"
	"meshtransit.net/core/internal/domain/networksummary"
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
	"meshtransit.net/core/internal/platform/idempotency"
	"meshtransit.net/core/internal/platform/ratelimit"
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
	// DisplayCodes lets the bearer entry point take 12-digit Workspace and
	// Network IDs in paths (schema 334); nil takes public IDs only.
	DisplayCodes TenantDisplayCodes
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
