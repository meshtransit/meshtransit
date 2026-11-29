// Package config parses and validates the process configuration boundary.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"meshtransit.net/core/internal/domain/kubecluster"

	"meshtransit.net/core/internal/domain/deployment"
	"meshtransit.net/core/internal/domain/dnsname"
	"meshtransit.net/core/internal/platform/app"
)

const (
	// SchemaVersion identifies the validated environment configuration contract.
	SchemaVersion = 26

	envRole            = "MESHTRANSIT_ROLE"
	envHealthAddress   = "MESHTRANSIT_HEALTH_ADDRESS"
	envProfileAddress  = "MESHTRANSIT_PROFILE_ADDRESS"
	envShutdownTimeout = "MESHTRANSIT_SHUTDOWN_TIMEOUT"
	envLogLevel        = "MESHTRANSIT_LOG_LEVEL"

	envDependencyCheckTimeout  = "MESHTRANSIT_DEPENDENCY_CHECK_TIMEOUT"
	envDependencyCheckInterval = "MESHTRANSIT_DEPENDENCY_CHECK_INTERVAL"

	defaultRole            = "all"
	defaultHealthAddress   = "127.0.0.1:8081"
	defaultShutdownTimeout = 15 * time.Second
	minShutdownTimeout     = time.Second
	maxShutdownTimeout     = 5 * time.Minute

	defaultDependencyCheckTimeout  = 2 * time.Second
	defaultDependencyCheckInterval = 10 * time.Second
	minDependencyCheckTimeout      = 100 * time.Millisecond
	maxDependencyCheckTimeout      = 30 * time.Second
	minDependencyCheckInterval     = time.Second
	maxDependencyCheckInterval     = 5 * time.Minute
)

// ErrInvalid indicates that process configuration is unsafe or malformed.
var ErrInvalid = errors.New("invalid configuration")

// LookupFunc returns an environment value and whether it was explicitly set.
type LookupFunc func(string) (string, bool)

// Config is the fully validated process configuration.
type Config struct {
	Role          app.Role
	HealthAddress string
	// ProfileAddress, when set, serves Go runtime profiles (pprof) on a
	// loopback address only; empty disables them.
	ProfileAddress string
	// DeploymentPublicID is MESHTRANSIT_DEPLOYMENT_PUBLIC_ID, the
	// installation's Deployment ID, when set: every Deployment ID the process
	// is configured with must equal it.
	DeploymentPublicID *deployment.ID
	// LoginIdentity is the login route's provider, client and generations
	// from the environment (MESHTRANSIT_LOGIN_*), when set: a version 5
	// login profile needs it; an older one must agree with it.
	LoginIdentity   *LoginIdentityConfig
	ShutdownTimeout time.Duration
	LogLevel        slog.Level
	// DNSSuffix is the suffix Device and share names are built under.
	DNSSuffix dnsname.Suffix
	// SubnetRoutes lets Access Rules name Sites and maps carry routes.
	SubnetRoutes bool
	// SiteDenied are the addresses no Site may cover (MESHTRANSIT_SITE_DENIED_CIDRS).
	SiteDenied []netip.Prefix
	// ExitNodes lets Access Rules name Exit Pools (MESHTRANSIT_EXIT_NODES_ENABLED).
	ExitNodes bool
	// ExitSpread lets Exit Pools become spread (MESHTRANSIT_EXIT_SPREAD_ENABLED).
	ExitSpread bool
	// KubernetesJoin lets gateway replicas join their clusters over MTCP
	// (MESHTRANSIT_KUBERNETES_JOIN).
	KubernetesJoin bool
	// KubernetesProfiles offers gateways access profiles, gateway.kube.v2
	// (MESHTRANSIT_KUBERNETES_PROFILES).
	KubernetesProfiles bool
	// KubernetesClusteredProfiles says every Core knows the clusters of
	// permission sets (MESHTRANSIT_KUBERNETES_CLUSTERED_PROFILES, K2h).
	KubernetesClusteredProfiles bool
	// KubernetesAccessRequired makes a new rule to a cluster name its
	// access (MESHTRANSIT_KUBERNETES_ACCESS_REQUIRED, K2h f5).
	KubernetesAccessRequired bool
	// ServerTiming adds Server-Timing to Console management answers
	// (MESHTRANSIT_SERVER_TIMING, TD-CON-48).
	ServerTiming bool
	// KubernetesGatewayToken is how strictly gateways must present their
	// pod token on every session (MESHTRANSIT_KUBERNETES_GATEWAY_TOKEN).
	KubernetesGatewayToken kubecluster.GatewayTokenMode
	// DNSZones are the DNS zone settings (MESHTRANSIT_DNS_ZONES_ENABLED,
	// MESHTRANSIT_DNS_PROTECTED_NAMES).
	DNSZones DNSZonesConfig
	// GeoIPCountryFile is the country table Console Device reads place
	// public addresses with (MESHTRANSIT_GEOIP_COUNTRY_FILE); empty: none.
	GeoIPCountryFile string
	Dependencies     DependencyConfig
	Storage          *StorageConfig
	API              *APIConfig
	Control          *ControlConfig
	Enrollment       *EnrollmentConfig
	// EnrollmentKeyDigest digests the enrollment keys the api role issues;
	// nil when the deployment does not give the api role the keys.
	EnrollmentKeyDigest   *CredentialDigestConfig
	RevisionWorker        *RevisionWorkerConfig
	PrivateEndpointWorker *PrivateEndpointWorkerConfig
	DeviceAliasWorker     *DeviceAliasWorkerConfig
	ContractExpiryWorker  *ContractExpiryWorkerConfig
	RelayAuthority        *RelayAuthorityConfig
	AccessLedgerWorker    *AccessLedgerWorkerConfig
	// NetworkSummaryWorker keeps Network summaries current (TD-CON-48).
	NetworkSummaryWorker *NetworkSummaryWorkerConfig
	// NetworkDeletionWorker finishes Network deletions (phase 2).
	NetworkDeletionWorker *NetworkDeletionWorkerConfig
	// SignedOutDeviceWorker removes Devices signed out past their hold.
	SignedOutDeviceWorker *SignedOutDeviceWorkerConfig
	// APIKeyWorker ends expired and lapsed API keys and removes the Devices
	// of keys revoked on purpose.
	APIKeyWorker *APIKeyWorkerConfig
	// KubernetesCAWorker keeps Kubernetes cluster CAs (K1a4 §17).
	KubernetesCAWorker *KubernetesCAWorkerConfig
	// EnforcementLedgerWorker records client enforcement evidence (R1-69).
	EnforcementLedgerWorker *EnforcementLedgerWorkerConfig
	AuthExpiry              *AuthExpiryConfig
	PrivateLogin            *PrivateLoginFile
	BrowserRegistration     *BrowserRegistrationConfig
	// Mail sends Workspace invitations; it is accepted on api and all roles.
	Mail *MailConfig
	// Signup enables self sign-up; it is accepted on api and all roles with
	// the private login.
	Signup *SignupConfig
	// TermsVersion is the terms of service a new Account accepts
	// (MESHTRANSIT_TERMS_VERSION); empty records none.
	TermsVersion string
	// CredentialEvents receives the identity broker's credential changes;
	// it is accepted on api and all roles with the private login.
	CredentialEvents *CredentialEventsConfig
	// Interchange is shown with the Private Interchange relay command; nil:
	// the Console shows placeholders.
	Interchange           *InterchangeConfig
	Identity              *IdentityConfig
	DeploymentEntitlement *DeploymentEntitlementConfig
	// FlowLog is the connection log receiver's keys; nil without one.
	FlowLog *FlowLogConfig
	// FlowTickets signs nodes' connection log tokens; nil without it.
	FlowTickets *FlowTicketConfig
	// FlowLogInternal opens the receiver's internal API; nil without it.
	FlowLogInternal *FlowLogInternalConfig
}

// DependencyConfig bounds startup and periodic infrastructure checks.
type DependencyConfig struct {
	CheckTimeout  time.Duration
	CheckInterval time.Duration
}

// Load reads the allowlisted process settings through lookup and validates all
// values before any listener or background work can start.
func Load(lookup LookupFunc) (Config, error) {
	if lookup == nil {
		return Config{}, fmt.Errorf("%w: environment lookup is required", ErrInvalid)
	}

	role, err := app.ParseRole(valueOrDefault(lookup, envRole, defaultRole))
	if err != nil {
		return Config{}, fmt.Errorf("%w: %s", ErrInvalid, envRole)
	}

	healthAddress := valueOrDefault(lookup, envHealthAddress, defaultHealthAddress)
	if err := validateAddress(healthAddress); err != nil {
		return Config{}, fmt.Errorf("%w: %s", ErrInvalid, envHealthAddress)
	}

	profileAddress, _ := lookup(envProfileAddress)
	if profileAddress != "" && !loopbackAddress(profileAddress) {
		return Config{}, fmt.Errorf("%w: %s", ErrInvalid, envProfileAddress)
	}

	shutdownTimeout, err := parseShutdownTimeout(
		valueOrDefault(lookup, envShutdownTimeout, defaultShutdownTimeout.String()),
	)
	if err != nil {
		return Config{}, fmt.Errorf("%w: %s", ErrInvalid, envShutdownTimeout)
	}

	logLevel, err := parseLogLevel(valueOrDefault(lookup, envLogLevel, "info"))
	if err != nil {
		return Config{}, fmt.Errorf("%w: %s", ErrInvalid, envLogLevel)
	}
	installationID, err := loadInstallationID(lookup)
	if err != nil {
		return Config{}, err
	}
	loginIdentity, err := loadLoginIdentity(lookup)
	if err != nil {
		return Config{}, err
	}
	authExpiryConfig, err := loadAuthExpiryConfig(lookup, role, shutdownTimeout)
	if err != nil {
		return Config{}, err
	}
	deploymentEntitlementConfig, err := loadDeploymentEntitlementConfig(lookup, role)
	if err != nil {
		return Config{}, err
	}
	privateEndpointWorkerConfig, err := loadPrivateEndpointWorkerConfig(lookup, role)
	if err != nil {
		return Config{}, err
	}

	deviceAliasWorkerConfig, err := loadDeviceAliasWorkerConfig(lookup, role)
	if err != nil {
		return Config{}, err
	}
	if deviceAliasWorkerConfig != nil && privateEndpointWorkerConfig != nil {
		return Config{}, settingError(envDeviceAliasWorkerEnabled)
	}

	flowLogConfig, err := loadFlowLogConfig(lookup, role)
	if err != nil {
		return Config{}, err
	}
	flowTicketConfig, err := loadFlowTicketConfig(lookup, role)
	if err != nil {
		return Config{}, err
	}
	flowLogInternalConfig, err := loadFlowLogInternalConfig(lookup, role)
	if err != nil {
		return Config{}, err
	}
	relayAuthorityConfig, err := loadRelayAuthorityConfig(lookup, role)
	if err != nil {
		return Config{}, err
	}
	contractExpiryWorkerConfig, err := loadContractExpiryWorkerConfig(lookup, role)
	if err != nil {
		return Config{}, err
	}

	networkSummaryWorkerConfig, err := loadNetworkSummaryWorkerConfig(lookup, role)
	if err != nil {
		return Config{}, err
	}
	networkDeletionWorkerConfig, err := loadNetworkDeletionWorkerConfig(lookup, role)
	if err != nil {
		return Config{}, err
	}
	signedOutDeviceWorkerConfig, err := loadSignedOutDeviceWorkerConfig(lookup, role)
	if err != nil {
		return Config{}, err
	}
	apiKeyWorkerConfig, err := loadAPIKeyWorkerConfig(lookup, role)
	if err != nil {
		return Config{}, err
	}
	accessLedgerWorkerConfig, err := loadAccessLedgerWorkerConfig(lookup, role)
	if err != nil {
		return Config{}, err
	}

	kubernetesCAWorkerConfig, err := loadKubernetesCAWorkerConfig(lookup, role)
	if err != nil {
		return Config{}, err
	}

	enforcementLedgerWorkerConfig, err := loadEnforcementLedgerWorkerConfig(lookup, role)
	if err != nil {
		return Config{}, err
	}

	dependencyConfig, err := loadDependencyConfig(lookup)
	if err != nil {
		return Config{}, err
	}
	dnsSuffix, err := loadDNSSuffix(lookup)
	if err != nil {
		return Config{}, err
	}
	subnetRoutes, err := loadSubnetRoutes(lookup)
	if err != nil {
		return Config{}, err
	}
	siteDenied, err := loadSiteDenied(lookup)
	if err != nil {
		return Config{}, err
	}
	exitNodes, err := loadExitNodes(lookup)
	if err != nil {
		return Config{}, err
	}
	kubernetesJoin, err := loadKubernetesJoin(lookup)
	if err != nil {
		return Config{}, err
	}
	kubernetesProfiles, err := loadKubernetesProfiles(lookup)
	if err != nil {
		return Config{}, err
	}
	kubernetesClusteredProfiles, err := loadKubernetesClusteredProfiles(lookup)
	if err != nil {
		return Config{}, err
	}
	kubernetesAccessRequired, err := loadKubernetesAccessRequired(lookup)
	if err != nil {
		return Config{}, err
	}
	serverTiming, err := loadServerTiming(lookup)
	if err != nil {
		return Config{}, err
	}
	kubernetesGatewayToken, err := loadKubernetesGatewayToken(lookup)
	if err != nil {
		return Config{}, err
	}
	exitSpread, err := loadExitSpread(lookup)
	if err != nil {
		return Config{}, err
	}
	dnsZones, err := loadDNSZones(lookup)
	if err != nil {
		return Config{}, err
	}
	geoIPCountryFile, err := loadGeoIPCountryFile(lookup)
	if err != nil {
		return Config{}, err
	}

	var storageConfig *StorageConfig
	var apiConfig *APIConfig
	var controlConfig *ControlConfig
	var enrollmentConfig *EnrollmentConfig
	var revisionWorkerConfig *RevisionWorkerConfig
	var identityConfig *IdentityConfig
	var enrollmentKeyDigest *CredentialDigestConfig
	if role == app.RoleAll || role == app.RoleAPI || role == app.RoleControl || role == app.RoleWorker {
		loadedStorage, loadErr := loadStorageConfig(lookup, role)
		if loadErr != nil {
			return Config{}, loadErr
		}
		storageConfig = &loadedStorage
	}
	if role == app.RoleAll || role == app.RoleControl {
		loadedControl, loadErr := loadControlConfig(lookup)
		if loadErr != nil {
			return Config{}, loadErr
		}
		loadedEnrollment, loadErr := loadEnrollmentConfig(lookup, shutdownTimeout)
		if loadErr != nil {
			return Config{}, loadErr
		}
		if loadErr := validateControlSecretOwnership(loadedControl, loadedEnrollment); loadErr != nil {
			return Config{}, loadErr
		}
		// Relay topology comes from the relay authority's map when there is
		// one, and otherwise from the relay directory file.
		if loadedControl.Map.RelayDirectory == nil &&
			(relayAuthorityConfig == nil || relayAuthorityConfig.MapFile == "") {
			return Config{}, settingError(envRelayDirectoryFile)
		}
		controlConfig = &loadedControl
		enrollmentConfig = &loadedEnrollment
	}
	if role == app.RoleAll || role == app.RoleAPI {
		loadedAPI, loadErr := loadAPIConfig(lookup)
		if loadErr != nil {
			return Config{}, loadErr
		}
		if addressesConflict(healthAddress, loadedAPI.Address) ||
			controlConfig != nil && addressesConflict(controlConfig.Address, loadedAPI.Address) {
			return Config{}, settingError(envAPIAddress)
		}
		if loadErr := validateAPIExternalSecretOwnership(loadedAPI, controlConfig, enrollmentConfig); loadErr != nil {
			return Config{}, loadErr
		}
		if enrollmentConfig != nil {
			enrollmentKeyDigest = &enrollmentConfig.CredentialDigest
		} else {
			digest, loadErr := loadEnrollmentKeyDigestConfig(lookup)
			if loadErr != nil {
				return Config{}, loadErr
			}
			if digest != nil {
				if loadErr := validateAPIExternalSecretOwnership(loadedAPI, nil,
					&EnrollmentConfig{CredentialDigest: *digest}); loadErr != nil {
					return Config{}, loadErr
				}
			}
			enrollmentKeyDigest = digest
		}
		apiConfig = &loadedAPI
	}
	if role == app.RoleAll || role == app.RoleWorker {
		loadedWorker, loadErr := loadRevisionWorkerConfig(lookup)
		if loadErr != nil {
			return Config{}, loadErr
		}
		revisionWorkerConfig = &loadedWorker
	}
	if role == app.RoleAll || role == app.RoleIdentity {
		loadedIdentity, loadErr := loadIdentityConfig(lookup, dependencyConfig.CheckTimeout, true)
		if loadErr != nil {
			return Config{}, loadErr
		}
		if addressesConflict(healthAddress, loadedIdentity.Listener.Address) ||
			apiConfig != nil && addressesConflict(apiConfig.Address, loadedIdentity.Listener.Address) ||
			controlConfig != nil && addressesConflict(controlConfig.Address, loadedIdentity.Listener.Address) {
			return Config{}, settingError(envIdentityAddress)
		}
		if loadErr := validateIdentityCoreIsolation(
			loadedIdentity,
			storageConfig,
			apiConfig,
			controlConfig,
			enrollmentConfig,
		); loadErr != nil {
			return Config{}, loadErr
		}
		identityConfig = &loadedIdentity
	}
	privateLoginFile, err := loadPrivateLoginFile(lookup, role)
	if err != nil {
		return Config{}, err
	}
	browserRegistration, err := loadBrowserRegistrationConfig(lookup)
	if err != nil {
		return Config{}, err
	}
	// Browser registration's epoch is the deployment's, as the login's is.
	if browserRegistration != nil && loginIdentity != nil &&
		browserRegistration.RecoveryEpoch != loginIdentity.RecoveryEpoch {
		return Config{}, settingError(envBrowserRegistrationRecoveryEpoch)
	}
	mailConfig, err := loadMailConfig(lookup)
	if err != nil {
		return Config{}, err
	}
	// Password sign-in mails its links from the identity role, and needs mail.
	passwordSignIn := identityConfig != nil && identityConfig.PasswordConnector != nil
	coreMail := coreMailRole(role, privateLoginFile != nil)
	if mailConfig != nil && !coreMail && !passwordSignIn || mailConfig == nil && passwordSignIn {
		return Config{}, settingError(envMailTransport)
	}
	if passwordSignIn {
		identityConfig.Mail = mailConfig
	}
	credentialEventsConfig, err := loadCredentialEventsConfig(lookup)
	if err != nil {
		return Config{}, err
	}
	if credentialEventsConfig != nil && !coreMailRole(role, privateLoginFile != nil) {
		return Config{}, settingError(envBrokerEventsKeysFile)
	}
	interchangeConfig, err := loadInterchangeConfig(lookup)
	if err != nil {
		return Config{}, err
	}
	signupConfig, err := loadSignupConfig(lookup)
	if err != nil {
		return Config{}, err
	}
	termsVersion, err := loadTermsVersion(lookup)
	if err != nil {
		return Config{}, err
	}
	if signupConfig != nil && (role != app.RoleAll && role != app.RoleAPI || privateLoginFile == nil) {
		return Config{}, settingError(envSignupEnabled)
	}
	if browserRegistration != nil {
		if role != app.RoleAll && role != app.RoleAPI && role != app.RoleControl {
			return Config{}, settingError(envBrowserRegistrationOrigin)
		}
		if (role == app.RoleAll || role == app.RoleAPI) && privateLoginFile == nil {
			return Config{}, settingError(envPrivateLoginConfigFile)
		}
		if controlConfig != nil && browserRegistration.KeyFile.path ==
			enrollmentConfig.CredentialDigest.Active.MaterialFile.path {
			return Config{}, settingError(envBrowserRegistrationKeyFile)
		}
		if apiConfig != nil && browserRegistration.KeyFile.path ==
			apiConfig.AccountSessionDigest.Active.MaterialFile.path {
			return Config{}, settingError(envBrowserRegistrationKeyFile)
		}
	}

	return Config{
		DeploymentPublicID:          installationID,
		LoginIdentity:               loginIdentity,
		Role:                        role,
		HealthAddress:               healthAddress,
		ProfileAddress:              profileAddress,
		ShutdownTimeout:             shutdownTimeout,
		LogLevel:                    logLevel,
		DNSSuffix:                   dnsSuffix,
		SubnetRoutes:                subnetRoutes,
		SiteDenied:                  siteDenied,
		ExitNodes:                   exitNodes,
		ExitSpread:                  exitSpread,
		KubernetesJoin:              kubernetesJoin,
		KubernetesProfiles:          kubernetesProfiles,
		KubernetesClusteredProfiles: kubernetesClusteredProfiles,
		KubernetesAccessRequired:    kubernetesAccessRequired,
		ServerTiming:                serverTiming,
		KubernetesGatewayToken:      kubernetesGatewayToken,
		DNSZones:                    dnsZones,
		GeoIPCountryFile:            geoIPCountryFile,
		Dependencies:                dependencyConfig,
		Storage:                     storageConfig,
		API:                         apiConfig,
		Control:                     controlConfig,
		Enrollment:                  enrollmentConfig,
		EnrollmentKeyDigest:         enrollmentKeyDigest,
		RevisionWorker:              revisionWorkerConfig,
		PrivateEndpointWorker:       privateEndpointWorkerConfig,
		DeviceAliasWorker:           deviceAliasWorkerConfig,
		ContractExpiryWorker:        contractExpiryWorkerConfig,
		RelayAuthority:              relayAuthorityConfig,
		FlowLog:                     flowLogConfig,
		FlowTickets:                 flowTicketConfig,
		FlowLogInternal:             flowLogInternalConfig,
		AccessLedgerWorker:          accessLedgerWorkerConfig,
		NetworkSummaryWorker:        networkSummaryWorkerConfig,
		NetworkDeletionWorker:       networkDeletionWorkerConfig,
		SignedOutDeviceWorker:       signedOutDeviceWorkerConfig,
		APIKeyWorker:                apiKeyWorkerConfig,
		KubernetesCAWorker:          kubernetesCAWorkerConfig,
		EnforcementLedgerWorker:     enforcementLedgerWorkerConfig,
		AuthExpiry:                  authExpiryConfig,
		PrivateLogin:                privateLoginFile,
		BrowserRegistration:         browserRegistration,
		Mail:                        mailConfig,
		CredentialEvents:            credentialEventsConfig,
		Signup:                      signupConfig,
		TermsVersion:                termsVersion,
		Interchange:                 interchangeConfig,
		Identity:                    identityConfig,
		DeploymentEntitlement:       deploymentEntitlementConfig,
	}, nil
}

func loadDependencyConfig(lookup LookupFunc) (DependencyConfig, error) {
	checkTimeout, err := parseDurationInRange(
		valueOrDefault(lookup, envDependencyCheckTimeout, defaultDependencyCheckTimeout.String()),
		minDependencyCheckTimeout,
		maxDependencyCheckTimeout,
	)
	if err != nil {
		return DependencyConfig{}, settingError(envDependencyCheckTimeout)
	}
	checkInterval, err := parseDurationInRange(
		valueOrDefault(lookup, envDependencyCheckInterval, defaultDependencyCheckInterval.String()),
		minDependencyCheckInterval,
		maxDependencyCheckInterval,
	)
	if err != nil {
		return DependencyConfig{}, settingError(envDependencyCheckInterval)
	}
	if checkTimeout >= checkInterval {
		return DependencyConfig{}, settingError(envDependencyCheckTimeout)
	}
	return DependencyConfig{CheckTimeout: checkTimeout, CheckInterval: checkInterval}, nil
}

func parseShutdownTimeout(value string) (time.Duration, error) {
	if value == "" || strings.TrimSpace(value) != value {
		return 0, ErrInvalid
	}
	timeout, err := time.ParseDuration(value)
	if err != nil || timeout < minShutdownTimeout || timeout > maxShutdownTimeout {
		return 0, ErrInvalid
	}
	return timeout, nil
}

func parseLogLevel(value string) (slog.Level, error) {
	switch value {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, ErrInvalid
	}
}

// coreMailRole is a role that serves the Console API with the private login.
func coreMailRole(role app.Role, privateLogin bool) bool {
	return (role == app.RoleAll || role == app.RoleAPI) && privateLogin
}
