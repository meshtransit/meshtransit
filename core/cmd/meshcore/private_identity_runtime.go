package main

import (
	"bytes"
	"context"
	"errors"
	"time"

	"meshtransit.net/core/internal/adapter/httpapi"
	"meshtransit.net/core/internal/adapter/oidc"
	"meshtransit.net/core/internal/domain/enrollment"
	"meshtransit.net/core/internal/domain/identity/oidcauth"
	"meshtransit.net/core/internal/platform/app"
	"meshtransit.net/core/internal/platform/config"
	"meshtransit.net/core/internal/platform/ratelimit"
)

var (
	errPrivateIdentityAdmissionCheck     = errors.New("private identity admission check unavailable")
	errPrivateIdentityDiscoveryCheck     = errors.New("private identity discovery check unavailable")
	errPrivateIdentityDiscoveryDeadline  = errors.New("private identity discovery deadline exceeded")
	errPrivateIdentityDiscoveryMetadata  = errors.New("private identity discovery metadata rejected")
	errPrivateIdentityDiscoveryTransport = errors.New("private identity discovery transport unavailable")
)

type browserRegistrationRuntime struct {
	profile *config.BrowserRegistrationConfig
	keys    *enrollment.BrowserIntentKeyring
}

// The process receives only a validated immutable configuration and its concrete
// already-owned dependencies. No alternate clock/provider/handler can be bound.
func composePrivateIdentityRuntime(
	ctx context.Context,
	profile *config.PrivateLoginConfig,
	dependencies privateIdentityFactoryDependencies,
	browserRegistration ...browserRegistrationRuntime,
) (*privateIdentityFactory, *httpapi.LoginServer, error) {
	if profile == nil || ctx == nil || ctx.Err() != nil || len(browserRegistration) > 1 {
		return nil, nil, errInvalidPrivateIdentityComposition
	}
	ctx, cancel := context.WithTimeout(ctx, privateIdentityConstructionTimeout)
	defer cancel()
	candidate, err := profile.LoadConstruction(ctx)
	if err != nil {
		// The profile's files: TLS certificate and key, client secret, keys.
		return nil, nil, withCause(errInvalidPrivateIdentityComposition, errStartupProfileRejected, err)
	}
	defer candidate.Clear()
	keys, err := composePrivateIdentityKeyMaterial(ctx, candidate.Keys)
	if err != nil {
		return nil, nil, errInvalidPrivateIdentityComposition
	}
	defer func() {
		clear(keys.initiation.Material)
		clear(keys.capture.Material)
		clear(keys.continuation.Material)
		clear(keys.csrf.Material)
	}()
	material := candidate.Material
	secretBytes := bytes.TrimSuffix(material.ClientSecret, []byte("\r\n"))
	secretBytes = bytes.TrimSuffix(secretBytes, []byte("\n"))
	dependencies.Secret, err = oidc.NewBasicSecret(string(secretBytes))
	if err != nil {
		return nil, nil, errInvalidPrivateIdentityComposition
	}
	options, err := privateIdentityRuntimeOptions(profile)
	if err != nil {
		return nil, nil, errInvalidPrivateIdentityComposition
	}
	factory, err := composePrivateIdentityFactory(ctx, keys, options, dependencies)
	if err != nil {
		return nil, nil, errInvalidPrivateIdentityComposition
	}
	if len(browserRegistration) == 1 {
		page, pageErr := composeBrowserRegistrationPage(
			browserRegistration[0].profile, browserRegistration[0].keys,
			factory, dependencies.Runtime,
		)
		if pageErr != nil {
			factory.Close()
			return nil, nil, errInvalidPrivateIdentityComposition
		}
		dispatcher, dispatchErr := factory.identity.dispatcher.WithRegistration(page)
		if dispatchErr != nil {
			factory.Close()
			return nil, nil, errInvalidPrivateIdentityComposition
		}
		factory.identity.dispatcher = dispatcher
	}
	service, err := composePrivateIdentityLoginService(factory, privateIdentityLoginServiceOptions{
		Address: profile.Address(), CertificatePEM: material.CertificatePEM,
		PrivateKeyPEM: material.PrivateKeyPEM, MaxConnections: 64, Logger: dependencies.Logger,
		ReloadPEM: privateLoginCertificateReader(profile),
	})
	if err != nil {
		factory.Close()
		return nil, nil, withCause(errInvalidPrivateIdentityComposition, err)
	}
	if candidate.CheckCurrent(ctx) != nil || ctx.Err() != nil {
		factory.Close()
		return nil, nil, withCause(errInvalidPrivateIdentityComposition, errStartupFilesChanged, ctx.Err())
	}
	return factory, service, nil
}

// Sign-in admission stays tight: a browser starts a login rarely. Console
// management reads are many small calls per page (about ten for a Network
// Overview), so the per-Session budget is the limit a signed-in person meets:
// 120 at once, five a second (TD-CORE-138, as the bearer API's default).
// The per-source budget is refunded once a Session proves valid, so it
// counts requests without one, plus valid ones still in flight (at most
// managementMaxConcurrent per replica): it only has to cover those, and
// stays tight for failed authentications. People behind one NAT address
// still share it while their requests are in flight, and share the
// prepare and logout budgets (TD-SEC-74).
const (
	loginSourceBurst, loginStateBurst             = 30, 10
	managementSourceBurst, managementSessionBurst = 64, 120
	managementSourceRefill                        = 250 * time.Millisecond
	managementMaxConcurrent                       = 16
	managementSessionRefill                       = 200 * time.Millisecond
)

func privateIdentityRuntimeOptions(profile *config.PrivateLoginConfig) (privateIdentityFactoryOptions, error) {
	source, err := ratelimit.NewPolicy(loginSourceBurst, time.Second)
	if err != nil {
		return privateIdentityFactoryOptions{}, errInvalidPrivateIdentityComposition
	}
	state, err := ratelimit.NewPolicy(loginStateBurst, time.Second)
	if err != nil {
		return privateIdentityFactoryOptions{}, errInvalidPrivateIdentityComposition
	}
	managementSource, err := ratelimit.NewPolicy(managementSourceBurst, managementSourceRefill)
	if err != nil {
		return privateIdentityFactoryOptions{}, errInvalidPrivateIdentityComposition
	}
	managementSession, err := ratelimit.NewPolicy(managementSessionBurst, managementSessionRefill)
	if err != nil {
		return privateIdentityFactoryOptions{}, errInvalidPrivateIdentityComposition
	}
	return privateIdentityFactoryOptions{
		Application: privateIdentityOptions{
			Route: profile.Route(), OtherRoutes: profile.Routes()[1:], Origin: profile.Origin(), ReturnPath: "/console",
			// Ten minutes to finish signing in at the provider (TD-API-12):
			// the most a pending sign-in may live (oidcauth, migration 000027).
			Start: oidcauth.StartOptions{RequestTimeout: 5 * time.Second, PendingLifetime: 10 * time.Minute,
				RollbackTimeout: time.Second, ResolveTimeout: time.Second},
			Callback: oidcauth.CallbackOptions{RequestTimeout: 25 * time.Second, FailureTimeout: time.Second,
				RollbackTimeout: time.Second, IdleLifetime: time.Hour, AbsoluteLifetime: 24 * time.Hour, MaxConcurrent: 16},
			Browser: privateIdentityBrowserOptions{IntentLifetime: time.Minute, CaptureLifetime: time.Minute,
				ContinuationLifetime: time.Minute, RequestTimeout: 5 * time.Second, CompletionTimeout: 25 * time.Second,
				MaxConcurrent: 16, SourceRateLimit: source, StateRateLimit: state,
				TrustedProxyPrefixes: profile.TrustedProxyPrefixes()},
			Management: privateIdentityManagementOptions{RequestTimeout: 5 * time.Second, ProofLifetime: time.Minute,
				MaxConcurrent: managementMaxConcurrent, SourceRateLimit: managementSource, SessionRateLimit: managementSession},
		},
		Discovery: oidc.Options{Timeout: 2 * time.Second, MaxMetadataBytes: 64 * 1024},
		Token: privateIdentityTokenOptions{
			Timeout: 20 * time.Second, MaxTokenAge: 5 * time.Minute, ClockSkew: 30 * time.Second,
		},
	}, nil
}

// Component is the fixed private prerequisite, never an operator label.
func (factory *privateIdentityFactory) Component() app.Component { return app.ComponentPrivateLogin }

// Check is a no-grant prerequisite snapshot. Actual requests retain durable
// admission and exact provider validation; this state is never a trust lease.
func (factory *privateIdentityFactory) Check(ctx context.Context) error {
	complete := factory != nil && factory.identity != nil && factory.discovery != nil
	if ctx == nil || ctx.Err() != nil || !complete || factory.admission == nil || !factory.route.IsValid() {
		return errInvalidPrivateIdentityComposition
	}
	for _, route := range append([]oidcauth.Route{factory.route}, factory.otherRoutes...) {
		if err := factory.admission.Admit(ctx, route); err != nil {
			return errors.Join(errPrivateIdentityAdmissionCheck, errInvalidPrivateIdentityComposition)
		}
	}
	if factory.connectors != nil {
		if err := factory.connectors.check(ctx); err != nil {
			return errors.Join(err, errInvalidPrivateIdentityComposition)
		}
	}
	_, err := factory.discovery.Resolve(ctx, factory.route)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return errors.Join(
			errPrivateIdentityDiscoveryCheck,
			classifyPrivateIdentityDiscoveryError(err),
			errInvalidPrivateIdentityComposition,
		)
	}
	return nil
}

func classifyPrivateIdentityDiscoveryError(err error) error {
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return errPrivateIdentityDiscoveryDeadline
	case errors.Is(err, oidc.ErrInvalidDiscoveryResponse):
		return errPrivateIdentityDiscoveryMetadata
	case errors.Is(err, oidc.ErrDiscoveryUnavailable):
		return errPrivateIdentityDiscoveryTransport
	default:
		return errPrivateIdentityDiscoveryCheck
	}
}

var _ app.DependencyChecker = (*privateIdentityFactory)(nil)

// privateLoginCertificateReader reads the profile's certificate and key
// again, as construction did, for the login server's reloads; the client
// secret read with them is cleared at once.
func privateLoginCertificateReader(profile *config.PrivateLoginConfig) httpapi.PEMReader {
	return func() ([]byte, []byte, error) {
		material, err := profile.LoadMaterial(context.Background())
		if err != nil {
			return nil, nil, err
		}
		defer material.Clear()
		return bytes.Clone(material.CertificatePEM), bytes.Clone(material.PrivateKeyPEM), nil
	}
}
