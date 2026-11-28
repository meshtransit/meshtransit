package apikey

import (
	"context"
	"errors"
	"fmt"
	"time"

	"meshtransit.net/core/internal/domain/deployment"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/publicid"
)

const (
	// UsageTouchInterval bounds how often last_used_at is refreshed per key.
	UsageTouchInterval = 5 * time.Minute
)

var (
	// ErrInvalidService reports missing or unsafe API key authentication dependencies.
	ErrInvalidService = errors.New("api key: invalid authentication service")
	// ErrUnauthenticated reports absent, expired, revoked, or mismatched API key authority.
	ErrUnauthenticated = errors.New("api key: unauthenticated")
	// ErrAuthenticationUnavailable classifies an authority-store failure.
	ErrAuthenticationUnavailable = errors.New("api key: authentication unavailable")
)

// Resolved is one live API key row returned by durable PostgreSQL resolution.
type Resolved struct {
	Session    accountsession.Session
	KeyID      ID
	Digest     Digest
	LastUsedAt *time.Time
	ResolvedAt time.Time
}

// Resolver loads live API key authority and records throttled usage timestamps.
type Resolver interface {
	ResolveAPIKey(context.Context, deployment.ID, int64, ID) (Resolved, bool, error)
	TouchAPIKeyUsage(context.Context, deployment.ID, ID) error
}

// Service authenticates opaque personal API key bearers against current authority.
type Service struct {
	deploymentID  deployment.ID
	recoveryEpoch int64
	keyring       *Keyring
	resolver      Resolver
	clock         accountsession.Clock
}

// NewService constructs an API key authenticator with explicit dependencies.
func NewService(
	deploymentID deployment.ID,
	recoveryEpoch int64,
	keyring *Keyring,
	resolver Resolver,
	clock accountsession.Clock,
) (*Service, error) {
	if !deploymentID.IsValid() || recoveryEpoch <= 0 ||
		keyring == nil || !keyring.IsValid() || resolver == nil || clock == nil {
		return nil, ErrInvalidService
	}
	return &Service{
		deploymentID:  deploymentID,
		recoveryEpoch: recoveryEpoch,
		keyring:       keyring,
		resolver:      resolver,
		clock:         clock,
	}, nil
}

// Authenticate performs one DB lookup by public key ID, verifies the HMAC in
// constant time under the row's key ID, and updates last_used_at at most once
// per UsageTouchInterval.
func (service *Service) Authenticate(ctx context.Context, token Token) (accountsession.Session, error) {
	if ctx == nil || service == nil || service.keyring == nil ||
		service.resolver == nil || service.clock == nil || !token.IsValid() {
		return accountsession.Session{}, ErrUnauthenticated
	}
	if err := ctx.Err(); err != nil {
		return accountsession.Session{}, errors.Join(ErrAuthenticationUnavailable, err)
	}
	if service.clock.Now().IsZero() {
		return accountsession.Session{}, ErrInvalidService
	}
	resolved, found, err := service.resolver.ResolveAPIKey(
		ctx, service.deploymentID, service.recoveryEpoch, token.KeyID(),
	)
	if err != nil {
		return accountsession.Session{}, errors.Join(
			ErrAuthenticationUnavailable,
			fmt.Errorf("resolve api key authority: %w", err),
		)
	}
	if !found || !service.verifyResolved(token, resolved) {
		return accountsession.Session{}, ErrUnauthenticated
	}
	if shouldTouchUsage(resolved.LastUsedAt, resolved.ResolvedAt) {
		_ = service.resolver.TouchAPIKeyUsage(ctx, service.deploymentID, token.KeyID())
	}
	return resolved.Session, nil
}

func (service *Service) verifyResolved(token Token, resolved Resolved) bool {
	if resolved.ResolvedAt.IsZero() || resolved.KeyID != token.KeyID() ||
		!service.keyring.Verify(token, resolved.Digest) {
		return false
	}
	session := resolved.Session
	sessionKeyID, isKey := session.APIKeyID()
	return session.IsActiveAt(resolved.ResolvedAt) &&
		session.Kind() == accountsession.KindAPIKey &&
		isKey && sessionKeyID == publicid.ID(token.KeyID()) &&
		session.DeploymentID() == service.deploymentID &&
		session.DeploymentRecoveryEpoch() == service.recoveryEpoch
}

func shouldTouchUsage(lastUsedAt *time.Time, resolvedAt time.Time) bool {
	if resolvedAt.IsZero() {
		return false
	}
	if lastUsedAt == nil {
		return true
	}
	return !resolvedAt.Before(lastUsedAt.Add(UsageTouchInterval))
}
