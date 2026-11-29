package credentialchange

import (
	"context"
	"errors"
	"reflect"
	"time"

	"meshtransit.net/core/internal/domain/deployment"
	"meshtransit.net/core/internal/domain/identity/oidcauth"
	"meshtransit.net/core/internal/domain/identity/signin"
	"meshtransit.net/core/internal/domain/publicid"
)

var (
	// ErrUnknownConnector reports an event for a connector Core has no
	// sign-in route for.
	ErrUnknownConnector = errors.New("credentialchange: unknown connector")
	// ErrInvalidService reports a service built from incomplete parts.
	ErrInvalidService = errors.New("credentialchange: invalid service")
)

// Change is one event resolved to the route's provider and the subject's
// digests (active then previous subject key).
type Change struct {
	DeploymentID deployment.ID
	ProviderID   oidcauth.ProviderID
	Issuer       string
	Event        Event
	Digests      []oidcauth.SubjectDigest
}

// Store applies a resolved change in one transaction.
type Store interface {
	Apply(ctx context.Context, change Change, correlationID publicid.ID) (Result, error)
}

// Service resolves broker events and applies them.
type Service struct {
	routes   map[string]oidcauth.Route
	subjects *oidcauth.SubjectKeyring
	store    Store
	now      func() time.Time
}

// NewService takes the sign-in routes (one per connector), the subject
// keys and the store.
func NewService(routes []oidcauth.Route, subjects *oidcauth.SubjectKeyring, store Store,
	now func() time.Time) (*Service, error) {
	if len(routes) == 0 || subjects == nil || store == nil || reflect.ValueOf(store).IsZero() || now == nil {
		return nil, ErrInvalidService
	}
	byConnector := make(map[string]oidcauth.Route, len(routes))
	for _, route := range routes {
		if !route.IsValid() || route.ConnectorID() == "" {
			return nil, ErrInvalidService
		}
		byConnector[route.ConnectorID()] = route
	}
	return &Service{routes: byConnector, subjects: subjects, store: store, now: now}, nil
}

// Apply applies one authenticated broker event.
func (service *Service) Apply(ctx context.Context, event Event, correlationID publicid.ID) (Result, error) {
	if err := event.Validate(service.now()); err != nil {
		return Result{}, err
	}
	route, ok := service.routes[event.Connector]
	if !ok {
		return Result{}, ErrUnknownConnector
	}
	digests, err := service.subjects.SubjectDigestsFor(route, signin.DexSubject(event.UserID, event.Connector))
	if err != nil {
		return Result{}, ErrInvalidEvent
	}
	return service.store.Apply(ctx, Change{DeploymentID: route.DeploymentID(), ProviderID: route.ProviderID(),
		Issuer: route.Issuer(),
		Event:  event, Digests: digests}, correlationID)
}
