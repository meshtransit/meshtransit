package accountsession

import (
	"context"

	"meshtransit.net/core/internal/domain/publicid"
)

type actorCredentialContextKey struct{}

type actorCredential struct {
	kind Kind
	id   publicid.ID
}

// WithActorCredential attaches verified non-interactive credential identity to ctx
// so durable PostgreSQL write transactions stamp audit actor credential columns.
// Interactive sessions explicitly clear any previously attached credential.
func WithActorCredential(ctx context.Context, session Session) context.Context {
	if ctx == nil {
		return nil
	}
	if !session.IsAPIKey() {
		return context.WithValue(ctx, actorCredentialContextKey{}, actorCredential{})
	}
	keyID, ok := session.APIKeyID()
	if !ok {
		return context.WithValue(ctx, actorCredentialContextKey{}, actorCredential{})
	}
	return context.WithValue(ctx, actorCredentialContextKey{}, actorCredential{
		kind: KindAPIKey,
		id:   keyID,
	})
}

// ActorCredential returns the verified non-interactive credential carried by ctx.
func ActorCredential(ctx context.Context) (Kind, publicid.ID, bool) {
	if ctx == nil {
		return "", publicid.ID{}, false
	}
	value, ok := ctx.Value(actorCredentialContextKey{}).(actorCredential)
	if !ok || value.kind != KindAPIKey || !value.id.IsValid() {
		return "", publicid.ID{}, false
	}
	return value.kind, value.id, true
}
