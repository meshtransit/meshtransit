// Package credentialchange is a password change reported by the identity
// broker (multi-idp design §17): Core ends the person's sign-in Sessions and
// refuses any later sign-in that authenticated before the change. API keys
// stay (owner decision 2026-11-29).
package credentialchange

import (
	"errors"
	"regexp"
	"time"
)

// Kind is what changed.
type Kind string

// The kinds the broker reports.
const (
	PasswordReset   Kind = "password_reset"
	PasswordChanged Kind = "password_changed"
	TOTPDisabled    Kind = "totp_disabled"
	// RecoveryUsed is itself a sign-in: recorded, nothing ended.
	RecoveryUsed Kind = "recovery_used"
)

// Outcome is what Core did with one event; every outcome is final.
type Outcome string

// The outcomes.
const (
	Applied   Outcome = "applied"
	Duplicate Outcome = "duplicate"
	// Stale: an older event arrived after a newer one; nothing ended.
	Stale Outcome = "stale"
	// NoSubject: the person never signed in to Core; the marker still
	// refuses an old sign-in.
	NoSubject Outcome = "no_subject"
	Recorded  Outcome = "recorded"
)

const (
	// MaximumFuture refuses a change dated ahead of Core's clock (skew or a
	// forged event would otherwise lock the person out). An old change is
	// taken: the marker only moves forward, so it is stale at worst.
	MaximumFuture = 5 * time.Minute
)

var (
	// ErrInvalidEvent reports an event Core cannot apply.
	ErrInvalidEvent = errors.New("credentialchange: invalid event")

	connectorPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
)

// Event is one change as the broker reports it.
type Event struct {
	// ID is the broker's event UUID (version 4), the dedupe key.
	ID        string
	Connector string
	// UserID is the broker's account ID (a UUID string), the user_id of the
	// Dex subject.
	UserID    string
	Kind      Kind
	ChangedAt time.Time
}

// Validate checks an event against Core's clock.
func (event Event) Validate(now time.Time) error {
	switch {
	case !validUUID(event.ID), !validUUID(event.UserID), !connectorPattern.MatchString(event.Connector),
		!validKind(event.Kind),
		event.ChangedAt.IsZero(), event.ChangedAt.After(now.Add(MaximumFuture)):
		return ErrInvalidEvent
	}
	return nil
}

func validKind(kind Kind) bool {
	switch kind {
	case PasswordReset, PasswordChanged, TOTPDisabled, RecoveryUsed:
		return true
	}
	return false
}

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// validUUID accepts any canonical lower-case UUID (the broker's event and
// account IDs are version 4).
func validUUID(value string) bool { return uuidPattern.MatchString(value) }

// Result is the outcome of one applied event.
type Result struct {
	Outcome       Outcome
	SessionsEnded int
}
