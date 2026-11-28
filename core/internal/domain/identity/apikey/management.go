package apikey

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"meshtransit.net/core/internal/domain/identity"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/publicid"
	"meshtransit.net/core/internal/domain/workspace"
)

// Lifetimes, names and pages of personal API key management.
const (
	MinimumLifetimeDays = 7
	MaximumLifetimeDays = 365
	DefaultLifetimeDays = 90
	PageSize            = 10
	maximumNameRunes    = 64
	day                 = 24 * time.Hour
)

var (
	// ErrInvalid reports a malformed management request.
	ErrInvalid = errors.New("api key: invalid request")
	// ErrNotFound conceals an unknown key, another person's key and a key
	// of another Workspace alike.
	ErrNotFound = errors.New("api key: not found")
	// ErrForbidden reports an actor the operation refuses (a key managing
	// keys, the owner's or one's own keys as a manager).
	ErrForbidden = errors.New("api key: forbidden")
	// ErrReauthenticationRequired asks for a fresh step-up sign-in.
	ErrReauthenticationRequired = errors.New("api key: re-authentication required")
	// ErrLimitReached reports the per-person or per-Workspace live key limit.
	ErrLimitReached = errors.New("api key: limit reached")
	// ErrEnded reports a key that is already revoked or expired.
	ErrEnded = errors.New("api key: already ended")
	// ErrReplayConflict reports a retried creation whose request differs from
	// the key its step-up already created.
	ErrReplayConflict = errors.New("api key: replay conflicts with the created key")
	// ErrUnavailable classifies a store failure.
	ErrUnavailable = errors.New("api key: management unavailable")
	// ErrDisabled reports a Core without an API key digest keyring.
	ErrDisabled = errors.New("api key: keys are disabled on this Core")
)

// State is a key's lifecycle state as shown to people.
type State string

// Key states.
const (
	StateActive  State = "active"
	StateExpired State = "expired"
	StateRevoked State = "revoked"
)

// Key is one personal API key's metadata; it never carries secret material.
type Key struct {
	ID          ID
	WorkspaceID workspace.ID
	PrincipalID identity.PrincipalID
	Name        string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	LastUsedAt  *time.Time
	EndedAt     *time.Time
	EndReason   string
	State       State
}

// LifetimeDays reports the whole number of days the key was created for.
func (key Key) LifetimeDays() (int, bool) {
	lifetime := key.ExpiresAt.Sub(key.CreatedAt)
	if lifetime <= 0 || lifetime%day != 0 {
		return 0, false
	}
	return int(lifetime / day), true
}

// Cursor is the keyset position after the last key of a page.
type Cursor struct {
	CreatedAt time.Time
	ID        ID
}

// Page is one newest-first page of keys.
type Page struct {
	Keys []Key
	Next *Cursor
}

// CreateRequest asks for a new key after a step-up re-authentication.
type CreateRequest struct {
	WorkspaceID   workspace.ID
	StepUpID      publicid.ID
	Name          string
	LifetimeDays  int
	CorrelationID publicid.ID
}

// Created is a new key with its token, shown once, or a replay without it.
type Created struct {
	Key      Key
	Token    Token
	Replayed bool
}

// ListRequest lists the caller's keys, or a member's keys for a manager.
type ListRequest struct {
	WorkspaceID workspace.ID
	MemberID    *identity.PrincipalID
	After       *Cursor
}

// RevokeRequest ends one key: the caller's own, a member's as a manager, or
// the calling key itself.
type RevokeRequest struct {
	WorkspaceID   workspace.ID
	MemberID      *identity.PrincipalID
	KeyID         ID
	CorrelationID publicid.ID
}

// NewKeyRecord is what the store persists for a new key: never the token.
type NewKeyRecord struct {
	WorkspaceID   workspace.ID
	StepUpID      publicid.ID
	KeyID         ID
	KeySessionID  publicid.ID
	Name          string
	LifetimeDays  int
	Digest        Digest
	CorrelationID publicid.ID
}

// Store persists and authorizes key management in one transaction each.
type Store interface {
	CreateKey(context.Context, accountsession.Session, NewKeyRecord) (Key, error)
	ReadKeyByStepUp(context.Context, accountsession.Session, workspace.ID, publicid.ID) (Key, bool, error)
	ListKeys(context.Context, accountsession.Session, ListRequest, int) (Page, error)
	ReadKey(context.Context, accountsession.Session, workspace.ID, ID) (Key, error)
	RevokeKey(context.Context, accountsession.Session, RevokeRequest) (Key, error)
}

// Manager creates, lists, reads and revokes personal API keys.
type Manager struct {
	store   Store
	keyring *Keyring
}

// NewManager builds key management. A nil keyring disables creation only:
// listing and revoking keep working, so a Core without the keyring can still
// end keys.
func NewManager(store Store, keyring *Keyring) (*Manager, error) {
	if store == nil || (keyring != nil && !keyring.IsValid()) {
		return nil, ErrInvalid
	}
	return &Manager{store: store, keyring: keyring}, nil
}

// NormalizeName trims a key name and checks it: 1 to 64 characters of
// valid UTF-8 without control or format characters.
func NormalizeName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > maximumNameRunes {
		return "", ErrInvalid
	}
	for _, character := range name {
		// Control and format characters (bidi overrides among them) could
		// make one key's name look like another's.
		if unicode.IsControl(character) || unicode.Is(unicode.Cf, character) {
			return "", ErrInvalid
		}
	}
	return name, nil
}

// Create makes a key for the calling person. A retried request whose
// step-up already created a key gets that key back, without its token.
func (manager *Manager) Create(ctx context.Context, session accountsession.Session,
	request CreateRequest) (Created, error) {
	if ctx == nil || manager == nil || !session.IsValid() || session.IsAPIKey() {
		return Created{}, ErrForbidden
	}
	name, err := NormalizeName(request.Name)
	if err != nil || !request.WorkspaceID.IsValid() || !request.StepUpID.IsValid() ||
		request.LifetimeDays < MinimumLifetimeDays || request.LifetimeDays > MaximumLifetimeDays ||
		!request.CorrelationID.IsValid() {
		return Created{}, ErrInvalid
	}
	if manager.keyring == nil {
		return Created{}, ErrDisabled
	}
	record, token, err := manager.newRecord(request, name)
	if err != nil {
		return Created{}, err
	}
	key, err := manager.store.CreateKey(ctx, session, record)
	if errors.Is(err, ErrReauthenticationRequired) {
		return manager.replay(ctx, session, request.WorkspaceID, request.StepUpID, name, request.LifetimeDays)
	}
	if err != nil {
		return Created{}, err
	}
	return Created{Key: key, Token: token}, nil
}

func (manager *Manager) newRecord(request CreateRequest, name string) (NewKeyRecord, Token, error) {
	keyID, err := NewID()
	if err != nil {
		return NewKeyRecord{}, Token{}, errors.Join(ErrUnavailable, err)
	}
	sessionID, err := publicid.New()
	if err != nil {
		return NewKeyRecord{}, Token{}, errors.Join(ErrUnavailable, err)
	}
	token, err := GenerateToken(keyID)
	if err != nil {
		return NewKeyRecord{}, Token{}, errors.Join(ErrUnavailable, err)
	}
	digest, err := manager.keyring.ActiveDigest(token)
	if err != nil {
		return NewKeyRecord{}, Token{}, errors.Join(ErrUnavailable, err)
	}
	return NewKeyRecord{
		WorkspaceID: request.WorkspaceID, StepUpID: request.StepUpID, KeyID: keyID, KeySessionID: sessionID,
		Name: name, LifetimeDays: request.LifetimeDays, Digest: digest, CorrelationID: request.CorrelationID,
	}, token, nil
}

// replay answers a creation whose single-use grant is spent: the same
// request gets its key's metadata, a different one a conflict, and a grant
// that created nothing asks for a new sign-in.
func (manager *Manager) replay(ctx context.Context, session accountsession.Session, workspaceID workspace.ID,
	stepUpID publicid.ID, name string, lifetimeDays int) (Created, error) {
	existing, found, err := manager.store.ReadKeyByStepUp(ctx, session, workspaceID, stepUpID)
	if err != nil {
		return Created{}, err
	}
	if !found {
		return Created{}, ErrReauthenticationRequired
	}
	days, exact := existing.LifetimeDays()
	if existing.Name != name || !exact || days != lifetimeDays {
		return Created{}, ErrReplayConflict
	}
	return Created{Key: existing, Replayed: true}, nil
}

// List returns one page of the caller's keys, or of a member's keys.
func (manager *Manager) List(ctx context.Context, session accountsession.Session, request ListRequest) (Page, error) {
	if ctx == nil || manager == nil || !session.IsValid() || session.IsAPIKey() {
		return Page{}, ErrForbidden
	}
	if !request.WorkspaceID.IsValid() || (request.MemberID != nil && !request.MemberID.IsValid()) ||
		(request.After != nil && (request.After.CreatedAt.IsZero() || !request.After.ID.IsValid())) {
		return Page{}, ErrInvalid
	}
	return manager.store.ListKeys(ctx, session, request, PageSize)
}

// Read returns one of the caller's own keys.
func (manager *Manager) Read(ctx context.Context, session accountsession.Session, workspaceID workspace.ID,
	keyID ID) (Key, error) {
	if ctx == nil || manager == nil || !session.IsValid() || session.IsAPIKey() {
		return Key{}, ErrForbidden
	}
	if !workspaceID.IsValid() || !keyID.IsValid() {
		return Key{}, ErrInvalid
	}
	return manager.store.ReadKey(ctx, session, workspaceID, keyID)
}

// Revoke ends a key. A key may end only itself; a person revoking their own
// key that has already ended gets it back unchanged.
func (manager *Manager) Revoke(ctx context.Context, session accountsession.Session, request RevokeRequest) (Key, error) {
	if ctx == nil || manager == nil || !session.IsValid() {
		return Key{}, ErrForbidden
	}
	if !request.WorkspaceID.IsValid() || !request.KeyID.IsValid() || !request.CorrelationID.IsValid() ||
		(request.MemberID != nil && !request.MemberID.IsValid()) {
		return Key{}, ErrInvalid
	}
	if session.IsAPIKey() && !keyMayRevokeItself(session, request) {
		return Key{}, ErrNotFound
	}
	key, err := manager.store.RevokeKey(ctx, session, request)
	if errors.Is(err, ErrEnded) && request.MemberID == nil && !session.IsAPIKey() {
		return manager.store.ReadKey(ctx, session, request.WorkspaceID, request.KeyID)
	}
	return key, err
}

func keyMayRevokeItself(session accountsession.Session, request RevokeRequest) bool {
	keyID, isKey := session.APIKeyID()
	workspaceID, bound := session.LoginWorkspaceID()
	return isKey && bound && request.MemberID == nil && keyID == publicid.ID(request.KeyID) &&
		workspaceID == request.WorkspaceID
}
