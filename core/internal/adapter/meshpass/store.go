package meshpass

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Store errors the password flows tell apart.
var (
	// ErrStore reports a failed or refused database call.
	ErrStore = errors.New("meshpass store failed")
	// ErrLinkInvalid means a link was spent, expired or never issued (MTP01).
	ErrLinkInvalid = errors.New("the link is not valid")
	// ErrEmailTaken means the email already has an account (MTP02).
	ErrEmailTaken = errors.New("the email already has an account")
)

// Querier is what the store needs of a pool (or one connection).
type Querier interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

// Store runs the meshpass functions as the broker's runtime role.
type Store struct{ db Querier }

// NewStore wraps a pool (or a connection) connected as the runtime role.
func NewStore(db Querier) (*Store, error) {
	if db == nil {
		return nil, ErrStore
	}
	if pool, ok := db.(*pgxpool.Pool); ok && pool == nil {
		return nil, ErrStore
	}
	return &Store{db: db}, nil
}

// MailCaps are a recipient's hour and day mail counters (keyed digests)
// and their limits.
type MailCaps struct {
	HourKey, DayKey     []byte
	HourStart, DayStart time.Time
	HourCap, DayCap     int
}

// RegistrationRequest asks for a registration link (or, for a known email,
// a reset link in an "already registered" mail).
type RegistrationRequest struct {
	Email, Normalized string
	TokenDigest       []byte
	InvitationDigest  []byte // nil without an invitation
	ExpiresAt, Now    time.Time
	RecipientDigest   []byte
	PayloadEnc        []byte
	Caps              MailCaps
}

// RequestRegistration queues the registration mail; it says nothing about
// whether the email has an account.
func (store *Store) RequestRegistration(ctx context.Context, request RegistrationRequest) error {
	if len(request.InvitationDigest) == 0 {
		request.InvitationDigest = nil // NULL, not an empty digest
	}
	_, err := store.db.Exec(ctx, `SELECT meshpass.request_registration_v1($1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
    $11, $12, $13, $14)`, request.Email, request.Normalized, request.TokenDigest, request.InvitationDigest,
		request.ExpiresAt, request.Now, request.RecipientDigest, request.PayloadEnc, request.Caps.HourKey,
		request.Caps.HourStart, request.Caps.HourCap, request.Caps.DayKey, request.Caps.DayStart, request.Caps.DayCap)
	return storeError(err)
}

// Registered is a new account and the invitation its link carried.
type Registered struct {
	ID               string
	Email            string
	InvitationDigest []byte
}

// NewAccount is what a completed registration stores.
type NewAccount struct {
	ID, DisplayName, PasswordHash, PepperID string
}

// CompleteRegistration spends a register link and creates the account.
func (store *Store) CompleteRegistration(ctx context.Context, tokenDigest []byte, now time.Time,
	account NewAccount) (Registered, error) {
	var registered Registered
	err := store.db.QueryRow(ctx, `SELECT id::TEXT, email, invitation_digest
FROM meshpass.complete_registration_v1($1, $2, $3::UUID, $4, $5, $6)`, tokenDigest, now, account.ID,
		account.DisplayName, account.PasswordHash, account.PepperID).Scan(&registered.ID, &registered.Email,
		&registered.InvitationDigest)
	if err != nil {
		return Registered{}, storeError(err)
	}
	return registered, nil
}

// LoginRecord is what a password check needs.
type LoginRecord struct {
	ID, PasswordHash, PepperID, State string
	TOTPEnabled                       bool
}

// ReadLogin returns the account of a normalised email, if any.
func (store *Store) ReadLogin(ctx context.Context, normalized string) (LoginRecord, bool, error) {
	var record LoginRecord
	err := store.db.QueryRow(ctx, `SELECT id::TEXT, password_hash, pepper_key_id, state, totp_enabled
FROM meshpass.read_password_login_v1($1)`, normalized).Scan(&record.ID, &record.PasswordHash, &record.PepperID,
		&record.State, &record.TOTPEnabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return LoginRecord{}, false, nil
	}
	if err != nil {
		return LoginRecord{}, false, storeError(err)
	}
	return record, true, nil
}

// Link purposes of ReadEmailToken.
const (
	PurposeRegister = "register"
	PurposeReset    = "reset"
)

// EmailLink is the address of a link that can still be used, and its
// account (empty for a register link).
type EmailLink struct {
	Email, Normalized, AccountID string
}

// ReadEmailToken returns the link if it can still be used; found is false
// for a spent, expired or unknown link.
func (store *Store) ReadEmailToken(ctx context.Context, tokenDigest []byte, purpose string, now time.Time) (
	EmailLink, bool, error) {
	var link EmailLink
	err := store.db.QueryRow(ctx, `SELECT email, email_normalized, COALESCE(account_id::TEXT, '')
FROM meshpass.read_email_token_v1($1, $2, $3)`, tokenDigest, purpose, now).Scan(&link.Email, &link.Normalized,
		&link.AccountID)
	if errors.Is(err, pgx.ErrNoRows) {
		return EmailLink{}, false, nil
	}
	if err != nil {
		return EmailLink{}, false, storeError(err)
	}
	return link, true, nil
}

// ThrottleHit counts one attempt in the window and returns the count.
func (store *Store) ThrottleHit(ctx context.Context, key []byte, windowStart time.Time) (int, error) {
	var count int
	err := store.db.QueryRow(ctx, `SELECT meshpass.throttle_hit_v1($1, $2)`, key, windowStart).Scan(&count)
	return count, storeError(err)
}

// ThrottleClear drops every window of one key.
func (store *Store) ThrottleClear(ctx context.Context, key []byte) error {
	_, err := store.db.Exec(ctx, `SELECT meshpass.throttle_clear_v1($1)`, key)
	return storeError(err)
}

// ThrottleForgive takes back one attempt counted in the window.
func (store *Store) ThrottleForgive(ctx context.Context, key []byte, windowStart time.Time) error {
	_, err := store.db.Exec(ctx, `SELECT meshpass.throttle_forgive_v1($1, $2)`, key, windowStart)
	return storeError(err)
}

// LoginCode binds a one-time code to one sign-in.
type LoginCode struct {
	Digest        []byte
	AuthRequest   string
	ConnectorID   string
	BindingDigest []byte
}

// IssueLoginCode stores a code for an account until expiresAt.
func (store *Store) IssueLoginCode(ctx context.Context, code LoginCode, accountID string, expiresAt time.Time) error {
	_, err := store.db.Exec(ctx, `SELECT meshpass.issue_login_code_v1($1, $2, $3, $4, $5::UUID, $6)`, code.Digest,
		code.AuthRequest, code.ConnectorID, code.BindingDigest, accountID, expiresAt)
	return storeError(err)
}

// Identity is the person a spent login code signs in.
type Identity struct {
	ID, Email, DisplayName string
}

// ConsumeLoginCode spends a code once; false when it does not match.
func (store *Store) ConsumeLoginCode(ctx context.Context, code LoginCode, now time.Time) (Identity, bool, error) {
	var identity Identity
	err := store.db.QueryRow(ctx, `SELECT id::TEXT, email, display_name
FROM meshpass.consume_login_code_v1($1, $2, $3, $4, $5)`, code.Digest, code.AuthRequest, code.ConnectorID,
		code.BindingDigest, now).Scan(&identity.ID, &identity.Email, &identity.DisplayName)
	if errors.Is(err, pgx.ErrNoRows) {
		return Identity{}, false, nil
	}
	if err != nil {
		return Identity{}, false, storeError(err)
	}
	return identity, true, nil
}

// UpdatePasswordHash replaces a hash only if it is still expected.
func (store *Store) UpdatePasswordHash(ctx context.Context, accountID, expected, replacement, pepperID string,
	now time.Time) (bool, error) {
	var changed bool
	err := store.db.QueryRow(ctx, `SELECT meshpass.update_password_hash_v1($1::UUID, $2, $3, $4, $5)`, accountID,
		expected, replacement, pepperID, now).Scan(&changed)
	return changed, storeError(err)
}

// ResetRequest asks for a reset link.
type ResetRequest struct {
	Normalized      string
	TokenDigest     []byte
	ExpiresAt, Now  time.Time
	RecipientDigest []byte
	PayloadEnc      []byte
	Caps            MailCaps
}

// RequestReset queues a reset mail if the account exists; it says nothing
// either way.
func (store *Store) RequestReset(ctx context.Context, request ResetRequest) error {
	_, err := store.db.Exec(ctx, `SELECT meshpass.request_reset_v1($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
		request.Normalized, request.TokenDigest, request.ExpiresAt, request.Now, request.RecipientDigest,
		request.PayloadEnc, request.Caps.HourKey, request.Caps.HourStart, request.Caps.HourCap, request.Caps.DayKey,
		request.Caps.DayStart, request.Caps.DayCap)
	return storeError(err)
}

// CompleteReset spends a reset link and sets the new password; it returns
// the account.
func (store *Store) CompleteReset(ctx context.Context, tokenDigest []byte, accountID string, now time.Time,
	passwordHash, pepperID string, noticeExpiresAt time.Time) (string, error) {
	err := store.db.QueryRow(ctx, `SELECT meshpass.complete_reset_v1($1, $2::UUID, $3, $4, $5, $6)::TEXT`,
		tokenDigest, accountID, now, passwordHash, pepperID, noticeExpiresAt).Scan(&accountID)
	return accountID, storeError(err)
}

// storeError maps the meshpass refusals; any other failure is ErrStore. The
// joined database error may name an email: callers log it without the
// detail and never return it to a client.
func storeError(err error) error {
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "MTP01":
			return ErrLinkInvalid
		case "MTP02":
			return ErrEmailTaken
		}
	}
	return errors.Join(ErrStore, err)
}
