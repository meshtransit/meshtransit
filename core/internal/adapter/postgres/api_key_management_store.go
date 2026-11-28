package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"meshtransit.net/core/internal/domain/identity"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/identity/apikey"
	"meshtransit.net/core/internal/domain/publicid"
	"meshtransit.net/core/internal/domain/workspace"
)

const (
	createAPIKeySQL = `SELECT mesh_ops.create_api_key_v2(` + sessionArguments + `,
 $10::UUID,$11::UUID,$12::UUID,$13::UUID,$14::TEXT,$15::TIMESTAMPTZ,$16::TEXT,$17::TEXT,$18::BYTEA,$19::UUID)::TEXT`
	readAPIKeyByStepUpSQL = `SELECT mesh_ops.read_api_key_by_step_up_v1(` + sessionArguments + `,
 $10::UUID,$11::UUID)::TEXT`
	listAPIKeysSQL = `SELECT mesh_ops.list_api_keys_v1(` + sessionArguments + `,
 $10::UUID,$11::UUID,$12::TIMESTAMPTZ,$13::UUID,$14::INTEGER)::TEXT`
	readAPIKeySQL   = `SELECT mesh_ops.read_api_key_v1(` + sessionArguments + `,$10::UUID,$11::UUID)::TEXT`
	revokeAPIKeySQL = `SELECT mesh_ops.revoke_api_key_v1(` + sessionArguments + `,
 $10::UUID,$11::UUID,$12::UUID,$13::UUID)::TEXT`
	apiKeyAuditKind = "api_key"
	// SQL bounds a key's life with calendar intervals in the session time
	// zone while Go counts 24-hour days: pin UTC so they always agree.
	pinUTCSQL = `SELECT pg_catalog.set_config('TimeZone', 'UTC', TRUE)`
)

// errAPIKeyDocument reports a key function answer that breaks its own
// contract: a server fault, never the caller's.
var errAPIKeyDocument = errors.New("postgres: invalid API key document")

func corruptAPIKey(cause error) error {
	return errors.Join(apikey.ErrUnavailable, errAPIKeyDocument, cause)
}

// APIKeyManagementStore creates, lists, reads and revokes personal API keys
// through the runtime pool. Creation and revocation record evidence on the
// Workspace stream in the same transaction; a key revoking itself is recorded
// with its credential (the pool sets the transaction's actor credential).
type APIKeyManagementStore struct {
	database accountSessionDatabase
	options  AccountSessionOptions
}

var _ apikey.Store = (*APIKeyManagementStore)(nil)

// NewAPIKeyManagementStore uses the runtime pool.
func NewAPIKeyManagementStore(pool *Pool, options AccountSessionOptions) (*APIKeyManagementStore, error) {
	if pool == nil || pool.role != PoolRoleRuntime || pool.workspaceRenameDatabase == nil ||
		!validAccountSessionOptions(options) {
		return nil, apikey.ErrInvalid
	}
	return &APIKeyManagementStore{database: pool.workspaceRenameDatabase, options: options}, nil
}

// transact runs one transaction, committing only when run asks; run gets the
// transaction's time on the database clock, the time SQL itself uses.
func (store *APIKeyManagementStore) transact(ctx context.Context,
	run func(tx accountSessionTransaction, now time.Time) (bool, error)) (resultErr error) {
	if ctx == nil || store == nil || store.database == nil || !validAccountSessionOptions(store.options) {
		return apikey.ErrInvalid
	}
	tx, err := store.database.Begin(ctx)
	if err != nil || tx == nil {
		return errors.Join(apikey.ErrUnavailable, err)
	}
	committed := false
	defer func() {
		if !committed {
			resultErr = errors.Join(resultErr, rollbackAccountSessionTransaction(tx))
		}
	}()
	if err := tx.Exec(ctx, configureAccountSessionTransactionSQL,
		postgresTimeout(store.options.StatementTimeout), postgresTimeout(store.options.IdleTimeout)); err != nil {
		return errors.Join(apikey.ErrUnavailable, err)
	}
	if err := tx.Exec(ctx, pinUTCSQL); err != nil {
		return errors.Join(apikey.ErrUnavailable, err)
	}
	now, err := readTransactionTime(ctx, tx.QueryRow)
	if err != nil {
		return errors.Join(apikey.ErrUnavailable, err)
	}
	commit, err := run(tx, now)
	if err != nil || !commit {
		return err
	}
	committed = true
	if err := tx.Commit(ctx); err != nil {
		return errors.Join(apikey.ErrUnavailable, err)
	}
	return nil
}

// apiKeyDatabaseError maps the key functions' SQLSTATEs (schema 322/324/325).
// Every refusal that could reveal another person's or Workspace's key reads
// as not found.
func apiKeyDatabaseError(err error) error {
	var pgError *pgconn.PgError
	if errors.As(err, &pgError) {
		switch pgError.Code {
		case "42501", "P0002":
			return apikey.ErrNotFound
		case "MTM02":
			return apikey.ErrForbidden
		case "MTA20":
			return apikey.ErrReauthenticationRequired
		case "MTA21":
			return apikey.ErrLimitReached
		case "MTA22":
			return apikey.ErrEnded
		case "22023", "22P02", "23514":
			return apikey.ErrInvalid
		}
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return apikey.ErrNotFound
	}
	return errors.Join(apikey.ErrUnavailable, err)
}

// CreateKey stores a new key and records its creation.
func (store *APIKeyManagementStore) CreateKey(ctx context.Context, session accountsession.Session,
	record apikey.NewKeyRecord) (apikey.Key, error) {
	if !record.Digest.IsValid() || record.LifetimeDays <= 0 {
		return apikey.Key{}, apikey.ErrInvalid
	}
	changeID, err := publicid.New()
	if err != nil {
		return apikey.Key{}, errors.Join(apikey.ErrUnavailable, err)
	}
	var created apikey.Key
	err = store.transact(ctx, func(tx accountSessionTransaction, now time.Time) (bool, error) {
		digest := record.Digest.Bytes()
		expiresAt := now.Add(time.Duration(record.LifetimeDays) * 24 * time.Hour)
		var encoded string
		if err := tx.QueryRow(ctx, createAPIKeySQL, append(sessionQueryArguments(session),
			record.WorkspaceID.String(), record.StepUpID.String(), record.KeyID.String(),
			record.KeySessionID.String(), record.Name, expiresAt, record.Digest.Algorithm(),
			record.Digest.KeyID().String(), digest[:], changeID.String())...).Scan(&encoded); err != nil {
			return false, apiKeyDatabaseError(err)
		}
		var result struct {
			Key apiKeyDocument `json:"key"`
		}
		if err := decodeIdentityCatalogJSON([]byte(encoded), &result); err != nil {
			return false, corruptAPIKey(err)
		}
		key, err := result.Key.key()
		if err != nil || key.ID != record.KeyID || key.WorkspaceID != record.WorkspaceID {
			return false, corruptAPIKey(err)
		}
		created = key
		event, err := apiKeyEvent(session, record.CorrelationID, changeID, key, 1, "api_key.created", "api_key.manage", nil)
		if err != nil {
			return false, errors.Join(apikey.ErrUnavailable, err)
		}
		event.payload = apiKeyChangePayload{WorkspaceID: key.WorkspaceID.String(), SessionID: session.ID().String(),
			KeyID: key.ID.String(), Name: key.Name, ExpiresAt: key.ExpiresAt.UTC().Format(time.RFC3339Nano),
			StepUpID: record.StepUpID.String()}
		if err := appendWorkspaceCatalogEvent(ctx, tx, key.WorkspaceID, event); err != nil {
			return false, errors.Join(apikey.ErrUnavailable, err)
		}
		return true, nil
	})
	return created, err
}

// ReadKeyByStepUp returns the key a consumed step-up grant of this Session
// created, if any.
func (store *APIKeyManagementStore) ReadKeyByStepUp(ctx context.Context, session accountsession.Session,
	workspaceID workspace.ID, stepUpID publicid.ID) (apikey.Key, bool, error) {
	var found *apikey.Key
	err := store.transact(ctx, func(tx accountSessionTransaction, _ time.Time) (bool, error) {
		var encoded *string
		if err := tx.QueryRow(ctx, readAPIKeyByStepUpSQL, append(sessionQueryArguments(session),
			workspaceID.String(), stepUpID.String())...).Scan(&encoded); err != nil {
			return false, apiKeyDatabaseError(err)
		}
		if encoded == nil {
			return false, nil
		}
		key, err := decodeSingleAPIKey(*encoded)
		if err != nil {
			return false, err
		}
		if key.WorkspaceID != workspaceID || key.PrincipalID != session.PrincipalID() {
			return false, corruptAPIKey(nil)
		}
		found = &key
		return false, nil
	})
	if err != nil || found == nil {
		return apikey.Key{}, false, err
	}
	return *found, true, nil
}

// ReadKey returns one of the Session's person's keys.
func (store *APIKeyManagementStore) ReadKey(ctx context.Context, session accountsession.Session,
	workspaceID workspace.ID, keyID apikey.ID) (apikey.Key, error) {
	var key apikey.Key
	err := store.transact(ctx, func(tx accountSessionTransaction, _ time.Time) (bool, error) {
		var encoded string
		if err := tx.QueryRow(ctx, readAPIKeySQL, append(sessionQueryArguments(session),
			workspaceID.String(), keyID.String())...).Scan(&encoded); err != nil {
			return false, apiKeyDatabaseError(err)
		}
		decoded, err := decodeSingleAPIKey(encoded)
		if err == nil && (decoded.ID != keyID || decoded.WorkspaceID != workspaceID ||
			decoded.PrincipalID != session.PrincipalID()) {
			err = corruptAPIKey(nil)
		}
		key = decoded
		return false, err
	})
	return key, err
}

// ListKeys returns one newest-first page.
func (store *APIKeyManagementStore) ListKeys(ctx context.Context, session accountsession.Session,
	request apikey.ListRequest, limit int) (apikey.Page, error) {
	var member, afterAt, afterID any
	if request.MemberID != nil {
		member = request.MemberID.String()
	}
	if request.After != nil {
		afterAt, afterID = request.After.CreatedAt, request.After.ID.String()
	}
	var page apikey.Page
	err := store.transact(ctx, func(tx accountSessionTransaction, _ time.Time) (bool, error) {
		var encoded string
		if err := tx.QueryRow(ctx, listAPIKeysSQL, append(sessionQueryArguments(session),
			request.WorkspaceID.String(), member, afterAt, afterID, limit)...).Scan(&encoded); err != nil {
			return false, apiKeyDatabaseError(err)
		}
		owner := session.PrincipalID()
		if request.MemberID != nil {
			owner = *request.MemberID
		}
		decoded, err := decodeAPIKeyPage(encoded, limit)
		if err == nil {
			err = checkAPIKeyPage(decoded, request.WorkspaceID, owner)
		}
		page = decoded
		return false, err
	})
	return page, err
}

// RevokeKey ends a key and records why.
func (store *APIKeyManagementStore) RevokeKey(ctx context.Context, session accountsession.Session,
	request apikey.RevokeRequest) (apikey.Key, error) {
	changeID, err := publicid.New()
	if err != nil {
		return apikey.Key{}, errors.Join(apikey.ErrUnavailable, err)
	}
	var member any
	if request.MemberID != nil {
		member = request.MemberID.String()
	}
	var revoked apikey.Key
	err = store.transact(ctx, func(tx accountSessionTransaction, _ time.Time) (bool, error) {
		var encoded string
		if err := tx.QueryRow(ctx, revokeAPIKeySQL, append(sessionQueryArguments(session),
			request.WorkspaceID.String(), member, request.KeyID.String(), changeID.String())...).Scan(&encoded); err != nil {
			return false, apiKeyDatabaseError(err)
		}
		var result apiKeyRevokeResult
		if err := decodeIdentityCatalogJSON([]byte(encoded), &result); err != nil {
			return false, corruptAPIKey(err)
		}
		key, err := result.Key.key()
		owner := session.PrincipalID()
		if request.MemberID != nil {
			owner = *request.MemberID
		}
		if err != nil || key.ID != request.KeyID || key.WorkspaceID != request.WorkspaceID ||
			key.PrincipalID != owner || result.SessionVersion <= 0 {
			return false, corruptAPIKey(err)
		}
		revoked = key
		return true, store.recordRevocation(ctx, tx, session, request, changeID, key, result)
	})
	return revoked, err
}

func (store *APIKeyManagementStore) recordRevocation(ctx context.Context, tx accountSessionTransaction,
	session accountsession.Session, request apikey.RevokeRequest, changeID publicid.ID, key apikey.Key,
	result apiKeyRevokeResult) error {
	permission := "api_key.manage"
	if result.RevokedBy == "manager" {
		permission = "member.manage"
	}
	active := key
	active.State, active.EndedAt, active.EndReason = apikey.StateActive, nil, ""
	before, err := apiKeySemanticHash(active)
	if err != nil {
		return errors.Join(apikey.ErrUnavailable, err)
	}
	event, err := apiKeyEvent(session, request.CorrelationID, changeID, key, result.SessionVersion, "api_key.revoked",
		permission, &before)
	if err != nil {
		return errors.Join(apikey.ErrUnavailable, err)
	}
	event.payload = apiKeyChangePayload{WorkspaceID: key.WorkspaceID.String(), SessionID: session.ID().String(),
		KeyID: key.ID.String(), Name: key.Name, RevokedBy: result.RevokedBy, Authority: result.Authority}
	if err := appendWorkspaceCatalogEvent(ctx, tx, key.WorkspaceID, event); err != nil {
		return errors.Join(apikey.ErrUnavailable, err)
	}
	return nil
}

type apiKeyChangePayload struct {
	WorkspaceID string            `json:"workspace_id"`
	SessionID   string            `json:"session_id"`
	KeyID       string            `json:"key_id"`
	Name        string            `json:"name"`
	ExpiresAt   string            `json:"expires_at,omitempty"`
	StepUpID    string            `json:"step_up_id,omitempty"`
	RevokedBy   string            `json:"revoked_by,omitempty"`
	Authority   *catalogAuthority `json:"authority,omitempty"`
}

func apiKeyEvent(session accountsession.Session, correlationID, changeID publicid.ID, key apikey.Key, version int64,
	action, permission string, before *[32]byte) (catalogEvent, error) {
	after, err := apiKeySemanticHash(key)
	if err != nil {
		return catalogEvent{}, err
	}
	return catalogEvent{
		session: session, correlationID: correlationID, changeID: changeID, aggregateKind: apiKeyAuditKind,
		aggregateID: publicid.ID(key.ID), version: version, action: action, permission: permission,
		before: before, after: after, outboxClass: action,
		outbox: struct {
			WorkspaceID string `json:"workspace_id"`
			KeyID       string `json:"key_id"`
			PrincipalID string `json:"principal_id"`
		}{key.WorkspaceID.String(), key.ID.String(), key.PrincipalID.String()},
	}, nil
}

// apiKeySemanticHash fingerprints the key's visible state, never a secret.
func apiKeySemanticHash(key apikey.Key) ([32]byte, error) {
	encoded, err := json.Marshal(struct {
		ID        string     `json:"id"`
		Name      string     `json:"name"`
		State     string     `json:"state"`
		ExpiresAt time.Time  `json:"expires_at"`
		EndedAt   *time.Time `json:"ended_at"`
	}{key.ID.String(), key.Name, string(key.State), key.ExpiresAt.UTC(), key.EndedAt})
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}

// apiKeyDocument is mesh_ops.api_key_document_internal_v1 (schema 322).
type apiKeyDocument struct {
	ID          string     `json:"id"`
	SessionID   string     `json:"session_id"`
	WorkspaceID string     `json:"workspace_id"`
	PrincipalID string     `json:"principal_id"`
	Name        string     `json:"name"`
	CreatedAt   time.Time  `json:"created_at"`
	LastUsedAt  *time.Time `json:"last_used_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	EndedAt     *time.Time `json:"ended_at"`
	EndReason   *string    `json:"end_reason"`
	State       string     `json:"state"`
}

type apiKeyRevokeResult struct {
	Key            apiKeyDocument    `json:"key"`
	SessionID      string            `json:"session_id"`
	SessionVersion int64             `json:"session_version"`
	RevokedBy      string            `json:"revoked_by"`
	Authority      *catalogAuthority `json:"authority"`
}

func (document apiKeyDocument) key() (apikey.Key, error) {
	id, idErr := apikey.ParseID(document.ID)
	workspaceID, workspaceErr := workspace.ParseID(document.WorkspaceID)
	principalID, principalErr := identity.ParsePrincipalID(document.PrincipalID)
	state := apikey.State(document.State)
	if idErr != nil || workspaceErr != nil || principalErr != nil || document.Name == "" ||
		document.CreatedAt.IsZero() || !document.ExpiresAt.After(document.CreatedAt) ||
		(state != apikey.StateActive && state != apikey.StateExpired && state != apikey.StateRevoked) {
		return apikey.Key{}, corruptAPIKey(nil)
	}
	key := apikey.Key{
		ID: id, WorkspaceID: workspaceID, PrincipalID: principalID, Name: document.Name,
		CreatedAt: document.CreatedAt, ExpiresAt: document.ExpiresAt, LastUsedAt: document.LastUsedAt,
		EndedAt: document.EndedAt, State: state,
	}
	if document.EndReason != nil {
		key.EndReason = *document.EndReason
	}
	return key, nil
}

func decodeSingleAPIKey(encoded string) (apikey.Key, error) {
	var result struct {
		Key apiKeyDocument `json:"key"`
	}
	if err := decodeIdentityCatalogJSON([]byte(encoded), &result); err != nil {
		return apikey.Key{}, corruptAPIKey(err)
	}
	return result.Key.key()
}

func decodeAPIKeyPage(encoded string, limit int) (apikey.Page, error) {
	var result struct {
		WorkspaceID string           `json:"workspace_id"`
		PrincipalID string           `json:"principal_id"`
		Keys        []apiKeyDocument `json:"keys"`
		HasMore     *bool            `json:"has_more"`
	}
	if err := decodeIdentityCatalogJSON([]byte(encoded), &result); err != nil || result.HasMore == nil ||
		result.Keys == nil || len(result.Keys) > limit || (*result.HasMore && len(result.Keys) != limit) {
		return apikey.Page{}, corruptAPIKey(err)
	}
	page := apikey.Page{Keys: make([]apikey.Key, 0, len(result.Keys))}
	for _, document := range result.Keys {
		key, err := document.key()
		if err != nil {
			return apikey.Page{}, err
		}
		page.Keys = append(page.Keys, key)
	}
	if *result.HasMore {
		last := page.Keys[len(page.Keys)-1]
		page.Next = &apikey.Cursor{CreatedAt: last.CreatedAt, ID: last.ID}
	}
	return page, nil
}

// checkAPIKeyPage refuses a page holding a key of another Workspace or
// person than the one asked for.
func checkAPIKeyPage(page apikey.Page, workspaceID workspace.ID, owner identity.PrincipalID) error {
	for _, key := range page.Keys {
		if key.WorkspaceID != workspaceID || key.PrincipalID != owner {
			return corruptAPIKey(nil)
		}
	}
	return nil
}
