package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"meshtransit.net/core/internal/domain/audit"
	"meshtransit.net/core/internal/domain/audit/history"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/network"
	"meshtransit.net/core/internal/domain/publicid"
)

// maximumAuditHistoryPageBytes bounds one page: 100 records whose payload
// and payload text are each at most 16 KiB, plus record fields and names.
const maximumAuditHistoryPageBytes = 8 << 20

// Schema 325: v2 adds the page's API key credentials beside the records.
const listWorkspaceAuditEventsSQL = `SELECT mesh_ops.list_workspace_audit_events_v2(` + sessionArguments + `,
 $10::UUID,$11::UUID,$12::TIMESTAMPTZ,$13::TIMESTAMPTZ,$14::TEXT[],$15::UUID,$16::UUID,NULLIF($17::TEXT,''),
 NULLIF($18::TEXT,''),NULLIF($19::TEXT,''),$20::UUID,$21::UUID,$22::TIMESTAMPTZ,$23::UUID,$24::INTEGER)::TEXT`

const exportWorkspaceAuditEventsSQL = `SELECT mesh_ops.export_workspace_audit_events_v1(` + sessionArguments + `,
 $10::UUID,$11::UUID,$12::TIMESTAMPTZ,$13::TIMESTAMPTZ,$14::TIMESTAMPTZ,$15::UUID,$16::INTEGER)::TEXT`

// AuditHistoryStore reads Workspace audit history through the runtime pool,
// one short read-only transaction per page.
type AuditHistoryStore struct {
	database accountSessionDatabase
	options  AccountSessionOptions
}

var (
	_ history.Store       = (*AuditHistoryStore)(nil)
	_ history.ExportStore = (*AuditHistoryStore)(nil)
)

// NewAuditHistoryStore uses the runtime pool.
func NewAuditHistoryStore(pool *Pool, options AccountSessionOptions) (*AuditHistoryStore, error) {
	if pool == nil || pool.role != PoolRoleRuntime || pool.workspaceRenameDatabase == nil ||
		!validAccountSessionOptions(options) {
		return nil, history.ErrInvalid
	}
	return &AuditHistoryStore{database: pool.workspaceRenameDatabase, options: options}, nil
}

// auditHistoryRead is one audit read whose default window is filled from the
// transaction's time on the database clock.
type auditHistoryRead func(now time.Time) (sql string, args []any, since, until time.Time, err error)

// List authorizes audit.read in PostgreSQL and returns one page, newest first.
// A zero Until is the read's database time and a zero Since is Until minus
// the default window.
func (store *AuditHistoryStore) List(ctx context.Context, session accountsession.Session,
	query history.Query) (history.Page, error) {
	if ctx == nil || store == nil || store.database == nil || !validAccountSessionOptions(store.options) ||
		!session.IsValid() || !query.IsValidRequest() {
		return history.Page{}, history.ErrInvalid
	}
	return store.read(ctx, true, query.WorkspaceID.String(), query.NetworkID, query.PageSize,
		func(now time.Time) (string, []any, time.Time, time.Time, error) {
			resolved := query.WithDefaultWindow(now)
			if !resolved.IsValid() {
				return "", nil, time.Time{}, time.Time{}, history.ErrInvalid
			}
			return listWorkspaceAuditEventsSQL, auditHistoryArguments(session, resolved), resolved.Since,
				resolved.Until, nil
		})
}

// ExportChunk authorizes audit.export and returns up to limit records after
// the cursor, oldest first. A zero Until is the read's database time and a
// zero Since is Until minus the default window.
func (store *AuditHistoryStore) ExportChunk(ctx context.Context, session accountsession.Session,
	query history.ExportQuery, after *history.Cursor, limit int) (history.Page, error) {
	if ctx == nil || store == nil || store.database == nil || !validAccountSessionOptions(store.options) ||
		!session.IsValid() || !query.IsValidRequest() || limit < 1 || limit > history.ExportChunkSize ||
		(after != nil && (after.OccurredAt.IsZero() || !after.EventID.IsValid())) {
		return history.Page{}, history.ErrInvalid
	}
	var cursorAt *time.Time
	var cursorID *string
	if after != nil {
		at, id := after.OccurredAt, after.EventID.String()
		cursorAt, cursorID = &at, &id
	}
	return store.read(ctx, false, query.WorkspaceID.String(), query.NetworkID, limit,
		func(now time.Time) (string, []any, time.Time, time.Time, error) {
			resolved := query.WithDefaultWindow(now)
			if !resolved.IsValid() {
				return "", nil, time.Time{}, time.Time{}, history.ErrInvalid
			}
			args := append(sessionQueryArguments(session), resolved.WorkspaceID.String(),
				optionalUUIDText(publicid.ID(resolved.NetworkID)), resolved.Since, resolved.Until, cursorAt,
				cursorID, limit)
			return exportWorkspaceAuditEventsSQL, args, resolved.Since, resolved.Until, nil
		})
}

// read runs one audit read in a short transaction. A Network filter binds
// that exact Network scope first, so Network-bound roles can read it. The
// read's window defaults come from the transaction's database time.
// read runs one page read; withCredentials is the list's v2 page, which
// always names its API key credentials (an export chunk has none).
func (store *AuditHistoryStore) read(ctx context.Context, withCredentials bool, workspaceID string, networkID network.ID, limit int,
	prepare auditHistoryRead) (_ history.Page, resultErr error) {
	tx, err := store.database.Begin(ctx)
	if err != nil || tx == nil {
		return history.Page{}, errors.Join(history.ErrUnavailable, err)
	}
	defer func() { resultErr = errors.Join(resultErr, rollbackAccountSessionTransaction(tx)) }()
	if err := tx.Exec(ctx, configureAccountSessionTransactionSQL,
		postgresTimeout(store.options.StatementTimeout), postgresTimeout(store.options.IdleTimeout)); err != nil {
		return history.Page{}, errors.Join(history.ErrUnavailable, err)
	}
	if networkID.IsValid() {
		var workspaceInternal, networkInternal int64
		if err := tx.QueryRow(ctx, setResourceAuthorityScopeSQL, workspaceID,
			networkID.String()).Scan(&workspaceInternal, &networkInternal); err != nil {
			if unknownNetworkScope(err) {
				return history.Page{}, errors.Join(history.ErrForbidden, err)
			}
			return history.Page{}, auditHistoryError(err)
		}
		if workspaceInternal <= 0 || networkInternal <= 0 {
			return history.Page{}, history.ErrForbidden
		}
	}
	now, err := readTransactionTime(ctx, tx.QueryRow)
	if err != nil {
		return history.Page{}, errors.Join(history.ErrUnavailable, err)
	}
	sql, args, since, until, err := prepare(now)
	if err != nil {
		return history.Page{}, err
	}
	var encoded *string
	if err := tx.QueryRow(ctx, sql, args...).Scan(&encoded); err != nil {
		return history.Page{}, auditHistoryError(err)
	}
	if encoded == nil {
		return history.Page{}, history.ErrForbidden
	}
	page, err := decodeAuditHistoryPage([]byte(*encoded), limit, withCredentials)
	if err != nil {
		return history.Page{}, err
	}
	page.Since, page.Until, page.ReadAt = since, until, now
	return page, nil
}

func auditHistoryArguments(session accountsession.Session, query history.Query) []any {
	var kinds []string
	if len(query.TargetKinds) > 0 {
		kinds = append([]string(nil), query.TargetKinds...)
	}
	var cursorAt *time.Time
	var cursorID *string
	if query.Cursor != nil {
		at, id := query.Cursor.OccurredAt, query.Cursor.EventID.String()
		cursorAt, cursorID = &at, &id
	}
	return append(sessionQueryArguments(session), query.WorkspaceID.String(),
		optionalUUIDText(publicid.ID(query.NetworkID)), query.Since, query.Until, kinds,
		optionalUUIDText(query.TargetID), optionalUUIDText(query.ActorID), query.ActorKind, query.Action,
		query.Result, optionalUUIDText(query.CorrelationID), optionalUUIDText(query.ChangeID),
		cursorAt, cursorID, query.PageSize)
}

func optionalUUIDText(id publicid.ID) *string {
	if id == (publicid.ID{}) {
		return nil
	}
	text := id.String()
	return &text
}

type auditHistoryPageRecord struct {
	Records     []audit.Record                   `json:"records"`
	HasMore     *bool                            `json:"has_more"`
	Actors      map[string]string                `json:"actors"`
	Credentials map[string]auditCredentialRecord `json:"credentials"`
}

type auditCredentialRecord struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Name string `json:"name"`
}

func decodeAuditHistoryPage(encoded []byte, pageSize int, withCredentials bool) (history.Page, error) {
	if len(encoded) == 0 || len(encoded) > maximumAuditHistoryPageBytes {
		return history.Page{}, history.ErrInvalid
	}
	var record auditHistoryPageRecord
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	decoder.UseNumber()
	if err := decoder.Decode(&record); err != nil || record.HasMore == nil || record.Records == nil ||
		record.Actors == nil || (record.Credentials == nil) == withCredentials || len(record.Records) > pageSize ||
		(*record.HasMore && len(record.Records) != pageSize) {
		return history.Page{}, history.ErrInvalid
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return history.Page{}, history.ErrInvalid
	}
	for _, item := range record.Records {
		if !validAuditHistoryRecord(item) {
			return history.Page{}, history.ErrInvalid
		}
	}
	for id, name := range record.Actors {
		if parsed, err := publicid.Parse(id); err != nil || parsed.String() != id || name == "" || len(name) > 256 {
			return history.Page{}, history.ErrInvalid
		}
	}
	credentials, ok := auditPageCredentials(record)
	if !ok {
		return history.Page{}, history.ErrInvalid
	}
	page := history.Page{Records: record.Records, Actors: record.Actors, Credentials: credentials}
	if *record.HasMore {
		last := record.Records[len(record.Records)-1]
		occurred, err := time.Parse(audit.RecordTimeLayout, last.EventTime)
		eventID, idErr := publicid.Parse(last.EventID)
		if err != nil || idErr != nil {
			return history.Page{}, history.ErrInvalid
		}
		page.Next = &history.Cursor{OccurredAt: occurred, EventID: eventID}
	}
	return page, nil
}

// validAuditHistoryRecord checks the record shape. A sealed record must
// parse into seal material; the service recomputes the seal itself.
func validAuditHistoryRecord(record audit.Record) bool {
	switch record.Integrity.Status {
	case audit.IntegritySealed:
		_, err := record.SealMaterial()
		return err == nil
	case audit.IntegrityLegacyUnsealed:
		_, timeErr := time.Parse(audit.RecordTimeLayout, record.EventTime)
		_, idErr := publicid.Parse(record.EventID)
		return record.RecordVersion == audit.RecordVersion && timeErr == nil && idErr == nil &&
			record.Integrity == audit.RecordIntegrity{Status: audit.IntegrityLegacyUnsealed}
	default:
		return false
	}
}

// auditHistoryError conceals missing authority and separates invalid input.
func auditHistoryError(err error) error {
	var pgError *pgconn.PgError
	if errors.As(err, &pgError) {
		switch pgError.Code {
		case "42501":
			return history.ErrForbidden
		case "22023", "22P02":
			return history.ErrInvalid
		}
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return history.ErrForbidden
	}
	return errors.Join(history.ErrUnavailable, err)
}

// auditPageCredentials checks each credential names an API key behind one of
// the page's own events.
func auditPageCredentials(record auditHistoryPageRecord) (map[string]history.Credential, bool) {
	events := make(map[string]bool, len(record.Records))
	for _, item := range record.Records {
		events[item.EventID] = true
	}
	credentials := make(map[string]history.Credential, len(record.Credentials))
	for eventID, credential := range record.Credentials {
		parsed, err := publicid.Parse(credential.ID)
		if !events[eventID] || credential.Kind != "api_key" || err != nil || parsed.String() != credential.ID ||
			credential.Name == "" || len(credential.Name) > 256 {
			return nil, false
		}
		credentials[eventID] = history.Credential{Kind: credential.Kind, ID: credential.ID, Name: credential.Name}
	}
	return credentials, true
}
