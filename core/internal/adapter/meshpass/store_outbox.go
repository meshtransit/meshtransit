package meshpass

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// Mail is one leased mail to send.
type Mail struct {
	ID              int64
	Recipient       string
	RecipientDigest []byte
	Template        string
	PayloadEnc      []byte
	Attempts        int
}

// ClaimMail leases up to limit due mails for lease.
func (store *Store) ClaimMail(ctx context.Context, now time.Time, lease time.Duration, limit int) ([]Mail, error) {
	rows, err := store.db.Query(ctx, `SELECT id, COALESCE(recipient, ''), recipient_digest, template,
    payload_enc, attempts FROM meshpass.claim_mail_v1($1, $2, $3)`, now, lease, limit)
	if err != nil {
		return nil, storeError(err)
	}
	mails, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Mail, error) {
		var mail Mail
		err := row.Scan(&mail.ID, &mail.Recipient, &mail.RecipientDigest, &mail.Template, &mail.PayloadEnc,
			&mail.Attempts)
		return mail, err
	})
	return mails, storeError(err)
}

// MarkMailSent records a sent mail (idempotent).
func (store *Store) MarkMailSent(ctx context.Context, id int64, now time.Time) error {
	_, err := store.db.Exec(ctx, `SELECT meshpass.mark_mail_sent_v1($1, $2)`, id, now)
	return storeError(err)
}

// MarkMailFailed schedules a retry or gives the mail up, for the claim that
// counted attempts.
func (store *Store) MarkMailFailed(ctx context.Context, mail Mail, next time.Time, giveUp bool, now time.Time) error {
	_, err := store.db.Exec(ctx, `SELECT meshpass.mark_mail_failed_v1($1, $2, $3, $4, $5)`, mail.ID, mail.Attempts, next,
		giveUp, now)
	return storeError(err)
}

// CredentialEvent is one leased credential change to tell Core about.
type CredentialEvent struct {
	ID                   int64
	EventID              string
	AccountID            string
	Kind                 string
	CredentialsChangedAt time.Time
	Attempts             int
}

// ClaimCredentialEvents leases up to limit due events.
func (store *Store) ClaimCredentialEvents(ctx context.Context, now time.Time, lease time.Duration, limit int) (
	[]CredentialEvent, error) {
	rows, err := store.db.Query(ctx, `SELECT id, event_id::TEXT, account_id::TEXT, kind, credentials_changed_at,
    attempts FROM meshpass.claim_credential_events_v1($1, $2, $3)`, now, lease, limit)
	if err != nil {
		return nil, storeError(err)
	}
	events, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (CredentialEvent, error) {
		var event CredentialEvent
		err := row.Scan(&event.ID, &event.EventID, &event.AccountID, &event.Kind, &event.CredentialsChangedAt,
			&event.Attempts)
		return event, err
	})
	return events, storeError(err)
}

// MarkCredentialEventDelivered records a delivery (idempotent).
func (store *Store) MarkCredentialEventDelivered(ctx context.Context, id int64, now time.Time) error {
	_, err := store.db.Exec(ctx, `SELECT meshpass.mark_credential_event_delivered_v1($1, $2)`, id, now)
	return storeError(err)
}

// MarkCredentialEventFailed schedules a retry or gives the event up.
func (store *Store) MarkCredentialEventFailed(ctx context.Context, event CredentialEvent, next time.Time, giveUp bool,
	now time.Time) error {
	_, err := store.db.Exec(ctx, `SELECT meshpass.mark_credential_event_failed_v1($1, $2, $3, $4, $5)`, event.ID,
		event.Attempts, next, giveUp, now)
	return storeError(err)
}

// DeleteAccount removes an account and what is queued for it.
func (store *Store) DeleteAccount(ctx context.Context, accountID string, recipientDigest []byte) (bool, error) {
	var removed bool
	err := store.db.QueryRow(ctx, `SELECT meshpass.delete_account_v1($1::UUID, $2)`, accountID, recipientDigest).
		Scan(&removed)
	return removed, storeError(err)
}

// Purge deletes up to limit expired rows of each kind; 0 when another
// replica holds the purge.
func (store *Store) Purge(ctx context.Context, now time.Time, limit int) (int, error) {
	var removed int
	err := store.db.QueryRow(ctx, `SELECT meshpass.purge_v1($1, $2)`, now, limit).Scan(&removed)
	return removed, storeError(err)
}
