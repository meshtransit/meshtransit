package meshpass

import (
	"context"
	"errors"
	"regexp"

	"github.com/jackc/pgx/v5"
)

// ErrGrant reports runtime grants that could not be applied.
var ErrGrant = errors.New("meshpass runtime grants failed")

var runtimeRoleName = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// RuntimeFunctions are the signatures the broker's runtime role may run;
// every other function (mail_cap_v1) and every table stay out of reach.
var RuntimeFunctions = []string{
	"meshpass.request_registration_v1(TEXT, TEXT, BYTEA, BYTEA, TIMESTAMPTZ, TIMESTAMPTZ, BYTEA, BYTEA, BYTEA, " +
		"TIMESTAMPTZ, INTEGER, BYTEA, TIMESTAMPTZ, INTEGER)",
	"meshpass.complete_registration_v1(BYTEA, TIMESTAMPTZ, UUID, TEXT, TEXT, TEXT)",
	"meshpass.read_email_token_v1(BYTEA, TEXT, TIMESTAMPTZ)",
	"meshpass.read_password_login_v1(TEXT)",
	"meshpass.throttle_hit_v1(BYTEA, TIMESTAMPTZ)",
	"meshpass.throttle_forgive_v1(BYTEA, TIMESTAMPTZ)",
	"meshpass.throttle_clear_v1(BYTEA)",
	"meshpass.issue_login_code_v1(BYTEA, TEXT, TEXT, BYTEA, UUID, TIMESTAMPTZ)",
	"meshpass.consume_login_code_v1(BYTEA, TEXT, TEXT, BYTEA, TIMESTAMPTZ)",
	"meshpass.update_password_hash_v1(UUID, TEXT, TEXT, TEXT, TIMESTAMPTZ)",
	"meshpass.request_reset_v1(TEXT, BYTEA, TIMESTAMPTZ, TIMESTAMPTZ, BYTEA, BYTEA, BYTEA, TIMESTAMPTZ, INTEGER, " +
		"BYTEA, TIMESTAMPTZ, INTEGER)",
	"meshpass.complete_reset_v1(BYTEA, UUID, TIMESTAMPTZ, TEXT, TEXT, TIMESTAMPTZ)",
	"meshpass.claim_mail_v1(TIMESTAMPTZ, INTERVAL, INTEGER)",
	"meshpass.mark_mail_sent_v1(BIGINT, TIMESTAMPTZ)",
	"meshpass.mark_mail_failed_v1(BIGINT, INTEGER, TIMESTAMPTZ, BOOLEAN, TIMESTAMPTZ)",
	"meshpass.claim_credential_events_v1(TIMESTAMPTZ, INTERVAL, INTEGER)",
	"meshpass.mark_credential_event_delivered_v1(BIGINT, TIMESTAMPTZ)",
	"meshpass.mark_credential_event_failed_v1(BIGINT, INTEGER, TIMESTAMPTZ, BOOLEAN, TIMESTAMPTZ)",
	"meshpass.delete_account_v1(UUID, BYTEA)",
	"meshpass.purge_v1(TIMESTAMPTZ, INTEGER)",
}

// GrantRuntime lets role use schema meshpass and run RuntimeFunctions, in
// one transaction, as the schema's owner.
func GrantRuntime(ctx context.Context, connection *pgx.Conn, role string) error {
	if ctx == nil || connection == nil || !runtimeRoleName.MatchString(role) {
		return ErrGrant
	}
	tx, err := connection.Begin(ctx)
	if err != nil {
		return errors.Join(ErrGrant, err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	quoted := pgx.Identifier{role}.Sanitize()
	if _, err := tx.Exec(ctx, "GRANT USAGE ON SCHEMA meshpass TO "+quoted); err != nil {
		return errors.Join(ErrGrant, err)
	}
	for _, function := range RuntimeFunctions {
		if _, err := tx.Exec(ctx, "GRANT EXECUTE ON FUNCTION "+function+" TO "+quoted); err != nil {
			return errors.Join(ErrGrant, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return errors.Join(ErrGrant, err)
	}
	return nil
}
