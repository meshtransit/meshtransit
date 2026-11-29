//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"meshtransit.net/core/internal/adapter/meshpass"
	"meshtransit.net/core/internal/domain/identity/password"
	"meshtransit.net/core/internal/platform/config"
)

const meshpassDatabase = "meshpass_it"

// assertMeshpassStorage drives the password sign-in storage (design §15) on
// its own database: migrations, runtime grants and the functions.
func assertMeshpassStorage(ctx context.Context, t *testing.T, admin *pgx.Conn, adminConfig config.MigrationConfig) {
	t.Helper()
	if _, err := admin.Exec(ctx, "DROP DATABASE IF EXISTS "+meshpassDatabase+" WITH (FORCE)"); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+meshpassDatabase); err != nil {
		t.Fatal(err)
	}
	open := func() *pgx.Conn {
		return openIntegrationPostgreSQLConnection(ctx, t, adminConfig.PostgreSQL.Address, meshpassDatabase,
			adminConfig.PostgreSQL.User, adminConfig.PostgreSQL.PasswordFile, adminConfig.PostgreSQL.CAFile,
			adminConfig.ConnectTimeout)
	}
	owner := open()
	version, err := meshpass.Migrate(ctx, owner)
	if err != nil || version != 1 {
		t.Fatalf("migrate: %d, %v", version, err)
	}
	if again, err := meshpass.Migrate(ctx, owner); err != nil || again != 1 {
		t.Fatalf("second migrate: %d, %v", again, err)
	}
	if _, err := owner.Exec(ctx, `DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'meshpass_it_runtime') THEN
        CREATE ROLE meshpass_it_runtime NOLOGIN;
    END IF;
END $$`); err != nil {
		t.Fatal(err)
	}
	if err := meshpass.GrantRuntime(ctx, owner, "meshpass_it_runtime"); err != nil {
		t.Fatal(err)
	}
	assertMeshpassPrivileges(ctx, t, owner)
	assertMeshpassRegistration(ctx, t, owner, open)
	assertMeshpassLoginCode(ctx, t, owner)
	assertMeshpassReset(ctx, t, owner, open)
	assertMeshpassOutbox(ctx, t, owner, open)
	assertMeshpassHardening(ctx, t, owner)
	assertMeshpassStoreRoundTrip(ctx, t, owner)
	t.Logf("meshpass: version %d, %d runtime functions granted and exercised", version, len(meshpass.RuntimeFunctions))
}

func mpDigest(label string) []byte {
	sum := sha256.Sum256([]byte(label))
	return sum[:]
}

func mpState(t *testing.T, err error) string {
	t.Helper()
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

// asMeshpassRuntime runs statement as the runtime role.
func asMeshpassRuntime(ctx context.Context, t *testing.T, owner *pgx.Conn, statement string, arguments ...any) error {
	t.Helper()
	tx, err := owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SET LOCAL ROLE meshpass_it_runtime"); err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, statement, arguments...)
	return err
}

func assertMeshpassPrivileges(ctx context.Context, t *testing.T, owner *pgx.Conn) {
	t.Helper()
	for _, statement := range []string{
		"SELECT * FROM meshpass.account",
		"INSERT INTO meshpass.throttle VALUES ('\\x00', now(), 1)",
		"DELETE FROM meshpass.mail_outbox",
		"SELECT meshpass.mail_cap_v1('\\x00', now(), 1, '\\x00', now(), 1)",
	} {
		if err := asMeshpassRuntime(ctx, t, owner, statement); mpState(t, err) != "42501" {
			t.Errorf("runtime ran %q: %v", statement, err)
		}
	}
	if err := asMeshpassRuntime(ctx, t, owner, "SELECT * FROM meshpass.read_password_login_v1('nobody@x.test')"); err != nil {
		t.Errorf("runtime cannot run a granted function: %v", err)
	}
	var public int
	if err := owner.QueryRow(ctx, `SELECT pg_catalog.count(*) FROM pg_catalog.pg_proc AS p
JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
WHERE n.nspname = 'meshpass' AND pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE')`).Scan(&public); err != nil {
		t.Fatal(err)
	}
	if public != 0 {
		t.Fatalf("%d meshpass functions are open to PUBLIC", public)
	}
}

func mpRequestRegistration(ctx context.Context, conn *pgx.Conn, email string, token []byte, now time.Time) error {
	hour, day := now.Truncate(time.Hour), now.Truncate(24*time.Hour)
	_, err := conn.Exec(ctx, `SELECT meshpass.request_registration_v1($1, $2, $3, NULL, $4, $5, $6, '\x01', $7,
    $8, 3, $9, $10, 10)`, email, email, token, now.Add(24*time.Hour), now, mpDigest("r:"+email),
		mpDigest("h:"+email), hour, mpDigest("d:"+email), day)
	return err
}

func assertMeshpassRegistration(ctx context.Context, t *testing.T, owner *pgx.Conn, open func() *pgx.Conn) {
	t.Helper()
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	if err := mpRequestRegistration(ctx, owner, "ann@x.test", mpDigest("t1"), now); err != nil {
		t.Fatal(err)
	}
	complete := func(token []byte, id string) (string, error) {
		var account string
		err := owner.QueryRow(ctx, `SELECT id::TEXT FROM meshpass.complete_registration_v1($1, $2, $3, 'Ann',
    '$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA', 'pepper-1')`, token, now.Add(time.Minute), id).Scan(&account)
		return account, err
	}
	// The account ID is derived from the link's digest; any other is refused
	// and leaves the link unspent.
	if _, err := complete(mpDigest("t1"), "01890f00-0000-7000-8000-00000000e001"); mpState(t, err) != "MTP01" {
		t.Fatalf("a chosen account ID was taken: %v", err)
	}
	if id, err := complete(mpDigest("t1"), password.AccountIDFor(mpDigest("t1"))); err != nil ||
		id != password.AccountIDFor(mpDigest("t1")) {
		t.Fatalf("complete registration: %s, %v", id, err)
	}
	if _, err := complete(mpDigest("t1"), password.AccountIDFor(mpDigest("t1"))); mpState(t, err) != "MTP01" {
		t.Fatalf("token spent twice: %v", err)
	}
	// A known email gets a reset token and an "already registered" mail: the
	// same work as a new one.
	if err := mpRequestRegistration(ctx, owner, "ann@x.test", mpDigest("t2"), now); err != nil {
		t.Fatal(err)
	}
	var purpose, template string
	var tokenExpiry, mailExpiry time.Time
	if err := owner.QueryRow(ctx, `SELECT t.purpose, t.expires_at, o.template, o.expires_at
FROM meshpass.email_token AS t, LATERAL (SELECT template, expires_at FROM meshpass.mail_outbox
    ORDER BY id DESC LIMIT 1) AS o WHERE t.token_hash = $1`, mpDigest("t2")).Scan(&purpose, &tokenExpiry,
		&template, &mailExpiry); err != nil || purpose != "reset" || template != "already_registered" {
		t.Fatalf("known email: %s, %s, %v", purpose, template, err)
	}
	// Its reset link lives 30 minutes, not the register link's day.
	if !tokenExpiry.Equal(now.Add(30*time.Minute)) || !mailExpiry.Equal(tokenExpiry) {
		t.Fatalf("known email's reset link expires %v (mail %v)", tokenExpiry, mailExpiry)
	}
	// Two register tokens of one new email completed at once, many times:
	// exactly one account each time, never a deadlock.
	for round := range 10 {
		email := "race" + strconv.Itoa(round) + "@x.test"
		tokens := []string{email + "1", email + "2"}
		for _, token := range tokens {
			if err := mpRequestRegistration(ctx, owner, email, mpDigest(token), now); err != nil {
				t.Fatal(err)
			}
		}
		errs := mpRace(ctx, t, open, 2, func(conn *pgx.Conn, index int) error {
			var id string
			return conn.QueryRow(ctx, `SELECT id::TEXT FROM meshpass.complete_registration_v1($1, $2,
    $3::UUID, 'Race', '$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA', 'pepper-1')`,
				mpDigest(tokens[index]), now.Add(time.Minute), password.AccountIDFor(mpDigest(tokens[index]))).Scan(&id)
		})
		mpExpectOne(t, errs, "MTP01", "MTP02")
	}
	// One token completed twice at once: once.
	if err := mpRequestRegistration(ctx, owner, "twice@x.test", mpDigest("twice"), now); err != nil {
		t.Fatal(err)
	}
	mpExpectOne(t, mpRace(ctx, t, open, 2, func(conn *pgx.Conn, _ int) error {
		var id string
		return conn.QueryRow(ctx, `SELECT id::TEXT FROM meshpass.complete_registration_v1($1, $2,
    $3::UUID, 'Twice', '$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA', 'pepper-1')`,
			mpDigest("twice"), now.Add(time.Minute), password.AccountIDFor(mpDigest("twice"))).Scan(&id)
	}), "MTP01")
	// The hour cap (3) stops the fourth mail to one recipient.
	var before, after int
	_ = owner.QueryRow(ctx, `SELECT pg_catalog.count(*) FROM meshpass.mail_outbox WHERE recipient_digest = $1`,
		mpDigest("r:cap@x.test")).Scan(&before)
	for index := range 5 {
		if err := mpRequestRegistration(ctx, owner, "cap@x.test", mpDigest("cap"+strconv.Itoa(index)), now); err != nil {
			t.Fatal(err)
		}
	}
	_ = owner.QueryRow(ctx, `SELECT pg_catalog.count(*) FROM meshpass.mail_outbox WHERE recipient_digest = $1`,
		mpDigest("r:cap@x.test")).Scan(&after)
	if after-before != 3 {
		t.Fatalf("mails to one recipient in an hour = %d, want 3", after-before)
	}
	// Ten parallel requests: still three. Refused ones use no day quota, so
	// the next hours still send (the day cap is 10).
	parallel := "parallel@x.test"
	mpRace(ctx, t, open, 10, func(conn *pgx.Conn, index int) error {
		return mpRequestRegistration(ctx, conn, parallel, mpDigest(parallel+strconv.Itoa(index)), now)
	})
	for hour := 1; hour <= 3; hour++ {
		for index := range 4 {
			if err := mpRequestRegistration(ctx, owner, parallel,
				mpDigest(parallel+"h"+strconv.Itoa(hour)+"-"+strconv.Itoa(index)), now.Add(time.Duration(hour)*time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
	}
	var sent int
	_ = owner.QueryRow(ctx, `SELECT pg_catalog.count(*) FROM meshpass.mail_outbox WHERE recipient_digest = $1`,
		mpDigest("r:"+parallel)).Scan(&sent)
	if sent != 10 {
		t.Fatalf("mails to one recipient over four hours = %d, want 3+3+3+1 (day cap 10)", sent)
	}
}

// mpRace runs work on n connections opened beforehand, released together.
func mpRace(_ context.Context, t *testing.T, open func() *pgx.Conn, n int,
	work func(*pgx.Conn, int) error) []error {
	t.Helper()
	conns := make([]*pgx.Conn, n)
	for index := range conns {
		conns[index] = open()
	}
	defer func() {
		for _, conn := range conns {
			_ = conn.Close(context.Background())
		}
	}()
	start := make(chan struct{})
	errs := make([]error, n)
	var wg sync.WaitGroup
	for index := range conns {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			<-start
			errs[index] = work(conns[index], index)
		}(index)
	}
	close(start)
	wg.Wait()
	return errs
}

// mpExpectOne wants exactly one success and only the allowed refusals.
func mpExpectOne(t *testing.T, errs []error, allowed ...string) {
	t.Helper()
	successes := 0
	for _, err := range errs {
		if err == nil {
			successes++
			continue
		}
		state := mpState(t, err)
		ok := false
		for _, want := range allowed {
			ok = ok || state == want
		}
		if !ok {
			t.Fatalf("racing call failed with %v (deadlock 40P01 must not happen)", err)
		}
	}
	if successes != 1 {
		t.Fatalf("%d racing calls succeeded, want 1: %v", successes, errs)
	}
}

func assertMeshpassLoginCode(ctx context.Context, t *testing.T, owner *pgx.Conn) {
	t.Helper()
	now := time.Date(2026, 11, 29, 11, 0, 0, 0, time.UTC)
	account := password.AccountIDFor(mpDigest("t1"))
	if _, err := owner.Exec(ctx, `SELECT meshpass.issue_login_code_v1($1, 'req-1', 'password', $2, $3, $4)`,
		mpDigest("code"), mpDigest("browser"), account, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	consume := func(request, connector string, binding []byte, at time.Time) bool {
		rows, err := owner.Query(ctx, `SELECT id FROM meshpass.consume_login_code_v1($1, $2, $3, $4, $5)`,
			mpDigest("code"), request, connector, binding, at)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		return rows.Next()
	}
	if consume("req-2", "password", mpDigest("browser"), now) || consume("req-1", "github-v1", mpDigest("browser"), now) ||
		consume("req-1", "password", mpDigest("other"), now) || consume("req-1", "password", mpDigest("browser"),
		now.Add(2*time.Minute)) {
		t.Fatal("a code worked for another request, connector, browser or after expiry")
	}
	if !consume("req-1", "password", mpDigest("browser"), now) {
		t.Fatal("the right code was refused")
	}
	if consume("req-1", "password", mpDigest("browser"), now) {
		t.Fatal("a code worked twice")
	}
}

func assertMeshpassReset(ctx context.Context, t *testing.T, owner *pgx.Conn, open func() *pgx.Conn) {
	t.Helper()
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	request := func(token string) {
		hour, day := now.Truncate(time.Hour), now.Truncate(24*time.Hour)
		if _, err := owner.Exec(ctx, `SELECT meshpass.request_reset_v1('ann@x.test', $1, $2, $3, $4, '\x01', $5, $6,
    3, $7, $8, 10)`, mpDigest(token), now.Add(30*time.Minute), now, mpDigest("r:ann@x.test"),
			mpDigest("h2:ann@x.test"), hour, mpDigest("d2:ann@x.test"), day); err != nil {
			t.Fatal(err)
		}
	}
	request("reset-1")
	request("reset-2")
	// An unknown address still counts its cap (the same write as a known
	// one) and gets no link.
	hour, day := now.Truncate(time.Hour), now.Truncate(24*time.Hour)
	if _, err := owner.Exec(ctx, `SELECT meshpass.request_reset_v1('nobody@x.test', $1, $2, $3, $4, '\x01', $5, $6,
    3, $7, $8, 10)`, mpDigest("reset-nobody"), now.Add(30*time.Minute), now, mpDigest("r:nobody@x.test"),
		mpDigest("h2:nobody@x.test"), hour, mpDigest("d2:nobody@x.test"), day); err != nil {
		t.Fatal(err)
	}
	var counted, links int
	if err := owner.QueryRow(ctx, `SELECT (SELECT n FROM meshpass.throttle WHERE key_digest = $1),
    (SELECT pg_catalog.count(*) FROM meshpass.email_token WHERE token_hash = $2)`, mpDigest("h2:nobody@x.test"),
		mpDigest("reset-nobody")).Scan(&counted, &links); err != nil || counted != 1 || links != 0 {
		t.Fatalf("unknown address: cap %d, links %d, %v", counted, links, err)
	}
	var ann string
	if err := owner.QueryRow(ctx, `SELECT id::TEXT FROM meshpass.account WHERE email_normalized = 'ann@x.test'`).
		Scan(&ann); err != nil {
		t.Fatal(err)
	}
	reset := func(token string) error {
		_, err := owner.Exec(ctx, `SELECT meshpass.complete_reset_v1($1, $2::UUID, $3,
    '$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$bmV3', 'pepper-1', $4)`, mpDigest(token), ann, now.Add(time.Minute),
			now.Add(24*time.Hour))
		return err
	}
	// A hash made for another account never goes on this one's link.
	if _, err := owner.Exec(ctx, `SELECT meshpass.complete_reset_v1($1, gen_random_uuid(), $2,
    '$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$bmV3', 'pepper-1', $3)`, mpDigest("reset-1"), now.Add(time.Minute),
		now.Add(24*time.Hour)); mpState(t, err) != "MTP01" {
		t.Fatalf("a reset for another account was taken: %v", err)
	}
	// Two links of one account used at once: one wins, the other finds its
	// link retired (MTP01), never a deadlock.
	mpExpectOne(t, mpRace(ctx, t, open, 2, func(conn *pgx.Conn, index int) error {
		_, err := conn.Exec(ctx, `SELECT meshpass.complete_reset_v1($1, $2::UUID, $3,
    '$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$bmV3', 'pepper-1', $4)`, mpDigest([]string{"reset-1", "reset-2"}[index]),
			ann, now.Add(time.Minute), now.Add(24*time.Hour))
		return err
	}), "MTP01")
	if err := reset("reset-1"); mpState(t, err) != "MTP01" {
		t.Fatalf("a spent reset link worked again: %v", err)
	}
	var events int
	var changed time.Time
	if err := owner.QueryRow(ctx, `SELECT (SELECT pg_catalog.count(*) FROM meshpass.credential_event
    WHERE kind = 'password_reset'), credentials_changed_at FROM meshpass.account WHERE email_normalized = 'ann@x.test'`).
		Scan(&events, &changed); err != nil || events != 1 || !changed.Equal(now.Add(time.Minute)) {
		t.Fatalf("reset events %d, changed %v, %v", events, changed, err)
	}
}

func assertMeshpassOutbox(ctx context.Context, t *testing.T, owner *pgx.Conn, open func() *pgx.Conn) {
	t.Helper()
	now := time.Date(2026, 11, 29, 13, 0, 0, 0, time.UTC)
	claim := func(conn *pgx.Conn, at time.Time) []int64 {
		rows, err := conn.Query(ctx, `SELECT id FROM meshpass.claim_mail_v1($1, '5 minutes', 3)`, at)
		if err != nil {
			t.Fatal(err)
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
		if err != nil {
			t.Fatal(err)
		}
		return ids
	}
	other := open()
	defer func() { _ = other.Close(context.Background()) }()
	first, second := claim(owner, now), claim(other, now)
	seen := map[int64]bool{}
	for _, id := range append(first, second...) {
		if seen[id] {
			t.Fatalf("mail %d claimed twice", id)
		}
		seen[id] = true
	}
	if len(first) == 0 {
		t.Fatal("nothing to claim")
	}
	if again := claim(owner, now.Add(6*time.Minute)); len(again) == 0 {
		t.Fatal("an expired lease was not claimed again")
	}
	if _, err := owner.Exec(ctx, `SELECT meshpass.mark_mail_sent_v1($1, $2)`, first[0], now); err != nil {
		t.Fatal(err)
	}
	var recipient *string
	if err := owner.QueryRow(ctx, `SELECT recipient FROM meshpass.mail_outbox WHERE id = $1`, first[0]).
		Scan(&recipient); err != nil || recipient != nil {
		t.Fatalf("a sent mail kept its recipient: %v %v", recipient, err)
	}
	// A worker whose lease expired cannot undo the newer claim.
	if _, err := owner.Exec(ctx, `SELECT meshpass.mark_mail_failed_v1($1, 1, $2, FALSE, $2)`, first[0], now); err != nil {
		t.Fatal(err)
	}
	var claimed *time.Time
	if err := owner.QueryRow(ctx, `SELECT claimed_at FROM meshpass.mail_outbox WHERE id = $1`, first[0]).
		Scan(&claimed); err != nil || claimed == nil {
		t.Fatalf("a stale worker released a newer claim: %v, %v", claimed, err)
	}
	// Credential events: claimed once, delivered idempotently.
	rows, err := owner.Query(ctx, `SELECT id, kind FROM meshpass.claim_credential_events_v1($1, '1 minute', 10)`,
		now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	type event struct {
		ID   int64
		Kind string
	}
	events, err := pgx.CollectRows(rows, pgx.RowToStructByPos[event])
	if err != nil || len(events) != 1 || events[0].Kind != "password_reset" {
		t.Fatalf("credential events = %+v, %v", events, err)
	}
	for range 2 {
		if _, err := owner.Exec(ctx, `SELECT meshpass.mark_credential_event_delivered_v1($1, $2)`, events[0].ID,
			now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	// Purge removes at most the limit of each kind per call, and everything
	// eventually.
	var purged int
	if err := owner.QueryRow(ctx, `SELECT meshpass.purge_v1($1, 1)`, now.Add(60*24*time.Hour)).Scan(&purged); err != nil ||
		purged == 0 || purged > 6 {
		t.Fatalf("purge with limit 1 removed %d rows, %v", purged, err)
	}
	for range 100 {
		if err := owner.QueryRow(ctx, `SELECT meshpass.purge_v1($1, 1000)`, now.Add(60*24*time.Hour)).Scan(&purged); err != nil {
			t.Fatal(err)
		}
		if purged == 0 {
			break
		}
	}
	var left int
	_ = owner.QueryRow(ctx, `SELECT (SELECT pg_catalog.count(*) FROM meshpass.email_token)
    + (SELECT pg_catalog.count(*) FROM meshpass.login_code) + (SELECT pg_catalog.count(*) FROM meshpass.mail_outbox)
    + (SELECT pg_catalog.count(*) FROM meshpass.credential_event)`).Scan(&left)
	if left != 0 {
		t.Fatalf("%d expired rows survived the purge", left)
	}
}

// assertMeshpassHardening: a disabled account's code fails, a shadow
// function in pg_temp is never called, every runtime function runs and no
// table is reachable, and the runner refuses a changed migration.
func assertMeshpassHardening(ctx context.Context, t *testing.T, owner *pgx.Conn) {
	t.Helper()
	now := time.Date(2026, 11, 29, 14, 0, 0, 0, time.UTC)
	account := password.AccountIDFor(mpDigest("t1"))
	if _, err := owner.Exec(ctx, `UPDATE meshpass.account SET state = 'disabled' WHERE id = $1`, account); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, `SELECT meshpass.issue_login_code_v1($1, 'req-d', 'password', $2, $3, $4)`,
		mpDigest("disabled"), mpDigest("browser"), account, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	var found int
	if err := owner.QueryRow(ctx, `SELECT pg_catalog.count(*) FROM meshpass.consume_login_code_v1($1, 'req-d',
    'password', $2, $3)`, mpDigest("disabled"), mpDigest("browser"), now).Scan(&found); err != nil || found != 0 {
		t.Fatalf("a disabled account's code worked: %d, %v", found, err)
	}
	tx, err := owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `CREATE FUNCTION pg_temp.mail_cap_v1(BYTEA, TIMESTAMPTZ, INTEGER, BYTEA, TIMESTAMPTZ,
    INTEGER) RETURNS BOOLEAN LANGUAGE sql AS 'SELECT TRUE'`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "SET LOCAL ROLE meshpass_it_runtime"); err != nil {
		t.Fatal(err)
	}
	for index := range 5 {
		if err := mpRequestRegistration(ctx, tx.Conn(), "shadow@x.test", mpDigest("shadow"+strconv.Itoa(index)),
			now); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(ctx, "RESET ROLE"); err != nil {
		t.Fatal(err)
	}
	var mails int
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.count(*) FROM meshpass.mail_outbox WHERE recipient_digest = $1`,
		mpDigest("r:shadow@x.test")).Scan(&mails); err != nil || mails != 3 {
		t.Fatalf("with a pg_temp shadow the cap let %d mails through, %v", mails, err)
	}
	_ = tx.Rollback(ctx)
	var reachable int
	if err := owner.QueryRow(ctx, `SELECT pg_catalog.count(*) FROM pg_catalog.pg_class AS c
WHERE c.relnamespace = 'meshpass'::regnamespace AND c.relkind IN ('r', 'S') AND (
    pg_catalog.has_table_privilege('meshpass_it_runtime', c.oid, 'SELECT')
    OR pg_catalog.has_table_privilege('meshpass_it_runtime', c.oid, 'INSERT')
    OR pg_catalog.has_table_privilege('meshpass_it_runtime', c.oid, 'UPDATE')
    OR pg_catalog.has_table_privilege('meshpass_it_runtime', c.oid, 'DELETE'))`).Scan(&reachable); err != nil ||
		reachable != 0 {
		t.Fatalf("runtime reaches %d meshpass tables or sequences, %v", reachable, err)
	}
	for _, function := range meshpass.RuntimeFunctions {
		var allowed bool
		if err := owner.QueryRow(ctx, `SELECT pg_catalog.has_function_privilege('meshpass_it_runtime', $1, 'EXECUTE')`,
			function).Scan(&allowed); err != nil || !allowed {
			t.Errorf("runtime cannot run %s: %v", function, err)
		}
	}
	if _, err := owner.Exec(ctx, `UPDATE meshpass.schema_migration SET sha256 = $1 WHERE version = 1`,
		mpDigest("changed")); err != nil {
		t.Fatal(err)
	}
	if _, err := meshpass.Migrate(ctx, owner); err == nil {
		t.Fatal("the runner accepted a migration that changed after it ran")
	}
}

// assertMeshpassStoreRoundTrip drives the Go store end to end, as the
// runtime role: register, mail, sign in with a code, rehash, reset,
// credential event, purge, delete.
func assertMeshpassStoreRoundTrip(ctx context.Context, t *testing.T, owner *pgx.Conn) {
	t.Helper()
	tx, err := owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SET LOCAL ROLE meshpass_it_runtime"); err != nil {
		t.Fatal(err)
	}
	store, err := meshpass.NewStore(tx)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	caps := func(label string) meshpass.MailCaps {
		return meshpass.MailCaps{HourKey: mpDigest("sh:" + label), DayKey: mpDigest("sd:" + label),
			HourStart: now.Truncate(time.Hour), DayStart: now.Truncate(24 * time.Hour), HourCap: 3, DayCap: 10}
	}
	if err := store.RequestRegistration(ctx, meshpass.RegistrationRequest{Email: "Store@x.test",
		Normalized: "store@x.test", TokenDigest: mpDigest("st1"), InvitationDigest: mpDigest("invite"),
		ExpiresAt: now.Add(24 * time.Hour), Now: now, RecipientDigest: mpDigest("r:store"), PayloadEnc: []byte{1},
		Caps: caps("store")}); err != nil {
		t.Fatal(err)
	}
	// Without an invitation (empty means none, stored as NULL).
	if err := store.RequestRegistration(ctx, meshpass.RegistrationRequest{Email: "plain@x.test",
		Normalized: "plain@x.test", TokenDigest: mpDigest("st-plain"), InvitationDigest: []byte{},
		ExpiresAt: now.Add(24 * time.Hour), Now: now, RecipientDigest: mpDigest("r:plain"), PayloadEnc: []byte{1},
		Caps: caps("plain")}); err != nil {
		t.Fatalf("registration without an invitation: %v", err)
	}
	mails, err := store.ClaimMail(ctx, now, 5*time.Minute, 50)
	if err != nil || len(mails) == 0 {
		t.Fatalf("claim mail: %d, %v", len(mails), err)
	}
	if err := store.MarkMailFailed(ctx, mails[0], now.Add(time.Minute), false, now); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkMailSent(ctx, mails[len(mails)-1].ID, now); err != nil {
		t.Fatal(err)
	}
	// #nosec G101 -- a synthetic Argon2id string, not a credential.
	registered, err := store.CompleteRegistration(ctx, mpDigest("st1"), now, meshpass.NewAccount{
		ID: password.AccountIDFor(mpDigest("st1")), DisplayName: "Store",
		PasswordHash: "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA", PepperID: "pepper-1"})
	if err != nil || registered.Email != "Store@x.test" || string(registered.InvitationDigest) != string(mpDigest("invite")) {
		t.Fatalf("registered = %+v, %v", registered, err)
	}
	if _, err := tx.Exec(ctx, "SAVEPOINT spent_link"); err != nil {
		t.Fatal(err)
	}
	// #nosec G101 -- a synthetic Argon2id string, not a credential.
	if _, err := store.CompleteRegistration(ctx, mpDigest("st1"), now, meshpass.NewAccount{
		ID: password.AccountIDFor(mpDigest("st1")), DisplayName: "Again",
		PasswordHash: "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA", PepperID: "pepper-1"}); !errors.Is(err,
		meshpass.ErrLinkInvalid) {
		t.Fatalf("spent link: %v", err)
	}
	if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT spent_link"); err != nil {
		t.Fatal(err)
	}
	// #nosec G101 -- a synthetic Argon2id string, not a credential.
	if _, err := store.CompleteRegistration(ctx, mpDigest("st-plain"), now, meshpass.NewAccount{
		ID: password.AccountIDFor(mpDigest("st-plain")), DisplayName: "Plain",
		PasswordHash: "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA", PepperID: "pepper-1"}); err != nil {
		t.Fatalf("complete without an invitation: %v", err)
	}
	if err := store.RequestRegistration(ctx, meshpass.RegistrationRequest{Email: "taken@x.test",
		Normalized: "store@x.test", TokenDigest: mpDigest("st-taken"), ExpiresAt: now.Add(time.Hour), Now: now,
		RecipientDigest: mpDigest("r:taken"), PayloadEnc: []byte{1}, Caps: caps("taken")}); err != nil {
		t.Fatal(err)
	}
	record, found, err := store.ReadLogin(ctx, "store@x.test")
	if err != nil || !found || record.ID != registered.ID || record.State != "active" {
		t.Fatalf("login record %+v, %v, %v", record, found, err)
	}
	if _, found, err := store.ReadLogin(ctx, "nobody@x.test"); err != nil || found {
		t.Fatalf("unknown email found: %v", err)
	}
	code := meshpass.LoginCode{Digest: mpDigest("st-code"), AuthRequest: "req-s", ConnectorID: "password",
		BindingDigest: mpDigest("st-browser")}
	if err := store.IssueLoginCode(ctx, code, registered.ID, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	identity, ok, err := store.ConsumeLoginCode(ctx, code, now)
	if err != nil || !ok || identity.ID != registered.ID || identity.DisplayName != "Store" {
		t.Fatalf("consume: %+v, %v, %v", identity, ok, err)
	}
	if count, err := store.ThrottleHit(ctx, mpDigest("st-fail"), now.Truncate(time.Hour)); err != nil || count != 1 {
		t.Fatalf("throttle: %d, %v", count, err)
	}
	// A successful sign-in takes its attempt back, never below zero.
	for range 2 {
		if err := store.ThrottleForgive(ctx, mpDigest("st-fail"), now.Truncate(time.Hour)); err != nil {
			t.Fatalf("forgive: %v", err)
		}
	}
	if count, err := store.ThrottleHit(ctx, mpDigest("st-fail"), now.Truncate(time.Hour)); err != nil || count != 1 {
		t.Fatalf("throttle after forgiving: %d, %v", count, err)
	}
	// A reset clears every window of the key.
	if err := store.ThrottleClear(ctx, mpDigest("st-fail")); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if count, err := store.ThrottleHit(ctx, mpDigest("st-fail"), now.Truncate(time.Hour)); err != nil || count != 1 {
		t.Fatalf("throttle after clearing: %d, %v", count, err)
	}
	if changed, err := store.UpdatePasswordHash(ctx, registered.ID, record.PasswordHash,
		"$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$cmVoYXNo", "pepper-2", now); err != nil || !changed {
		t.Fatalf("rehash: %v, %v", changed, err)
	}
	if changed, err := store.UpdatePasswordHash(ctx, registered.ID, record.PasswordHash,
		"$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$c3RhbGU", "pepper-2", now); err != nil || changed {
		t.Fatalf("a stale rehash replaced the hash: %v, %v", changed, err)
	}
	if err := store.RequestReset(ctx, meshpass.ResetRequest{Normalized: "store@x.test", TokenDigest: mpDigest("st-r"),
		ExpiresAt: now.Add(30 * time.Minute), Now: now, RecipientDigest: mpDigest("r:store"), PayloadEnc: []byte{2},
		Caps: caps("store-r")}); err != nil {
		t.Fatal(err)
	}
	if link, found, err := store.ReadEmailToken(ctx, mpDigest("st-r"), meshpass.PurposeReset,
		now.Add(time.Minute)); err != nil || !found || link.Email != "Store@x.test" ||
		link.Normalized != "store@x.test" || link.AccountID != registered.ID {
		t.Fatalf("read reset link: %+v %v %v", link, found, err)
	}
	if _, found, err := store.ReadEmailToken(ctx, mpDigest("st-r"), meshpass.PurposeRegister,
		now.Add(time.Minute)); err != nil || found {
		t.Fatalf("a reset link read as a register link: %v", err)
	}
	if _, found, err := store.ReadEmailToken(ctx, mpDigest("st-r"), meshpass.PurposeReset,
		now.Add(31*time.Minute)); err != nil || found {
		t.Fatalf("an expired reset link still reads: %v", err)
	}
	mpSetAccountState(ctx, t, tx, registered.ID, "disabled")
	if _, found, err := store.ReadEmailToken(ctx, mpDigest("st-r"), meshpass.PurposeReset,
		now.Add(time.Minute)); err != nil || found {
		t.Fatalf("a disabled account's reset link reads: %v", err)
	}
	mpSetAccountState(ctx, t, tx, registered.ID, "active")
	// A login code issued before the reset is retired by it.
	stale := meshpass.LoginCode{Digest: mpDigest("st-code-old"), AuthRequest: "req-old", ConnectorID: "password",
		BindingDigest: mpDigest("st-browser")}
	if err := store.IssueLoginCode(ctx, stale, registered.ID, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if id, err := store.CompleteReset(ctx, mpDigest("st-r"), registered.ID, now.Add(time.Minute),
		"$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$bmV3", "pepper-1", now.Add(24*time.Hour)); err != nil ||
		id != registered.ID {
		t.Fatalf("reset: %s, %v", id, err)
	}
	if _, found, err := store.ReadEmailToken(ctx, mpDigest("st-r"), meshpass.PurposeReset,
		now.Add(2*time.Minute)); err != nil || found {
		t.Fatalf("a spent reset link still reads: %v", err)
	}
	if _, ok, err := store.ConsumeLoginCode(ctx, stale, now.Add(2*time.Minute)); err != nil || ok {
		t.Fatalf("a login code from before the reset was spent after it: %v", err)
	}
	events, err := store.ClaimCredentialEvents(ctx, now.Add(time.Hour), time.Minute, 10)
	if err != nil || len(events) == 0 || len(events[0].EventID) != 36 {
		t.Fatalf("events: %+v, %v", events, err)
	}
	if err := store.MarkCredentialEventDelivered(ctx, events[0].ID, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Purge(ctx, now.Add(60*24*time.Hour), 100); err != nil {
		t.Fatalf("purge: %v", err)
	}
	if removed, err := store.DeleteAccount(ctx, registered.ID, mpDigest("r:store")); err != nil || !removed {
		t.Fatalf("delete: %v, %v", removed, err)
	}
	// The reset's notice carries the link's recipient digest, so deletion
	// dropped it with the account's other mail.
	if _, err := tx.Exec(ctx, "RESET ROLE"); err != nil {
		t.Fatal(err)
	}
	var notices int
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.count(*) FROM meshpass.mail_outbox
WHERE template = 'password_changed' AND recipient = 'Store@x.test'`).Scan(&notices); err != nil || notices != 0 {
		t.Fatalf("%d password-changed notices left after deletion, %v", notices, err)
	}
	// A deleted account's ID is never taken again: the ID comes from the
	// link's digest, so no new link can name it.
	if err := store.RequestRegistration(ctx, meshpass.RegistrationRequest{Email: "taker@x.test",
		Normalized: "taker@x.test", TokenDigest: mpDigest("st-taker"), ExpiresAt: now.Add(time.Hour), Now: now,
		RecipientDigest: mpDigest("r:taker"), PayloadEnc: []byte{1}, Caps: caps("taker")}); err != nil {
		t.Fatal(err)
	}
	// #nosec G101 -- a synthetic Argon2id string, not a credential.
	if _, err := store.CompleteRegistration(ctx, mpDigest("st-taker"), now, meshpass.NewAccount{
		ID: registered.ID, DisplayName: "Taker", PasswordHash: "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA",
		PepperID: "pepper-1"}); !errors.Is(err, meshpass.ErrLinkInvalid) {
		t.Fatalf("a deleted account's ID was taken again: %v", err)
	}
}

// mpSetAccountState changes an account's state as the owner, inside the
// round trip's transaction, then goes back to the runtime role.
func mpSetAccountState(ctx context.Context, t *testing.T, tx pgx.Tx, accountID, state string) {
	t.Helper()
	if _, err := tx.Exec(ctx, "RESET ROLE"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "UPDATE meshpass.account SET state = $1 WHERE id = $2::UUID", state,
		accountID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "SET LOCAL ROLE meshpass_it_runtime"); err != nil {
		t.Fatal(err)
	}
}
