package passwordweb

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"meshtransit.net/core/internal/adapter/meshpass"
)

type fakeOutbox struct {
	mu      sync.Mutex
	mails   []meshpass.Mail
	sent    []int64
	failed  map[int64]bool // id → given up
	next    map[int64]time.Time
	purges  int
	claimed int
}

func (outbox *fakeOutbox) ClaimMail(context.Context, time.Time, time.Duration, int) ([]meshpass.Mail, error) {
	outbox.mu.Lock()
	defer outbox.mu.Unlock()
	outbox.claimed++
	mails := outbox.mails
	outbox.mails = nil
	return mails, nil
}

func (outbox *fakeOutbox) MarkMailSent(_ context.Context, id int64, _ time.Time) error {
	outbox.mu.Lock()
	defer outbox.mu.Unlock()
	outbox.sent = append(outbox.sent, id)
	return nil
}

func (outbox *fakeOutbox) MarkMailFailed(_ context.Context, mail meshpass.Mail, next time.Time, giveUp bool,
	_ time.Time) error {
	outbox.mu.Lock()
	defer outbox.mu.Unlock()
	outbox.failed[mail.ID], outbox.next[mail.ID] = giveUp, next
	return nil
}

func (outbox *fakeOutbox) Purge(context.Context, time.Time, int) (int, error) {
	outbox.mu.Lock()
	defer outbox.mu.Unlock()
	outbox.purges++
	return 0, nil
}

type fakeSender struct {
	mu       sync.Mutex
	messages []Message
	fail     map[string]error // by recipient
}

func (sender *fakeSender) Send(_ context.Context, message Message) error {
	sender.mu.Lock()
	defer sender.mu.Unlock()
	if err := sender.fail[message.To]; err != nil {
		return err
	}
	sender.messages = append(sender.messages, message)
	return nil
}

var mailTestNow = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

func newTestMailWorker(t *testing.T, outbox *fakeOutbox, sender *fakeSender) *MailWorker {
	t.Helper()
	worker, err := NewMailWorker(MailWorkerOptions{Issuer: testIssuer, MailKey: testKeys().Mail,
		DigestKey: testKeys().Digest, Store: outbox,
		Sender: sender, Logger: slog.New(slog.DiscardHandler), Now: func() time.Time { return mailTestNow }})
	if err != nil {
		t.Fatal(err)
	}
	return worker
}

func sealedMail(t *testing.T, id int64, template, to, token string) meshpass.Mail {
	t.Helper()
	recipient := RecipientDigest(testKeys().Digest, strings.ToLower(to))
	sealed, err := sealMail(testKeys().Mail, recipient, mailPayload{Token: token, Recipient: to})
	if err != nil {
		t.Fatal(err)
	}
	return meshpass.Mail{ID: id, Recipient: to, RecipientDigest: recipient, Template: template, PayloadEnc: sealed,
		Attempts: 1}
}

func TestMailWorkerSendsEachTemplate(t *testing.T) {
	t.Parallel()
	outbox := &fakeOutbox{failed: map[int64]bool{}, next: map[int64]time.Time{}, mails: []meshpass.Mail{
		sealedMail(t, 1, mailRegister, "ann@x.test", "tok-register"),
		sealedMail(t, 2, mailAlreadyRegistered, "bob@x.test", "tok-already"),
		sealedMail(t, 3, mailReset, "cat@x.test", "tok-reset"),
		{ID: 4, Recipient: "dan@x.test", Template: mailPasswordChanged, Attempts: 1,
			RecipientDigest: RecipientDigest(testKeys().Digest, "dan@x.test")},
	}}
	sender := &fakeSender{}
	newTestMailWorker(t, outbox, sender).pass(t.Context())
	if len(outbox.sent) != 4 || len(sender.messages) != 4 || outbox.purges != 1 {
		t.Fatalf("sent %v, messages %d, purges %d", outbox.sent, len(sender.messages), outbox.purges)
	}
	for index, want := range []string{
		testIssuer + "/password/verify?t=tok-register",
		testIssuer + "/password/reset?t=tok-already",
		testIssuer + "/password/reset?t=tok-reset",
		"",
	} {
		message := sender.messages[index]
		if want != "" && (!strings.Contains(message.Text, want) || !strings.Contains(message.HTML, want)) {
			t.Errorf("mail %d lacks %s: %s", index, want, message.Text)
		}
		if want == "" && strings.Contains(message.Text, "?t=") {
			t.Errorf("the notice carries a link: %s", message.Text)
		}
	}
}

func TestMailWorkerFailures(t *testing.T) {
	t.Parallel()
	wrongDigest := sealedMail(t, 1, mailReset, "ann@x.test", "tok")
	wrongDigest.RecipientDigest = RecipientDigest(testKeys().Digest, "other@x.test")
	tired := sealedMail(t, 4, mailReset, "tired@x.test", "tok")
	tired.Attempts = mailMaximumTries
	outbox := &fakeOutbox{failed: map[int64]bool{}, next: map[int64]time.Time{}, mails: []meshpass.Mail{
		wrongDigest,
		sealedMail(t, 2, mailReset, "rejected@x.test", "tok"),
		sealedMail(t, 3, mailReset, "later@x.test", "tok"),
		tired,
		{ID: 5, Recipient: "x@x.test", Template: "unknown", Attempts: 1},
	}}
	sender := &fakeSender{fail: map[string]error{
		"rejected@x.test": errors.Join(ErrMailRejected, errors.New("550")),
		"later@x.test":    errors.New("timeout"),
		"tired@x.test":    errors.New("timeout"),
	}}
	newTestMailWorker(t, outbox, sender).pass(t.Context())
	want := map[int64]bool{1: true, 2: true, 3: false, 4: true, 5: true}
	for id, giveUp := range want {
		if got, ok := outbox.failed[id]; !ok || got != giveUp {
			t.Errorf("mail %d: failed %v (recorded %v), want give up %v", id, got, ok, giveUp)
		}
	}
	if len(sender.messages) != 0 || len(outbox.sent) != 0 {
		t.Fatalf("sent %d", len(sender.messages))
	}
	if !outbox.next[3].Equal(mailTestNow.Add(time.Minute)) {
		t.Fatalf("retry at %v", outbox.next[3])
	}
}

func TestMailRetryWait(t *testing.T) {
	t.Parallel()
	for attempts, want := range map[int]time.Duration{0: time.Minute, 1: time.Minute, 2: 2 * time.Minute,
		4: 8 * time.Minute, 7: time.Hour, 50: time.Hour} {
		if got := mailRetryWait(attempts); got != want {
			t.Errorf("%d: %v, want %v", attempts, got, want)
		}
	}
}

func TestMailWorkerPurgesHourly(t *testing.T) {
	t.Parallel()
	outbox := &fakeOutbox{failed: map[int64]bool{}, next: map[int64]time.Time{}}
	worker := newTestMailWorker(t, outbox, &fakeSender{})
	worker.pass(t.Context())
	worker.pass(t.Context())
	if outbox.purges != 1 || outbox.claimed != 2 {
		t.Fatalf("purges %d, claims %d", outbox.purges, outbox.claimed)
	}
}

func TestMailWorkerLifecycle(t *testing.T) {
	t.Parallel()
	outbox := &fakeOutbox{failed: map[int64]bool{}, next: map[int64]time.Time{}}
	worker := newTestMailWorker(t, outbox, &fakeSender{})
	if err := worker.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := worker.Start(t.Context()); err == nil {
		t.Fatal("started twice")
	}
	if err := worker.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-worker.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the worker did not stop")
	}
	if _, err := NewMailWorker(MailWorkerOptions{Issuer: testIssuer, MailKey: []byte{1}, DigestKey: testKeys().Digest,
		Store:  outbox,
		Sender: &fakeSender{}, Logger: slog.New(slog.DiscardHandler), Now: time.Now}); err == nil {
		t.Fatal("a short mail key was accepted")
	}
}

// A row written with the runtime credential alone cannot send a sealed link
// to an address its digest and payload do not name.
func TestMailWorkerRefusesASwappedRecipient(t *testing.T) {
	t.Parallel()
	victim := sealedMail(t, 1, mailReset, "victim@x.test", "tok-victim")
	swapped := victim
	swapped.Recipient = "attacker@x.test"
	// The digest of the attacker's address, with the victim's sealed payload.
	resealed := victim
	resealed.ID, resealed.Recipient = 2, "attacker@x.test"
	resealed.RecipientDigest = RecipientDigest(testKeys().Digest, "attacker@x.test")
	notice := meshpass.Mail{ID: 3, Recipient: "attacker@x.test", Template: mailPasswordChanged, Attempts: 1,
		RecipientDigest: RecipientDigest(testKeys().Digest, "victim@x.test")}
	outbox := &fakeOutbox{failed: map[int64]bool{}, next: map[int64]time.Time{},
		mails: []meshpass.Mail{swapped, resealed, notice}}
	sender := &fakeSender{}
	newTestMailWorker(t, outbox, sender).pass(t.Context())
	if len(sender.messages) != 0 || !outbox.failed[1] || !outbox.failed[2] || !outbox.failed[3] {
		t.Fatalf("sent %d, failed %v", len(sender.messages), outbox.failed)
	}
}

func TestMailWorkerStopsBeforeTheLeaseEnds(t *testing.T) {
	t.Parallel()
	outbox := &fakeOutbox{failed: map[int64]bool{}, next: map[int64]time.Time{}, mails: []meshpass.Mail{
		sealedMail(t, 1, mailReset, "a@x.test", "tok"), sealedMail(t, 2, mailReset, "b@x.test", "tok"),
		sealedMail(t, 3, mailReset, "c@x.test", "tok")}}
	clock := mailTestNow
	var mu sync.Mutex
	worker, err := NewMailWorker(MailWorkerOptions{Issuer: testIssuer, MailKey: testKeys().Mail,
		DigestKey: testKeys().Digest, Store: outbox, Sender: slowSender{advance: func() {
			mu.Lock()
			clock = clock.Add(2 * time.Minute)
			mu.Unlock()
		}}, Logger: slog.New(slog.DiscardHandler), Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return clock
		}})
	if err != nil {
		t.Fatal(err)
	}
	worker.pass(t.Context())
	// Each send takes two minutes: after two, the third would end past the
	// lease less its margin, so it is handed back due at once.
	if len(outbox.sent) != 2 || outbox.failed[3] || outbox.next[3].IsZero() {
		t.Fatalf("sent %v, failed %v, next %v", outbox.sent, outbox.failed, outbox.next)
	}
}

type slowSender struct{ advance func() }

func (sender slowSender) Send(context.Context, Message) error {
	sender.advance()
	return nil
}

func TestMailWorkerPurgesUntilShort(t *testing.T) {
	t.Parallel()
	outbox := &fullPurge{fakeOutbox: fakeOutbox{failed: map[int64]bool{}, next: map[int64]time.Time{}}, full: 3}
	worker, err := NewMailWorker(MailWorkerOptions{Issuer: testIssuer, MailKey: testKeys().Mail,
		DigestKey: testKeys().Digest, Store: outbox, Sender: &fakeSender{}, Logger: slog.New(slog.DiscardHandler),
		Now: func() time.Time { return mailTestNow }})
	if err != nil {
		t.Fatal(err)
	}
	worker.pass(t.Context())
	if outbox.rounds != 4 {
		t.Fatalf("purge rounds = %d, want 4", outbox.rounds)
	}
}

// fullPurge returns full batches the first few times.
type fullPurge struct {
	fakeOutbox
	full, rounds int
}

func (outbox *fullPurge) Purge(context.Context, time.Time, int) (int, error) {
	outbox.rounds++
	if outbox.rounds <= outbox.full {
		return purgeBatch, nil
	}
	return 1, nil
}
