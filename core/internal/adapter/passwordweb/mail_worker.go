package passwordweb

import (
	"context"
	"crypto/hmac"
	"errors"
	"log/slog"
	"reflect"
	"sync"
	"time"

	"meshtransit.net/core/internal/adapter/meshpass"
	"meshtransit.net/core/internal/domain/identity/password"
)

// MailStore is the outbox side of the store (meshpass.Store).
type MailStore interface {
	ClaimMail(ctx context.Context, now time.Time, lease time.Duration, limit int) ([]meshpass.Mail, error)
	MarkMailSent(ctx context.Context, id int64, now time.Time) error
	MarkMailFailed(ctx context.Context, mail meshpass.Mail, next time.Time, giveUp bool, now time.Time) error
	Purge(ctx context.Context, now time.Time, limit int) (int, error)
}

// Sender sends one mail. An error that wraps ErrMailRejected is permanent.
type Sender interface {
	Send(ctx context.Context, message Message) error
}

// ErrMailRejected marks a permanent refusal of this one mail (not of the
// transport): the mail is given up.
var ErrMailRejected = errors.New("passwordweb: mail rejected")

// errMailBinding refuses a row whose recipient is not the one its digest
// and sealed payload name: a row written with the runtime credential alone
// cannot send someone's link elsewhere.
var errMailBinding = errors.New("passwordweb: mail recipient does not match")

var (
	errInvalidMailWorker = errors.New("passwordweb: invalid mail worker")
	errMailWorkerStarted = errors.New("passwordweb: mail worker already started")
)

const (
	mailPollInterval = 5 * time.Second
	mailLease        = 5 * time.Minute
	// mailLeaseMargin keeps the sends of one claim well inside its lease (a
	// send may take up to a minute), so another replica never resends.
	mailLeaseMargin   = 2 * time.Minute
	mailBatch         = 5
	mailMaximumTries  = 8
	mailMaximumWait   = time.Hour
	purgeInterval     = time.Hour
	purgeBatch        = 10000
	purgeRounds       = 10
	mailStoreDeadline = 10 * time.Second
)

// MailWorkerOptions configure the worker.
type MailWorkerOptions struct {
	Issuer    string
	MailKey   []byte
	DigestKey []byte
	Store     MailStore
	Sender    Sender
	Logger    *slog.Logger
	Now       func() time.Time
}

// MailWorker sends the outbox mail (links decrypted only here, just before
// sending) and purges spent rows every hour. Several replicas may run it:
// claims are leased.
type MailWorker struct {
	options    MailWorkerOptions
	mu         sync.Mutex
	started    bool
	cancel     context.CancelFunc
	done       chan error
	lastPurged time.Time
}

// NewMailWorker checks the options without I/O.
func NewMailWorker(options MailWorkerOptions) (*MailWorker, error) {
	if _, ok := issuerPathOf(options.Issuer); !ok || len(options.MailKey) != keyBytes ||
		len(options.DigestKey) != keyBytes ||
		nilDependency(options.Store) || nilDependency(options.Sender) || options.Logger == nil || options.Now == nil {
		return nil, errInvalidMailWorker
	}
	return &MailWorker{options: options}, nil
}

func nilDependency(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}

// Start runs the worker until Shutdown, apart from the caller's context.
func (worker *MailWorker) Start(ctx context.Context) error {
	if worker == nil || ctx == nil {
		return errInvalidMailWorker
	}
	worker.mu.Lock()
	defer worker.mu.Unlock()
	if worker.started {
		return errMailWorkerStarted
	}
	owned, cancel := context.WithCancel(context.WithoutCancel(ctx))
	worker.started, worker.cancel, worker.done = true, cancel, make(chan error, 1)
	go func() {
		worker.run(owned)
		worker.done <- nil
		close(worker.done)
	}()
	return nil
}

// Done joins the worker after Start.
func (worker *MailWorker) Done() <-chan error {
	worker.mu.Lock()
	defer worker.mu.Unlock()
	return worker.done
}

// Shutdown stops the worker; Done reports when it has.
func (worker *MailWorker) Shutdown(context.Context) error {
	worker.mu.Lock()
	defer worker.mu.Unlock()
	if worker.cancel != nil {
		worker.cancel()
	}
	return nil
}

func (worker *MailWorker) run(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			worker.pass(ctx)
			timer.Reset(mailPollInterval)
		}
	}
}

// pass sends one batch and, once an hour, purges.
func (worker *MailWorker) pass(ctx context.Context) {
	now := worker.options.Now()
	if now.Sub(worker.lastPurged) >= purgeInterval {
		worker.lastPurged = now
		worker.purge(ctx, now)
	}
	storeCtx, cancel := context.WithTimeout(ctx, mailStoreDeadline)
	mails, err := worker.options.Store.ClaimMail(storeCtx, now, mailLease, mailBatch)
	cancel()
	if err != nil {
		worker.logFailure("claim", err)
		return
	}
	for index, mail := range mails {
		if ctx.Err() != nil || worker.options.Now().Sub(now) > mailLease-mailLeaseMargin {
			worker.release(ctx, mails[index:])
			return
		}
		worker.deliver(ctx, mail)
	}
}

// purge removes spent rows in full batches until a batch comes back short.
func (worker *MailWorker) purge(ctx context.Context, now time.Time) {
	for range purgeRounds {
		storeCtx, cancel := context.WithTimeout(ctx, mailStoreDeadline)
		removed, err := worker.options.Store.Purge(storeCtx, now, purgeBatch)
		cancel()
		if err != nil {
			worker.logFailure("purge", err)
			return
		}
		if removed < purgeBatch {
			return
		}
	}
}

// release hands back claimed rows not sent (shutdown, or the lease running
// out), due at once, so they need not wait for the lease to end.
func (worker *MailWorker) release(ctx context.Context, mails []meshpass.Mail) {
	storeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mailStoreDeadline)
	defer cancel()
	now := worker.options.Now()
	for _, mail := range mails {
		if err := worker.options.Store.MarkMailFailed(storeCtx, mail, now, false, now); err != nil {
			worker.logFailure("release", err)
		}
	}
}

// deliver sends one claimed mail and records the outcome.
func (worker *MailWorker) deliver(ctx context.Context, mail meshpass.Mail) {
	message, err := worker.message(mail)
	if errors.Is(err, errMailBinding) {
		// A row that names another recipient than its digest or payload: the
		// sign of rows written around the pages.
		worker.options.Logger.Error("password mail refused", "template", mail.Template, "binding_mismatch", true)
	}
	giveUp := err != nil
	if err == nil {
		err = worker.options.Sender.Send(ctx, message)
		if err != nil && ctx.Err() != nil {
			// Shutdown cut the send short: hand the row back as it was.
			worker.release(ctx, []meshpass.Mail{mail})
			return
		}
		giveUp = errors.Is(err, ErrMailRejected) || mail.Attempts >= mailMaximumTries
	}
	now := worker.options.Now()
	// The outcome is recorded even when shutdown cancelled the send.
	storeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mailStoreDeadline)
	defer cancel()
	if err == nil {
		if markErr := worker.options.Store.MarkMailSent(storeCtx, mail.ID, now); markErr != nil {
			worker.logFailure("mark-sent", markErr)
		}
		return
	}
	worker.options.Logger.Warn("password mail not sent", "template", mail.Template, "attempt", mail.Attempts,
		"given_up", giveUp, "rejected", errors.Is(err, ErrMailRejected), "reason", failureReason(err))
	if markErr := worker.options.Store.MarkMailFailed(storeCtx, mail, now.Add(mailRetryWait(mail.Attempts)), giveUp,
		now); markErr != nil {
		worker.logFailure("mark-failed", markErr)
	}
}

// message decrypts the link token, if the template has one, and writes the
// mail. It is sent only to the recipient the row's digest names and, for a
// link, the sealed payload names too; anything else is never sent.
func (worker *MailWorker) message(mail meshpass.Mail) (Message, error) {
	recipient, err := password.ParseEmail(mail.Recipient)
	if err != nil || !hmac.Equal(RecipientDigest(worker.options.DigestKey, recipient.Normalized),
		mail.RecipientDigest) {
		return Message{}, errMailBinding
	}
	token := ""
	if needsToken(mail.Template) {
		opened, sealedTo, err := OpenMail(worker.options.MailKey, mail.RecipientDigest, mail.PayloadEnc)
		if err != nil || opened == "" {
			return Message{}, errUnknownMail
		}
		sealed, err := password.ParseEmail(sealedTo)
		if err != nil || sealed.Normalized != recipient.Normalized {
			return Message{}, errMailBinding
		}
		token = opened
	}
	return composeMail(worker.options.Issuer, mail.Template, recipient.Address, token)
}

// failureReason is a sender's stable reason code (reply_550, an SES error
// code), never text that could name an address.
func failureReason(err error) string {
	var reasoned interface{ Reason() string }
	if errors.As(err, &reasoned) {
		return reasoned.Reason()
	}
	return ""
}

// mailRetryWait doubles from a minute up to an hour.
func mailRetryWait(attempts int) time.Duration {
	wait := time.Minute
	for range max(attempts-1, 0) {
		wait *= 2
		if wait >= mailMaximumWait {
			return mailMaximumWait
		}
	}
	return wait
}

func (worker *MailWorker) logFailure(step string, err error) {
	worker.options.Logger.Error("password mail worker failed", "step", step,
		"store", errors.Is(err, meshpass.ErrStore))
}
