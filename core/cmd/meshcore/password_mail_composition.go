//go:build dexbroker

package main

import (
	"context"
	"errors"

	"meshtransit.net/core/internal/adapter/passwordweb"
	"meshtransit.net/core/internal/adapter/sesmail"
	"meshtransit.net/core/internal/adapter/smtpmail"
	"meshtransit.net/core/internal/platform/config"
)

// passwordMailer adapts the mail transport to the password pages' outbox.
type passwordMailer struct{ senders mailSenders }

func (mailer passwordMailer) Send(ctx context.Context, message passwordweb.Message) error {
	var err error
	switch {
	case mailer.senders.ses != nil:
		_, err = mailer.senders.ses.Send(ctx, sesmail.Message{To: message.To, Subject: message.Subject,
			Text: message.Text, HTML: message.HTML})
	case mailer.senders.smtp != nil:
		err = mailer.senders.smtp.Send(ctx, smtpmail.Message{To: message.To, Subject: message.Subject,
			Text: message.Text, HTML: message.HTML})
	default:
		return errInvalidMailComposition
	}
	if permanentMailFailure(err) {
		return errors.Join(passwordweb.ErrMailRejected, err)
	}
	return err
}

// permanentMailFailure is a refusal of this one mail: an address the sender
// cannot take, SES MessageRejected, or an SMTP 550/551/553. A transport
// that is down or misconfigured (credentials, sender, a paused account)
// stays retryable, so a fixed setting still sends the queued links.
func permanentMailFailure(err error) bool {
	if errors.Is(err, sesmail.ErrInvalid) || errors.Is(err, smtpmail.ErrInvalid) {
		return true
	}
	var ses *sesmail.Failure
	if errors.As(err, &ses) {
		return ses.Reason() == "MessageRejected"
	}
	var smtp *smtpmail.Failure
	if errors.As(err, &smtp) {
		switch smtp.Reason() {
		case "reply_550", "reply_551", "reply_553":
			return true
		}
	}
	return false
}

// composePasswordMailer builds the sender of the password mail; password
// sign-in needs one (registration and reset work by mail).
func composePasswordMailer(settings *config.MailConfig) (passwordweb.Sender, error) {
	senders, err := composeMailSenders(settings)
	if err != nil {
		return nil, err
	}
	if senders.ses == nil && senders.smtp == nil {
		return nil, errInvalidMailComposition
	}
	return passwordMailer{senders: senders}, nil
}
