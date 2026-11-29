package passwordweb

import (
	"bytes"
	"errors"
	"html/template"
	"net/url"
)

// The outbox templates (meshpass mail_outbox.template).
const (
	mailRegister          = "register"
	mailAlreadyRegistered = "already_registered"
	mailReset             = "reset"
	mailPasswordChanged   = "password_changed"
)

var errUnknownMail = errors.New("passwordweb: unknown mail template")

// Message is one mail to send.
type Message struct {
	To, Subject, Text, HTML string
}

type mailContent struct {
	subject, lead, action, link, note string
}

var mailHTML = template.Must(template.New("mail").Parse(`<!doctype html><html><body style="font-family:sans-serif">
<p>{{.Lead}}</p>{{if .Link}}<p><a href="{{.Link}}">{{.Action}}</a></p>{{end}}<p>{{.Note}}</p>
<p style="color:#5f6b7a">MeshTransit</p></body></html>`))

// composeMail writes one outbox mail; token is the link token (none for a
// notice).
func composeMail(issuer, templateName, to, token string) (Message, error) {
	pages := issuer + "/password/"
	withToken := func(page string) string { return pages + page + "?" + url.Values{"t": {token}}.Encode() }
	var content mailContent
	switch templateName {
	case mailRegister:
		content = mailContent{subject: "Finish creating your MeshTransit account",
			lead:   "Someone, hopefully you, asked to create a MeshTransit account with this email.",
			action: "Choose your password", link: withToken("verify"),
			note: "The link works once, for 24 hours. If you did not ask for it, ignore this mail."}
	case mailAlreadyRegistered:
		content = mailContent{subject: "You already have a MeshTransit account",
			lead: "Someone asked to register this email, which already has an account. Sign in as usual, " +
				"or reset your password if you forgot it.",
			action: "Reset your password", link: withToken("reset"),
			note: "The link works once, for 30 minutes. If you did not ask for it, ignore this mail."}
	case mailReset:
		content = mailContent{subject: "Reset your MeshTransit password",
			lead:   "Someone, hopefully you, asked to reset the password of this account.",
			action: "Choose a new password", link: withToken("reset"),
			note: "The link works once, for 30 minutes. If you did not ask for it, ignore this mail."}
	case mailPasswordChanged:
		content = mailContent{subject: "Your MeshTransit password was changed",
			lead: "The password of your MeshTransit account was just changed.",
			note: "If this was not you, choose \"Forgot password?\" on the sign-in page at once."}
	default:
		return Message{}, errUnknownMail
	}
	return content.message(to)
}

func (content mailContent) message(to string) (Message, error) {
	var html bytes.Buffer
	if err := mailHTML.Execute(&html, struct{ Lead, Action, Link, Note string }{content.lead, content.action,
		content.link, content.note}); err != nil {
		return Message{}, err
	}
	text := content.lead + "\n\n"
	if content.link != "" {
		text += content.action + ":\n" + content.link + "\n\n"
	}
	text += content.note + "\n\nMeshTransit\n"
	return Message{To: to, Subject: content.subject, Text: text, HTML: html.String()}, nil
}

// needsToken reports the templates that carry a link.
func needsToken(templateName string) bool { return templateName != mailPasswordChanged }
