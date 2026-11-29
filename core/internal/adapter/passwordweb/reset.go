package passwordweb

import (
	"context"
	"errors"
	"net/http"

	"meshtransit.net/core/internal/adapter/meshpass"
	"meshtransit.net/core/internal/domain/identity/password"
)

// forgot asks for an email and queues a reset link if it has an account;
// the answer is the same either way.
func (handler *Handler) forgot(response http.ResponseWriter, request *http.Request) {
	binding, err := handler.binding(response, request)
	if err != nil {
		handler.unavailable(response, "forgot", err)
		return
	}
	form := handler.emailForm(binding, "forgot", "Reset your password",
		"Enter the email you signed up with. We will send you a link.", "Send link")
	if request.Method == http.MethodGet {
		handler.render(response, http.StatusOK, form)
		return
	}
	if !handler.validForm(request, binding, "forgot") {
		form.Error = "This form expired or the check failed. Please try again."
		handler.render(response, http.StatusForbidden, form)
		return
	}
	if email, err := password.ParseEmail(request.PostFormValue("email")); err == nil {
		if err := handler.requestReset(request, email); err != nil {
			handler.unavailable(response, "forgot", err)
			return
		}
	}
	handler.render(response, http.StatusOK, pageMessage("Check your inbox", checkInbox))
}

func (handler *Handler) requestReset(request *http.Request, email password.Email) error {
	now := handler.options.Now()
	token, err := password.NewToken()
	if err != nil {
		return err
	}
	sum, ok := handler.keyedDigest(password.PurposeEmailLink, token)
	if !ok {
		return password.ErrInvalidToken
	}
	recipient := handler.recipientDigest(email.Normalized)
	sealed, err := sealMail(handler.options.Keys.Mail, recipient, mailPayload{Token: token, Recipient: email.Address})
	if err != nil {
		return err
	}
	return handler.options.Store.RequestReset(request.Context(), meshpass.ResetRequest{
		Normalized: email.Normalized, TokenDigest: sum, ExpiresAt: now.Add(resetLinkLife), Now: now,
		RecipientDigest: recipient, PayloadEnc: sealed, Caps: handler.mailCaps(email.Normalized, now),
	})
}

// reset shows the new-password form of a reset link (GET spends nothing)
// and sets it (POST): every session and API key of the account then ends
// (design §11.5, through the credential event).
func (handler *Handler) reset(response http.ResponseWriter, request *http.Request) {
	link, ok := handler.openLink(response, request, meshpass.PurposeReset, resetAgain)
	if !ok {
		return
	}
	form := handler.formPage(link.binding, "reset", page{Title: "Choose a new password",
		Lead: "For " + link.email + ".", Submit: "Set password",
		Hidden: []field{{Name: "t", Value: link.token}},
		Fields: []field{{Name: "password", Label: handler.newPasswordLabel("New password"), Type: "password",
			Autocomplete: "new-password"}}})
	if request.Method == http.MethodGet {
		handler.render(response, http.StatusOK, form)
		return
	}
	if !handler.options.Keys.validProof(link.binding, "reset", request.PostFormValue("proof")) {
		form.Error = "This form expired. Please try again."
		handler.render(response, http.StatusForbidden, form)
		return
	}
	handler.completeReset(response, request, link, form)
}

const resetAgain = "Ask for a new one."

func (handler *Handler) completeReset(response http.ResponseWriter, request *http.Request, link emailLink,
	form page) {
	secret := []byte(request.PostFormValue("password"))
	defer clear(secret)
	if err := handler.options.Policy.Check(secret, password.Email{Normalized: link.normalized}, ""); err != nil {
		form.Error = policyMessage(err)
		handler.render(response, http.StatusBadRequest, form)
		return
	}
	encoded, ok := handler.hash(request, secret, link.accountID)
	if !ok {
		busy(response)
		return
	}
	// The store queues a "password changed" notice to the account's address.
	now := handler.options.Now()
	_, err := handler.options.Store.CompleteReset(request.Context(), link.digest, link.accountID, now, encoded,
		handler.options.ActivePepper, now.Add(noticeLife))
	switch {
	case errors.Is(err, meshpass.ErrLinkInvalid):
		handler.render(response, http.StatusGone, deadLink(resetAgain))
	case err != nil:
		handler.unavailable(response, "reset", err)
	default:
		// The reset proved the mailbox: lift the email's sign-in limit.
		if err := handler.options.Store.ThrottleClear(context.WithoutCancel(request.Context()),
			handler.loginAttemptsKey(link.normalized)); err != nil {
			handler.logFailure("reset", "clear-limit", err)
		}
		handler.render(response, http.StatusOK, pageMessage("Your password is set",
			"Go back to MeshTransit and sign in with your new password."))
	}
}
