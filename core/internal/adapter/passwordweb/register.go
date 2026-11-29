package passwordweb

import (
	"errors"
	"net/http"

	"meshtransit.net/core/internal/adapter/meshpass"
	"meshtransit.net/core/internal/domain/identity/password"
)

var registrationClosed = pageMessage("Registration is closed", "Ask your administrator for an invitation.")

const checkInbox = "If the address can be used, we have sent it a link. Check your inbox (and spam)."

// register asks for an email only; the password is set after the link
// proves the mailbox (design §11.3).
func (handler *Handler) register(response http.ResponseWriter, request *http.Request) {
	if handler.options.Registration != RegistrationOpen {
		handler.render(response, http.StatusForbidden, registrationClosed)
		return
	}
	binding, err := handler.binding(response, request)
	if err != nil {
		handler.unavailable(response, "register", err)
		return
	}
	form := handler.emailForm(binding, "register", "Create your account",
		"Enter your email. We will send you a link to choose your password.", "Send link")
	if request.Method == http.MethodGet {
		handler.render(response, http.StatusOK, form)
		return
	}
	if !handler.validForm(request, binding, "register") {
		form.Error = "This form expired or the check failed. Please try again."
		handler.render(response, http.StatusForbidden, form)
		return
	}
	email, err := password.ParseEmail(request.PostFormValue("email"))
	if err != nil {
		form.Error = "Enter a valid email address."
		handler.render(response, http.StatusBadRequest, form)
		return
	}
	if err := handler.requestRegistration(request, email); err != nil {
		handler.unavailable(response, "register", err)
		return
	}
	handler.render(response, http.StatusOK, pageMessage("Check your inbox", checkInbox))
}

// emailForm is a one-field form; with Turnstile configured it always
// carries the challenge (these forms send mail).
func (handler *Handler) emailForm(binding, name, title, lead, submit string) page {
	return handler.formPage(binding, name, page{Title: title, Lead: lead, Submit: submit, SiteKey: handler.options.SiteKey,
		Fields: []field{{Name: "email", Label: "Email", Type: "email", Autocomplete: "username"}}})
}

// validForm checks the CSRF proof and, when configured, Turnstile.
func (handler *Handler) validForm(request *http.Request, binding, name string) bool {
	if !handler.options.Keys.validProof(binding, name, request.PostFormValue("proof")) {
		return false
	}
	return handler.options.Turnstile == nil || handler.passedChallenge(request)
}

func (handler *Handler) requestRegistration(request *http.Request, email password.Email) error {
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
	return handler.options.Store.RequestRegistration(request.Context(), meshpass.RegistrationRequest{
		Email: email.Address, Normalized: email.Normalized, TokenDigest: sum, ExpiresAt: now.Add(registerLinkLife),
		Now: now, RecipientDigest: recipient, PayloadEnc: sealed, Caps: handler.mailCaps(email.Normalized, now),
	})
}

// verify shows the name and password form of a registration link (GET
// spends nothing: mail scanners open links) and creates the account (POST).
func (handler *Handler) verify(response http.ResponseWriter, request *http.Request) {
	// Closing registration stops links already sent too.
	if handler.options.Registration != RegistrationOpen {
		handler.render(response, http.StatusForbidden, registrationClosed)
		return
	}
	link, ok := handler.openLink(response, request, meshpass.PurposeRegister, registerAgain)
	if !ok {
		return
	}
	form := handler.formPage(link.binding, "verify", page{Title: "Choose your password",
		Lead: "For " + link.email + ".", Submit: "Create account",
		Hidden: []field{{Name: "t", Value: link.token}},
		Fields: []field{
			{Name: "name", Label: "Your name", Type: "text", Autocomplete: "name"},
			{Name: "password", Label: handler.newPasswordLabel("Password"), Type: "password", Autocomplete: "new-password"},
		}})
	if request.Method == http.MethodGet {
		handler.render(response, http.StatusOK, form)
		return
	}
	if !handler.options.Keys.validProof(link.binding, "verify", request.PostFormValue("proof")) {
		form.Error = "This form expired. Please try again."
		handler.render(response, http.StatusForbidden, form)
		return
	}
	handler.completeRegistration(response, request, link, form)
}

const registerAgain = "Register again to get a new one."

func (handler *Handler) completeRegistration(response http.ResponseWriter, request *http.Request, link emailLink,
	form page) {
	secret := []byte(request.PostFormValue("password"))
	defer clear(secret)
	name, ok := displayName(request.PostFormValue("name"))
	if !ok {
		form.Error = "Enter your name (80 characters at most)."
		handler.render(response, http.StatusBadRequest, form)
		return
	}
	if err := handler.options.Policy.Check(secret, password.Email{Normalized: link.normalized}, name); err != nil {
		form.Error = policyMessage(err)
		handler.render(response, http.StatusBadRequest, form)
		return
	}
	accountID := password.AccountIDFor(link.digest)
	encoded, ok := handler.hash(request, secret, accountID)
	if !ok {
		busy(response)
		return
	}
	_, err := handler.options.Store.CompleteRegistration(request.Context(), link.digest, handler.options.Now(),
		meshpass.NewAccount{ID: accountID, DisplayName: name, PasswordHash: encoded,
			PepperID: handler.options.ActivePepper})
	switch {
	case errors.Is(err, meshpass.ErrLinkInvalid):
		handler.render(response, http.StatusGone, deadLink(registerAgain))
	case errors.Is(err, meshpass.ErrEmailTaken):
		handler.render(response, http.StatusConflict, pageMessage("You already have an account",
			"Sign in with your email and password, or reset your password."))
	case err != nil:
		handler.unavailable(response, "verify", err)
	default:
		handler.render(response, http.StatusOK, handler.registeredPage())
	}
}

// busy answers when no hashing slot frees up in time.
func busy(response http.ResponseWriter) {
	response.Header().Set("Retry-After", "2")
	http.Error(response, "busy, try again", http.StatusServiceUnavailable)
}

// hash runs one Argon2id hash for an account in a slot.
func (handler *Handler) hash(request *http.Request, secret []byte, accountID string) (string, bool) {
	if !handler.acquire(request.Context()) {
		return "", false
	}
	defer handler.release()
	encoded, err := password.Hash(secret, handler.options.Peppers[handler.options.ActivePepper], accountID)
	return encoded, err == nil
}

// registeredPage ends a verified registration: the email and password are
// set, and the MeshTransit account is created on the Console's sign-up page,
// where the person accepts the terms (schema 339).
func (handler *Handler) registeredPage() page {
	if handler.options.SignupURL == "" {
		return pageMessage("Your email is verified",
			"Go back to MeshTransit and continue with Email.")
	}
	content := pageMessage("Your email is verified",
		"One step left: finish creating your MeshTransit account with this email and password.")
	content.Links = []link{{Href: handler.options.SignupURL, Text: "Finish creating your account"}}
	return content
}
