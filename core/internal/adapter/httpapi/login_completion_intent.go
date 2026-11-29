package httpapi

import (
	"encoding/json"
	"net/http"
	"regexp"
	"time"

	"meshtransit.net/core/internal/adapter/oidc"
	"meshtransit.net/core/internal/domain/identity/oidcauth"
)

// LoginIntentReader returns the sign-up choice sealed to the browser's
// pre-auth handle; anything it cannot verify reads as a sign-in.
type LoginIntentReader interface {
	ReadLoginIntent(headers http.Header, now time.Time) oidcauth.LoginIntent
}

var _ LoginIntentReader = (*oidc.LoginInitiationGuard)(nil)

// The no-account body names the sign-in's connector and address only in
// shapes the landing page accepts byte for byte; anything else is left out.
var (
	noAccountConnector = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	noAccountEmail     = regexp.MustCompile(`^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}$`)
)

// withLoginIntent adds the person's sign-up choice to the command. A choice
// that does not verify, or a command that cannot carry one, stays a sign-in.
func (completion *LoginCompletion) withLoginIntent(request *http.Request,
	command oidcauth.CallbackCommand) oidcauth.CallbackCommand {
	reader := completion.options.Intent
	if reader == nil {
		return command
	}
	intent := reader.ReadLoginIntent(request.Header, completion.options.Admission.options.Clock.Now())
	if !intent.Signup() {
		return command
	}
	if chosen, err := command.WithIntent(intent); err == nil {
		return chosen
	}
	return command
}

// noAccountBody tells the landing page that the identity has no Account, so
// it can send the person to choose: sign up, or try another method.
func noAccountBody(found oidcauth.NoAccount) ([]byte, error) {
	body := struct {
		Outcome    string `json:"outcome"`
		Connector  string `json:"connector,omitempty"`
		Email      string `json:"email,omitempty"`
		SignupOpen bool   `json:"signup_open"`
	}{Outcome: "no_account", SignupOpen: found.SignupOpen()}
	if noAccountConnector.MatchString(found.Connector()) {
		body.Connector = found.Connector()
	}
	if len(found.Email()) <= 254 && noAccountEmail.MatchString(found.Email()) {
		body.Email = found.Email()
	}
	return json.Marshal(body)
}
