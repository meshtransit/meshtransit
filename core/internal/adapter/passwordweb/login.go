package passwordweb

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"meshtransit.net/core/internal/adapter/meshpass"
	"meshtransit.net/core/internal/domain/identity/password"
)

const loginRefused = "The email or password is not right."

// login serves the sign-in form of one Dex sign-in request (state).
func (handler *Handler) login(response http.ResponseWriter, request *http.Request) {
	state := request.FormValue("state")
	if !authRequestPattern.MatchString(state) {
		handler.render(response, http.StatusBadRequest, pageMessage("Sign-in expired",
			"Go back to MeshTransit and choose Email to sign in again."))
		return
	}
	binding, err := handler.binding(response, request)
	if err != nil {
		handler.unavailable(response, "login", err)
		return
	}
	if request.Method == http.MethodGet {
		handler.render(response, http.StatusOK, handler.loginForm(binding, state, "", "", false))
		return
	}
	if !handler.options.Keys.validProof(binding, "login", request.PostFormValue("proof")) {
		handler.render(response, http.StatusForbidden, handler.loginForm(binding, state, "",
			"This form expired. Please try again.", false))
		return
	}
	handler.loginPost(response, request, binding, state)
}

func (handler *Handler) loginForm(binding, state, email, problem string, challenge bool) page {
	content := handler.formPage(binding, "login", page{
		Title: "Sign in with email", Error: problem, Submit: "Sign in",
		Hidden: []field{{Name: "state", Value: state}},
		Fields: []field{
			{Name: "email", Label: "Email", Type: "email", Autocomplete: "username", Value: email},
			{Name: "password", Label: "Password", Type: "password", Autocomplete: "current-password"},
		},
		Links: []link{{Href: handler.prefix + "forgot", Text: "Forgot password?"}},
	})
	if handler.options.Registration == RegistrationOpen {
		content.Links = append(content.Links, link{Href: handler.prefix + "register", Text: "Create an account"})
	}
	if challenge {
		content.SiteKey = handler.options.SiteKey
	}
	return content
}

// loginAttempt is one sign-in try and the counter it was charged to.
type loginAttempt struct {
	binding, state, typed string
	email                 password.Email
	validEmail            bool
	key                   []byte
	window                time.Time
	attempts              int
}

// loginPost checks the password. Every attempt is counted before any hash
// runs (concurrent tries cannot all slip under the limit) and a successful
// one is taken back; an unknown email is checked against the dummy hash, so
// neither the answer nor its time tells whether the email has an account.
func (handler *Handler) loginPost(response http.ResponseWriter, request *http.Request, binding, state string) {
	ctx := request.Context()
	secret := []byte(request.PostFormValue("password"))
	defer clear(secret)
	attempt := loginAttempt{binding: binding, state: state, typed: request.PostFormValue("email"),
		window: handler.options.Now().Truncate(time.Hour)}
	parsed, err := password.ParseEmail(attempt.typed)
	attempt.email, attempt.validEmail = parsed, err == nil
	attempt.key = handler.loginAttemptsKey(attempt.email.Normalized)
	attempt.attempts, err = handler.options.Store.ThrottleHit(context.WithoutCancel(ctx), attempt.key, attempt.window)
	if err != nil {
		handler.unavailable(response, "login", err)
		return
	}
	challenge := attempt.attempts > failuresBeforeCheck
	if challenge && !handler.passedChallenge(request) {
		handler.render(response, http.StatusTooManyRequests, handler.loginForm(binding, state, attempt.typed,
			handler.throttledMessage(), handler.options.Turnstile != nil))
		return
	}
	if !handler.acquire(ctx) {
		response.Header().Set("Retry-After", "2")
		handler.render(response, http.StatusServiceUnavailable, handler.loginForm(binding, state, attempt.typed,
			"Busy right now. Please try again.", challenge))
		return
	}
	// The slot is held through a rehash too: at most a few hashes at once.
	defer handler.release()
	handler.checkAndFinish(response, request, attempt, secret)
}

func (handler *Handler) checkAndFinish(response http.ResponseWriter, request *http.Request, attempt loginAttempt,
	secret []byte) {
	record, matched, err := handler.checkPassword(request, attempt.email, attempt.validEmail, secret)
	if err != nil {
		handler.unavailable(response, "login", err)
		return
	}
	if !matched {
		handler.render(response, http.StatusUnauthorized, handler.loginForm(attempt.binding, attempt.state,
			attempt.typed, loginRefused, attempt.attempts >= failuresBeforeCheck))
		return
	}
	if err := handler.options.Store.ThrottleForgive(context.WithoutCancel(request.Context()), attempt.key,
		attempt.window); err != nil {
		handler.logFailure("login", "forgive", err)
	}
	handler.finishLogin(response, request, attempt, record, secret)
}

// throttledMessage tells a throttled person what they can do: complete the
// check, or (without one) wait or reset the password.
func (handler *Handler) throttledMessage() string {
	if handler.options.Turnstile != nil {
		return "Too many attempts. Complete the check and try again."
	}
	return "Too many attempts for this email. Try again later, or reset your password: that lifts the limit."
}

// loginAttemptsKey keys an email's sign-in attempts.
func (handler *Handler) loginAttemptsKey(normalized string) []byte {
	return digest(handler.options.Keys.Digest, "login-attempts", normalized)
}

// passedChallenge checks a Turnstile answer; without Turnstile there is no
// check to pass.
func (handler *Handler) passedChallenge(request *http.Request) bool {
	if handler.options.Turnstile == nil {
		return false
	}
	passed, err := handler.options.Turnstile.Verify(request.Context(), request.PostFormValue("cf-turnstile-response"))
	return err == nil && passed
}

// checkPassword verifies the password of an active account, or burns the
// same work on the dummy hash. A store failure is an error, never a refusal.
func (handler *Handler) checkPassword(request *http.Request, email password.Email, validEmail bool,
	secret []byte) (meshpass.LoginRecord, bool, error) {
	record, found := meshpass.LoginRecord{}, false
	if validEmail {
		var err error
		if record, found, err = handler.options.Store.ReadLogin(request.Context(), email.Normalized); err != nil {
			return meshpass.LoginRecord{}, false, err
		}
	}
	encoded, pepper, account := password.DummyHash(), handler.options.Peppers[handler.options.ActivePepper],
		"00000000-0000-4000-8000-000000000000"
	if found {
		encoded, pepper, account = record.PasswordHash, handler.options.Peppers[record.PepperID], record.ID
	}
	matched, err := password.Verify(encoded, secret, pepper, account)
	if err != nil && found {
		// An unreadable hash or a dropped pepper: the person sees a refusal,
		// the operator a log line.
		handler.logFailure("login", "verify", err)
	}
	if err != nil || !matched || !found || record.State != "active" || record.TOTPEnabled {
		return meshpass.LoginRecord{}, false, nil
	}
	return record, true, nil
}

// finishLogin rehashes an outdated hash, issues the one-time code and moves
// the browser on to Dex's callback.
func (handler *Handler) finishLogin(response http.ResponseWriter, request *http.Request, attempt loginAttempt,
	record meshpass.LoginRecord, secret []byte) {
	ctx, now := request.Context(), handler.options.Now()
	if password.NeedsRehash(record.PasswordHash, record.PepperID, handler.options.ActivePepper) {
		handler.rehash(ctx, record, secret, now)
	}
	code, err := password.NewToken()
	if err != nil {
		handler.unavailable(response, "login", err)
		return
	}
	codeDigest, bindingDigest, err := LoginCodeDigests(handler.options.Keys.Digest, code, attempt.binding)
	if err != nil {
		handler.unavailable(response, "login", err)
		return
	}
	if err := handler.options.Store.IssueLoginCode(ctx, meshpass.LoginCode{Digest: codeDigest,
		AuthRequest: attempt.state, ConnectorID: handler.options.ConnectorID, BindingDigest: bindingDigest}, record.ID,
		now.Add(loginCodeLifetime)); err != nil {
		handler.unavailable(response, "login", err)
		return
	}
	query := url.Values{"code": {code}, "state": {attempt.state}}
	handler.render(response, http.StatusOK, continuePage(handler.options.Issuer+"/callback?"+query.Encode()))
}

func (handler *Handler) rehash(ctx context.Context, record meshpass.LoginRecord, secret []byte, now time.Time) {
	rehashed, err := password.Hash(secret, handler.options.Peppers[handler.options.ActivePepper], record.ID)
	if err == nil {
		_, err = handler.options.Store.UpdatePasswordHash(ctx, record.ID, record.PasswordHash, rehashed,
			handler.options.ActivePepper, now)
	}
	if err != nil {
		handler.logFailure("login", "rehash", err)
	}
}

// continuePage moves the browser on without redirecting the form post:
// browsers check form-action on every redirect of a form's navigation, and
// Dex's next hop goes to the client's own origin.
func continuePage(target string) page {
	return page{Title: "Signing you in", Lead: "One moment…", Redirect: target,
		Links: []link{{Href: target, Text: "Continue"}}}
}
