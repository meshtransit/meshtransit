// Package passwordweb serves the identity broker's email-and-password pages
// (design §11, §16): sign in, register (email first, password after the
// link), forgot and reset. Passwords are typed only here, on the broker's
// own host; a successful sign-in hands Dex a one-time code bound to the
// sign-in request and this browser.
package passwordweb

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"meshtransit.net/core/internal/adapter/meshpass"
	"meshtransit.net/core/internal/domain/identity/password"
)

// Store is the storage the pages use (meshpass.Store).
type Store interface {
	ReadLogin(ctx context.Context, normalized string) (meshpass.LoginRecord, bool, error)
	ReadEmailToken(ctx context.Context, tokenDigest []byte, purpose string, now time.Time) (meshpass.EmailLink, bool,
		error)
	ThrottleHit(ctx context.Context, key []byte, windowStart time.Time) (int, error)
	ThrottleForgive(ctx context.Context, key []byte, windowStart time.Time) error
	ThrottleClear(ctx context.Context, key []byte) error
	IssueLoginCode(ctx context.Context, code meshpass.LoginCode, accountID string, expiresAt time.Time) error
	UpdatePasswordHash(ctx context.Context, accountID, expected, replacement, pepperID string, now time.Time) (bool, error)
	RequestRegistration(ctx context.Context, request meshpass.RegistrationRequest) error
	CompleteRegistration(ctx context.Context, tokenDigest []byte, now time.Time, account meshpass.NewAccount) (
		meshpass.Registered, error)
	RequestReset(ctx context.Context, request meshpass.ResetRequest) error
	CompleteReset(ctx context.Context, tokenDigest []byte, accountID string, now time.Time, passwordHash,
		pepperID string, noticeExpiresAt time.Time) (string, error)
}

// Turnstile checks a Cloudflare Turnstile answer.
type Turnstile interface {
	Verify(ctx context.Context, answer string) (bool, error)
}

// Registration modes (design §12.1).
const (
	RegistrationOpen     = "open"
	RegistrationDisabled = "disabled"
)

// Limits (design §11.4).
const (
	loginCodeLifetime   = 60 * time.Second
	registerLinkLife    = 24 * time.Hour
	resetLinkLife       = 30 * time.Minute
	noticeLife          = 24 * time.Hour
	failuresBeforeCheck = 5
	mailHourCap         = 3
	mailDayCap          = 10
	maximumFormBytes    = 8 * 1024
	maximumConcurrent   = 4
	bindingLifetime     = 3600
	hashQueueWait       = 2 * time.Second
)

var authRequestPattern = regexp.MustCompile(`^[a-z0-9]{1,128}$`)

// Options configure the pages.
type Options struct {
	Issuer       string
	ConnectorID  string
	Store        Store
	Keys         Keys
	Peppers      map[string]*password.Pepper
	ActivePepper string
	Policy       password.Policy
	Registration string
	Turnstile    Turnstile // nil: no challenge (self-host default)
	SiteKey      string
	// SignupURL is the Console page that finishes creating the MeshTransit
	// account after the email is verified (schema 339); empty shows none.
	SignupURL string
	Now       func() time.Time
	Logger    *slog.Logger
}

// Handler serves <issuer>/password/*.
type Handler struct {
	options Options
	prefix  string
	slots   chan struct{}
}

var errInvalidOptions = errors.New("passwordweb: invalid options")

// NewHandler checks the options.
func NewHandler(options Options) (*Handler, error) {
	issuerPath, validIssuer := issuerPathOf(options.Issuer)
	active, ok := options.Peppers[options.ActivePepper]
	validMode := options.Registration == RegistrationOpen || options.Registration == RegistrationDisabled
	if !validIssuer || options.ConnectorID == "" || options.Store == nil || !options.Keys.valid() || !ok ||
		active == nil || !options.Policy.Valid() || !validMode || options.Now == nil || options.Logger == nil ||
		(options.Turnstile == nil) != (options.SiteKey == "") || !validSignupURL(options.SignupURL) {
		return nil, errInvalidOptions
	}
	return &Handler{options: options, prefix: issuerPath + "/password/", slots: make(chan struct{}, maximumConcurrent)},
		nil
}

// validSignupURL accepts no URL or one https URL with no user or fragment.
func validSignupURL(value string) bool {
	if value == "" {
		return true
	}
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil &&
		parsed.Fragment == "" && parsed.Opaque == ""
}

// issuerPathOf returns the path of an https issuer ("" at the root); an
// issuer with a trailing slash, query, fragment or user is refused, as Dex
// builds its own URLs by appending to it.
func issuerPathOf(issuer string) (string, bool) {
	parsed, err := url.Parse(issuer)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" ||
		parsed.Fragment != "" || parsed.ForceQuery || strings.HasSuffix(parsed.Path, "/") ||
		parsed.RawPath != "" {
		return "", false
	}
	return parsed.Path, true
}

// ServeHTTP routes one page.
func (handler *Handler) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	secureHeaders(response.Header())
	page, ok := strings.CutPrefix(request.URL.Path, handler.prefix)
	if !ok {
		http.NotFound(response, request)
		return
	}
	if request.Method == http.MethodPost {
		request.Body = http.MaxBytesReader(response, request.Body, maximumFormBytes)
		if request.ParseForm() != nil {
			handler.render(response, http.StatusBadRequest, pageMessage("Request not understood", "Please try again."))
			return
		}
	}
	switch {
	case page == "login" && (request.Method == http.MethodGet || request.Method == http.MethodPost):
		handler.login(response, request)
	case page == "register" && (request.Method == http.MethodGet || request.Method == http.MethodPost):
		handler.register(response, request)
	case page == "verify" && (request.Method == http.MethodGet || request.Method == http.MethodPost):
		handler.verify(response, request)
	case page == "forgot" && (request.Method == http.MethodGet || request.Method == http.MethodPost):
		handler.forgot(response, request)
	case page == "reset" && (request.Method == http.MethodGet || request.Method == http.MethodPost):
		handler.reset(response, request)
	default:
		http.NotFound(response, request)
	}
}

// binding returns this browser's binding, setting a fresh one if absent.
// Every page shown renews it, so a form opened now outlives the hour.
func (handler *Handler) binding(response http.ResponseWriter, request *http.Request) (string, error) {
	value := ""
	if cookie, err := request.Cookie(password.BindingCookie); err == nil {
		if password.ValidToken(cookie.Value) {
			value = cookie.Value
		}
	}
	if value != "" && request.Method != http.MethodGet {
		return value, nil
	}
	if value == "" {
		fresh, err := password.NewToken()
		if err != nil {
			return "", err
		}
		value = fresh
	}
	http.SetCookie(response, &http.Cookie{Name: password.BindingCookie, Value: value, Path: "/", Secure: true,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: bindingLifetime})
	return value, nil
}

// unavailable answers a failure the person cannot fix and logs it without
// its detail (a store error may name an email).
func (handler *Handler) unavailable(response http.ResponseWriter, page string, err error) {
	handler.logFailure(page, "request", err)
	http.Error(response, "unavailable", http.StatusServiceUnavailable)
}

func (handler *Handler) logFailure(page, step string, err error) {
	handler.options.Logger.Error("password page failed", "page", page, "step", step,
		"store", errors.Is(err, meshpass.ErrStore))
}

// acquire waits a short while for a hashing slot: Argon2id takes 64 MiB, so
// only a few run at once.
func (handler *Handler) acquire(ctx context.Context) bool {
	timer := time.NewTimer(hashQueueWait)
	defer timer.Stop()
	select {
	case handler.slots <- struct{}{}:
		return true
	case <-timer.C:
		return false
	case <-ctx.Done():
		return false
	}
}

func (handler *Handler) release() { <-handler.slots }

// mailCaps keys a recipient's hour and day caps by a digest of the email.
func (handler *Handler) mailCaps(normalized string, now time.Time) meshpass.MailCaps {
	return meshpass.MailCaps{
		HourKey: digest(handler.options.Keys.Digest, "mail-hour", normalized), HourStart: now.Truncate(time.Hour),
		HourCap: mailHourCap,
		DayKey:  digest(handler.options.Keys.Digest, "mail-day", normalized), DayStart: now.Truncate(24 * time.Hour),
		DayCap: mailDayCap,
	}
}

func (handler *Handler) recipientDigest(normalized string) []byte {
	return digest(handler.options.Keys.Digest, "recipient", normalized)
}

// RecipientDigest keys a recipient the way the pages do (the mail worker
// and account deletion use it).
func RecipientDigest(digestKey []byte, normalized string) []byte {
	return digest(digestKey, "recipient", normalized)
}

// keyedDigest is what the store keeps of a token: keyed, so that rows
// written with the database credential alone never match a token.
func (handler *Handler) keyedDigest(purpose, token string) ([]byte, bool) {
	sum, err := password.KeyedDigest(handler.options.Keys.Digest, purpose, token)
	if err != nil {
		return nil, false
	}
	return sum[:], true
}

// LoginCodeDigests are the stored digests of a login code and the browser
// binding it was issued to (the Dex connector spends codes with them).
func LoginCodeDigests(digestKey []byte, code, binding string) (codeDigest, bindingDigest []byte, err error) {
	codeSum, err := password.KeyedDigest(digestKey, password.PurposeLoginCode, code)
	if err != nil {
		return nil, nil, err
	}
	bindingSum, err := password.KeyedDigest(digestKey, password.PurposeBinding, binding)
	if err != nil {
		return nil, nil, err
	}
	return codeSum[:], bindingSum[:], nil
}
