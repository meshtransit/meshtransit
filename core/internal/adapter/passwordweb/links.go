package passwordweb

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"meshtransit.net/core/internal/domain/identity/password"
)

const maximumDisplayName = 80

// emailLink is a register or reset link that can still be used.
type emailLink struct {
	token, binding string
	digest         []byte
	email          string
	normalized     string
	accountID      string // the account of a reset link
}

// openLink checks the link of a verify or reset page before anything else
// runs (no password is hashed for a dead link). A page for a dead link says
// so; ok is false then and the response is written.
func (handler *Handler) openLink(response http.ResponseWriter, request *http.Request, purpose, again string) (
	emailLink, bool) {
	token := request.FormValue("t")
	digest, valid := handler.keyedDigest(password.PurposeEmailLink, token)
	if valid {
		stored, found, err := handler.options.Store.ReadEmailToken(request.Context(), digest, purpose,
			handler.options.Now())
		if err != nil {
			handler.unavailable(response, purpose, err)
			return emailLink{}, false
		}
		if found {
			binding, err := handler.binding(response, request)
			if err != nil {
				handler.unavailable(response, purpose, err)
				return emailLink{}, false
			}
			return emailLink{token: token, binding: binding, digest: digest, email: stored.Email,
				normalized: stored.Normalized, accountID: stored.AccountID}, true
		}
	}
	handler.render(response, http.StatusGone, deadLink(again))
	return emailLink{}, false
}

func deadLink(again string) page {
	return pageMessage("This link does not work", "It may have expired or been used. "+again)
}

// displayName trims a typed name and refuses control and format characters
// (bidirectional overrides among them), so the name shows as typed.
func displayName(typed string) (string, bool) {
	name := strings.TrimSpace(typed)
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > maximumDisplayName {
		return "", false
	}
	for _, character := range name {
		if unicode.In(character, unicode.Cc, unicode.Cf, unicode.Co, unicode.Cs) {
			return "", false
		}
	}
	return name, true
}

// policyMessage words a refused password for the page; anything else (a bad
// policy) reads as a plain failure.
func policyMessage(err error) string {
	for _, known := range []error{password.ErrTooShort, password.ErrTooLong, password.ErrCommon, password.ErrPersonal,
		password.ErrEncoding} {
		if errors.Is(err, known) {
			message := known.Error()
			return strings.ToUpper(message[:1]) + message[1:] + "."
		}
	}
	return "This password cannot be used. Please choose another."
}

// newPasswordLabel names the length the policy asks for.
func (handler *Handler) newPasswordLabel(prefix string) string {
	return prefix + " (" + strconv.Itoa(handler.options.Policy.MinimumLength) + " characters or more)"
}
