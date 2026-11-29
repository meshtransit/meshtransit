// Package password holds the rules of email-and-password sign-in that need
// no storage (design §11): email normalisation, the password policy, the
// Argon2id hash with a pepper, and one-time tokens.
package password

import (
	"errors"
	"strings"

	"golang.org/x/net/idna"
)

const (
	maximumEmailBytes = 320
	maximumLocalBytes = 64
)

// ErrInvalidEmail means the address cannot be used to sign in.
var ErrInvalidEmail = errors.New("invalid email address")

// Email is an address as typed (for mail) and its normalised form (the
// account key): the local part lowercased, the domain lowercased in its
// ASCII (IDNA) form. Dots and plus parts are kept: two addresses that differ
// there are different accounts.
type Email struct {
	Address    string
	Normalized string
}

// ParseEmail checks and normalises one address. A local part outside
// printable ASCII is refused, so look-alike letters cannot make two accounts
// that read the same.
func ParseEmail(raw string) (Email, error) {
	address := strings.TrimSpace(raw)
	at := strings.LastIndexByte(address, '@')
	if len(address) > maximumEmailBytes || at < 1 || at == len(address)-1 || strings.Count(address, "@") != 1 {
		return Email{}, ErrInvalidEmail
	}
	local, domain := address[:at], address[at+1:]
	if len(local) > maximumLocalBytes || !printableASCII(local) || strings.HasPrefix(local, ".") ||
		strings.HasSuffix(local, ".") || strings.Contains(local, "..") {
		return Email{}, ErrInvalidEmail
	}
	ascii, err := lookupProfile.ToASCII(domain)
	if err != nil || !strings.Contains(ascii, ".") || strings.HasSuffix(ascii, ".") ||
		strings.HasPrefix(ascii, ".") || strings.Contains(ascii, "..") || numericLabel(ascii[strings.LastIndexByte(ascii, '.')+1:]) {
		return Email{}, ErrInvalidEmail
	}
	normalized := strings.ToLower(local) + "@" + strings.ToLower(ascii)
	if len(normalized) > maximumEmailBytes {
		return Email{}, ErrInvalidEmail
	}
	// Mail goes to the ASCII form of the domain: no SMTPUTF8 needed.
	return Email{Address: local + "@" + ascii, Normalized: normalized}, nil
}

// lookupProfile maps a domain for lookup and checks DNS lengths and the
// bidi rule.
var lookupProfile = idna.New(idna.MapForLookup(), idna.VerifyDNSLength(true), idna.BidiRule())

// numericLabel is a top-level label of digits only (an address, not a
// domain).
func numericLabel(label string) bool {
	if label == "" {
		return true
	}
	for index := range len(label) {
		if label[index] < '0' || label[index] > '9' {
			return false
		}
	}
	return true
}

// printableASCII allows the characters a mailbox name may hold without
// quoting, never spaces, quotes or control characters.
func printableASCII(value string) bool {
	for index := range len(value) {
		character := value[index]
		if character <= ' ' || character >= 0x7f || strings.IndexByte("\"(),:;<>[\\]", character) >= 0 {
			return false
		}
	}
	return true
}
