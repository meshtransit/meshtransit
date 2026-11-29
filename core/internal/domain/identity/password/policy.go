package password

import (
	"errors"
	"strings"
	"unicode/utf8"
)

// Password length bounds (NIST 800-63B: no composition rules).
const (
	DefaultMinimumLength = 12
	FloorMinimumLength   = 8
	MaximumLength        = 128
)

// Policy refusals, each shown to the person as is.
var (
	ErrTooShort  = errors.New("the password is too short")
	ErrTooLong   = errors.New("the password is too long")
	ErrCommon    = errors.New("the password is too common or has been exposed in a breach")
	ErrPersonal  = errors.New("the password contains your email or name")
	ErrEncoding  = errors.New("the password has characters that cannot be read")
	ErrBadPolicy = errors.New("invalid password policy")
)

// Breached reports whether a password is known to attackers.
type Breached interface {
	Contains(password []byte) bool
}

// Policy is the deployment's password rule.
type Policy struct {
	MinimumLength int
	Breached      Breached
}

// Valid reports whether the policy can check passwords: a minimum length
// from FloorMinimumLength to 64 and a breached list.
func (policy Policy) Valid() bool {
	return policy.MinimumLength >= FloorMinimumLength && policy.MinimumLength <= 64 && policy.Breached != nil
}

// Check refuses a password that is too short or long, common or exposed, or
// built from the person's email or name.
func (policy Policy) Check(password []byte, email Email, displayName string) error {
	if !policy.Valid() {
		return ErrBadPolicy
	}
	if !utf8.Valid(password) {
		return ErrEncoding
	}
	prepared := prepare(password)
	defer clear(prepared)
	length := utf8.RuneCount(prepared)
	switch {
	case length < policy.MinimumLength:
		return ErrTooShort
	case length > MaximumLength:
		return ErrTooLong
	}
	lowered := strings.ToLower(string(prepared))
	local, _, _ := strings.Cut(email.Normalized, "@")
	for _, piece := range personalPieces(local, displayName) {
		if strings.Contains(lowered, piece) {
			return ErrPersonal
		}
	}
	if policy.Breached.Contains(prepared) || commonPasswords.Contains(prepared) {
		return ErrCommon
	}
	return nil
}

// personalPieces splits the email local part and the name on separators and
// keeps each piece of four letters or more, lowercased.
func personalPieces(values ...string) []string {
	var pieces []string
	for _, value := range values {
		for _, piece := range strings.FieldsFunc(strings.ToLower(value), func(character rune) bool {
			return strings.ContainsRune(" ._-+", character)
		}) {
			if utf8.RuneCountInString(piece) >= 4 {
				pieces = append(pieces, piece)
			}
		}
	}
	return pieces
}
