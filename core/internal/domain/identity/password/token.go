package password

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
)

const tokenBytes = 32

// ErrInvalidToken means a link or code is malformed.
var ErrInvalidToken = errors.New("invalid token")

// NewToken returns a fresh 256-bit token for a link or a login code, and the
// digest the database keeps (never the token itself).
func NewToken() (string, [sha256.Size]byte, error) {
	raw := make([]byte, tokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", [sha256.Size]byte{}, err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	return token, sha256.Sum256(raw), nil
}

// TokenDigest checks a token's form and returns its digest.
func TokenDigest(token string) ([sha256.Size]byte, error) {
	// Exactly the encoded length: the decoder would skip line breaks.
	if len(token) != base64.RawURLEncoding.EncodedLen(tokenBytes) {
		return [sha256.Size]byte{}, ErrInvalidToken
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) != tokenBytes {
		return [sha256.Size]byte{}, ErrInvalidToken
	}
	return sha256.Sum256(raw), nil
}

// BindingCookie names the cookie that binds a password sign-in to one
// browser: the password pages set it (a token-shaped value), and the
// connector that spends the login code reads it back.
const BindingCookie = "__Host-mt_pw"

// BindingDigest checks a browser binding's form and returns what a login
// code stores of it.
func BindingDigest(binding string) ([sha256.Size]byte, error) { return TokenDigest(binding) }
