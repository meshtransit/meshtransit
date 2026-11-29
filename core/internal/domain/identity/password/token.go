package password

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
)

const tokenBytes = 32

// ErrInvalidToken means a link or code is malformed.
var ErrInvalidToken = errors.New("invalid token")

// Digest purposes: one token never matches a row of another kind.
const (
	PurposeEmailLink = "email-link"
	PurposeLoginCode = "login-code"
	PurposeBinding   = "binding"
)

// NewToken returns a fresh 256-bit token for a link, a login code or a
// browser binding.
func NewToken() (string, error) {
	raw := make([]byte, tokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// ValidToken checks a token's form only.
func ValidToken(token string) bool {
	_, err := decodeToken(token)
	return err == nil
}

// KeyedDigest checks a token's form and returns what the database keeps:
// HMAC-SHA256 under a key the database never holds. With a bare hash,
// anyone able to write rows (the runtime credential) could store the digest
// of a token of their own and spend it; with the key they cannot.
func KeyedDigest(key []byte, purpose, token string) ([sha256.Size]byte, error) {
	raw, err := decodeToken(token)
	if err != nil || len(key) < sha256.Size || purpose == "" {
		return [sha256.Size]byte{}, ErrInvalidToken
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(purpose))
	mac.Write([]byte{0})
	mac.Write(raw)
	var sum [sha256.Size]byte
	copy(sum[:], mac.Sum(nil))
	return sum, nil
}

func decodeToken(token string) ([]byte, error) {
	// Exactly the encoded length: the decoder would skip line breaks.
	if len(token) != base64.RawURLEncoding.EncodedLen(tokenBytes) {
		return nil, ErrInvalidToken
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) != tokenBytes {
		return nil, ErrInvalidToken
	}
	return raw, nil
}

// BindingCookie names the cookie that binds a password sign-in to one
// browser: the password pages set it (a token-shaped value), and the
// connector that spends the login code reads it back.
const BindingCookie = "__Host-mt_pw"

// accountIDDomain separates the account-ID derivation.
const accountIDDomain = "meshpass/account-id\x00"

// AccountIDFor is the ID of the account a register link creates: the UUID
// version 4 layout of SHA-256 over a domain and the link's stored digest.
// The store derives the same value and takes no other, so an account ID,
// once deleted, can never be taken again by someone able to write rows.
func AccountIDFor(registerDigest []byte) string {
	sum := sha256.Sum256(append([]byte(accountIDDomain), registerDigest...))
	sum[6] = sum[6]&0x0f | 0x40
	sum[8] = sum[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}
