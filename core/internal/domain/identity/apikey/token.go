// Package apikey owns opaque personal API key tokens, multi-key HMAC
// verification, and resolution against durable PostgreSQL authority.
package apikey

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"log/slog"
	"strings"

	"meshtransit.net/core/internal/domain/publicid"
)

const (
	wirePrefix          = "mtak1"
	wirePrefixWithSep   = "mtak1_"
	keyIDBytes          = 16
	secretBytes         = 32
	checksumBytes       = 4
	keyIDBase62Width    = 22
	secretBase62Width   = 43
	checksumBase62Width = 6
	canonicalTokenLen   = len(wirePrefix) + 1 + keyIDBase62Width + 1 + secretBase62Width + 1 + checksumBase62Width
	base62Alphabet      = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

var (
	// ErrInvalidID reports an absent or malformed API key public ID.
	ErrInvalidID = errors.New("api key: invalid id")
	// ErrInvalidToken reports a malformed, non-canonical, or corrupted API key token.
	ErrInvalidToken = errors.New("api key: invalid token")
)

// ID is a validated API key UUIDv7 public identifier.
type ID publicid.ID

// NewID generates a fresh UUIDv7 API key public identifier.
func NewID() (ID, error) {
	id, err := publicid.New()
	if err != nil {
		return ID{}, ErrInvalidID
	}
	return ID(id), nil
}

// ParseID validates a canonical lowercase UUIDv7 API key public identifier.
func ParseID(value string) (ID, error) {
	id, err := publicid.Parse(value)
	if err != nil {
		return ID{}, ErrInvalidID
	}
	return ID(id), nil
}

// IDFromBytes validates a 16-byte UUIDv7 API key public identifier.
func IDFromBytes(raw [keyIDBytes]byte) (ID, error) {
	id, err := publicid.FromBytes(raw)
	if err != nil {
		return ID{}, ErrInvalidID
	}
	return ID(id), nil
}

// String returns the canonical UUIDv7 string form.
func (id ID) String() string { return publicid.ID(id).String() }

// Bytes returns a copy of the raw UUIDv7 bytes.
func (id ID) Bytes() [keyIDBytes]byte { return publicid.ID(id).Bytes() }

// IsValid reports whether the ID is a valid UUIDv7.
func (id ID) IsValid() bool { return publicid.ID(id).IsValid() }

// DisplayPrefix returns the non-secret display prefix mtak1_<key-id>.
func (id ID) DisplayPrefix() string {
	if !id.IsValid() {
		return ""
	}
	raw := id.Bytes()
	return wirePrefixWithSep + encodeBase62Fixed(raw[:], keyIDBase62Width)
}

// HasTokenPrefix reports whether a bearer candidate starts with the API key prefix.
func HasTokenPrefix(value string) bool {
	return strings.HasPrefix(value, wirePrefixWithSep)
}

// Token is a parsed opaque personal API key bearer. Formatting is always redacted.
type Token struct {
	keyID  ID
	secret [secretBytes]byte
}

// GenerateToken prepares fresh 256-bit OS-CSPRNG material for one API key ID.
func GenerateToken(id ID) (Token, error) {
	if !id.IsValid() {
		return Token{}, ErrInvalidToken
	}
	var secret [secretBytes]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return Token{}, ErrInvalidToken
	}
	token := Token{keyID: id, secret: secret}
	if !token.IsValid() {
		return Token{}, ErrInvalidToken
	}
	return token, nil
}

// ParseToken strictly validates mtak1_<key-id>_<secret>_<crc32>.
func ParseToken(value string) (Token, error) {
	if len(value) != canonicalTokenLen {
		return Token{}, ErrInvalidToken
	}
	parts := strings.Split(value, "_")
	if len(parts) != 4 || parts[0] != wirePrefix ||
		len(parts[1]) != keyIDBase62Width ||
		len(parts[2]) != secretBase62Width ||
		len(parts[3]) != checksumBase62Width {
		return Token{}, ErrInvalidToken
	}
	var keyIDRaw [keyIDBytes]byte
	var secret [secretBytes]byte
	var sumRaw [checksumBytes]byte
	if !decodeBase62Fixed(parts[1], keyIDRaw[:]) ||
		!decodeBase62Fixed(parts[2], secret[:]) ||
		!decodeBase62Fixed(parts[3], sumRaw[:]) {
		return Token{}, ErrInvalidToken
	}
	expected := tokenChecksumBytes(parts[1], parts[2])
	if sumRaw != expected {
		return Token{}, ErrInvalidToken
	}
	keyID, err := IDFromBytes(keyIDRaw)
	if err != nil || secret == ([secretBytes]byte{}) {
		return Token{}, ErrInvalidToken
	}
	return Token{keyID: keyID, secret: secret}, nil
}

// KeyID returns the public UUIDv7 identifier carried in the token.
func (token Token) KeyID() ID { return token.keyID }

// DisplayPrefix returns mtak1_<key-id> with no characters of the secret.
func (token Token) DisplayPrefix() string {
	if !token.IsValid() {
		return ""
	}
	return token.keyID.DisplayPrefix()
}

// Encoded explicitly releases the bearer only at a confirmed issuance boundary.
// Formatting, JSON, and structured logging never invoke this method.
func (token Token) Encoded() string {
	if !token.IsValid() {
		return ""
	}
	idRaw := token.keyID.Bytes()
	idEncoded := encodeBase62Fixed(idRaw[:], keyIDBase62Width)
	secretEncoded := encodeBase62Fixed(token.secret[:], secretBase62Width)
	sum := tokenChecksumBytes(idEncoded, secretEncoded)
	return wirePrefixWithSep + idEncoded + "_" + secretEncoded + "_" +
		encodeBase62Fixed(sum[:], checksumBase62Width)
}

// IsValid reports whether the token carries a valid key ID and non-zero secret.
func (token Token) IsValid() bool {
	return token.keyID.IsValid() && token.secret != ([secretBytes]byte{})
}

// String prevents accidental bearer disclosure through formatting.
func (Token) String() string { return "[REDACTED]" }

// GoString prevents accidental bearer disclosure through detailed formatting.
func (Token) GoString() string { return "apikey.Token([REDACTED])" }

// LogValue prevents accidental bearer disclosure through structured logs.
func (Token) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

// MarshalText prevents accidental bearer disclosure during text marshaling.
func (Token) MarshalText() ([]byte, error) { return []byte("[REDACTED]"), nil }

// MarshalJSON prevents accidental bearer disclosure during JSON marshaling.
func (Token) MarshalJSON() ([]byte, error) { return []byte(`"[REDACTED]"`), nil }

func (token Token) digestInput() ([keyIDBytes]byte, [secretBytes]byte, error) {
	if !token.IsValid() {
		return [keyIDBytes]byte{}, [secretBytes]byte{}, ErrInvalidToken
	}
	return token.keyID.Bytes(), token.secret, nil
}

func tokenChecksumBytes(idEncoded, secretEncoded string) [checksumBytes]byte {
	body := wirePrefixWithSep + idEncoded + "_" + secretEncoded
	sum := crc32.ChecksumIEEE([]byte(body))
	var out [checksumBytes]byte
	binary.BigEndian.PutUint32(out[:], sum)
	return out
}

func encodeBase62Fixed(src []byte, width int) string {
	buf := make([]byte, len(src))
	copy(buf, src)
	out := make([]byte, width)
	for pos := width - 1; pos >= 0; pos-- {
		rem := uint32(0)
		for index := range buf {
			value := rem*256 + uint32(buf[index])
			//nolint:gosec // G115: rem <= 61 so value <= 15871 and value/62 <= 255.
			buf[index] = byte(value / 62)
			rem = value % 62
		}
		out[pos] = base62Alphabet[rem]
	}
	return string(out)
}

func decodeBase62Fixed(raw string, dst []byte) bool {
	clear(dst)
	for index := range len(raw) {
		digit, ok := base62Value(raw[index])
		if !ok {
			return false
		}
		carry := uint32(digit)
		for pos := len(dst) - 1; pos >= 0; pos-- {
			value := uint32(dst[pos])*62 + carry
			dst[pos] = byte(value & 0xff)
			carry = value >> 8
		}
		if carry != 0 {
			return false
		}
	}
	return true
}

func base62Value(character byte) (byte, bool) {
	switch {
	case character >= '0' && character <= '9':
		return character - '0', true
	case character >= 'A' && character <= 'Z':
		return character - 'A' + 10, true
	case character >= 'a' && character <= 'z':
		return character - 'a' + 36, true
	default:
		return 0, false
	}
}
