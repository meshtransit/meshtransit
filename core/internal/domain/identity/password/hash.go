package password

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"
)

// The Argon2id cost (design §11.4): 64 MiB, three passes, one lane. The
// broker bounds how many hashes run at once, so the memory stays bounded.
const (
	argonMemoryKiB = 64 * 1024
	argonTime      = 3
	argonThreads   = 1
	argonKeyBytes  = 32
	argonSaltBytes = 16
	pepperBytes    = 32
)

var (
	// ErrInvalidHash means a stored hash cannot be read.
	ErrInvalidHash = errors.New("invalid password hash")
	// ErrInvalidPepper means a pepper key is unusable.
	ErrInvalidPepper = errors.New("invalid password pepper")
	// ErrInvalidAccount means a hash was asked for without its account.
	ErrInvalidAccount = errors.New("password hash needs its account")
)

// Pepper is a secret key mixed into every password before it is hashed
// (HMAC-SHA256), so a stolen database alone cannot be cracked. Keys are
// never dropped: an old one still checks the passwords it hashed. It is
// handled by pointer and never formatted with its key.
type Pepper struct {
	ID  string
	key [pepperBytes]byte
}

// NewPepper takes a 32-byte key.
func NewPepper(id string, key []byte) (*Pepper, error) {
	if id == "" || len(id) > 64 || len(key) != pepperBytes {
		return nil, ErrInvalidPepper
	}
	pepper := &Pepper{ID: id}
	copy(pepper.key[:], key)
	return pepper, nil
}

// Clear wipes the key; the pepper checks nothing after.
func (pepper *Pepper) Clear() {
	if pepper != nil {
		clear(pepper.key[:])
	}
}

// String names the key only.
func (pepper *Pepper) String() string { return "password.Pepper(" + pepper.safeID() + ")" }

// GoString names the key only.
func (pepper *Pepper) GoString() string { return pepper.String() }

// Format names the key only, whatever the verb.
func (pepper *Pepper) Format(state fmt.State, _ rune) { _, _ = state.Write([]byte(pepper.String())) }

// LogValue names the key only.
func (pepper *Pepper) LogValue() slog.Value { return slog.StringValue(pepper.String()) }

func (pepper *Pepper) safeID() string {
	if pepper == nil {
		return ""
	}
	return pepper.ID
}

// prepare normalises a password (NFKC, NIST 800-63B), so the same password
// typed on any system gives the same bytes. It returns a new slice the
// caller clears when done: norm's Bytes hands back its input when it is
// already normal, which would wipe the caller's password. The capacity
// covers most expansions; a longer one regrows and leaves an uncleared
// partial copy (best-effort clearing only).
func prepare(password []byte) []byte {
	return norm.NFKC.Append(make([]byte, 0, 2*len(password)), password...)
}

// mixDomain versions the pepper step. The account joins it, so a hash
// made for one account never checks for another: a hash copied between
// rows (by someone able to write them) signs no one in.
const mixDomain = "meshpass/password/v2\x00"

func (pepper *Pepper) mix(password []byte, accountID string) []byte {
	prepared := prepare(password)
	defer clear(prepared)
	mac := hmac.New(sha256.New, pepper.key[:])
	mac.Write([]byte(mixDomain))
	mac.Write([]byte(accountID))
	mac.Write([]byte{0})
	mac.Write(prepared)
	return mac.Sum(nil)
}

// Hash returns the PHC string of password for one account under pepper.
func Hash(password []byte, pepper *Pepper, accountID string) (string, error) {
	if pepper == nil || pepper.ID == "" {
		return "", ErrInvalidPepper
	}
	if accountID == "" {
		return "", ErrInvalidAccount
	}
	salt := make([]byte, argonSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	mixed := pepper.mix(password, accountID)
	defer clear(mixed)
	key := argon2.IDKey(mixed, salt, argonTime, argonMemoryKiB, argonThreads, argonKeyBytes)
	return encodePHC(salt, key), nil
}

func encodePHC(salt, key []byte) string {
	encoding := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemoryKiB, argonTime, argonThreads,
		encoding.EncodeToString(salt), encoding.EncodeToString(key))
}

type phc struct {
	memory  uint32
	time    uint32
	threads uint8
	salt    []byte
	key     []byte
}

// parsePHC reads a hash exactly as Hash writes it. The cost may be lower
// than today's (an older hash) but never higher: a tampered row must not
// make one check take more memory or time than the broker plans for.
func parsePHC(encoded string) (phc, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" ||
		parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return phc{}, ErrInvalidHash
	}
	var parsed phc
	if !parseCost(parts[3], &parsed) {
		return phc{}, ErrInvalidHash
	}
	var err error
	if parsed.salt, err = base64.RawStdEncoding.Strict().DecodeString(parts[4]); err != nil || len(parsed.salt) < 16 {
		return phc{}, ErrInvalidHash
	}
	if parsed.key, err = base64.RawStdEncoding.Strict().DecodeString(parts[5]); err != nil ||
		len(parsed.key) != argonKeyBytes {
		return phc{}, ErrInvalidHash
	}
	return parsed, nil
}

func parseCost(field string, parsed *phc) bool {
	values := strings.Split(field, ",")
	if len(values) != 3 {
		return false
	}
	numbers := make([]uint64, 3)
	for index, prefix := range []string{"m=", "t=", "p="} {
		text, ok := strings.CutPrefix(values[index], prefix)
		number, err := strconv.ParseUint(text, 10, 32)
		if !ok || err != nil || strconv.FormatUint(number, 10) != text {
			return false
		}
		numbers[index] = number
	}
	if numbers[0] < 8*1024 || numbers[0] > argonMemoryKiB || numbers[1] < 1 || numbers[1] > 2*argonTime ||
		numbers[2] < 1 || numbers[2] > 4 {
		return false
	}
	// #nosec G115 -- each value is bounded just above (m ≤ 64 MiB, t ≤ 6, p ≤ 4).
	parsed.memory, parsed.time, parsed.threads = uint32(numbers[0]), uint32(numbers[1]), uint8(numbers[2])
	return true
}

// Verify reports whether password matches encoded for the account under
// pepper, in time that does not depend on where they differ. Without a
// usable pepper it still runs a full check (on the dummy hash) before
// refusing, so the answer time says nothing.
func Verify(encoded string, password []byte, pepper *Pepper, accountID string) (bool, error) {
	parsed, err := parsePHC(encoded)
	if err != nil {
		return false, err
	}
	usable := pepper != nil && pepper.ID != ""
	if !usable {
		pepper, parsed = dummyPepper, dummyPHC
	}
	mixed := pepper.mix(password, accountID)
	defer clear(mixed)
	key := argon2.IDKey(mixed, parsed.salt, parsed.time, parsed.memory, parsed.threads, argonKeyBytes)
	if !usable {
		return false, ErrInvalidPepper
	}
	return subtle.ConstantTimeCompare(key, parsed.key) == 1, nil
}

// NeedsRehash reports a hash made with another cost or pepper key.
func NeedsRehash(encoded, pepperID, currentPepperID string) bool {
	parsed, err := parsePHC(encoded)
	return err != nil || pepperID != currentPepperID || parsed.memory != argonMemoryKiB || parsed.time != argonTime ||
		parsed.threads != argonThreads
}

// dummyHash is a valid hash of no real password, at today's cost: checking
// an unknown email against it costs what a real check costs, so the answer
// time says nothing.
var (
	dummyHash   = encodePHC(bytes.Repeat([]byte{0}, argonSaltBytes), bytes.Repeat([]byte{0}, argonKeyBytes))
	dummyPHC, _ = parsePHC(dummyHash)
	dummyPepper = &Pepper{ID: "dummy"}
)

// DummyHash returns the dummy hash.
func DummyHash() string { return dummyHash }
