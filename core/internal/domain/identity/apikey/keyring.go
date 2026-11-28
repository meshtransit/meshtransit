package apikey

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"log/slog"
	"strings"
)

const (
	// DigestAlgorithmHMACSHA256V1 identifies the durable API key verifier algorithm.
	DigestAlgorithmHMACSHA256V1 = "hmac-sha256-v1"
	digestDomain                = "meshtransit/api-key-token/v1\x00"
	digestKeyBytes              = 32
	digestBytes                 = sha256.Size
	maximumVerifyOnlyKeys       = 64
)

var (
	// ErrInvalidDigestKey reports malformed HMAC key identity or material.
	ErrInvalidDigestKey = errors.New("api key: invalid digest key")
	// ErrInvalidDigest reports malformed durable API key verifier evidence.
	ErrInvalidDigest = errors.New("api key: invalid digest")
	// ErrInvalidKeyring reports an unsafe active or verify-only key configuration.
	ErrInvalidKeyring = errors.New("api key: invalid digest keyring")
)

// DigestKeyID is the public version identifier of one API key HMAC key.
type DigestKeyID struct{ value string }

// NewDigestKeyID validates a bounded durable digest key identifier.
func NewDigestKeyID(value string) (DigestKeyID, error) {
	if len(value) == 0 || len(value) > 128 || strings.TrimSpace(value) != value ||
		!isASCIIAlphaNumeric(value[0]) {
		return DigestKeyID{}, ErrInvalidDigestKey
	}
	for index := 1; index < len(value); index++ {
		character := value[index]
		if !isASCIIAlphaNumeric(character) && character != '.' && character != '_' &&
			character != ':' && character != '-' {
			return DigestKeyID{}, ErrInvalidDigestKey
		}
	}
	return DigestKeyID{value: value}, nil
}

// String returns the non-secret durable key identifier.
func (id DigestKeyID) String() string { return id.value }

// IsValid reports whether the key identifier is canonical.
func (id DigestKeyID) IsValid() bool {
	validated, err := NewDigestKeyID(id.value)
	return err == nil && validated == id
}

// DigestKey holds one 256-bit HMAC key and always formats as redacted.
type DigestKey struct {
	id       DigestKeyID
	material [digestKeyBytes]byte
}

// NewDigestKey validates and copies exactly 256 bits of non-zero HMAC key material.
func NewDigestKey(id DigestKeyID, material []byte) (DigestKey, error) {
	if !id.IsValid() || len(material) != digestKeyBytes {
		return DigestKey{}, ErrInvalidDigestKey
	}
	key := DigestKey{id: id}
	copy(key.material[:], material)
	if key.material == ([digestKeyBytes]byte{}) {
		return DigestKey{}, ErrInvalidDigestKey
	}
	return key, nil
}

// ID returns the public key version identifier.
func (key DigestKey) ID() DigestKeyID { return key.id }

// String prevents accidental key disclosure.
func (DigestKey) String() string { return "[REDACTED]" }

// GoString prevents accidental detailed key disclosure.
func (DigestKey) GoString() string { return "apikey.DigestKey([REDACTED])" }

// LogValue prevents accidental structured-log key disclosure.
func (DigestKey) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

// MarshalText prevents accidental key disclosure during text marshaling.
func (DigestKey) MarshalText() ([]byte, error) { return []byte("[REDACTED]"), nil }

// MarshalJSON prevents accidental key disclosure during JSON marshaling.
func (DigestKey) MarshalJSON() ([]byte, error) { return []byte(`"[REDACTED]"`), nil }

func (key DigestKey) isValid() bool {
	return key.id.IsValid() && key.material != ([digestKeyBytes]byte{})
}

// Digest is the secret-safe versioned verifier persisted with an API key session.
type Digest struct {
	keyID DigestKeyID
	value [digestBytes]byte
}

// NewDigest validates verifier evidence loaded from durable storage.
func NewDigest(keyID DigestKeyID, value [digestBytes]byte) (Digest, error) {
	if !keyID.IsValid() || value == ([digestBytes]byte{}) {
		return Digest{}, ErrInvalidDigest
	}
	return Digest{keyID: keyID, value: value}, nil
}

// Algorithm returns the fixed durable digest algorithm.
func (Digest) Algorithm() string { return DigestAlgorithmHMACSHA256V1 }

// KeyID returns the public digest key version identifier.
func (digest Digest) KeyID() DigestKeyID { return digest.keyID }

// Bytes returns a defensive copy for the persistence boundary.
func (digest Digest) Bytes() [digestBytes]byte { return digest.value }

// IsValid reports whether digest evidence is safe to verify.
func (digest Digest) IsValid() bool {
	return digest.keyID.IsValid() && digest.value != ([digestBytes]byte{})
}

// String prevents accidental verifier disclosure.
func (Digest) String() string { return "[REDACTED]" }

// GoString prevents accidental detailed verifier disclosure.
func (Digest) GoString() string { return "apikey.Digest([REDACTED])" }

// LogValue prevents accidental structured-log verifier disclosure.
func (Digest) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

// MarshalText prevents accidental verifier disclosure during text marshaling.
func (Digest) MarshalText() ([]byte, error) { return []byte("[REDACTED]"), nil }

// MarshalJSON prevents accidental verifier disclosure during JSON marshaling.
func (Digest) MarshalJSON() ([]byte, error) { return []byte(`"[REDACTED]"`), nil }

// Keyring holds one active issuance key and N verify-only rotation keys.
type Keyring struct {
	active DigestKey
	keys   map[DigestKeyID]DigestKey
}

// NewKeyring constructs an immutable multi-key HMAC verifier ring.
func NewKeyring(active DigestKey, verifyOnly ...DigestKey) (*Keyring, error) {
	if !active.isValid() || len(verifyOnly) > maximumVerifyOnlyKeys {
		return nil, ErrInvalidKeyring
	}
	keys := make(map[DigestKeyID]DigestKey, 1+len(verifyOnly))
	seen := make([]DigestKey, 0, 1+len(verifyOnly))
	keys[active.id] = active
	seen = append(seen, active)
	for _, candidate := range verifyOnly {
		if !candidate.isValid() {
			return nil, ErrInvalidKeyring
		}
		if _, duplicate := keys[candidate.id]; duplicate {
			return nil, ErrInvalidKeyring
		}
		for _, existing := range seen {
			if hmac.Equal(candidate.material[:], existing.material[:]) {
				return nil, ErrInvalidKeyring
			}
		}
		keys[candidate.id] = candidate
		seen = append(seen, candidate)
	}
	return &Keyring{active: active, keys: keys}, nil
}

// ActiveKeyID returns the public ID of the active issuance key.
func (keyring *Keyring) ActiveKeyID() DigestKeyID {
	if keyring == nil {
		return DigestKeyID{}
	}
	return keyring.active.id
}

// IsValid reports whether the keyring holds a valid active key and index.
func (keyring *Keyring) IsValid() bool {
	if keyring == nil || !keyring.active.isValid() || len(keyring.keys) == 0 ||
		len(keyring.keys) > 1+maximumVerifyOnlyKeys {
		return false
	}
	indexed, ok := keyring.keys[keyring.active.id]
	return ok && indexed.id == keyring.active.id &&
		hmac.Equal(indexed.material[:], keyring.active.material[:])
}

// ActiveDigest computes issuance verifier evidence under the active key only.
func (keyring *Keyring) ActiveDigest(token Token) (Digest, error) {
	if !keyring.IsValid() {
		return Digest{}, ErrInvalidKeyring
	}
	return digestToken(keyring.active, token)
}

// Verify checks token against stored verifier evidence using the exact key ID
// recorded on the row, in constant time.
func (keyring *Keyring) Verify(token Token, stored Digest) bool {
	if !keyring.IsValid() || !token.IsValid() || !stored.IsValid() {
		return false
	}
	key, ok := keyring.keys[stored.KeyID()]
	if !ok || !key.isValid() {
		return false
	}
	computed, err := digestToken(key, token)
	if err != nil {
		return false
	}
	computedBytes := computed.Bytes()
	storedBytes := stored.Bytes()
	return hmac.Equal(computedBytes[:], storedBytes[:])
}

// String prevents accidental resident-key disclosure and is nil-safe.
func (*Keyring) String() string { return "[REDACTED]" }

// GoString prevents accidental detailed resident-key disclosure and is nil-safe.
func (*Keyring) GoString() string { return "apikey.Keyring([REDACTED])" }

// LogValue prevents accidental structured-log resident-key disclosure and is nil-safe.
func (*Keyring) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

// MarshalText prevents accidental resident-key disclosure during text marshaling.
func (*Keyring) MarshalText() ([]byte, error) { return []byte("[REDACTED]"), nil }

// MarshalJSON prevents accidental resident-key disclosure during JSON marshaling.
func (*Keyring) MarshalJSON() ([]byte, error) { return []byte(`"[REDACTED]"`), nil }

func digestToken(key DigestKey, token Token) (Digest, error) {
	if !key.isValid() {
		return Digest{}, ErrInvalidDigestKey
	}
	keyIDBytesValue, secret, err := token.digestInput()
	if err != nil {
		return Digest{}, ErrInvalidDigest
	}
	mac := hmac.New(sha256.New, key.material[:])
	_, _ = mac.Write([]byte(digestDomain))
	_, _ = mac.Write(keyIDBytesValue[:])
	_, _ = mac.Write(secret[:])
	var value [digestBytes]byte
	copy(value[:], mac.Sum(nil))
	return NewDigest(key.id, value)
}

func isASCIIAlphaNumeric(character byte) bool {
	return character >= 'a' && character <= 'z' ||
		character >= 'A' && character <= 'Z' ||
		character >= '0' && character <= '9'
}
