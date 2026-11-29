package credentialchange

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
)

// The broker signs each event it sends Core (design §17.1). The signed text
// names the key, the request, the deployment and the time, so a signature
// is good for one request to one deployment within the window.
const (
	// SignatureVersion prefixes the signature header value.
	SignatureVersion = "v1"
	// MaximumSkew bounds the age (and future) of a signed request.
	MaximumSkew = 5 * time.Minute
	// MaximumBodyBytes bounds an event request body.
	MaximumBodyBytes = 4 * 1024
	// MinimumKeyBytes is the shortest signing key accepted.
	MinimumKeyBytes = 32
	// Path is where Core receives events.
	Path = "/internal/v1/identity/credential-events"
)

var (
	// ErrSignature reports a request whose signature does not hold.
	ErrSignature = errors.New("credentialchange: bad signature")
	// ErrRefused reports an event Core will never apply as sent (the
	// broker retries and alerts; it never drops it).
	ErrRefused = errors.New("credentialchange: event refused")
)

// Request is the signed part of one event request.
type Request struct {
	KeyID      string
	Method     string
	Path       string
	Deployment string
	Timestamp  int64
	Body       []byte
}

func (request Request) material() []byte {
	var text strings.Builder
	for _, field := range []string{SignatureVersion, request.KeyID, request.Method, request.Path, request.Deployment,
		strconv.FormatInt(request.Timestamp, 10)} {
		text.WriteString(field)
		text.WriteByte('\n')
	}
	return append([]byte(text.String()), request.Body...)
}

// Sign returns the signature header value of request under key.
func Sign(key []byte, request Request) (string, error) {
	if len(key) < MinimumKeyBytes || !validKeyID(request.KeyID) {
		return "", ErrSignature
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(request.material())
	return SignatureVersion + "=" + hex.EncodeToString(mac.Sum(nil)), nil
}

// Verify checks a signature header value against the keys Core holds (the
// current and the next key, for rotation) and the request time against now.
func Verify(keys map[string][]byte, request Request, signature string, now time.Time) error {
	key, ok := keys[request.KeyID]
	sent := time.Unix(request.Timestamp, 0)
	if !ok || len(key) < MinimumKeyBytes || sent.Before(now.Add(-MaximumSkew)) || sent.After(now.Add(MaximumSkew)) {
		return ErrSignature
	}
	value, found := strings.CutPrefix(signature, SignatureVersion+"=")
	given, err := hex.DecodeString(value)
	if !found || err != nil || len(given) != sha256.Size {
		return ErrSignature
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(request.material())
	if !hmac.Equal(mac.Sum(nil), given) {
		return ErrSignature
	}
	return nil
}

// validKeyID accepts a short printable key name with no separator.
func validKeyID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, character := range id {
		lower, digit := character >= 'a' && character <= 'z', character >= '0' && character <= '9'
		if !lower && !digit && character != '-' {
			return false
		}
	}
	return true
}
