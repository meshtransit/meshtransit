package passwordweb

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
)

const keyBytes = 32

var errInvalidKeys = errors.New("passwordweb: invalid keys")

// Keys are the page secrets, each 32 bytes and distinct: CSRF proofs, the
// digests that key throttles and mail caps (never a raw email or address in
// the database), and the mail payload cipher.
type Keys struct {
	CSRF   []byte
	Digest []byte
	Mail   []byte
}

func (keys Keys) valid() bool {
	all := [][]byte{keys.CSRF, keys.Digest, keys.Mail}
	for index, key := range all {
		if len(key) != keyBytes {
			return false
		}
		for _, other := range all[:index] {
			if subtle.ConstantTimeCompare(key, other) == 1 {
				return false
			}
		}
	}
	return true
}

// Clear wipes the keys (a composition that fails after reading them).
func (keys Keys) Clear() {
	clear(keys.CSRF)
	clear(keys.Digest)
	clear(keys.Mail)
}

// digest is HMAC-SHA256 of purpose and value under key.
func digest(key []byte, purpose, value string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(purpose))
	mac.Write([]byte{0})
	mac.Write([]byte(value))
	return mac.Sum(nil)
}

// csrfProof binds a form to the browser (its binding cookie) and the page.
func (keys Keys) csrfProof(binding, page string) string {
	return base64.RawURLEncoding.EncodeToString(digest(keys.CSRF, "csrf/"+page, binding))
}

func (keys Keys) validProof(binding, page, proof string) bool {
	expected := keys.csrfProof(binding, page)
	return binding != "" && subtle.ConstantTimeCompare([]byte(expected), []byte(proof)) == 1
}

// mailPayload is what the mail worker needs to write one mail.
type mailPayload struct {
	Token     string `json:"t,omitempty"`
	Recipient string `json:"r"`
}

// sealMail encrypts a payload (AES-256-GCM, the recipient digest as
// associated data): nonce then ciphertext.
func sealMail(key, recipientDigest []byte, payload mailPayload) ([]byte, error) {
	plain, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, plain, recipientDigest), nil
}

// OpenMail decrypts a payload sealed for recipientDigest.
func OpenMail(key, recipientDigest, sealed []byte) (token, recipient string, err error) {
	aead, err := newAEAD(key)
	if err != nil {
		return "", "", err
	}
	if len(sealed) < aead.NonceSize() {
		return "", "", errInvalidKeys
	}
	plain, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], recipientDigest)
	if err != nil {
		return "", "", err
	}
	defer clear(plain)
	var payload mailPayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		return "", "", err
	}
	return payload.Token, payload.Recipient, nil
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != keyBytes {
		return nil, errInvalidKeys
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
