package apikey_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"meshtransit.net/core/internal/domain/identity/apikey"
)

func TestKeyringMultiKeyVerifyAndRedaction(t *testing.T) {
	t.Parallel()

	key1 := mustDigestKey(t, "k1", 0x11)
	key2 := mustDigestKey(t, "k2", 0x22)
	key3 := mustDigestKey(t, "k3", 0x33)

	oldRing, err := apikey.NewKeyring(key1)
	if err != nil {
		t.Fatalf("NewKeyring(old) error = %v", err)
	}
	rotatedRing, err := apikey.NewKeyring(key3, key2, key1)
	if err != nil {
		t.Fatalf("NewKeyring(rotated) error = %v", err)
	}
	if rotatedRing.ActiveKeyID() != key3.ID() {
		t.Fatalf("ActiveKeyID() = %q, want k3", rotatedRing.ActiveKeyID())
	}

	id1, _ := apikey.ParseID("01890f00-0000-7000-8000-000000000910")
	id2, _ := apikey.ParseID("01890f00-0000-7000-8000-000000000911")
	tok1, _ := apikey.GenerateToken(id1)
	tok2, _ := apikey.GenerateToken(id2)

	digest1, err := oldRing.ActiveDigest(tok1)
	if err != nil {
		t.Fatalf("ActiveDigest(tok1) error = %v", err)
	}
	digest2, err := rotatedRing.ActiveDigest(tok2)
	if err != nil {
		t.Fatalf("ActiveDigest(tok2) error = %v", err)
	}
	if !rotatedRing.Verify(tok1, digest1) || !rotatedRing.Verify(tok2, digest2) {
		t.Fatal("rotated keyring failed to verify active or verify-only digest")
	}
	if rotatedRing.Verify(tok2, digest1) || oldRing.Verify(tok2, digest2) {
		t.Fatal("keyring accepted mismatched token or unknown key ID")
	}
}

func TestKeyringAndTokenRedaction(t *testing.T) {
	t.Parallel()

	key1 := mustDigestKey(t, "k1", 0x11)
	ring, err := apikey.NewKeyring(key1)
	if err != nil {
		t.Fatalf("NewKeyring() error = %v", err)
	}
	id1, _ := apikey.ParseID("01890f00-0000-7000-8000-000000000912")
	tok1, _ := apikey.GenerateToken(id1)
	digest1, _ := ring.ActiveDigest(tok1)
	var logBuf bytes.Buffer
	var nilRing *apikey.Keyring
	slog.New(slog.NewJSONHandler(&logBuf, nil)).Info("keys", "k", key1, "d", digest1, "r", ring, "nil", nilRing)
	if !strings.Contains(fmt.Sprint(key1), "REDACTED") ||
		!strings.Contains(fmt.Sprint(digest1), "REDACTED") ||
		!strings.Contains(fmt.Sprint(ring), "REDACTED") ||
		strings.Contains(logBuf.String(), "\x11") {
		t.Fatal("redaction check failed")
	}
	for _, value := range []any{tok1, key1, digest1, ring} {
		encoded, err := json.Marshal(value)
		if err != nil || string(encoded) != `"[REDACTED]"` {
			t.Fatalf("json.Marshal(%T) = (%q, %v), want \"[REDACTED]\"", value, encoded, err)
		}
	}
	if encoded, err := json.Marshal(nilRing); err != nil || string(encoded) != "null" {
		t.Fatalf("json.Marshal(nil *Keyring) = (%q, %v), want null", encoded, err)
	}
}

func TestKeyringRejectsUnsafeConfig(t *testing.T) {
	t.Parallel()

	key1 := mustDigestKey(t, "k1", 0x11)
	dupID := mustDigestKey(t, "k1", 0x22)
	dupMaterial := mustDigestKey(t, "k2", 0x11)

	if _, err := apikey.NewKeyring(apikey.DigestKey{}); err == nil {
		t.Fatal("expected error for zero active key")
	}
	if _, err := apikey.NewKeyring(key1, dupID); err == nil {
		t.Fatal("expected error for duplicate key ID")
	}
	if _, err := apikey.NewKeyring(key1, dupMaterial); err == nil {
		t.Fatal("expected error for duplicate key material")
	}
	if _, err := apikey.NewDigestKey(key1.ID(), make([]byte, 32)); err == nil {
		t.Fatal("expected error for all-zero key material")
	}
	if _, err := apikey.NewDigestKeyID("-bad"); err == nil {
		t.Fatal("expected error for invalid key ID")
	}
}

func mustDigestKey(t *testing.T, id string, fill byte) apikey.DigestKey {
	t.Helper()
	keyID, err := apikey.NewDigestKeyID(id)
	if err != nil {
		t.Fatalf("NewDigestKeyID(%q) error = %v", id, err)
	}
	material := bytes.Repeat([]byte{fill}, 32)
	key, err := apikey.NewDigestKey(keyID, material)
	if err != nil {
		t.Fatalf("NewDigestKey(%q) error = %v", id, err)
	}
	return key
}
