package signin

import (
	"strings"
	"testing"
)

func TestDexSubjectMatchesDexVectors(t *testing.T) {
	t.Parallel()
	// Produced by Dex v2.45.1 server.genSubject.
	vectors := []struct{ upstream, connector, subject string }{
		{"100000000000000000000", "google-v1", "ChUxMDAwMDAwMDAwMDAwMDAwMDAwMDASCWdvb2dsZS12MQ"},
		{"f:1a2b3c4d-0000-4000-8000-000000000001:alice", "oidc-0123456789abcdef",
			"CixmOjFhMmIzYzRkLTAwMDAtNDAwMC04MDAwLTAwMDAwMDAwMDAwMTphbGljZRIVb2lkYy0wMTIzNDU2Nzg5YWJjZGVm"},
	}
	for _, vector := range vectors {
		if got := DexSubject(vector.upstream, vector.connector); got != vector.subject {
			t.Fatalf("DexSubject(%q, %q) = %q, want %q", vector.upstream, vector.connector, got, vector.subject)
		}
	}
	// A value of 128 bytes or more takes a two-byte length.
	long := strings.Repeat("a", 200)
	if got := DexSubject(long, "password"); !strings.HasPrefix(got, "CsgB") {
		t.Fatalf("long user ID encoded as %q", got[:8])
	}
}
