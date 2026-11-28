package apikey_test

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"meshtransit.net/core/internal/domain/identity/apikey"
)

func TestTokenGenerateParseAndRedact(t *testing.T) {
	t.Parallel()

	keyID, err := apikey.ParseID("01890f00-0000-7000-8000-000000000901")
	if err != nil {
		t.Fatalf("ParseID() error = %v", err)
	}
	token, err := apikey.GenerateToken(keyID)
	if err != nil {
		t.Fatalf("GenerateToken() error = %v", err)
	}
	encoded := token.Encoded()
	if !apikey.HasTokenPrefix(encoded) || len(encoded) != 79 {
		t.Fatalf("encoded length = %d, prefix match = %t", len(encoded), apikey.HasTokenPrefix(encoded))
	}
	parsed, err := apikey.ParseToken(encoded)
	if err != nil {
		t.Fatalf("ParseToken() error = %v", err)
	}
	if parsed.KeyID() != keyID || parsed.Encoded() != encoded {
		t.Fatal("round-trip token did not preserve identity or encoding")
	}
	prefix := parsed.DisplayPrefix()
	if !strings.HasPrefix(prefix, "mtak1_") || len(prefix) != 28 || !strings.HasPrefix(encoded, prefix+"_") {
		t.Fatalf("DisplayPrefix() = %q", prefix)
	}
	var logBuf bytes.Buffer
	slog.New(slog.NewJSONHandler(&logBuf, nil)).Info("token", "value", parsed)
	secretPart := strings.Split(encoded, "_")[2]
	if strings.Contains(fmt.Sprint(parsed), secretPart) ||
		strings.Contains(fmt.Sprintf("%#v", parsed), secretPart) ||
		strings.Contains(logBuf.String(), secretPart) {
		t.Fatal("token leaked secret through formatting or structured logging")
	}
}

func TestParseTokenRejectsInvalidInputs(t *testing.T) {
	t.Parallel()

	keyID, _ := apikey.ParseID("01890f00-0000-7000-8000-000000000902")
	valid, err := apikey.GenerateToken(keyID)
	if err != nil {
		t.Fatalf("GenerateToken() error = %v", err)
	}
	encoded := valid.Encoded()
	parts := strings.Split(encoded, "_")

	cases := []struct {
		name  string
		value string
	}{
		{name: "empty", value: ""},
		{name: "wrong prefix", value: "mtas1_" + parts[1] + "_" + parts[2] + "_" + parts[3]},
		{name: "extra segment", value: encoded + "_extra"},
		{name: "short key id", value: "mtak1_" + parts[1][:21] + "_" + parts[2] + "_" + parts[3]},
		{name: "short secret", value: "mtak1_" + parts[1] + "_" + parts[2][:42] + "_" + parts[3]},
		{name: "short checksum", value: "mtak1_" + parts[1] + "_" + parts[2] + "_" + parts[3][:5]},
		{name: "corrupted checksum", value: flipLastChar(encoded)},
		{name: "corrupted secret", value: "mtak1_" + parts[1] + "_" + flipLastChar(parts[2]) + "_" + parts[3]},
		{name: "corrupted key id", value: "mtak1_" + flipLastChar(parts[1]) + "_" + parts[2] + "_" + parts[3]},
		{name: "overflow key id", value: "mtak1_" + strings.Repeat("z", 22) + "_" + parts[2] + "_" + parts[3]},
		{name: "overflow secret", value: "mtak1_" + parts[1] + "_" + strings.Repeat("z", 43) + "_" + parts[3]},
		{name: "overflow checksum", value: "mtak1_" + parts[1] + "_" + parts[2] + "_" + strings.Repeat("z", 6)},
		{name: "non base62 char", value: "mtak1_" + parts[1] + "_" + "-" + parts[2][1:] + "_" + parts[3]},
		{name: "zero secret", value: "mtak1_" + parts[1] + "_" + strings.Repeat("0", 43) + "_" + parts[3]},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := apikey.ParseToken(tc.value); err == nil {
				t.Fatalf("ParseToken(%q) succeeded, want error", tc.value)
			}
		})
	}
}

func FuzzParseToken(f *testing.F) {
	keyID, err := apikey.ParseID("01890f00-0000-7000-8000-000000000903")
	if err != nil {
		f.Fatalf("ParseID() error = %v", err)
	}
	tok, err := apikey.GenerateToken(keyID)
	if err != nil {
		f.Fatalf("GenerateToken() error = %v", err)
	}
	f.Add(tok.Encoded())
	f.Add("mtak1_" + strings.Repeat("0", 22) + "_" + strings.Repeat("0", 43) + "_" + strings.Repeat("0", 6))
	f.Add("mtak1_" + strings.Repeat("z", 22) + "_" + strings.Repeat("z", 43) + "_" + strings.Repeat("z", 6))
	f.Fuzz(func(t *testing.T, raw string) {
		parsed, err := apikey.ParseToken(raw)
		if err != nil {
			return
		}
		if !parsed.IsValid() || parsed.Encoded() != raw {
			t.Fatalf("non-canonical accepted token %q -> %q", raw, parsed.Encoded())
		}
	})
}

func flipLastChar(value string) string {
	last := value[len(value)-1]
	replacement := byte('0')
	if last == '0' {
		replacement = '1'
	}
	return value[:len(value)-1] + string(replacement)
}
