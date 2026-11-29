package password

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestParseEmail(t *testing.T) {
	t.Parallel()
	for raw, want := range map[string]string{
		"Ann@Example.COM":      "ann@example.com",
		"  bob+vpn@x.test ":    "bob+vpn@x.test",
		"c.d@Bücher.example":   "c.d@xn--bcher-kva.example",
		"e@ÜBER.example":       "e@xn--ber-goa.example",
		"First.Last@sub.x.org": "first.last@sub.x.org",
	} {
		email, err := ParseEmail(raw)
		if err != nil || email.Normalized != want {
			t.Errorf("%q: %+v, %v; want %s", raw, email, err, want)
		}
	}
	for _, raw := range []string{"", "a", "@x.test", "a@", "a@@x.test", "a@b", "a b@x.test", "\"a\"@x.test",
		"ánn@x.test", ".a@x.test", "a.@x.test", "a..b@x.test", "a\x00@x.test", strings.Repeat("a", 65) + "@x.test",
		"a@" + strings.Repeat("x", 320) + ".test", "a@x..test", "a@" + strings.Repeat("x", 70) + ".test",
		"a@1.2.3.4", "a@.x.test"} {
		if _, err := ParseEmail(raw); !errors.Is(err, ErrInvalidEmail) {
			t.Errorf("%q accepted", raw)
		}
	}
}

type fixedBreached map[string]bool

func (breached fixedBreached) Contains(password []byte) bool { return breached[string(password)] }

func TestPolicy(t *testing.T) {
	t.Parallel()
	email, _ := ParseEmail("annette@x.test")
	policy := Policy{MinimumLength: DefaultMinimumLength, Breached: fixedBreached{"exposed-pass-2026": true}}
	if mail, _ := ParseEmail("c@Bücher.example"); mail.Address != "c@xn--bcher-kva.example" {
		t.Errorf("mail address keeps the Unicode domain: %q", mail.Address)
	}
	if err := policy.Check([]byte("correct horse battery"), email, "Ann Lee"); err != nil {
		t.Fatalf("a good password refused: %v", err)
	}
	for password, want := range map[string]error{
		"short":                     ErrTooShort,
		strings.Repeat("a", 129):    ErrTooLong,
		"Password1234":              ErrCommon,
		"exposed-pass-2026":         ErrCommon,
		"my-annette-secret":         ErrPersonal,
		"\xff\xfe invalid utf8 pwd": ErrEncoding,
		"annette-secret-x":          ErrPersonal,
		"my-lee2-and-more":          nil,
	} {
		if err := policy.Check([]byte(password), email, "Annette Lee"); !errors.Is(err, want) {
			t.Errorf("%q: %v, want %v", password, err, want)
		}
	}
	if err := policy.Check([]byte("lee-is-a-good-name"), email, "Ann Lee"); !errors.Is(err, ErrPersonal) && err != nil {
		t.Errorf("a short name (under 4 letters) blocked a password: %v", err)
	}
	if err := (Policy{MinimumLength: 4, Breached: fixedBreached{}}).Check([]byte("anything goes"), email, ""); !errors.Is(err, ErrBadPolicy) {
		t.Errorf("a minimum under the floor was accepted: %v", err)
	}
}

func TestHashVerifyAndRehash(t *testing.T) {
	t.Parallel()
	pepper, err := NewPepper("pepper-1", bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	other, _ := NewPepper("pepper-2", bytes.Repeat([]byte{8}, 32))
	if text := fmt.Sprintf("%v %+v %#v %s", pepper, pepper, pepper, pepper); strings.Contains(text, "7 7") ||
		strings.Contains(text, "\x07") || !strings.Contains(text, "pepper-1") {
		t.Fatalf("the pepper key was formatted: %s", text)
	}
	// The same password in NFC and NFD (and a compatibility form) is one
	// password.
	nfc, _ := Hash([]byte("caf\u00e9 correct horse"), pepper, "acct-a")
	if ok, err := Verify(nfc, []byte("cafe\u0301 correct horse"), pepper, "acct-a"); err != nil || !ok {
		t.Fatalf("NFD did not match NFC: %v", err)
	}
	if _, err := Verify(nfc, []byte("x"), nil, "acct-a"); !errors.Is(err, ErrInvalidPepper) {
		t.Fatalf("a missing pepper was not refused: %v", err)
	}
	encoded, err := Hash([]byte("correct horse battery"), pepper, "acct-a")
	if err != nil || !strings.HasPrefix(encoded, "$argon2id$v=19$m=65536,t=3,p=1$") {
		t.Fatalf("hash = %q, %v", encoded, err)
	}
	if ok, err := Verify(encoded, []byte("correct horse battery"), pepper, "acct-a"); err != nil || !ok {
		t.Fatalf("right password refused: %v", err)
	}
	if ok, _ := Verify(encoded, []byte("correct horse batterz"), pepper, "acct-a"); ok {
		t.Fatal("wrong password accepted")
	}
	if ok, _ := Verify(encoded, []byte("correct horse battery"), pepper, "acct-b"); ok {
		t.Error("a hash made for one account checked for another")
	}
	if _, err := Hash([]byte("correct horse battery"), pepper, ""); !errors.Is(err, ErrInvalidAccount) {
		t.Error("a hash without its account was made")
	}
	if ok, _ := Verify(encoded, []byte("correct horse battery"), other, "acct-a"); ok {
		t.Fatal("another pepper accepted the password")
	}
	if NeedsRehash(encoded, "pepper-1", "pepper-1") || !NeedsRehash(encoded, "pepper-1", "pepper-2") {
		t.Fatal("rehash decision wrong")
	}
	if ok, err := Verify(DummyHash(), []byte("anything"), pepper, "acct-a"); err != nil || ok {
		t.Fatalf("dummy hash: %v, %v", ok, err)
	}
	for _, broken := range []string{"", "$argon2i$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAA",
		"$argon2id$v=19$m=1,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=65536,t=3,p=1$AAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=262144,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=65536,t=10,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=65536,t=3,p=1junk$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=065536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"} {
		if _, err := Verify(broken, []byte("x"), pepper, "acct-a"); !errors.Is(err, ErrInvalidHash) {
			t.Errorf("%q verified", broken)
		}
	}
	if _, err := NewPepper("p", []byte("short")); !errors.Is(err, ErrInvalidPepper) {
		t.Error("short pepper accepted")
	}
}

func TestTokens(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{7}, 32)
	token, err := NewToken()
	if err != nil || len(token) != 43 || !ValidToken(token) {
		t.Fatalf("token %q, %v", token, err)
	}
	digest, err := KeyedDigest(key, PurposeEmailLink, token)
	again, againErr := KeyedDigest(key, PurposeEmailLink, token)
	if err != nil || againErr != nil || again != digest {
		t.Fatal("the digest of a token is not stable")
	}
	// Another purpose, another key, or a bare hash never matches.
	login, _ := KeyedDigest(key, PurposeLoginCode, token)
	otherKey, _ := KeyedDigest(bytes.Repeat([]byte{8}, 32), PurposeEmailLink, token)
	raw, _ := base64.RawURLEncoding.DecodeString(token)
	if login == digest || otherKey == digest || sha256.Sum256(raw) == digest {
		t.Fatal("a digest matches another purpose, key or a bare hash")
	}
	if _, err := KeyedDigest(key[:16], PurposeEmailLink, token); err == nil {
		t.Fatal("a short key was accepted")
	}
	other, _ := NewToken()
	if other == token {
		t.Fatal("two tokens are equal")
	}
	for _, bad := range []string{"", "short", token + "A", strings.Replace(token, token[:1], "+", 1),
		token[:10] + "\n" + token[10:]} {
		if _, err := KeyedDigest(key, PurposeEmailLink, bad); !errors.Is(err, ErrInvalidToken) || ValidToken(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

// The callers keep using a password after these run (a policy check, then a
// hash; a check, then a rehash), so none of them may touch its bytes.
func TestPasswordBytesLeftIntact(t *testing.T) {
	pepper, err := NewPepper("p1", bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	for _, typed := range []string{"plain-ascii-password", "Ｆｕｌｌｗｉｄｔｈ-pass-123", "café-normal-form"} {
		secret := []byte(typed)
		policy := Policy{MinimumLength: FloorMinimumLength, Breached: noneBreached{}}
		_ = policy.Check(secret, Email{Normalized: "ann@x.test"}, "Ann")
		encoded, err := Hash(secret, pepper, "acct-a")
		if err != nil || string(secret) != typed {
			t.Fatalf("%q: hash changed the input (%q), %v", typed, secret, err)
		}
		if matched, err := Verify(encoded, secret, pepper, "acct-a"); err != nil || !matched || string(secret) != typed {
			t.Fatalf("%q: verify %v %v, input %q", typed, matched, err, secret)
		}
	}
}

type noneBreached struct{}

func (noneBreached) Contains([]byte) bool { return false }

func TestAccountIDFor(t *testing.T) {
	t.Parallel()
	first := AccountIDFor(bytes.Repeat([]byte{1}, 32))
	// Known answer (computed independently); the store derives the same.
	if first != "156cef43-a6f2-474f-8544-f7ef3265d496" {
		t.Fatalf("account ID derivation changed: %s", first)
	}
	if len(first) != 36 || first[14] != '4' || !strings.ContainsRune("89ab", rune(first[19])) ||
		first != AccountIDFor(bytes.Repeat([]byte{1}, 32)) || first == AccountIDFor(bytes.Repeat([]byte{2}, 32)) {
		t.Fatalf("account ID %q", first)
	}
}
