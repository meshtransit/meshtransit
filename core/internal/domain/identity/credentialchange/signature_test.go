package credentialchange

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestSignAndVerify(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	current, next := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	keys := map[string][]byte{"events-1": current, "events-2": next}
	request := Request{KeyID: "events-1", Method: "POST", Path: Path,
		Deployment: "01890f00-0000-7000-8000-000000000001", Timestamp: now.Unix(), Body: []byte(`{"a":1}`)}
	signature, err := Sign(current, request)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(keys, request, signature, now); err != nil {
		t.Fatalf("a good signature failed: %v", err)
	}
	for name, change := range map[string]func(*Request){
		"another body":       func(r *Request) { r.Body = []byte(`{"a":2}`) },
		"another deployment": func(r *Request) { r.Deployment = "01890f00-0000-7000-8000-000000000002" },
		"another path":       func(r *Request) { r.Path = "/other" },
		"another key":        func(r *Request) { r.KeyID = "events-2" },
		"unknown key":        func(r *Request) { r.KeyID = "events-9" },
		"too old":            func(r *Request) { r.Timestamp = now.Add(-MaximumSkew - time.Second).Unix() },
		"too new":            func(r *Request) { r.Timestamp = now.Add(MaximumSkew + time.Second).Unix() },
	} {
		changed := request
		change(&changed)
		if err := Verify(keys, changed, signature, now); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, bad := range []string{"", "v1=", "v2=" + signature[3:], signature + "00", "v1=zz"} {
		if err := Verify(keys, request, bad, now); !errors.Is(err, ErrSignature) {
			t.Errorf("signature %q accepted", bad)
		}
	}
	if _, err := Sign(current[:16], request); err == nil {
		t.Fatal("a short key signed")
	}
	if _, err := Sign(current, Request{KeyID: "Bad Key"}); err == nil {
		t.Fatal("a bad key ID signed")
	}
}
