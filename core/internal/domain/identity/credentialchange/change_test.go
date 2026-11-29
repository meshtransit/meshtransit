package credentialchange

import (
	"testing"
	"time"
)

func TestEventValidate(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	valid := Event{ID: "0b6f3c2e-5d1a-4c3e-9f2a-1d2e3f4a5b6c", Connector: "password",
		UserID: "1c7a9e2b-3d4f-4a5b-8c6d-7e8f9a0b1c2d", Kind: PasswordReset, ChangedAt: now.Add(-time.Minute)}
	if err := valid.Validate(now); err != nil {
		t.Fatalf("valid event refused: %v", err)
	}
	for name, change := range map[string]func(*Event){
		"no ID":         func(e *Event) { e.ID = "" },
		"upper-case ID": func(e *Event) { e.ID = "0B6F3C2E-5D1A-4C3E-9F2A-1D2E3F4A5B6C" },
		"bad user":      func(e *Event) { e.UserID = "ann" },
		"bad connector": func(e *Event) { e.Connector = "Password" },
		"unknown kind":  func(e *Event) { e.Kind = "email_changed" },
		"no time":       func(e *Event) { e.ChangedAt = time.Time{} },
		"in the future": func(e *Event) { e.ChangedAt = now.Add(MaximumFuture + time.Second) },
	} {
		event := valid
		change(&event)
		if err := event.Validate(now); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
