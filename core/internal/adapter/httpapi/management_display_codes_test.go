package httpapi

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"meshtransit.net/core/internal/domain/publicid"
)

type displayCodeStub struct {
	codes map[string]publicid.ID
	calls int
	err   error
}

func (stub *displayCodeStub) Resolve(_ context.Context, kind, code string) (publicid.ID, bool, error) {
	stub.calls++
	if stub.err != nil {
		return publicid.ID{}, false, stub.err
	}
	id, ok := stub.codes[kind+":"+code]
	return id, ok, nil
}

func TestDisplayCodeTranslatorRewritesWorkspaceAndNetwork(t *testing.T) {
	t.Parallel()
	ws, _ := publicid.Parse("01890f00-0000-7000-8000-000000000101")
	nw, _ := publicid.Parse("01890f00-0000-7000-8000-000000000203")
	stub := &displayCodeStub{codes: map[string]publicid.ID{"workspace:073438549244": ws, "network:111122223333": nw}}
	translator := newDisplayCodeTranslator(stub)
	request := httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/workspaces/073438549244/networks/111122223333/devices", nil)
	request.Header.Set("Authorization", "Bearer x")
	translated, err := translator.translate(request)
	if err != nil || translated.URL.Path != "/api/v1/workspaces/"+ws.String()+"/networks/"+nw.String()+"/devices" {
		t.Fatalf("translate = %v, %v", translated.URL.Path, err)
	}
	// Cached: a second request reads no store.
	if _, err := translator.translate(request); err != nil || stub.calls != 2 {
		t.Fatalf("second translate: %v, calls %d", err, stub.calls)
	}
	for name, path := range map[string]string{
		"a UUID":              "/api/v1/workspaces/" + ws.String() + "/audit-events",
		"eleven digits":       "/api/v1/workspaces/07343854924/audit-events",
		"another prefix":      "/auth/v1/workspaces/073438549244",
		"network not a child": "/api/v1/workspaces/073438549244/members/111122223333",
	} {
		probe := httptest.NewRequestWithContext(t.Context(), "GET", path, nil)
		probe.Header.Set("Authorization", "Bearer x")
		got, err := translator.translate(probe)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if name == "network not a child" {
			if got.URL.Path != "/api/v1/workspaces/"+ws.String()+"/members/111122223333" {
				t.Errorf("%s: %s", name, got.URL.Path)
			}
			continue
		}
		if got != probe {
			t.Errorf("%s was rewritten to %s", name, got.URL.Path)
		}
	}
}

func TestDisplayCodeTranslatorLeavesUnknownAndAnonymous(t *testing.T) {
	t.Parallel()
	stub := &displayCodeStub{codes: map[string]publicid.ID{}}
	translator := newDisplayCodeTranslator(stub)
	now := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	translator.now = func() time.Time { return now }
	anonymous := httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/workspaces/073438549244/audit-events", nil)
	if got, err := translator.translate(anonymous); err != nil || got != anonymous || stub.calls != 0 {
		t.Fatalf("an anonymous request was looked up: %v, calls %d", err, stub.calls)
	}
	unknown := anonymous.Clone(context.Background())
	unknown.Header.Set("Authorization", "Bearer x")
	// An unknown code routes like a tenant the caller may not see.
	for range 3 {
		got, err := translator.translate(unknown)
		if err != nil || got.URL.Path != "/api/v1/workspaces/"+unknownTenantID+"/audit-events" {
			t.Fatalf("unknown code = %v, %v", got.URL.Path, err)
		}
	}
	if stub.calls != 1 {
		t.Fatalf("an unknown code was looked up %d times within a minute", stub.calls)
	}
	now = now.Add(2 * time.Minute)
	_, _ = translator.translate(unknown)
	if stub.calls != 2 {
		t.Fatalf("an unknown code was not looked up again after a minute: %d", stub.calls)
	}
	options := httptest.NewRequestWithContext(t.Context(), "OPTIONS", "/api/v1/workspaces/123412341234/audit-events", nil)
	options.Header.Set("Authorization", "Bearer x")
	if got, _ := translator.translate(options); got != options || stub.calls != 2 {
		t.Fatalf("an OPTIONS request was looked up (calls %d)", stub.calls)
	}
	stub.err = errors.New("down")
	other := httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/workspaces/999999999999/audit-events", nil)
	other.Header.Set("Authorization", "Bearer x")
	if _, err := translator.translate(other); err == nil {
		t.Fatal("a failed lookup was not reported")
	}
}

// At most maxDisplayCodeLookups lookups run at once; the next is refused.
func TestDisplayCodeTranslatorBoundsLookups(t *testing.T) {
	t.Parallel()
	translator := newDisplayCodeTranslator(&displayCodeStub{})
	for range maxDisplayCodeLookups {
		translator.lookups <- struct{}{}
	}
	request := httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/workspaces/123412341234/audit-events", nil)
	request.Header.Set("Authorization", "Bearer x")
	if _, err := translator.translate(request); !errors.Is(err, errDisplayCodeBusy) {
		t.Fatalf("a lookup beyond the bound = %v, want busy", err)
	}
}
