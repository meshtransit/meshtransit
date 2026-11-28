package postgres

import (
	"testing"

	"meshtransit.net/core/internal/domain/audit"
)

func TestAuditPageCredentials(t *testing.T) {
	t.Parallel()
	const event = "01890f00-0000-7000-8000-00000000e111"
	const key = "01890f00-0000-7000-8000-00000000e101"
	page := func(credentials map[string]auditCredentialRecord) auditHistoryPageRecord {
		return auditHistoryPageRecord{Records: []audit.Record{{EventID: event}}, Credentials: credentials}
	}
	got, ok := auditPageCredentials(page(map[string]auditCredentialRecord{
		event: {Kind: "api_key", ID: key, Name: "ci"},
	}))
	if !ok || got[event].Name != "ci" || got[event].ID != key {
		t.Fatalf("valid credentials = %+v, %v", got, ok)
	}
	if empty, ok := auditPageCredentials(page(map[string]auditCredentialRecord{})); !ok || len(empty) != 0 {
		t.Fatalf("empty credentials = %+v, %v", empty, ok)
	}
	for name, credentials := range map[string]map[string]auditCredentialRecord{
		"event not on the page": {"01890f00-0000-7000-8000-00000000e199": {Kind: "api_key", ID: key, Name: "ci"}},
		"unknown kind":          {event: {Kind: "service_account", ID: key, Name: "ci"}},
		"non-canonical id":      {event: {Kind: "api_key", ID: "01890F00-0000-7000-8000-00000000E101", Name: "ci"}},
		"no name":               {event: {Kind: "api_key", ID: key}},
	} {
		if _, ok := auditPageCredentials(page(credentials)); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}
