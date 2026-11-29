package postgres

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"meshtransit.net/core/internal/domain/identity"
	"meshtransit.net/core/internal/domain/identity/apikey"
)

func TestAPIKeyDatabaseError(t *testing.T) {
	t.Parallel()
	for code, want := range map[string]error{
		"42501": apikey.ErrNotFound, "P0002": apikey.ErrNotFound, "MTM02": apikey.ErrForbidden,
		"MTA21": apikey.ErrLimitReached, "MTA22": apikey.ErrEnded,
		"22023": apikey.ErrInvalid, "23514": apikey.ErrInvalid, "40P01": apikey.ErrUnavailable,
	} {
		if got := apiKeyDatabaseError(&pgconn.PgError{Code: code}); !errors.Is(got, want) {
			t.Errorf("SQLSTATE %s = %v, want %v", code, got, want)
		}
	}
	if got := apiKeyDatabaseError(pgx.ErrNoRows); !errors.Is(got, apikey.ErrNotFound) {
		t.Errorf("no rows = %v, want ErrNotFound", got)
	}
}

func apiKeyTestDocument(id, state string) string {
	return fmt.Sprintf(`{"id":%q,"session_id":"01890f00-0000-7000-8000-000000000b02",`+
		`"workspace_id":"01890f00-0000-7000-8000-000000000101","principal_id":"01890f00-0000-7000-8000-000000000011",`+
		`"name":"ci","created_at":"2026-11-28T09:00:00.123456+00:00","last_used_at":null,`+
		`"expires_at":"2027-02-26T09:00:00.123456+00:00","ended_at":null,"end_reason":null,"state":%q,`+
		`"access":"read_write"}`, id, state)
}

func TestDecodeAPIKeyDocuments(t *testing.T) {
	t.Parallel()
	const id = "01890f00-0000-7000-8000-000000000b01"
	key, err := decodeSingleAPIKey(`{"key":` + apiKeyTestDocument(id, "active") + `}`)
	if err != nil || key.ID.String() != id || key.State != apikey.StateActive {
		t.Fatalf("decodeSingleAPIKey() = %+v, %v", key, err)
	}
	if days, exact := key.LifetimeDays(); !exact || days != 90 {
		t.Fatalf("lifetime = %d (exact %v), want 90 days", days, exact)
	}
	for name, encoded := range map[string]string{
		"unknown field":  `{"key":` + strings.TrimSuffix(apiKeyTestDocument(id, "active"), "}") + `,"token":"x"}}`,
		"unknown state":  `{"key":` + apiKeyTestDocument(id, "suspended") + `}`,
		"unknown access": `{"key":` + strings.Replace(apiKeyTestDocument(id, "active"), `"read_write"`, `"admin"`, 1) + `}`,
		"no access":      `{"key":` + strings.Replace(apiKeyTestDocument(id, "active"), `,"access":"read_write"`, "", 1) + `}`,
		"trailing data":  `{"key":` + apiKeyTestDocument(id, "active") + `} {}`,
		"bad id":         `{"key":` + apiKeyTestDocument("not-a-uuid", "active") + `}`,
	} {
		if _, err := decodeSingleAPIKey(encoded); !errors.Is(err, apikey.ErrUnavailable) ||
			!errors.Is(err, errAPIKeyDocument) {
			t.Errorf("%s: error = %v, want a corrupt-document server fault", name, err)
		}
	}
}

func TestDecodeAPIKeyPage(t *testing.T) {
	t.Parallel()
	first := apiKeyTestDocument("01890f00-0000-7000-8000-000000000b01", "active")
	second := apiKeyTestDocument("01890f00-0000-7000-8000-000000000b03", "revoked")
	page, err := decodeAPIKeyPage(`{"workspace_id":"01890f00-0000-7000-8000-000000000101",`+
		`"principal_id":"01890f00-0000-7000-8000-000000000011","keys":[`+first+`,`+second+`],"has_more":true}`, 2)
	if err != nil || len(page.Keys) != 2 || page.Next == nil || page.Next.ID != page.Keys[1].ID {
		t.Fatalf("decodeAPIKeyPage() = %+v, %v", page, err)
	}
	last, err := decodeAPIKeyPage(`{"workspace_id":"x","principal_id":"y","keys":[`+first+`],"has_more":false}`, 2)
	if err != nil || last.Next != nil {
		t.Fatalf("last page = %+v, %v", last, err)
	}
	for name, encoded := range map[string]string{
		"short page with more": `{"workspace_id":"x","principal_id":"y","keys":[` + first + `],"has_more":true}`,
		"missing has_more":     `{"workspace_id":"x","principal_id":"y","keys":[]}`,
		"null keys":            `{"workspace_id":"x","principal_id":"y","keys":null,"has_more":false}`,
	} {
		if _, err := decodeAPIKeyPage(encoded, 2); !errors.Is(err, apikey.ErrUnavailable) {
			t.Errorf("%s: error = %v, want a server fault", name, err)
		}
	}
}

func TestNewAPIKeyManagementStoreNeedsTheRuntimePool(t *testing.T) {
	t.Parallel()
	if _, err := NewAPIKeyManagementStore(nil, AccountSessionOptions{}); !errors.Is(err, apikey.ErrInvalid) {
		t.Fatalf("NewAPIKeyManagementStore(nil) error = %v", err)
	}
}

func TestCheckAPIKeyPageRefusesForeignKeys(t *testing.T) {
	t.Parallel()
	page, err := decodeAPIKeyPage(`{"workspace_id":"x","principal_id":"y","keys":[`+
		apiKeyTestDocument("01890f00-0000-7000-8000-000000000b01", "active")+`],"has_more":false}`, 2)
	if err != nil {
		t.Fatal(err)
	}
	key := page.Keys[0]
	if err := checkAPIKeyPage(page, key.WorkspaceID, key.PrincipalID); err != nil {
		t.Fatalf("own page refused: %v", err)
	}
	other, _ := identity.ParsePrincipalID("01890f00-0000-7000-8000-000000000099")
	if err := checkAPIKeyPage(page, key.WorkspaceID, other); !errors.Is(err, errAPIKeyDocument) {
		t.Fatalf("another person's key accepted: %v", err)
	}
}

func TestNewAPIKeyCountStoreNeedsTheWorkerPool(t *testing.T) {
	t.Parallel()
	if _, err := NewAPIKeyCountStore(nil); !errors.Is(err, ErrAPIKeyCount) {
		t.Fatalf("NewAPIKeyCountStore(nil) error = %v", err)
	}
	if _, err := NewAPIKeyCountStore(&Pool{role: PoolRoleRuntime}); !errors.Is(err, ErrAPIKeyCount) {
		t.Fatalf("NewAPIKeyCountStore(runtime pool) error = %v", err)
	}
}
