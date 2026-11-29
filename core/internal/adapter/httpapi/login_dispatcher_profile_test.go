package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"meshtransit.net/api/openapi"
)

var consoleProfilePlaceholder = regexp.MustCompile(`\{([a-z_]+)\}`)

// consoleProfileSample fills a path's placeholders with values of the right
// kind: a public ID, a 12-digit display code, a 64-hex hash or an action. An
// unknown kind fails the test, so a new one is sampled on purpose.
func consoleProfileSample(t *testing.T, path string) string {
	t.Helper()
	return consoleProfilePlaceholder.ReplaceAllStringFunc(path, func(placeholder string) string {
		name := strings.Trim(placeholder, "{}")
		switch {
		case strings.HasSuffix(name, "_code"):
			return "604118203947"
		case strings.HasSuffix(name, "_hash"):
			return strings.Repeat("ab", 32)
		case strings.HasSuffix(name, "_action"):
			return "accept"
		case strings.HasSuffix(name, "_id"):
			return "01900000-0000-7000-8000-000000000001"
		default:
			t.Fatalf("no sample for placeholder %s in %s", placeholder, path)
			return ""
		}
	})
}

// Every /api/ operation of the Console profile reaches browser management
// through the login dispatcher: one missing from isBrowserManagementOperation
// answers 404 to the Console even though browser management serves it (the
// API key routes did, V1-80).
func TestEveryConsoleProfileAPIOperationIsDispatched(t *testing.T) {
	t.Parallel()
	document, err := openapi.ManagementDocument(openapi.ManagementProfileConsoleCookiePrivateV1)
	if err != nil {
		t.Fatal(err)
	}
	var contract struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(document, &contract); err != nil {
		t.Fatal(err)
	}
	checked := 0
	for path, methods := range contract.Paths {
		if !strings.HasPrefix(path, "/api/") {
			continue
		}
		for method := range methods {
			upper := strings.ToUpper(method)
			if upper != http.MethodGet && upper != http.MethodPost && upper != http.MethodPut &&
				upper != http.MethodPatch && upper != http.MethodDelete {
				continue
			}
			request := httptest.NewRequestWithContext(t.Context(), upper,
				"https://console.example.test"+consoleProfileSample(t, path), nil)
			checked++
			if !isBrowserManagementOperation(request) {
				t.Errorf("%s %s is not dispatched to browser management", upper, path)
			}
		}
	}
	if checked == 0 {
		t.Fatal("the profile has no /api/ operation; it was not read")
	}
	// A negative control: a path outside the profile is not dispatched.
	unknown := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
		"https://console.example.test/api/v1/workspaces/01900000-0000-7000-8000-000000000001/not-a-route", nil)
	if isBrowserManagementOperation(unknown) {
		t.Error("a path outside the Console profile is dispatched to browser management")
	}
}
