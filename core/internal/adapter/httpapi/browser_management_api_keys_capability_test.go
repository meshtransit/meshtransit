package httpapi

import (
	"net/http"
	"strings"
	"testing"
)

// TD-TEST-81: a Core that makes no keys (no manager, or no digest keyring)
// says api_keys false on both reads the Console takes its capabilities
// from, so the Console hides its API key page; one that does says true.
func TestBothCapabilityReadsReportWhetherThisCoreMakesKeys(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		manager APIKeyManager
		want    string
	}{
		"no manager":     {nil, `"api_keys":false`},
		"no keyring":     {&noKeyringStub{}, `"api_keys":false`},
		"with a keyring": {&apiKeyManagerStub{}, `"api_keys":true`},
	} {
		for _, path := range []string{AccountSessionPath, DeploymentCapabilitiesPath} {
			browser, _ := newBrowserManagementFixture(t)
			browser.management.apiKeyManager = test.manager
			response := &continuationStatusRecorder{loginHTTPRecorder: newLoginHTTPRecorder()}
			if err := browser.Handle(response, browserManagementReadRequest(t, path)); err != nil {
				t.Fatal(err)
			}
			if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), test.want) {
				t.Errorf("%s, %s: %d %s; want %s", name, path, response.Code, response.Body.String(), test.want)
			}
		}
	}
}
