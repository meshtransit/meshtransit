package entitlement

import (
	"errors"
	"testing"
)

// api_keys is accepted (schema 333) beside the Cloud capabilities, sorted
// and once; an unknown capability still refuses the entitlement whole.
func TestParseCapabilitiesAcceptsAPIKeys(t *testing.T) {
	t.Parallel()
	got, err := parseCapabilities([]string{"api_keys", "cloud_billing", "platform_operations"})
	if err != nil || len(got) != 3 || got[0] != CapabilityAPIKeys {
		t.Fatalf("parseCapabilities = %v, %v", got, err)
	}
	for _, values := range [][]string{{"cloud_billing", "api_keys"}, {"api_keys", "api_keys"}, {"api_key"}} {
		if _, err := parseCapabilities(values); !errors.Is(err, ErrInvalid) {
			t.Errorf("parseCapabilities(%v) error = %v, want ErrInvalid", values, err)
		}
	}
}
