package config

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func TestParseCredentialEventsKeys(t *testing.T) {
	t.Parallel()
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	keys, err := parseCredentialEventsKeys([]byte(`{"events-1":"` + key + `","events-2":"` + key + `"}`))
	if err != nil || len(keys) != 2 || len(keys["events-1"]) != 32 {
		t.Fatalf("keys = %v, %v", len(keys), err)
	}
	short := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 16))
	for name, contents := range map[string]string{
		"empty":      `{}`,
		"three keys": `{"a":"` + key + `","b":"` + key + `","c":"` + key + `"}`,
		"short key":  `{"events-1":"` + short + `"}`,
		"bad base64": `{"events-1":"!!!"}`,
		"bad key ID": `{"Events 1":"` + key + `"}`,
		"two docs":   `{"events-1":"` + key + `"}{}`,
		"not JSON":   `events-1`,
	} {
		if _, err := parseCredentialEventsKeys([]byte(contents)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
