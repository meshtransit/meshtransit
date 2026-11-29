package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
)

// The keys Core checks the identity broker's credential events with (design
// §17.1): a JSON file {"<key id>": "<base64 of 32+ bytes>"} with the current
// key and, while rotating, the next one. Accepted on api and all roles with
// the private login.
const (
	envBrokerEventsKeysFile          = "MESHTRANSIT_CREDENTIAL_EVENTS_KEYS_FILE"
	maximumCredentialEventsKeysBytes = 4 * 1024
	maximumCredentialEventsKeys      = 2
	minimumCredentialEventsKeyBytes  = 32
)

var credentialEventsKeyIDPattern = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)

var errCredentialEventsKeys = errors.New("invalid credential events keys")

// CredentialEventsConfig names the keys file; the keys are read at startup.
type CredentialEventsConfig struct {
	KeysFile string
}

func loadCredentialEventsConfig(lookup LookupFunc) (*CredentialEventsConfig, error) {
	path, present := lookup(envBrokerEventsKeysFile)
	if !present {
		return nil, nil
	}
	if validateFilePath(path) != nil {
		return nil, settingError(envBrokerEventsKeysFile)
	}
	return &CredentialEventsConfig{KeysFile: path}, nil
}

// ReadKeys reads and checks the keys file.
func (events *CredentialEventsConfig) ReadKeys() (map[string][]byte, error) {
	if events == nil {
		return nil, errCredentialEventsKeys
	}
	contents, err := readBoundedRegularFile(events.KeysFile, maximumCredentialEventsKeysBytes)
	if err != nil {
		return nil, errCredentialEventsKeys
	}
	defer clear(contents)
	return parseCredentialEventsKeys(contents)
}

func parseCredentialEventsKeys(contents []byte) (map[string][]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(contents))
	var encoded map[string]string
	if err := decoder.Decode(&encoded); err != nil || decoder.More() || len(encoded) == 0 ||
		len(encoded) > maximumCredentialEventsKeys {
		return nil, errCredentialEventsKeys
	}
	keys := make(map[string][]byte, len(encoded))
	for id, value := range encoded {
		key, err := base64.StdEncoding.Strict().DecodeString(value)
		if err != nil || len(key) < minimumCredentialEventsKeyBytes || !credentialEventsKeyIDPattern.MatchString(id) {
			for _, read := range keys {
				clear(read)
			}
			clear(key)
			return nil, errCredentialEventsKeys
		}
		keys[id] = key
	}
	return keys, nil
}
