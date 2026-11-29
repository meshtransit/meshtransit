package postgres

import (
	"encoding/json"
	"strings"
	"testing"

	"meshtransit.net/core/internal/domain/publicid"
)

func apiKeyWorkerIDs(t *testing.T) (publicid.ID, publicid.ID) {
	t.Helper()
	change, err := publicid.New()
	if err != nil {
		t.Fatal(err)
	}
	aggregate, err := publicid.New()
	if err != nil {
		t.Fatal(err)
	}
	return change, aggregate
}

func apiKeyWorkerProofText(change, aggregate publicid.ID, field, action string, revision int) string {
	return `{"changed":true,"failed":1,"change_id":"` + change.String() + `","` + field + `":"` +
		aggregate.String() + `","aggregate_version":4,"action":"` + action + `","stream_id":7,"sequence":9,` +
		`"previous_hash":"` + strings.Repeat("ab", 32) + `","network_revision":` + strings.Repeat("1", revision) +
		map[bool]string{true: "", false: "0"}[revision > 0] + `,"audit_payload":"{}","outbox_payload":"{}"}`
}

func TestDecodeAPIKeySweepProof(t *testing.T) {
	t.Parallel()
	change, key := apiKeyWorkerIDs(t)
	spec := apiKeySweepSpec()
	valid := apiKeyWorkerProofText(change, key, "key_id", "api_key.ended", 0)
	if proof, err := decodeAPIKeyWorkerProof(valid, change, spec); err != nil || !proof.Changed || proof.Failed != 1 {
		t.Fatalf("valid proof = %+v, %v", proof, err)
	}
	expired := strings.Replace(valid, "api_key.ended", "api_key.expired", 1)
	if _, err := decodeAPIKeyWorkerProof(expired, change, spec); err != nil {
		t.Fatalf("expired proof: %v", err)
	}
	if proof, err := decodeAPIKeyWorkerProof(`{"changed":false,"failed":2}`, change, spec); err != nil ||
		proof.Changed || proof.Failed != 2 {
		t.Fatalf("nothing due = %+v, %v", proof, err)
	}
	for name, encoded := range map[string]string{
		"another change":   strings.Replace(valid, change.String(), key.String(), 1),
		"device action":    strings.Replace(valid, "api_key.ended", "device.revoked", 1),
		"a revision":       strings.Replace(valid, `"network_revision":0`, `"network_revision":3`, 1),
		"a device id":      strings.Replace(valid, `"key_id"`, `"device_id"`, 1),
		"both ids":         strings.Replace(valid, `"failed":1`, `"failed":1,"device_id":"`+key.String()+`"`, 1),
		"unknown field":    strings.Replace(valid, `"failed":1`, `"failed":1,"extra":1`, 1),
		"short hash":       strings.Replace(valid, strings.Repeat("ab", 32), "ab", 1),
		"too many failed":  strings.Replace(valid, `"failed":1`, `"failed":17`, 1),
		"unchanged extras": `{"changed":false,"failed":0,"action":"api_key.ended"}`,
		"two documents":    valid + `{}`,
	} {
		if _, err := decodeAPIKeyWorkerProof(encoded, change, spec); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestDecodeAPIKeyDeviceRevocationProof(t *testing.T) {
	t.Parallel()
	change, device := apiKeyWorkerIDs(t)
	spec := apiKeyDeviceRevocationSpec()
	valid := apiKeyWorkerProofText(change, device, "device_id", "device.revoked", 2)
	if proof, err := decodeAPIKeyWorkerProof(valid, change, spec); err != nil || !proof.Changed ||
		proof.NetworkRevision != 11 {
		t.Fatalf("valid proof = %+v, %v", proof, err)
	}
	for name, encoded := range map[string]string{
		"no revision": strings.Replace(valid, `"network_revision":11`, `"network_revision":0`, 1),
		"key action":  strings.Replace(valid, "device.revoked", "api_key.ended", 1),
		"a key id":    strings.Replace(valid, `"device_id"`, `"key_id"`, 1),
	} {
		if _, err := decodeAPIKeyWorkerProof(encoded, change, spec); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestHashAPIKeyWorkerStepBindsTheProof(t *testing.T) {
	t.Parallel()
	change, key := apiKeyWorkerIDs(t)
	eventID, outboxID := apiKeyWorkerIDs(t)
	spec := apiKeySweepSpec()
	proof, err := decodeAPIKeyWorkerProof(apiKeyWorkerProofText(change, key, "key_id", "api_key.expired", 0),
		change, spec)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := hashAPIKeyWorkerStep(proof, spec, change, eventID, outboxID)
	if err != nil {
		t.Fatal(err)
	}
	var event map[string]any
	if err := json.Unmarshal(encoded, &event); err != nil || event["event_id"] != eventID.String() ||
		event["outbox_id"] != outboxID.String() || len(event["event_hash"].(string)) != 64 ||
		event["sequence"] != float64(9) {
		t.Fatalf("event = %v, %v", event, err)
	}
	again, err := hashAPIKeyWorkerStep(proof, spec, change, eventID, outboxID)
	if err != nil || string(again) != string(encoded) {
		t.Fatalf("hash is not stable: %s vs %s", again, encoded)
	}
	proof.Action = "api_key.ended"
	other, err := hashAPIKeyWorkerStep(proof, spec, change, eventID, outboxID)
	if err != nil || string(other) == string(encoded) {
		t.Fatalf("the action is not hashed")
	}
}

func TestAPIKeyWorkerStoresNeedTheWorkerPool(t *testing.T) {
	t.Parallel()
	if _, err := NewAPIKeySweepWorkerStore(nil); err == nil {
		t.Fatal("a sweep store without a pool")
	}
	if _, err := NewAPIKeyDeviceRevocationWorkerStore(&Pool{role: PoolRoleRuntime}); err == nil {
		t.Fatal("a Device store on the runtime pool")
	}
}
