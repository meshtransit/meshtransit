package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"time"

	"meshtransit.net/core/internal/domain/audit"
	"meshtransit.net/core/internal/domain/deployment"
	"meshtransit.net/core/internal/domain/network/deletion"
	"meshtransit.net/core/internal/domain/publicid"
)

// ErrAPIKeyWorker reports a failed or uncertain API key worker step.
var ErrAPIKeyWorker = errors.New("postgres API key worker failed")

// apiKeyWorkerSpec names one system step of schema 330 or 331: the SQL, and
// the shape its evidence must have.
type apiKeyWorkerSpec struct {
	prepareSQL, finalizeSQL, lagSQL string
	aggregateKind                   string
	actions                         map[string]bool
	// device steps advance a Network: their event carries its revision and
	// wakes the map builders.
	device bool
}

// apiKeySweepSpec is schema 330's step.
func apiKeySweepSpec() apiKeyWorkerSpec {
	return apiKeyWorkerSpec{
		prepareSQL:    `SELECT mesh_ops.prepare_api_key_sweep_step_v1($1::UUID,$2::UUID)::TEXT`,
		finalizeSQL:   `SELECT mesh_ops.finalize_api_key_sweep_step_v1($1::UUID,$2::JSONB)`,
		lagSQL:        `SELECT pending, oldest_due_at FROM mesh_ops.api_key_sweep_lag_v1($1::UUID)`,
		aggregateKind: apiKeyAuditKind,
		actions:       map[string]bool{"api_key.expired": true, "api_key.ended": true},
	}
}

// apiKeyDeviceRevocationSpec is schema 331's step.
func apiKeyDeviceRevocationSpec() apiKeyWorkerSpec {
	return apiKeyWorkerSpec{
		prepareSQL:    `SELECT mesh_ops.prepare_api_key_device_revocation_step_v1($1::UUID,$2::UUID)::TEXT`,
		finalizeSQL:   `SELECT mesh_ops.finalize_api_key_device_revocation_step_v1($1::UUID,$2::JSONB)`,
		lagSQL:        `SELECT pending, oldest_due_at FROM mesh_ops.api_key_device_revocation_lag_v1($1::UUID)`,
		aggregateKind: "device",
		actions:       map[string]bool{"device.revoked": true},
		device:        true,
	}
}

// APIKeyWorkerStore runs one system step of the API key worker on the worker
// pool, as schema 284 does for signed-out Devices: one key (schema 330) or
// one Device (schema 331) a step, its evidence hashed here, all in one
// transaction. It runs in a deletion.Worker loop.
type APIKeyWorkerStore struct {
	database outboxDatabase
	spec     apiKeyWorkerSpec
}

var _ deletion.WorkerStore = (*APIKeyWorkerStore)(nil)

// NewAPIKeySweepWorkerStore ends expired and lapsed keys (schema 330).
func NewAPIKeySweepWorkerStore(pool *Pool) (*APIKeyWorkerStore, error) {
	return newAPIKeyWorkerStore(pool, apiKeySweepSpec())
}

// NewAPIKeyDeviceRevocationWorkerStore removes the Devices of keys revoked
// on purpose (schema 331).
func NewAPIKeyDeviceRevocationWorkerStore(pool *Pool) (*APIKeyWorkerStore, error) {
	return newAPIKeyWorkerStore(pool, apiKeyDeviceRevocationSpec())
}

func newAPIKeyWorkerStore(pool *Pool, spec apiKeyWorkerSpec) (*APIKeyWorkerStore, error) {
	if pool == nil || pool.role != PoolRoleWorker || pool.outboxDatabase == nil {
		return nil, deletion.ErrInvalid
	}
	return &APIKeyWorkerStore{database: pool.outboxDatabase, spec: spec}, nil
}

type apiKeyWorkerProof struct {
	Changed          bool   `json:"changed"`
	Failed           int    `json:"failed"`
	ChangeID         string `json:"change_id"`
	DeviceID         string `json:"device_id"`
	KeyID            string `json:"key_id"`
	AggregateVersion int64  `json:"aggregate_version"`
	Action           string `json:"action"`
	StreamID         int64  `json:"stream_id"`
	Sequence         int64  `json:"sequence"`
	PreviousHash     string `json:"previous_hash"`
	NetworkRevision  int64  `json:"network_revision"`
	AuditPayload     string `json:"audit_payload"`
	OutboxPayload    string `json:"outbox_payload"`
}

// aggregate is the Device or key the event is about.
func (proof apiKeyWorkerProof) aggregate(spec apiKeyWorkerSpec) (publicid.ID, error) {
	encoded, other := proof.KeyID, proof.DeviceID
	if spec.device {
		encoded, other = proof.DeviceID, proof.KeyID
	}
	id, err := publicid.Parse(encoded)
	if err != nil || id.String() != encoded || other != "" {
		return publicid.ID{}, ErrAPIKeyWorker
	}
	return id, nil
}

func decodeAPIKeyWorkerProof(encoded string, change publicid.ID, spec apiKeyWorkerSpec) (apiKeyWorkerProof, error) {
	if len(encoded) == 0 || len(encoded) > 65536 {
		return apiKeyWorkerProof{}, ErrAPIKeyWorker
	}
	var proof apiKeyWorkerProof
	decoder := json.NewDecoder(bytes.NewReader([]byte(encoded)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&proof); err != nil {
		return apiKeyWorkerProof{}, ErrAPIKeyWorker
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return apiKeyWorkerProof{}, ErrAPIKeyWorker
	}
	if proof.Failed < 0 || proof.Failed > 16 {
		return apiKeyWorkerProof{}, ErrAPIKeyWorker
	}
	if !proof.Changed {
		if proof != (apiKeyWorkerProof{Failed: proof.Failed}) {
			return apiKeyWorkerProof{}, ErrAPIKeyWorker
		}
		return proof, nil
	}
	previous, err := hex.DecodeString(proof.PreviousHash)
	_, aggregateErr := proof.aggregate(spec)
	revisionOK := proof.NetworkRevision > 0
	if !spec.device {
		revisionOK = proof.NetworkRevision == 0
	}
	if err != nil || aggregateErr != nil || len(previous) != sha256.Size || proof.ChangeID != change.String() ||
		proof.AggregateVersion <= 0 || proof.StreamID <= 0 || proof.Sequence <= 0 || !revisionOK ||
		!spec.actions[proof.Action] || !json.Valid([]byte(proof.AuditPayload)) ||
		!json.Valid([]byte(proof.OutboxPayload)) || len(proof.AuditPayload) > 16384 ||
		len(proof.OutboxPayload) > 16384 {
		return apiKeyWorkerProof{}, ErrAPIKeyWorker
	}
	return proof, nil
}

// hashAPIKeyWorkerStep binds the event to fresh event and outbox ids; the
// system actor and correlation are zero, as in other reconcilers.
func hashAPIKeyWorkerStep(proof apiKeyWorkerProof, spec apiKeyWorkerSpec, change, eventID,
	outboxID publicid.ID) ([]byte, error) {
	previous, err := hex.DecodeString(proof.PreviousHash)
	if err != nil || len(previous) != sha256.Size {
		return nil, ErrAPIKeyWorker
	}
	aggregate, err := proof.aggregate(spec)
	if err != nil {
		return nil, err
	}
	outboxClass := proof.Action
	if spec.device {
		outboxClass = "network.revision.advanced"
	}
	hash, err := audit.HashEvent(audit.EventHashMaterial{
		PreviousHash: [32]byte(previous), EventID: eventID, ChangeID: change,
		AggregateKind: spec.aggregateKind, AggregateID: aggregate, AggregateVersion: proof.AggregateVersion,
		NetworkRevision: proof.NetworkRevision, Action: proof.Action, Permission: "system.reconcile",
		AuditPayloadHash:  sha256.Sum256([]byte(proof.AuditPayload)),
		OutboxEventClass:  outboxClass,
		OutboxPayloadHash: sha256.Sum256([]byte(proof.OutboxPayload)),
	})
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		StreamID      int64  `json:"stream_id"`
		Sequence      int64  `json:"sequence"`
		PreviousHash  string `json:"previous_hash"`
		AuditPayload  string `json:"audit_payload"`
		OutboxPayload string `json:"outbox_payload"`
		EventID       string `json:"event_id"`
		OutboxID      string `json:"outbox_id"`
		EventHash     string `json:"event_hash"`
	}{proof.StreamID, proof.Sequence, proof.PreviousHash, proof.AuditPayload, proof.OutboxPayload,
		eventID.String(), outboxID.String(), hex.EncodeToString(hash[:])})
}

// Step ends one key or removes one Device, with one evidence record, in one
// transaction; batch is ignored. An unknown commit outcome is reported,
// never retried here: the next step re-reads.
func (store *APIKeyWorkerStore) Step(ctx context.Context, installation deployment.ID,
	_ int) (_ deletion.Step, resultErr error) {
	if ctx == nil || store == nil || store.database == nil || !installation.IsValid() {
		return deletion.Step{}, deletion.ErrInvalid
	}
	var ids [3]publicid.ID
	for index := range ids {
		id, err := freshPublicID()
		if err != nil {
			return deletion.Step{}, errors.Join(ErrAPIKeyWorker, err)
		}
		ids[index] = id
	}
	transaction, beginErr := store.database.Begin(ctx, false)
	committed := false
	if transaction != nil {
		defer func() {
			if !committed {
				resultErr = errors.Join(resultErr, rollbackOutboxTransaction(transaction))
			}
		}()
	}
	if beginErr != nil || transaction == nil {
		return deletion.Step{}, errors.Join(ErrAPIKeyWorker, beginErr)
	}
	step, err := store.step(ctx, transaction, installation, ids)
	if err != nil || !step.commit {
		return step.result, err
	}
	committed = true
	if err := transaction.Commit(ctx); err != nil {
		return deletion.Step{}, errors.Join(ErrAPIKeyWorker, err)
	}
	return step.result, nil
}

type apiKeyWorkerOutcome struct {
	result deletion.Step
	commit bool
}

func (store *APIKeyWorkerStore) step(ctx context.Context, transaction outboxTransaction,
	installation deployment.ID, ids [3]publicid.ID) (apiKeyWorkerOutcome, error) {
	change, eventID, outboxID := ids[0], ids[1], ids[2]
	deadline := 30 * time.Second
	if until, ok := ctx.Deadline(); ok {
		deadline = max(time.Until(until), time.Second)
	}
	bound := strconv.FormatInt(deadline.Milliseconds(), 10)
	if err := transaction.Exec(ctx, configureAuthTransactionSQL, bound, "1000", bound); err != nil {
		return apiKeyWorkerOutcome{}, errors.Join(ErrAPIKeyWorker, err)
	}
	var encoded string
	if err := transaction.QueryRow(ctx, store.spec.prepareSQL, installation.String(),
		change.String()).Scan(&encoded); err != nil {
		return apiKeyWorkerOutcome{}, errors.Join(ErrAPIKeyWorker, err)
	}
	proof, err := decodeAPIKeyWorkerProof(encoded, change, store.spec)
	if err != nil {
		return apiKeyWorkerOutcome{}, err
	}
	if !proof.Changed {
		// Kept even when nothing changed: a failed step's back-off, and the
		// sweep's record of an empty lapse pass (schema 335).
		return apiKeyWorkerOutcome{result: deletion.Step{Failed: proof.Failed}, commit: true}, nil
	}
	event, err := hashAPIKeyWorkerStep(proof, store.spec, change, eventID, outboxID)
	if err != nil {
		return apiKeyWorkerOutcome{}, errors.Join(ErrAPIKeyWorker, err)
	}
	var sequence int64
	if err := transaction.QueryRow(ctx, store.spec.finalizeSQL, change.String(), event).Scan(&sequence); err != nil {
		return apiKeyWorkerOutcome{}, errors.Join(ErrAPIKeyWorker, err)
	}
	if sequence != proof.Sequence {
		return apiKeyWorkerOutcome{}, ErrAPIKeyWorker
	}
	return apiKeyWorkerOutcome{result: deletion.Step{Changed: true, Revoked: 1, Failed: proof.Failed},
		commit: true}, nil
}

// Lag reads how many keys or Devices wait, and since when.
func (store *APIKeyWorkerStore) Lag(ctx context.Context, installation deployment.ID) (_ deletion.Lag,
	resultErr error) {
	if ctx == nil || store == nil || store.database == nil || !installation.IsValid() {
		return deletion.Lag{}, deletion.ErrInvalid
	}
	transaction, beginErr := store.database.Begin(ctx, true)
	if transaction != nil {
		defer func() { resultErr = errors.Join(resultErr, rollbackOutboxTransaction(transaction)) }()
	}
	if beginErr != nil || transaction == nil {
		return deletion.Lag{}, errors.Join(ErrAPIKeyWorker, beginErr)
	}
	var pending int64
	var oldest *time.Time
	var now time.Time
	if err := transaction.QueryRow(ctx, store.spec.lagSQL, installation.String()).Scan(&pending, &oldest); err != nil {
		return deletion.Lag{}, errors.Join(ErrAPIKeyWorker, err)
	}
	if err := transaction.QueryRow(ctx, `SELECT pg_catalog.transaction_timestamp()`).Scan(&now); err != nil {
		return deletion.Lag{}, errors.Join(ErrAPIKeyWorker, err)
	}
	lag := deletion.Lag{Pending: pending}
	if oldest != nil && now.After(*oldest) {
		lag.Oldest = now.Sub(*oldest)
	}
	return lag, nil
}
