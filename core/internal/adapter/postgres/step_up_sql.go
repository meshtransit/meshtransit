package postgres

const createStepUpAuthTransactionSQL = `SELECT
    transaction_public_id::TEXT, transaction_version,
    transaction_created_at, transaction_expires_at
FROM mesh_ops.create_step_up_auth_transaction_v1(
    $1::UUID, $2::UUID, $3::UUID, $4::UUID, $5::UUID, $6::UUID,
    $7::BIGINT, $8::BIGINT, $9::BIGINT, $10::UUID, $11::UUID, $12::BIGINT, $13::BIGINT,
    $14::TEXT, $15::TEXT, $16::TEXT, $17::TEXT, $18::TEXT, $19::TEXT, $20::TEXT,
    $21::TEXT[], $22::TEXT[], $23::TEXT, $24::TEXT, $25::TEXT, $26::TEXT, $27::BYTEA,
    $28::TEXT, $29::TEXT, $30::BYTEA, $31::TEXT, $32::TEXT, $33::BYTEA,
    $34::TEXT, $35::TEXT, $36::BYTEA, $37::BYTEA, $38::TIMESTAMPTZ, $39::TIMESTAMPTZ
)`

const loadStepUpPendingSQL = `SELECT
    transaction_public_id::TEXT, transaction_version, transaction_state,
    transaction_flow_kind, transaction_operation_kind,
    transaction_workspace_public_id::TEXT, transaction_principal_public_id::TEXT,
    transaction_account_session_generation, transaction_operation_hash,
    transaction_state_algorithm, transaction_state_key_id, transaction_state_digest,
    transaction_nonce_algorithm, transaction_nonce_key_id, transaction_nonce_digest,
    transaction_cipher_algorithm, transaction_cipher_key_id, transaction_ciphertext,
    transaction_binding_hash, transaction_created_at, transaction_expires_at
FROM mesh_ops.load_oidc_step_up_pending_v1(
    $1::UUID, $2::UUID, $3::UUID, $4::UUID, $5::UUID,
    $6::BIGINT, $7::BIGINT, $8::BIGINT, $9::UUID, $10::UUID, $11::BIGINT, $12::BIGINT,
    $13::TEXT, $14::TEXT, $15::TEXT, $16::TEXT, $17::TEXT, $18::TEXT, $19::TEXT,
    $20::TEXT[], $21::TEXT[], $22::TEXT, $23::TEXT, $24::TEXT, $25::BYTEA,
    $26::TEXT, $27::TEXT, $28::TEXT
)`

const claimStepUpSQL = `SELECT
    transaction_public_id::TEXT, transaction_version,
    transaction_created_at, transaction_expires_at,
    transaction_consumed_at, transaction_binding_hash
FROM mesh_ops.claim_oidc_step_up_v1(
    $1::UUID, $2::UUID, $3::UUID, $4::UUID, $5::UUID,
    $6::BIGINT, $7::BIGINT, $8::BIGINT, $9::UUID, $10::UUID, $11::BIGINT, $12::BIGINT,
    $13::TEXT, $14::TEXT, $15::TEXT, $16::TEXT, $17::TEXT, $18::TEXT, $19::TEXT,
    $20::TEXT[], $21::TEXT[], $22::TEXT, $23::TEXT, $24::TEXT, $25::BYTEA,
    $26::TEXT, $27::TEXT, $28::TEXT, $29::UUID, $30::BIGINT, $31::BYTEA
)`

const failStepUpSQL = `SELECT
    transaction_public_id::TEXT, transaction_version,
    transaction_created_at, transaction_expires_at,
    transaction_consumed_at, transaction_binding_hash,
    terminal_state, terminal_failure_class, terminal_at,
    stream_internal_id, next_sequence, latest_event_hash
FROM mesh_ops.fail_oidc_step_up_v1(
    $1::UUID, $2::UUID, $3::UUID, $4::BIGINT, $5::BIGINT,
    $6::UUID, $7::BIGINT, $8::BYTEA, $9::TIMESTAMPTZ
)`

const completeStepUpSQL = `SELECT
    transaction_public_id::TEXT, transaction_version,
    transaction_binding_hash, transaction_consumed_at,
    grant_public_id::TEXT, issued_at, expires_at,
    stream_internal_id, next_sequence, latest_event_hash
FROM mesh_ops.complete_oidc_step_up_v1(
    $1::UUID, $2::UUID, $3::UUID, $4::UUID, $5::UUID,
    $6::BIGINT, $7::BIGINT, $8::BIGINT, $9::UUID, $10::UUID, $11::BIGINT, $12::BIGINT,
    $13::TEXT, $14::TEXT, $15::TEXT, $16::TEXT, $17::TEXT, $18::TEXT, $19::TEXT,
    $20::TEXT[], $21::TEXT[], $22::TEXT, $23::TEXT, $24::TEXT, $25::TEXT,
    $26::UUID, $27::BIGINT, $28::BYTEA, $29::TIMESTAMPTZ,
    $30::TEXT, $31::TEXT, $32::BYTEA, $33::TEXT, $34::BYTEA,
    $35::UUID, $36::TIMESTAMPTZ, $37::TEXT, $38::TIMESTAMPTZ
)`
