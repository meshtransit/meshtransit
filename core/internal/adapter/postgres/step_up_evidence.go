package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"time"

	"meshtransit.net/core/internal/domain/audit"
	"meshtransit.net/core/internal/domain/identity/oidcauth"
	"meshtransit.net/core/internal/domain/publicid"
)

type stepUpCompletionPayload struct {
	TransactionID string    `json:"transaction_public_id"`
	GrantID       string    `json:"grant_public_id"`
	WorkspaceID   string    `json:"workspace_public_id"`
	PrincipalID   string    `json:"principal_public_id"`
	OperationKind string    `json:"operation_kind"`
	IssuedAt      time.Time `json:"issued_at"`
	ExpiresAt     time.Time `json:"expires_at"`
}

func appendStepUpCreatedEvidence(
	ctx context.Context,
	tx authTransactionDatabaseTransaction,
	pending oidcauth.StepUpPending,
	created oidcauth.Created,
	head authTransactionAuditHead,
) error {
	route, ids := pending.Route(), pending.MutationIDs()
	auditPayload, err := json.Marshal(authTransactionAuditPayload{
		ProviderPublicID: route.ProviderID().String(), ClientPublicID: route.ClientID().String(),
		ProviderGeneration: route.ProviderGeneration(), RecoveryEpoch: route.RecoveryEpoch(),
		RedirectID: route.RedirectID(), ReturnRouteID: route.ReturnRouteID(), ExpiresAt: created.ExpiresAt(),
	})
	if err != nil {
		return err
	}
	outboxPayload, err := json.Marshal(authTransactionOutboxPayload{
		TransactionPublicID: created.TransactionID().String(), ProviderPublicID: route.ProviderID().String(),
		ProviderGeneration: route.ProviderGeneration(), RecoveryEpoch: route.RecoveryEpoch(),
		ExpiresAt: created.ExpiresAt(),
	})
	if err != nil {
		return err
	}
	after := pending.SemanticHash()
	eventHash, err := audit.HashEvent(audit.EventHashMaterial{
		PreviousHash: head.previousHash, EventID: ids.AuditEventID(), ChangeID: ids.ChangeID(),
		AggregateKind: "auth_transaction", AggregateID: publicid.ID(pending.TransactionID()),
		AggregateVersion: created.Version(), Action: "auth_transaction.created",
		Permission: "identity.authenticate", CorrelationID: publicid.ID(pending.TransactionID()),
		AfterSemanticHash: after, AuditPayloadHash: sha256.Sum256(auditPayload),
		OutboxEventClass: authTransactionOutboxEventClass, OutboxPayloadHash: sha256.Sum256(outboxPayload),
	})
	if err != nil {
		return err
	}
	return scanAppendedSequence(ctx, tx, head, appendAuthTransactionEvidenceSQL,
		head.streamInternalID, ids.AuditEventID().String(), ids.OutboxEventID().String(),
		head.nextSequence, head.previousHash[:], eventHash[:], pending.TransactionID().String(),
		created.Version(), pending.TransactionID().String(), after[:], auditPayload, outboxPayload,
	)
}

func appendStepUpClaimedEvidence(
	ctx context.Context,
	tx authTransactionDatabaseTransaction,
	claimed oidcauth.StepUpClaimed,
	ids oidcauth.MutationIDs,
	head authTransactionAuditHead,
) error {
	snapshot := claimed.Snapshot()
	route := snapshot.Route()
	payload, err := json.Marshal(authClaimAuditPayload{
		authTransactionAuditPayload: authTransactionAuditPayload{
			ProviderPublicID: route.ProviderID().String(), ClientPublicID: route.ClientID().String(),
			ProviderGeneration: route.ProviderGeneration(), RecoveryEpoch: route.RecoveryEpoch(),
			RedirectID: route.RedirectID(), ReturnRouteID: route.ReturnRouteID(), ExpiresAt: snapshot.ExpiresAt(),
		},
		ConsumedAt: claimed.ConsumedAt(),
	})
	if err != nil {
		return err
	}
	outbox, err := json.Marshal(authClaimOutboxPayload{
		authTransactionOutboxPayload: authTransactionOutboxPayload{
			TransactionPublicID: snapshot.TransactionID().String(), ProviderPublicID: route.ProviderID().String(),
			ProviderGeneration: route.ProviderGeneration(), RecoveryEpoch: route.RecoveryEpoch(),
			ExpiresAt: snapshot.ExpiresAt(),
		},
		ConsumedAt: claimed.ConsumedAt(),
	})
	if err != nil {
		return err
	}
	before, after := claimed.BeforeSemanticHash(), claimed.AfterSemanticHash()
	eventHash, err := audit.HashEvent(audit.EventHashMaterial{
		PreviousHash: head.previousHash, EventID: ids.AuditEventID(), ChangeID: ids.ChangeID(),
		AggregateKind: "auth_transaction", AggregateID: publicid.ID(snapshot.TransactionID()),
		AggregateVersion: 2, Action: "auth_transaction.claimed", Permission: "identity.authenticate",
		CorrelationID: publicid.ID(snapshot.TransactionID()), BeforeSemanticHash: before, AfterSemanticHash: after,
		AuditPayloadHash: sha256.Sum256(payload), OutboxEventClass: "identity.auth_transaction.claimed",
		OutboxPayloadHash: sha256.Sum256(outbox),
	})
	if err != nil {
		return err
	}
	return scanAppendedSequence(ctx, tx, head, appendAuthClaimEvidenceSQL,
		head.streamInternalID, ids.AuditEventID().String(), ids.OutboxEventID().String(),
		head.nextSequence, head.previousHash[:], eventHash[:], snapshot.TransactionID().String(),
		int64(2), snapshot.TransactionID().String(), before[:], after[:], payload, outbox,
	)
}

func appendStepUpFailedEvidence(
	ctx context.Context,
	tx authTransactionDatabaseTransaction,
	claimed oidcauth.StepUpClaimed,
	ids oidcauth.MutationIDs,
	state, failureClass string,
	terminatedAt time.Time,
	head authTransactionAuditHead,
) error {
	snapshot := claimed.Snapshot()
	route := snapshot.Route()
	payload, err := json.Marshal(authFailureAuditPayload{
		authClaimAuditPayload: authClaimAuditPayload{
			authTransactionAuditPayload: authTransactionAuditPayload{
				ProviderPublicID: route.ProviderID().String(), ClientPublicID: route.ClientID().String(),
				ProviderGeneration: route.ProviderGeneration(), RecoveryEpoch: route.RecoveryEpoch(),
				RedirectID: route.RedirectID(), ReturnRouteID: route.ReturnRouteID(), ExpiresAt: snapshot.ExpiresAt(),
			},
			ConsumedAt: claimed.ConsumedAt(),
		},
		State: state, FailureClass: failureClass, TerminatedAt: terminatedAt,
	})
	if err != nil {
		return err
	}
	before := claimed.AfterSemanticHash()
	after := sha256.Sum256(payload)
	eventHash, err := audit.HashEvent(audit.EventHashMaterial{
		PreviousHash: head.previousHash, EventID: ids.AuditEventID(), ChangeID: ids.ChangeID(),
		AggregateKind: "auth_transaction", AggregateID: publicid.ID(snapshot.TransactionID()),
		AggregateVersion: 3, Action: "auth_transaction.terminated", Permission: "identity.authenticate",
		CorrelationID: publicid.ID(snapshot.TransactionID()), BeforeSemanticHash: before, AfterSemanticHash: after,
		AuditPayloadHash: sha256.Sum256(payload), OutboxEventClass: "identity.auth_transaction.terminated",
		OutboxPayloadHash: sha256.Sum256(payload),
	})
	if err != nil {
		return err
	}
	return scanAppendedSequence(ctx, tx, head, appendAuthFailureEvidenceSQL,
		head.streamInternalID, ids.AuditEventID().String(), ids.OutboxEventID().String(),
		head.nextSequence, head.previousHash[:], eventHash[:], snapshot.TransactionID().String(),
		int64(3), snapshot.TransactionID().String(), before[:], after[:], payload, payload,
	)
}

func appendStepUpCompletedEvidence(
	ctx context.Context,
	tx authTransactionDatabaseTransaction,
	cmd oidcauth.StepUpCompleteCommand,
	completed oidcauth.StepUpCompleted,
	head authTransactionAuditHead,
) error {
	snapshot, ids := cmd.Claimed.Snapshot(), cmd.IDs
	payload, err := json.Marshal(stepUpCompletionPayload{
		TransactionID: snapshot.TransactionID().String(), GrantID: completed.GrantID().String(),
		WorkspaceID: snapshot.WorkspaceID().String(), PrincipalID: snapshot.PrincipalID().String(),
		OperationKind: string(cmd.OperationKind), IssuedAt: completed.IssuedAt(), ExpiresAt: completed.ExpiresAt(),
	})
	if err != nil {
		return err
	}
	payloadHash := sha256.Sum256(payload)
	events := [2]authIssueEvent{
		{
			auditID: ids.GrantAuditID, outboxID: ids.GrantOutboxID, aggregateID: ids.GrantID,
			aggregate: "step_up_grant", version: 1, action: "step_up_grant.created",
			class: "identity.step_up_grant.created", after: payloadHash,
		},
		{
			auditID: ids.SuccessAuditID, outboxID: ids.SuccessOutboxID,
			aggregateID: publicid.ID(snapshot.TransactionID()), aggregate: "auth_transaction", version: 3,
			action: "auth_transaction.succeeded", class: "identity.auth_transaction.succeeded",
			before: cmd.Claimed.AfterSemanticHash(), after: payloadHash,
		},
	}
	for _, event := range events {
		nextHead, err := appendStepUpIssueEvent(ctx, tx, cmd, event, payload, payloadHash, head)
		if err != nil {
			return err
		}
		head = nextHead
	}
	return nil
}

func appendStepUpIssueEvent(
	ctx context.Context,
	tx authTransactionDatabaseTransaction,
	cmd oidcauth.StepUpCompleteCommand,
	event authIssueEvent,
	payload []byte,
	payloadHash [32]byte,
	head authTransactionAuditHead,
) (authTransactionAuditHead, error) {
	txID := cmd.Claimed.Snapshot().TransactionID()
	eventHash, err := audit.HashEvent(audit.EventHashMaterial{
		PreviousHash: head.previousHash, EventID: event.auditID, ChangeID: cmd.IDs.ChangeID,
		AggregateKind: event.aggregate, AggregateID: event.aggregateID, AggregateVersion: event.version,
		ActorPrincipalID: publicid.ID(cmd.Session.PrincipalID()), Action: event.action,
		Permission: "identity.authenticate", CorrelationID: publicid.ID(txID),
		BeforeSemanticHash: event.before, AfterSemanticHash: event.after,
		AuditPayloadHash: payloadHash, OutboxEventClass: event.class, OutboxPayloadHash: payloadHash,
	})
	if err != nil {
		return authTransactionAuditHead{}, err
	}
	if err := scanAppendedSequence(ctx, tx, head, appendAuthIssueEvidenceSQL,
		head.streamInternalID, event.auditID.String(), event.outboxID.String(), head.nextSequence,
		head.previousHash[:], eventHash[:], event.aggregate, event.aggregateID.String(), event.version,
		cmd.Session.PrincipalID().String(), event.action, txID.String(),
		event.before[:], event.after[:], payload, event.class, payload,
	); err != nil {
		return authTransactionAuditHead{}, err
	}
	head.nextSequence++
	head.previousHash = eventHash
	return head, nil
}

func scanAppendedSequence(
	ctx context.Context,
	tx authTransactionDatabaseTransaction,
	head authTransactionAuditHead,
	query string,
	args ...any,
) error {
	var sequence int64
	if err := tx.QueryRow(ctx, query, args...).Scan(&sequence); err != nil {
		return err
	}
	if sequence != head.nextSequence {
		return ErrAuthTransactionEvidence
	}
	return nil
}
