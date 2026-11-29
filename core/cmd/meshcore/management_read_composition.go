package main

import (
	"context"

	postgresadapter "meshtransit.net/core/internal/adapter/postgres"
	"meshtransit.net/core/internal/domain/audit/history"
	"meshtransit.net/core/internal/domain/identity/oidcauth"
	"meshtransit.net/core/internal/domain/network/deletion"
	"meshtransit.net/core/internal/domain/networksummary"
	"meshtransit.net/core/internal/domain/node/inventory"
	"meshtransit.net/core/internal/domain/workspace/roles"
)

// managementReads are the reads the bearer API serves beside the Console:
// a Network's Devices, the Networks, the members and the audit history. The
// first operations open to personal API keys are among them. Each is read
// only here: the Console keeps the changes these services also offer.
type managementReads struct {
	devices    *inventory.Service
	summaries  networksummary.Reader
	networks   readOnlyNetworks
	members    readOnlyMembers
	auditTrail *history.Service
	// auditExports serves the audit export to bearers and keys (schema 332).
	auditExports *history.Exporter
}

func composeManagementReads(runtimePool *postgresadapter.Pool) (managementReads, error) {
	options := postgresadapter.AccountSessionOptions{
		StatementTimeout: managementStatementTimeout, IdleTimeout: managementTransactionIdle,
	}
	clock := oidcauth.SystemStartClock{}
	inventoryStore, err := postgresadapter.NewConsoleDeviceInventoryStore(runtimePool, options)
	if err != nil {
		return managementReads{}, err
	}
	devices, err := inventory.NewService(inventoryStore, clock)
	if err != nil {
		return managementReads{}, err
	}
	summaries, err := postgresadapter.NewConsoleNetworkSummaryStore(runtimePool, options)
	if err != nil {
		return managementReads{}, err
	}
	deletionStore, err := postgresadapter.NewNetworkDeletionStore(runtimePool, options)
	if err != nil {
		return managementReads{}, err
	}
	networks, err := deletion.NewService(deletionStore, clock)
	if err != nil {
		return managementReads{}, err
	}
	roleStore, err := postgresadapter.NewWorkspaceRoleStore(runtimePool, options)
	if err != nil {
		return managementReads{}, err
	}
	members, err := roles.NewService(roleStore, clock)
	if err != nil {
		return managementReads{}, err
	}
	auditStore, err := postgresadapter.NewAuditHistoryStore(runtimePool, options)
	if err != nil {
		return managementReads{}, err
	}
	auditTrail, err := history.NewService(auditStore, clock)
	if err != nil {
		return managementReads{}, err
	}
	auditExports, err := history.NewExporter(auditStore, clock)
	if err != nil {
		return managementReads{}, err
	}
	return managementReads{devices: devices, summaries: summaries, networks: readOnlyNetworks{networks},
		members: readOnlyMembers{members}, auditTrail: auditTrail, auditExports: auditExports}, nil
}

// readOnlyNetworks reads a Network; deleting one stays a Console change.
type readOnlyNetworks struct{ *deletion.Service }

func (readOnlyNetworks) Delete(context.Context, deletion.Command) (deletion.Outcome, error) {
	return deletion.Outcome{}, deletion.ErrForbidden
}

// readOnlyMembers lists members; assigning and revoking roles stay Console
// changes.
type readOnlyMembers struct{ *roles.Service }

func (readOnlyMembers) Assign(context.Context, roles.AssignCommand) (roles.AssignResult, error) {
	return roles.AssignResult{}, roles.ErrForbidden
}

func (readOnlyMembers) Revoke(context.Context, roles.RevokeCommand) (roles.RevokeResult, error) {
	return roles.RevokeResult{}, roles.ErrForbidden
}
