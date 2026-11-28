package main

import (
	"errors"
	"testing"

	"meshtransit.net/core/internal/domain/network/deletion"
	"meshtransit.net/core/internal/domain/workspace/roles"
)

// The bearer API's read wrappers never reach a change.
func TestManagementReadsRefuseChanges(t *testing.T) {
	t.Parallel()
	if _, err := (readOnlyNetworks{}).Delete(t.Context(), deletion.Command{}); !errors.Is(err, deletion.ErrForbidden) {
		t.Fatalf("Network delete through the read wrapper = %v", err)
	}
	members := readOnlyMembers{}
	if _, err := members.Assign(t.Context(), roles.AssignCommand{}); !errors.Is(err, roles.ErrForbidden) {
		t.Fatalf("role assign through the read wrapper = %v", err)
	}
	if _, err := members.Revoke(t.Context(), roles.RevokeCommand{}); !errors.Is(err, roles.ErrForbidden) {
		t.Fatalf("role revoke through the read wrapper = %v", err)
	}
}
