//go:build integration

package integration

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	postgresadapter "meshtransit.net/core/internal/adapter/postgres"
	"meshtransit.net/core/internal/domain/audit/history"
	"meshtransit.net/core/internal/domain/identity"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/identity/apikey"
	"meshtransit.net/core/internal/domain/identity/oidcauth"
	"meshtransit.net/core/internal/domain/network"
	"meshtransit.net/core/internal/domain/networksummary"
	"meshtransit.net/core/internal/domain/node/inventory"
	"meshtransit.net/core/internal/domain/publicid"
	"meshtransit.net/core/internal/domain/workspace"
	"meshtransit.net/core/internal/domain/workspace/roles"
)

type apiKeyManagementFixture struct {
	admin    *pgx.Conn
	manager  *apikey.Manager
	service  *apikey.Service
	session  accountsession.Session
	ws       workspace.ID
	stepUpID publicid.ID
}

// assertGoAPIKeyManagement drives the Go store against PostgreSQL: a key made
// from a real step-up grant authenticates, a retry gets it back without its
// token, and the key revokes itself with its credential on the audit record.
func assertGoAPIKeyManagement(
	ctx context.Context, t *testing.T, admin *pgx.Conn, runtimePool *postgresadapter.Pool,
	store *postgresadapter.StepUpTransactionStore, route oidcauth.Route, meta oidcauth.Metadata,
	session accountsession.Session, wsID workspace.ID, subjectDigest oidcauth.SubjectDigest, previousAuth time.Time,
) {
	t.Helper()
	f := newAPIKeyManagementFixture(t, admin, runtimePool, session, wsID)
	pending, claimed := createAndClaimStepUp(ctx, t, admin, store, route, meta, session, wsID)
	// Each grant of a Session needs a later sign-in than every earlier one.
	var latest *time.Time
	if err := admin.QueryRow(ctx, `SELECT pg_catalog.max(grant_row.authentication_time)
FROM mesh.step_up_grant AS grant_row JOIN mesh.account_session AS session ON session.id = grant_row.account_session_id
WHERE session.public_id = $1::UUID`, session.ID().String()).Scan(&latest); err != nil {
		t.Fatalf("latest step-up sign-in: %v", err)
	}
	if latest != nil && latest.After(previousAuth) {
		previousAuth = *latest
	}
	authTime := readIntegrationDBClock(ctx, t, admin).UTC().Truncate(time.Second)
	if !authTime.After(previousAuth) {
		authTime = previousAuth.UTC().Add(time.Second)
	}
	dbNow := readIntegrationDBClock(ctx, t, admin)
	if _, err := store.CompleteStepUp(ctx, oidcauth.StepUpCompleteCommand{
		Claimed: claimed, Session: session, OperationKind: oidcauth.StepUpCreateAPIKey,
		SubjectActive: subjectDigest, AuthTime: authTime, ACR: session.ACR(),
		ProviderExpiresAt: dbNow.Add(10 * time.Minute), IDs: newIntegrationStepUpCompletionIDs(t),
	}); err != nil {
		t.Fatalf("CompleteStepUp(): %v", err)
	}
	f.stepUpID = publicid.ID(pending.TransactionID())
	created := f.createAndReplay(ctx, t)
	keySession := f.authenticate(ctx, t, created.Token, true)
	f.listAndRead(ctx, t, created.Key.ID)
	f.refusals(ctx, t, created.Key.ID)
	assertKeyReadsMatchItsPerson(ctx, t, admin, runtimePool, session, keySession, wsID)
	f.revokeItself(ctx, t, keySession, created)
}

func newAPIKeyManagementFixture(t *testing.T, admin *pgx.Conn,
	runtimePool *postgresadapter.Pool, session accountsession.Session, wsID workspace.ID,
) apiKeyManagementFixture {
	t.Helper()
	digestID, _ := apikey.NewDigestKeyID("api-key-it")
	digestKey, err := apikey.NewDigestKey(digestID, bytes.Repeat([]byte{0x5a}, 32))
	if err != nil {
		t.Fatal(err)
	}
	keyring, err := apikey.NewKeyring(digestKey)
	if err != nil {
		t.Fatal(err)
	}
	options := postgresadapter.AccountSessionOptions{StatementTimeout: 5 * time.Second, IdleTimeout: 10 * time.Second}
	managementStore, err := postgresadapter.NewAPIKeyManagementStore(runtimePool, options)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := apikey.NewManager(managementStore, keyring)
	if err != nil {
		t.Fatal(err)
	}
	authStore, err := postgresadapter.NewAPIKeyAuthStore(runtimePool, options)
	if err != nil {
		t.Fatal(err)
	}
	service, err := apikey.NewService(session.DeploymentID(), session.DeploymentRecoveryEpoch(), keyring, authStore,
		accountsession.SystemClock{})
	if err != nil {
		t.Fatal(err)
	}
	return apiKeyManagementFixture{admin: admin, manager: manager, service: service, session: session, ws: wsID}
}

func (f apiKeyManagementFixture) request(name string, days int) apikey.CreateRequest {
	correlation, _ := publicid.New()
	return apikey.CreateRequest{WorkspaceID: f.ws, StepUpID: f.stepUpID, Name: name, LifetimeDays: days,
		CorrelationID: correlation}
}

func (f apiKeyManagementFixture) createAndReplay(ctx context.Context, t *testing.T) apikey.Created {
	t.Helper()
	created, err := f.manager.Create(ctx, f.session, f.request("go-store", 30))
	if err != nil || created.Replayed || !created.Token.IsValid() || created.Key.State != apikey.StateActive {
		t.Fatalf("Create() = %+v, %v", created.Key, err)
	}
	if days, exact := created.Key.LifetimeDays(); !exact || days != 30 {
		t.Fatalf("created lifetime = %d days (exact %v), want 30", days, exact)
	}
	replay, err := f.manager.Create(ctx, f.session, f.request("go-store", 30))
	if err != nil || !replay.Replayed || replay.Token.IsValid() || replay.Key.ID != created.Key.ID {
		t.Fatalf("replayed Create() = %+v (replayed %v), %v", replay.Key, replay.Replayed, err)
	}
	if _, err := f.manager.Create(ctx, f.session, f.request("other-name", 30)); !errors.Is(err, apikey.ErrReplayConflict) {
		t.Fatalf("conflicting replay error = %v, want ErrReplayConflict", err)
	}
	if got := f.auditCount(ctx, t, "api_key.created", created.Key.ID, false); got != 1 {
		t.Fatalf("creation recorded %d times, want once", got)
	}
	return created
}

func (f apiKeyManagementFixture) authenticate(ctx context.Context, t *testing.T, token apikey.Token,
	live bool) accountsession.Session {
	t.Helper()
	keySession, err := f.service.Authenticate(ctx, token)
	if !live {
		if !errors.Is(err, apikey.ErrUnauthenticated) {
			t.Fatalf("revoked key authenticated: %v", err)
		}
		return accountsession.Session{}
	}
	loginWorkspace, bound := keySession.LoginWorkspaceID()
	if err != nil || !keySession.IsAPIKey() || !bound || loginWorkspace != f.ws ||
		keySession.PrincipalID() != f.session.PrincipalID() {
		t.Fatalf("Authenticate(new key) = %v (key %v, workspace %v)", err, keySession.IsAPIKey(), loginWorkspace)
	}
	return keySession
}

func (f apiKeyManagementFixture) listAndRead(ctx context.Context, t *testing.T, keyID apikey.ID) {
	t.Helper()
	page, err := f.manager.List(ctx, f.session, apikey.ListRequest{WorkspaceID: f.ws})
	found := false
	for _, key := range page.Keys {
		found = found || key.ID == keyID
	}
	if err != nil || !found {
		t.Fatalf("List() = %d keys, %v; the new key missing", len(page.Keys), err)
	}
	key, err := f.manager.Read(ctx, f.session, f.ws, keyID)
	if err != nil || key.ID != keyID || key.Name != "go-store" {
		t.Fatalf("Read() = %+v, %v", key, err)
	}
}

func (f apiKeyManagementFixture) revokeItself(ctx context.Context, t *testing.T, keySession accountsession.Session,
	created apikey.Created) {
	t.Helper()
	correlation, _ := publicid.New()
	request := apikey.RevokeRequest{WorkspaceID: f.ws, KeyID: created.Key.ID, CorrelationID: correlation}
	keyCtx := accountsession.WithActorCredential(ctx, keySession)
	revoked, err := f.manager.Revoke(keyCtx, keySession, request)
	if err != nil || revoked.State != apikey.StateRevoked {
		t.Fatalf("self-revoke = %+v, %v", revoked, err)
	}
	if got := f.auditCount(ctx, t, "api_key.revoked", created.Key.ID, true); got != 1 {
		t.Fatalf("self-revocation recorded with its credential %d times, want once", got)
	}
	f.authenticate(ctx, t, created.Token, false)
	again, err := f.manager.Revoke(ctx, f.session, request)
	if err != nil || again.State != apikey.StateRevoked || again.ID != created.Key.ID {
		t.Fatalf("revoking an ended key as its person = %+v, %v; want it back unchanged", again, err)
	}
}

// auditCount counts the key's events of one action, with or without the key
// recorded as the actor's credential.
func (f apiKeyManagementFixture) auditCount(ctx context.Context, t *testing.T, action string, keyID apikey.ID,
	withCredential bool) int {
	t.Helper()
	var count int
	if err := f.admin.QueryRow(ctx, `SELECT count(*) FROM mesh_audit.audit_event AS event
WHERE event.action = $1 AND event.target_kind = 'api_key' AND event.target_public_id = $2::UUID
  AND (event.actor_credential_public_id IS NOT DISTINCT FROM $2::UUID) = $3`, action, keyID.String(), withCredential).Scan(&count); err != nil {
		t.Fatalf("count audit events: %v", err)
	}
	return count
}

// refusals: another key, another Workspace, an unknown member and the member
// paths without member.manage are all not found.
func (f apiKeyManagementFixture) refusals(ctx context.Context, t *testing.T, keyID apikey.ID) {
	t.Helper()
	unknownKey, _ := apikey.NewID()
	otherWorkspace, _ := workspace.ParseID("01890f00-0000-7000-8000-00000000f3fe")
	unknownMember, _ := identity.ParsePrincipalID("01890f00-0000-7000-8000-00000000f3fd")
	self := f.session.PrincipalID()
	correlation, _ := publicid.New()
	for _, test := range []struct {
		name string
		call func() error
		want error
	}{
		{"unknown key", func() error { _, err := f.manager.Read(ctx, f.session, f.ws, unknownKey); return err },
			apikey.ErrNotFound},
		{"own key in another Workspace", func() error {
			_, err := f.manager.Read(ctx, f.session, otherWorkspace, keyID)
			return err
		}, apikey.ErrNotFound},
		{"unknown member", func() error {
			_, err := f.manager.List(ctx, f.session, apikey.ListRequest{WorkspaceID: f.ws, MemberID: &unknownMember})
			return err
		}, apikey.ErrNotFound},
		// The Session holds no member.manage: a member path answers like an
		// unknown member, before the owner/self refusal (MTM02) is reached.
		{"member list without member.manage", func() error {
			_, err := f.manager.List(ctx, f.session, apikey.ListRequest{WorkspaceID: f.ws, MemberID: &self})
			return err
		}, apikey.ErrNotFound},
		{"member revoke without member.manage", func() error {
			_, err := f.manager.Revoke(ctx, f.session, apikey.RevokeRequest{WorkspaceID: f.ws, MemberID: &self,
				KeyID: keyID, CorrelationID: correlation})
			return err
		}, apikey.ErrNotFound},
	} {
		if err := test.call(); !errors.Is(err, test.want) {
			t.Errorf("%s: error = %v, want %v", test.name, err, test.want)
		}
	}
	if key, err := f.manager.Read(ctx, f.session, f.ws, keyID); err != nil || key.State != apikey.StateActive {
		t.Fatalf("refusals changed the key: %+v, %v", key, err)
	}
}

// assertKeyReadsMatchItsPerson calls the reads first opened to keys through
// their stores, as the person and as the person's key: the key answers
// exactly what the person may read with read permissions (success or the
// same refusal, the same number of items), in the key's own Workspace.
func assertKeyReadsMatchItsPerson(ctx context.Context, t *testing.T, admin *pgx.Conn,
	runtimePool *postgresadapter.Pool, person, key accountsession.Session, wsID workspace.ID,
) {
	t.Helper()
	var networkText string
	if err := admin.QueryRow(ctx, `SELECT network.public_id::TEXT FROM mesh.network AS network
JOIN mesh.workspace AS workspace ON workspace.id = network.workspace_id
WHERE workspace.public_id = $1::UUID AND network.state = 'active' ORDER BY network.public_id LIMIT 1`,
		wsID.String()).Scan(&networkText); err != nil {
		t.Fatalf("a Network of the key's Workspace: %v", err)
	}
	networkID, _ := network.ParseID(networkText)
	scope, err := network.NewScope(wsID, networkID)
	if err != nil {
		t.Fatal(err)
	}
	reads := keyReadProbes(t, runtimePool, wsID, scope)
	succeeded := 0
	for name, read := range reads {
		personCount, personErr := read(ctx, person)
		keyCount, keyErr := read(ctx, key)
		if (personErr == nil) != (keyErr == nil) || personCount != keyCount {
			t.Errorf("%s: person (%d, %v) and key (%d, %v) differ", name, personCount, personErr, keyCount, keyErr)
		}
		if personErr == nil {
			succeeded++
		}
	}
	if succeeded == 0 {
		t.Fatal("baseline: the person could read none of the key's operations")
	}
}

type keyReadProbe func(context.Context, accountsession.Session) (int, error)

func keyReadProbes(t *testing.T, runtimePool *postgresadapter.Pool, wsID workspace.ID,
	scope network.Scope) map[string]keyReadProbe {
	t.Helper()
	options := postgresadapter.AccountSessionOptions{StatementTimeout: 5 * time.Second, IdleTimeout: 10 * time.Second}
	devices, err1 := postgresadapter.NewConsoleDeviceInventoryStore(runtimePool, options)
	summaries, err2 := postgresadapter.NewConsoleNetworkSummaryStore(runtimePool, options)
	members, err3 := postgresadapter.NewWorkspaceRoleStore(runtimePool, options)
	networks, err4 := postgresadapter.NewNetworkDeletionStore(runtimePool, options)
	audit, err5 := postgresadapter.NewAuditHistoryStore(runtimePool, options)
	if err := errors.Join(err1, err2, err3, err4, err5); err != nil {
		t.Fatal(err)
	}
	return map[string]keyReadProbe{
		"Devices": func(ctx context.Context, session accountsession.Session) (int, error) {
			result, err := devices.ReadDevices(ctx, session, scope, inventory.Query{Limit: 10})
			return len(result.Devices), err
		},
		"Network summaries": func(ctx context.Context, session accountsession.Session) (int, error) {
			page, err := summaries.ReadPage(ctx, session, wsID, networksummary.PageRequest{Limit: 50})
			return len(page.Items), err
		},
		"Network": func(ctx context.Context, session accountsession.Session) (int, error) {
			view, err := networks.Read(ctx, session, scope)
			return int(view.Version), err
		},
		"members": func(ctx context.Context, session accountsession.Session) (int, error) {
			directory, err := members.ListMembers(ctx, roles.ListCommand{Session: session, WorkspaceID: wsID})
			return len(directory.Members), err
		},
		"audit": func(ctx context.Context, session accountsession.Session) (int, error) {
			now := time.Now().UTC()
			page, err := audit.List(ctx, session, history.Query{WorkspaceID: wsID, Since: now.Add(-24 * time.Hour),
				Until: now.Add(time.Hour), PageSize: 100})
			return len(page.Records), err
		},
	}
}
