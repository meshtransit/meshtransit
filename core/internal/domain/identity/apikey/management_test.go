package apikey_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"meshtransit.net/core/internal/domain/deployment"
	"meshtransit.net/core/internal/domain/identity"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/identity/apikey"
	"meshtransit.net/core/internal/domain/publicid"
	"meshtransit.net/core/internal/domain/workspace"
)

type managementStub struct {
	created              []apikey.NewKeyRecord
	createErr, revokeErr error
	replayed             *apikey.Key
	reads                int
	revokes              []apikey.RevokeRequest
	listed               []apikey.ListRequest
}

func (stub *managementStub) CreateKey(_ context.Context, _ accountsession.Session,
	record apikey.NewKeyRecord) (apikey.Key, error) {
	stub.created = append(stub.created, record)
	if stub.createErr != nil {
		return apikey.Key{}, stub.createErr
	}
	created := time.Date(2026, time.November, 28, 9, 0, 0, 0, time.UTC)
	return apikey.Key{ID: record.KeyID, WorkspaceID: record.WorkspaceID, Name: record.Name, CreatedAt: created,
		ExpiresAt: created.Add(time.Duration(record.LifetimeDays) * 24 * time.Hour), State: apikey.StateActive}, nil
}

func (stub *managementStub) ReadKeyByStepUp(context.Context, accountsession.Session, workspace.ID,
	publicid.ID) (apikey.Key, bool, error) {
	if stub.replayed == nil {
		return apikey.Key{}, false, nil
	}
	return *stub.replayed, true, nil
}

func (stub *managementStub) ListKeys(_ context.Context, _ accountsession.Session, request apikey.ListRequest,
	limit int) (apikey.Page, error) {
	if limit != apikey.PageSize {
		return apikey.Page{}, errors.New("unexpected page size")
	}
	stub.listed = append(stub.listed, request)
	return apikey.Page{Keys: []apikey.Key{}}, nil
}

func (stub *managementStub) ReadKey(_ context.Context, _ accountsession.Session, _ workspace.ID,
	keyID apikey.ID) (apikey.Key, error) {
	stub.reads++
	return apikey.Key{ID: keyID, State: apikey.StateRevoked}, nil
}

func (stub *managementStub) RevokeKey(_ context.Context, _ accountsession.Session,
	request apikey.RevokeRequest) (apikey.Key, error) {
	stub.revokes = append(stub.revokes, request)
	if stub.revokeErr != nil {
		return apikey.Key{}, stub.revokeErr
	}
	return apikey.Key{ID: request.KeyID, State: apikey.StateRevoked}, nil
}

var (
	managementWorkspace, _ = workspace.ParseID("01890f00-0000-7000-8000-000000000101")
	managementStepUp, _    = publicid.Parse("01890f00-0000-7000-8000-000000000f01")
	managementCorrelation  = mustPublicID("01890f00-0000-7000-8000-000000000f02")
)

func mustPublicID(value string) publicid.ID {
	id, err := publicid.Parse(value)
	if err != nil {
		panic(err)
	}
	return id
}

func humanSession(t *testing.T) accountsession.Session {
	t.Helper()
	now := time.Now()
	sessionID, _ := accountsession.ParseID("01890f00-0000-7000-8000-000000000821")
	principalID, _ := identity.ParsePrincipalID("01890f00-0000-7000-8000-000000000011")
	subjectID, _ := accountsession.ParseIdentitySubjectID("01890f00-0000-7000-8000-000000000711")
	depID, _ := deployment.ParseID("01890f00-0000-7000-8000-000000000001")
	session, err := accountsession.NewSession(accountsession.Params{
		ID: sessionID, DeploymentID: depID, PrincipalID: principalID, IdentitySubjectID: subjectID,
		LoginWorkspaceID: managementWorkspace, HasLoginWorkspace: true,
		AuthenticationTime: now.Add(-time.Minute), ACR: "urn:meshtransit:assurance:mfa", AMR: []string{"pwd"},
		Version: 1, PrincipalAuthorityGeneration: 1, AccountSessionGeneration: 1, ProviderGeneration: 1,
		DeploymentRecoveryEpoch: 7, IdleExpiresAt: now.Add(time.Hour), AbsoluteExpiresAt: now.Add(2 * time.Hour),
	})
	if err != nil {
		t.Fatalf("NewSession() error = %v", err)
	}
	return session
}

func newTestManager(t *testing.T, stub *managementStub) *apikey.Manager {
	t.Helper()
	keyring, err := apikey.NewKeyring(mustDigestKey(t, "api-key-v1", 0x11))
	if err != nil {
		t.Fatal(err)
	}
	manager, err := apikey.NewManager(stub, keyring)
	if err != nil {
		t.Fatal(err)
	}
	return manager
}

func createRequest(name string, days int) apikey.CreateRequest {
	return apikey.CreateRequest{WorkspaceID: managementWorkspace, StepUpID: managementStepUp, Name: name,
		LifetimeDays: days, CorrelationID: managementCorrelation}
}

func TestNormalizeName(t *testing.T) {
	t.Parallel()
	for raw, want := range map[string]string{
		"  ci-deploy ": "ci-deploy", "Bản dựng": "Bản dựng", strings.Repeat("é", 64): strings.Repeat("é", 64),
	} {
		if got, err := apikey.NormalizeName(raw); err != nil || got != want {
			t.Errorf("NormalizeName(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{"", "   ", strings.Repeat("a", 65), "tab\there", "nul\x00", "\xff\xfe", "ci\u202eyek", "zero\u200bwidth"} {
		if _, err := apikey.NormalizeName(raw); !errors.Is(err, apikey.ErrInvalid) {
			t.Errorf("NormalizeName(%q) error = %v, want ErrInvalid", raw, err)
		}
	}
}

func TestManagerCreateShowsTheTokenOnce(t *testing.T) {
	t.Parallel()
	stub := &managementStub{}
	created, err := newTestManager(t, stub).Create(t.Context(), humanSession(t), createRequest(" ci ", 90))
	if err != nil || created.Replayed || !created.Token.IsValid() || len(stub.created) != 1 {
		t.Fatalf("Create() = %+v, %v (store calls %d)", created, err, len(stub.created))
	}
	record := stub.created[0]
	if record.Name != "ci" || record.KeyID != created.Token.KeyID() || record.LifetimeDays != 90 ||
		!record.Digest.IsValid() || !record.KeySessionID.IsValid() {
		t.Fatalf("stored record = %+v", record)
	}
}

func TestManagerCreateRefusals(t *testing.T) {
	t.Parallel()
	keyID, _ := apikey.NewID()
	keySession := validAPIKeySession(t, humanSession(t).DeploymentID(), keyID, time.Now())
	for _, test := range []struct {
		name    string
		session accountsession.Session
		request apikey.CreateRequest
		want    error
	}{
		{"a key cannot create keys", keySession, createRequest("ci", 90), apikey.ErrForbidden},
		{"too short", humanSession(t), createRequest("ci", 6), apikey.ErrInvalid},
		{"too long", humanSession(t), createRequest("ci", 366), apikey.ErrInvalid},
		{"bad name", humanSession(t), createRequest("", 90), apikey.ErrInvalid},
	} {
		stub := &managementStub{}
		if _, err := newTestManager(t, stub).Create(t.Context(), test.session, test.request); !errors.Is(err, test.want) ||
			len(stub.created) != 0 {
			t.Errorf("%s: error = %v, store calls %d", test.name, err, len(stub.created))
		}
	}
	disabled, _ := apikey.NewManager(&managementStub{}, nil)
	if _, err := disabled.Create(t.Context(), humanSession(t), createRequest("ci", 90)); !errors.Is(err, apikey.ErrDisabled) {
		t.Errorf("Create() without a keyring error = %v, want ErrDisabled", err)
	}
}

func TestManagerCreateReplay(t *testing.T) {
	t.Parallel()
	created := time.Date(2026, time.November, 28, 9, 0, 0, 0, time.UTC)
	existing := apikey.Key{Name: "ci", CreatedAt: created, ExpiresAt: created.Add(90 * 24 * time.Hour),
		State: apikey.StateActive}
	for _, test := range []struct {
		name     string
		replayed *apikey.Key
		request  apikey.CreateRequest
		want     error
	}{
		{"same request", &existing, createRequest("ci", 90), nil},
		{"other name", &existing, createRequest("cd", 90), apikey.ErrReplayConflict},
		{"other lifetime", &existing, createRequest("ci", 30), apikey.ErrReplayConflict},
		{"grant made nothing", nil, createRequest("ci", 90), apikey.ErrReauthenticationRequired},
	} {
		stub := &managementStub{createErr: apikey.ErrReauthenticationRequired, replayed: test.replayed}
		result, err := newTestManager(t, stub).Create(t.Context(), humanSession(t), test.request)
		if !errors.Is(err, test.want) {
			t.Errorf("%s: error = %v, want %v", test.name, err, test.want)
			continue
		}
		if err == nil && (!result.Replayed || result.Token.IsValid() || result.Key.Name != "ci") {
			t.Errorf("%s: replay = %+v, want metadata only", test.name, result)
		}
	}
}

func TestManagerRevoke(t *testing.T) {
	t.Parallel()
	keyID, _ := apikey.NewID()
	otherID, _ := apikey.NewID()
	keySession := validAPIKeySession(t, humanSession(t).DeploymentID(), keyID, time.Now())
	revoke := func(id apikey.ID) apikey.RevokeRequest {
		return apikey.RevokeRequest{WorkspaceID: managementWorkspace, KeyID: id, CorrelationID: managementCorrelation}
	}

	stub := &managementStub{}
	if _, err := newTestManager(t, stub).Revoke(t.Context(), keySession, revoke(otherID)); !errors.Is(err, apikey.ErrNotFound) ||
		len(stub.revokes) != 0 {
		t.Fatalf("a key revoked another key: %v, store calls %d", err, len(stub.revokes))
	}
	if _, err := newTestManager(t, stub).Revoke(t.Context(), keySession, revoke(keyID)); err != nil || len(stub.revokes) != 1 {
		t.Fatalf("a key could not revoke itself: %v", err)
	}

	ended := &managementStub{revokeErr: apikey.ErrEnded}
	if key, err := newTestManager(t, ended).Revoke(t.Context(), humanSession(t), revoke(otherID)); err != nil ||
		ended.reads != 1 || key.State != apikey.StateRevoked {
		t.Fatalf("revoking one's own ended key = %+v, %v (reads %d), want the key back", key, err, ended.reads)
	}
	member, _ := identity.ParsePrincipalID("01890f00-0000-7000-8000-000000000012")
	managerRequest := revoke(otherID)
	managerRequest.MemberID = &member
	if _, err := newTestManager(t, ended).Revoke(t.Context(), humanSession(t), managerRequest); !errors.Is(err, apikey.ErrEnded) {
		t.Fatalf("a manager revoking an ended key error = %v, want ErrEnded", err)
	}
}

func TestManagerListRefusesKeys(t *testing.T) {
	t.Parallel()
	keyID, _ := apikey.NewID()
	keySession := validAPIKeySession(t, humanSession(t).DeploymentID(), keyID, time.Now())
	stub := &managementStub{}
	manager := newTestManager(t, stub)
	if _, err := manager.List(t.Context(), keySession, apikey.ListRequest{WorkspaceID: managementWorkspace}); !errors.Is(err,
		apikey.ErrForbidden) {
		t.Fatalf("a key listed keys: %v", err)
	}
	if _, err := manager.List(t.Context(), humanSession(t), apikey.ListRequest{WorkspaceID: managementWorkspace}); err != nil ||
		len(stub.listed) != 1 {
		t.Fatalf("List() = %v (calls %d)", err, len(stub.listed))
	}
	if _, err := manager.Read(t.Context(), keySession, managementWorkspace, keyID); !errors.Is(err, apikey.ErrForbidden) {
		t.Fatalf("a key read key metadata: %v", err)
	}
}
