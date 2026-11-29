package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"meshtransit.net/core/internal/domain/audit/history"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/identity/apikey"
	"meshtransit.net/core/internal/domain/publicid"
	"meshtransit.net/core/internal/domain/workspace"
	"meshtransit.net/core/internal/platform/ratelimit"
)

type rawSubjectRecorder struct {
	digester *ratelimit.Digester
	raws     []string
}

func (recorder *rawSubjectRecorder) Subject(kind ratelimit.SubjectKind, raw string) (ratelimit.Subject, error) {
	recorder.raws = append(recorder.raws, string(kind)+"|"+raw)
	return recorder.digester.Subject(kind, raw)
}

// TD-SEC-113: an export spends its own budget, per Workspace and caller; a
// person's keys share one budget, apart from the person's own.
func TestAuditExportBudgetIsPerCallerAndKind(t *testing.T) {
	t.Parallel()
	keyID, _ := ratelimit.NewDigestKeyID("management-v1")
	material := make([]byte, 32)
	material[31] = 1
	digester, err := ratelimit.NewDigester(keyID, material)
	if err != nil {
		t.Fatal(err)
	}
	recorder := &rawSubjectRecorder{digester: digester}
	limiter := newMultiTierFakeLimiter()
	handler := &ManagementHandler{rateSubjects: recorder, rateLimiter: limiter}
	ws, _ := workspace.ParseID(managementWorkspaceID())
	path := auditEventExportPath{workspaceID: ws}
	person := managementSessionFixture(t)
	key, _ := apikey.ParseID("01890f00-0000-7000-8000-000000000971")
	keySession := apiKeySessionFixture(t, key, managementWorkspaceID(), person.PrincipalID().String())
	for range auditExportBurst {
		if _, failure := handler.limitAuditExport(t.Context(), httptest.NewRecorder(), path, keySession); failure != nil {
			t.Fatalf("export within the key budget refused: %+v", failure)
		}
	}
	response := httptest.NewRecorder()
	_, failure := handler.limitAuditExport(t.Context(), response, path, keySession)
	if failure == nil || failure.Status != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" {
		t.Fatalf("export past the key budget = %+v (Retry-After %q)", failure, response.Header().Get("Retry-After"))
	}
	// The person's own export is untouched by the keys' budget.
	if _, failure := handler.limitAuditExport(t.Context(), httptest.NewRecorder(), path, person); failure != nil {
		t.Fatalf("the person's export was refused by the keys' budget: %+v", failure)
	}
	want := "audit_export|" + managementWorkspaceID() + ":keys:" + person.PrincipalID().String()
	if recorder.raws[0] != want || recorder.raws[len(recorder.raws)-1] !=
		"audit_export|"+managementWorkspaceID()+":person:"+person.PrincipalID().String() {
		t.Fatalf("subjects = %v", recorder.raws)
	}
}

type countingExporter struct{ calls int }

func (exporter *countingExporter) Export(context.Context, accountsession.Session, history.ExportQuery) (
	history.Export, error) {
	exporter.calls++
	return history.Export{}, errors.New("not reached in this test")
}

// When this Core already builds its most exports, the next one is refused
// at once with a retry hint, before any read.
func TestAuditExportBusyGateRefusesBeforeReading(t *testing.T) {
	t.Parallel()
	keyID, _ := ratelimit.NewDigestKeyID("management-v1")
	material := make([]byte, 32)
	material[31] = 1
	digester, err := ratelimit.NewDigester(keyID, material)
	if err != nil {
		t.Fatal(err)
	}
	exporter := &countingExporter{}
	handler := &ManagementHandler{rateSubjects: digester, rateLimiter: newMultiTierFakeLimiter(),
		auditExports: exporter, auditExportSlots: make(chan struct{}, maxConcurrentAuditExports)}
	for range maxConcurrentAuditExports {
		handler.auditExportSlots <- struct{}{}
	}
	ws, _ := workspace.ParseID(managementWorkspaceID())
	correlation, _ := publicid.Parse("01890f00-0000-7000-8000-000000000f01")
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
		"/api/v1/workspaces/"+managementWorkspaceID()+"/audit-exports", nil)
	response := httptest.NewRecorder()
	code := handler.exportAuditEvents(t.Context(), response, request, correlation, auditEventExportPath{workspaceID: ws},
		managementSessionFixture(t))
	if code != "audit_export_busy" || response.Code != http.StatusTooManyRequests ||
		response.Header().Get("Retry-After") == "" || exporter.calls != 0 {
		t.Fatalf("busy export = %s %d (Retry-After %q, reads %d)", code, response.Code,
			response.Header().Get("Retry-After"), exporter.calls)
	}
	// The refusal gave its budget back: a busy Core never locks a person out.
	limiter := handler.rateLimiter.(*multiTierFakeLimiter)
	for key, used := range limiter.used {
		if used != 0 {
			t.Fatalf("a busy refusal kept its token: %s = %d", key, used)
		}
	}
	// Once a slot is free the export runs, and the slot is free again after,
	// even when the read fails.
	<-handler.auditExportSlots
	retry := httptest.NewRecorder()
	if code := handler.exportAuditEvents(t.Context(), retry, request, correlation, auditEventExportPath{workspaceID: ws},
		managementSessionFixture(t)); code == "audit_export_busy" || exporter.calls != 1 {
		t.Fatalf("export with a free slot = %s (reads %d)", code, exporter.calls)
	}
	if len(handler.auditExportSlots) != maxConcurrentAuditExports-1 {
		t.Fatalf("slots in use after the export = %d, want %d", len(handler.auditExportSlots),
			maxConcurrentAuditExports-1)
	}
}
