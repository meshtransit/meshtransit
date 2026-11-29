package httpapi

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"meshtransit.net/core/internal/domain/audit/exportformat"
	"meshtransit.net/core/internal/domain/audit/history"
	"meshtransit.net/core/internal/domain/identity/accountsession"
	"meshtransit.net/core/internal/domain/network"
	"meshtransit.net/core/internal/domain/publicid"
	"meshtransit.net/core/internal/domain/workspace"
	"meshtransit.net/core/internal/platform/ratelimit"
)

const (
	auditEventExportOperation = "audit_event_export"
	maximumAuditExportQuery   = 512
)

// AuditExporter assembles a bounded export of whole audit streams.
type AuditExporter interface {
	Export(context.Context, accountsession.Session, history.ExportQuery) (history.Export, error)
}

type auditEventExportPath struct {
	workspaceID workspace.ID
}

// parseAuditEventExportPath matches GET /api/v1/workspaces/{ws}/audit-exports.
func parseAuditEventExportPath(request *http.Request) (auditEventExportPath, bool) {
	if request == nil || request.URL == nil || request.URL.RawPath != "" {
		return auditEventExportPath{}, false
	}
	segments := strings.Split(strings.TrimPrefix(request.URL.Path, "/"), "/")
	if len(segments) != 5 || segments[0] != "api" || segments[1] != "v1" ||
		segments[2] != "workspaces" || segments[4] != "audit-exports" {
		return auditEventExportPath{}, false
	}
	workspaceID, err := workspace.ParseID(segments[3])
	if err != nil || workspaceID.String() != segments[3] {
		return auditEventExportPath{}, false
	}
	return auditEventExportPath{workspaceID: workspaceID}, true
}

// isAuditEventExportRead admits only the GET export.
func isAuditEventExportRead(request *http.Request) bool {
	_, ok := parseAuditEventExportPath(request)
	return ok && request.Method == http.MethodGet
}

type auditExportRequest struct {
	query  history.ExportQuery
	format string
}

// parseAuditEventExportQuery accepts format (json or csv, default json),
// network_id, since and until, each at most once and never empty.
func parseAuditEventExportQuery(raw string, workspaceID workspace.ID) (auditExportRequest, bool) {
	if len(raw) > maximumAuditExportQuery {
		return auditExportRequest{}, false
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return auditExportRequest{}, false
	}
	for key, entries := range values {
		switch key {
		case "format", "network_id", "since", "until":
		default:
			return auditExportRequest{}, false
		}
		if len(entries) != 1 || entries[0] == "" {
			return auditExportRequest{}, false
		}
	}
	request := auditExportRequest{query: history.ExportQuery{WorkspaceID: workspaceID}, format: "json"}
	if value := values.Get("format"); value != "" {
		if value != "json" && value != "csv" {
			return auditExportRequest{}, false
		}
		request.format = value
	}
	if value := values.Get("network_id"); value != "" {
		networkID, err := network.ParseID(value)
		if err != nil || networkID.String() != value {
			return auditExportRequest{}, false
		}
		request.query.NetworkID = networkID
	}
	for key, target := range map[string]*time.Time{"since": &request.query.Since, "until": &request.query.Until} {
		if value := values.Get(key); value != "" {
			parsed, err := time.Parse(time.RFC3339Nano, value)
			if err != nil {
				return auditExportRequest{}, false
			}
			*target = parsed.UTC()
		}
	}
	return request, true
}

func (handler *ManagementHandler) exportAuditEvents(ctx context.Context, response http.ResponseWriter,
	request *http.Request, correlationID publicid.ID, path auditEventExportPath, session accountsession.Session) string {
	if nilContinuationDependency(handler.auditExports) {
		failure := managementError{Status: http.StatusServiceUnavailable, Code: "temporarily_unavailable",
			Message: "Activity export is temporarily unavailable", Retryable: true}
		writeManagementError(ctx, handler.logger, response, correlationID, failure)
		return failure.Code
	}
	parsed, valid := parseAuditEventExportQuery(request.URL.RawQuery, path.workspaceID)
	if !valid {
		failure := *invalidManagementRequest()
		writeManagementError(ctx, handler.logger, response, correlationID, failure)
		return failure.Code
	}
	budget, limitErr := handler.limitAuditExport(ctx, response, path, session)
	if limitErr != nil {
		writeManagementError(ctx, handler.logger, response, correlationID, *limitErr)
		return limitErr.Code
	}
	built, failure, busy := handler.buildAuditExport(ctx, session, parsed)
	if busy {
		// A refusal for lack of room serves nothing: the budget goes back.
		handler.refundAuthenticated(ctx, budget)
		response.Header().Set("Retry-After", strconv.Itoa(auditExportBusyRetrySeconds))
		failure = &managementError{Status: http.StatusTooManyRequests, Code: "audit_export_busy",
			Message: "Other exports are running; try again shortly", Retryable: true}
	}
	if failure != nil {
		writeManagementError(ctx, handler.logger, response, correlationID, *failure)
		return failure.Code
	}
	name := "meshtransit-audit-" + path.workspaceID.String() + "-" +
		built.export.GeneratedAt.UTC().Format("20060102T150405Z") + "." + built.extension
	header := response.Header()
	header.Set("Content-Type", built.contentType)
	header.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	header.Set("Cache-Control", "no-store")
	header.Set("X-Correlation-Id", correlationID.String())
	response.WriteHeader(http.StatusOK)
	if _, err := response.Write(built.body.Bytes()); err != nil && handler.logger != nil {
		handler.logger.DebugContext(ctx, "audit export write failed", "error", err)
	}
	return "success"
}

// An export reads and holds up to 10 000 records (about 14 MiB): its own
// budget per caller and Workspace on every Core, and a bound on exports
// built at once on this Core (TD-SEC-113).
const (
	auditExportBurst            = 4
	auditExportRefill           = 30 * time.Second
	maxConcurrentAuditExports   = 2
	auditExportBusyRetrySeconds = 5
)

func (handler *ManagementHandler) limitAuditExport(ctx context.Context, response http.ResponseWriter,
	path auditEventExportPath, session accountsession.Session) (continuationBudget, *managementError) {
	policy, err := ratelimit.NewPolicy(auditExportBurst, auditExportRefill)
	if err != nil {
		return continuationBudget{}, &managementError{Status: http.StatusInternalServerError,
			Code: "internal_failure", Message: "the request could not be completed"}
	}
	// A person's keys share one budget, apart from the person's own: a script
	// never uses up the exports of the person who reads Activity, and more
	// keys buy no more exports.
	caller := "person:" + session.PrincipalID().String()
	if session.IsAPIKey() {
		caller = "keys:" + session.PrincipalID().String()
	}
	budget := continuationBudget{response: response, kind: ratelimit.SubjectAuditExport,
		raw: path.workspaceID.String() + ":" + caller, policy: policy}
	return budget, handler.enforceRateLimit(ctx, response, budget.kind, budget.raw, budget.policy)
}

type builtAuditExport struct {
	export                 history.Export
	contentType, extension string
	body                   bytes.Buffer
}

// buildAuditExport reads and encodes one export while it holds one of this
// Core's export slots; the slot is free again before the answer is written,
// so a slow reader never holds it. busy reports no free slot.
func (handler *ManagementHandler) buildAuditExport(ctx context.Context, session accountsession.Session,
	parsed auditExportRequest) (built *builtAuditExport, failure *managementError, busy bool) {
	select {
	case handler.auditExportSlots <- struct{}{}:
		defer func() { <-handler.auditExportSlots }()
	default:
		return nil, nil, true
	}
	export, err := handler.auditExports.Export(ctx, session, parsed.query)
	if err != nil {
		classified := classifyAuditExportError(err)
		return nil, &classified, false
	}
	built = &builtAuditExport{export: export, contentType: "application/json", extension: "json"}
	if parsed.format == "csv" {
		built.contentType, built.extension = "text/csv; charset=utf-8", "csv"
		err = exportformat.WriteCSV(&built.body, export)
	} else {
		err = exportformat.WriteJSON(&built.body, export)
	}
	if err != nil {
		return nil, &managementError{Status: http.StatusInternalServerError, Code: "internal_failure",
			Message: "the request could not be completed"}, false
	}
	return built, nil, false
}

func classifyAuditExportError(err error) managementError {
	switch {
	case errors.Is(err, history.ErrExportTooLarge):
		return managementError{Status: http.StatusUnprocessableEntity, Code: "audit_export_too_large",
			Message: "This range holds more evidence than one export. Choose a shorter range."}
	case errors.Is(err, history.ErrForbidden):
		return managementError{Status: http.StatusForbidden, Code: "permission_denied",
			Message: "You cannot export activity in this Workspace or Network"}
	case errors.Is(err, history.ErrInvalid):
		return *invalidManagementRequest()
	default:
		return managementError{Status: http.StatusServiceUnavailable, Code: "temporarily_unavailable",
			Message: "Activity export is temporarily unavailable", Retryable: true}
	}
}
