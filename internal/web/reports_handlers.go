package web

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/joewils/joeffl/internal/entitlements"
	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
	"github.com/joewils/joeffl/internal/reports"
)

type auditsPageData struct {
	OrganizationName string
	CSRFToken        string
	CanWrite         bool
	Books            []inventory.BoundBook
	Audits           []reports.InventoryAudit
	Error            string
}

type auditDetailPageData struct {
	OrganizationName string
	CSRFToken        string
	CanWrite         bool
	Audit            reports.InventoryAuditDetail
	Error            string
}

type reportsPageData struct {
	OrganizationName       string
	OrganizationID         string
	CSRFToken              string
	Books                  []inventory.BoundBook
	Runs                   []reports.ReportRun
	Grants                 []reports.InspectorGrant
	Inspectors             []organizations.Member
	CanGeneratePaidReports bool
	Error                  string
}

type inspectionPageData struct {
	OrganizationName string
	Records          []reports.InspectorRecord
	Found            *reports.InspectorRecord
	Scan             string
	Error            string
}

func (handlers *authHandlers) registerReports(mux *http.ServeMux) {
	wrap := func(handler http.HandlerFunc) http.Handler {
		return handlers.requireUser(handlers.requireVerified(handlers.requireTenant(handler)))
	}
	mux.Handle("GET /app/audits", wrap(handlers.showAudits))
	mux.Handle("POST /app/audits", wrap(handlers.createAudit))
	mux.Handle("GET /app/audits/{auditID}", wrap(handlers.showAudit))
	mux.Handle("POST /app/audits/{auditID}/found", wrap(handlers.markAuditItemFound))
	mux.Handle("POST /app/audits/{auditID}/items/{firearmID}/not-located", wrap(handlers.markAuditItemNotLocated))
	mux.Handle("POST /app/audits/{auditID}/items/{firearmID}/reset", wrap(handlers.resetAuditItem))
	mux.Handle("POST /app/audits/{auditID}/complete", wrap(handlers.completeAudit))
	mux.Handle("GET /app/reports", wrap(handlers.showReports))
	mux.Handle("POST /app/reports", wrap(handlers.createReport))
	mux.Handle("GET /app/reports/{reportID}/download", wrap(handlers.downloadReport))
	mux.Handle("POST /app/inspector-grants", wrap(handlers.createInspectorGrant))
	mux.Handle("POST /app/inspector-grants/{grantID}/revoke", wrap(handlers.revokeInspectorGrant))
	mux.Handle("GET /app/inspection", wrap(handlers.showInspection))
}

func (handlers *authHandlers) showAudits(response http.ResponseWriter, request *http.Request) {
	handlers.renderAudits(response, request, http.StatusOK, "")
}

func (handlers *authHandlers) createAudit(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, 16<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	service, err := requestReportsService(request)
	if err == nil {
		var audit reports.InventoryAuditDetail
		audit, err = service.CreateInventoryAudit(request.Context(), request.PostFormValue("display_name"), request.PostFormValue("book_id"))
		if err == nil {
			http.Redirect(response, request, "/app/audits/"+audit.ID, http.StatusSeeOther)
			return
		}
	}
	handlers.renderAudits(response, request, reportErrorStatus(err), err.Error())
}

func (handlers *authHandlers) showAudit(response http.ResponseWriter, request *http.Request) {
	handlers.renderAudit(response, request, http.StatusOK, "")
}

func (handlers *authHandlers) markAuditItemFound(response http.ResponseWriter, request *http.Request) {
	handlers.auditMutation(response, request, func(service *reports.Service) error {
		return service.MarkAuditItemFound(request.Context(), request.PathValue("auditID"), request.PostFormValue("barcode"))
	})
}

func (handlers *authHandlers) markAuditItemNotLocated(response http.ResponseWriter, request *http.Request) {
	handlers.auditMutation(response, request, func(service *reports.Service) error {
		return service.MarkAuditItemNotLocated(request.Context(), request.PathValue("auditID"), request.PathValue("firearmID"), request.PostFormValue("note"))
	})
}

func (handlers *authHandlers) resetAuditItem(response http.ResponseWriter, request *http.Request) {
	handlers.auditMutation(response, request, func(service *reports.Service) error {
		return service.ResetAuditItem(request.Context(), request.PathValue("auditID"), request.PathValue("firearmID"))
	})
}

func (handlers *authHandlers) completeAudit(response http.ResponseWriter, request *http.Request) {
	handlers.auditMutation(response, request, func(service *reports.Service) error {
		_, err := service.CompleteInventoryAudit(request.Context(), request.PathValue("auditID"))
		return err
	})
}

func (handlers *authHandlers) auditMutation(response http.ResponseWriter, request *http.Request, mutation func(*reports.Service) error) {
	request.Body = http.MaxBytesReader(response, request.Body, 16<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	service, err := requestReportsService(request)
	if err == nil {
		err = mutation(service)
	}
	if err != nil {
		handlers.renderAudit(response, request, reportErrorStatus(err), err.Error())
		return
	}
	http.Redirect(response, request, "/app/audits/"+request.PathValue("auditID"), http.StatusSeeOther)
}

func (handlers *authHandlers) showReports(response http.ResponseWriter, request *http.Request) {
	handlers.renderReports(response, request, http.StatusOK, "")
}

func (handlers *authHandlers) createReport(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, 16<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	service, err := requestReportsService(request)
	var run reports.ReportRun
	if err == nil {
		switch request.PostFormValue("report_kind") {
		case "barcode_labels":
			run, err = service.RequestBarcodeLabels(request.Context(), request.PostFormValue("book_id"))
		case "collection_inventory":
			run, err = service.RequestCollectionInventoryReport(
				request.Context(), request.PostFormValue("book_id"), request.PostFormValue("format"),
				request.PostFormValue("include_location") == "true",
			)
		default:
			run, err = service.RequestBoundBookReport(request.Context(), request.PostFormValue("book_id"), request.PostFormValue("format"))
		}
	}
	if err == nil {
		_, err = service.ProcessReport(request.Context(), run.ID)
	}
	if err != nil {
		handlers.renderReports(response, request, reportErrorStatus(err), err.Error())
		return
	}
	http.Redirect(response, request, "/app/reports", http.StatusSeeOther)
}

func (handlers *authHandlers) downloadReport(response http.ResponseWriter, request *http.Request) {
	service, err := requestReportsService(request)
	var artifact reports.ReportArtifact
	if err == nil {
		artifact, err = service.ReportArtifactByID(request.Context(), request.PathValue("reportID"))
	}
	if err != nil {
		http.Error(response, err.Error(), reportErrorStatus(err))
		return
	}
	response.Header().Set("Content-Type", artifact.ContentType)
	response.Header().Set("Content-Disposition", `attachment; filename="`+strings.ReplaceAll(artifact.Filename, `"`, "")+`"`)
	response.Header().Set("X-Content-SHA256", strings.ToLower(fmtHex(artifact.SHA256)))
	response.WriteHeader(http.StatusOK)
	_, _ = response.Write(artifact.Content)
}

func (handlers *authHandlers) createInspectorGrant(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, 32<<10)
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	durationHours, err := strconv.Atoi(request.PostFormValue("duration_hours"))
	if err == nil && (durationHours < 1 || durationHours > 720) {
		err = errors.New("grant duration must be between 1 and 720 hours")
	}
	inspectorID := request.PostFormValue("inspector_user_id")
	if err == nil {
		team, teamErr := handlers.collaboration.Team(request.Context(), currentUser(request.Context()).ID, currentOrganization(request.Context()).ID)
		if teamErr != nil || !teamHasInspector(team, inspectorID) {
			err = reports.ErrForbidden
		}
	}
	service, serviceErr := requestReportsService(request)
	if err == nil {
		err = serviceErr
	}
	if err == nil {
		_, err = service.CreateInspectorGrant(request.Context(), reports.InspectorGrantInput{
			InspectorUserID: inspectorID, BookIDs: request.PostForm["book_id"], ExpiresAt: time.Now().UTC().Add(time.Duration(durationHours) * time.Hour),
		})
	}
	if err != nil {
		handlers.renderReports(response, request, reportErrorStatus(err), err.Error())
		return
	}
	http.Redirect(response, request, "/app/reports", http.StatusSeeOther)
}

func (handlers *authHandlers) revokeInspectorGrant(response http.ResponseWriter, request *http.Request) {
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	service, err := requestReportsService(request)
	if err == nil {
		err = service.RevokeInspectorGrant(request.Context(), request.PathValue("grantID"))
	}
	if err != nil {
		handlers.renderReports(response, request, reportErrorStatus(err), err.Error())
		return
	}
	http.Redirect(response, request, "/app/reports", http.StatusSeeOther)
}

func (handlers *authHandlers) showInspection(response http.ResponseWriter, request *http.Request) {
	service, err := requestReportsService(request)
	if err != nil {
		http.Error(response, "create inspection service", http.StatusInternalServerError)
		return
	}
	data := inspectionPageData{OrganizationName: currentOrganization(request.Context()).DisplayName, Scan: request.URL.Query().Get("scan")}
	data.Records, err = service.InspectorInventory(request.Context())
	if err == nil && data.Scan != "" {
		var found reports.InspectorRecord
		found, err = service.FindInspectorRecord(request.Context(), data.Scan)
		if err == nil {
			data.Found = &found
		}
	}
	if err != nil {
		data.Error = err.Error()
		if errors.Is(err, reports.ErrForbidden) {
			http.Error(response, "forbidden", http.StatusForbidden)
			return
		}
	}
	handlers.render(response, http.StatusOK, "inspection", data)
}

func (handlers *authHandlers) renderAudits(response http.ResponseWriter, request *http.Request, status int, message string) {
	service, err := requestReportsService(request)
	if err != nil {
		http.Error(response, "create reports service", http.StatusInternalServerError)
		return
	}
	audits, err := service.ListInventoryAudits(request.Context())
	if err != nil {
		http.Error(response, err.Error(), reportErrorStatus(err))
		return
	}
	inventoryService, _ := requestInventoryService(request)
	licenses, err := inventoryService.ListLicenses(request.Context())
	if err != nil {
		http.Error(response, "load bound books", http.StatusInternalServerError)
		return
	}
	token, err := handlers.csrf.token(response, request)
	if err != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return
	}
	organization := currentOrganization(request.Context())
	handlers.render(response, status, "audits", auditsPageData{OrganizationName: organization.DisplayName, CSRFToken: token,
		CanWrite: organizations.Role(organization.Role).CanWriteInventory(), Books: flattenBooks(licenses), Audits: audits, Error: message})
}

func (handlers *authHandlers) renderAudit(response http.ResponseWriter, request *http.Request, status int, message string) {
	service, err := requestReportsService(request)
	if err != nil {
		http.Error(response, "create reports service", http.StatusInternalServerError)
		return
	}
	audit, err := service.InventoryAuditByID(request.Context(), request.PathValue("auditID"))
	if err != nil {
		http.Error(response, err.Error(), reportErrorStatus(err))
		return
	}
	token, err := handlers.csrf.token(response, request)
	if err != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return
	}
	organization := currentOrganization(request.Context())
	handlers.render(response, status, "audit-detail", auditDetailPageData{OrganizationName: organization.DisplayName,
		CSRFToken: token, CanWrite: organizations.Role(organization.Role).CanWriteInventory(), Audit: audit, Error: message})
}

func (handlers *authHandlers) renderReports(response http.ResponseWriter, request *http.Request, status int, message string) {
	service, err := requestReportsService(request)
	if err != nil {
		http.Error(response, "create reports service", http.StatusInternalServerError)
		return
	}
	runs, err := service.ListReports(request.Context())
	if err != nil {
		http.Error(response, err.Error(), reportErrorStatus(err))
		return
	}
	grants, err := service.ListInspectorGrants(request.Context())
	if err != nil {
		http.Error(response, err.Error(), reportErrorStatus(err))
		return
	}
	inventoryService, _ := requestInventoryService(request)
	licenses, err := inventoryService.ListLicenses(request.Context())
	if err != nil {
		http.Error(response, "load bound books", http.StatusInternalServerError)
		return
	}
	team, err := handlers.collaboration.Team(request.Context(), currentUser(request.Context()).ID, currentOrganization(request.Context()).ID)
	if err != nil {
		http.Error(response, "load inspectors", http.StatusInternalServerError)
		return
	}
	inspectors := make([]organizations.Member, 0)
	for _, member := range team.Members {
		if member.Role == organizations.RoleInspector {
			inspectors = append(inspectors, member)
		}
	}
	token, err := handlers.csrf.token(response, request)
	if err != nil {
		http.Error(response, "create form token", http.StatusInternalServerError)
		return
	}
	organization := currentOrganization(request.Context())
	plan := entitlements.ForPlan(organization.Plan)
	handlers.render(response, status, "reports", reportsPageData{OrganizationName: organization.DisplayName, OrganizationID: organization.ID,
		CSRFToken: token, Books: flattenBooks(licenses), Runs: runs, Grants: grants, Inspectors: inspectors,
		CanGeneratePaidReports: plan.CanGeneratePDFReports, Error: message})
}

func requestReportsService(request *http.Request) (*reports.Service, error) {
	organization := currentOrganization(request.Context())
	return reports.NewService(currentTenantStore(request.Context()), currentUser(request.Context()).ID, organizations.Role(organization.Role))
}

func teamHasInspector(team organizations.Team, userID string) bool {
	for _, member := range team.Members {
		if member.UserID == userID && member.Role == organizations.RoleInspector {
			return true
		}
	}
	return false
}

func reportErrorStatus(err error) int {
	if errors.Is(err, reports.ErrForbidden) || errors.Is(err, reports.ErrPlanUnavailable) {
		return http.StatusForbidden
	}
	if errors.Is(err, reports.ErrAuditNotFound) || errors.Is(err, reports.ErrReportNotFound) || errors.Is(err, reports.ErrGrantNotFound) {
		return http.StatusNotFound
	}
	if errors.Is(err, reports.ErrAuditClosed) {
		return http.StatusConflict
	}
	return http.StatusUnprocessableEntity
}

func fmtHex(value []byte) string {
	const digits = "0123456789abcdef"
	encoded := make([]byte, len(value)*2)
	for index, character := range value {
		encoded[index*2] = digits[character>>4]
		encoded[index*2+1] = digits[character&0x0f]
	}
	return string(encoded)
}
