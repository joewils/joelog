package web

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/joewils/joeffl/internal/documents"
	"github.com/joewils/joeffl/internal/organizations"
)

const documentRequestBytes = documents.MaxUploadBytes + 1<<20

const inlineImageSecurityPolicy = "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

func (handlers *authHandlers) registerDocuments(mux *http.ServeMux) {
	wrap := func(handler http.HandlerFunc) http.Handler {
		return handlers.requireUser(handlers.requireVerified(handlers.requireTenant(handler)))
	}
	mux.Handle("POST /app/inventory/{recordID}/documents", wrap(handlers.uploadDocument))
	mux.Handle("GET /app/documents/{documentID}/download", wrap(handlers.downloadDocument))
	mux.Handle("GET /app/documents/{documentID}/view", wrap(handlers.viewDocument))
}

func (handlers *authHandlers) uploadDocument(response http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(response, request.Body, documentRequestBytes)
	if err := request.ParseMultipartForm(documents.MaxUploadBytes); err != nil {
		http.Error(response, "document upload is too large or malformed", http.StatusRequestEntityTooLarge)
		return
	}
	if !handlers.csrf.valid(request) {
		http.Error(response, "invalid form token", http.StatusForbidden)
		return
	}
	file, header, err := request.FormFile("document")
	if err != nil {
		handlers.renderRecord(response, request, http.StatusUnprocessableEntity, "select a document to upload")
		return
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, documents.MaxUploadBytes+1))
	if err != nil {
		http.Error(response, "read document upload", http.StatusBadRequest)
		return
	}
	service, serviceErr := requestDocumentService(handlers, request)
	if serviceErr == nil {
		_, serviceErr = service.Upload(request.Context(), documents.UploadInput{
			FirearmID: request.PathValue("recordID"), Filename: header.Filename,
			DeclaredType: header.Header.Get("Content-Type"), Content: content,
		})
	}
	if serviceErr != nil {
		handlers.renderRecord(response, request, documentErrorStatus(serviceErr), serviceErr.Error())
		return
	}
	http.Redirect(response, request, "/app/inventory/"+request.PathValue("recordID"), http.StatusSeeOther)
}

func (handlers *authHandlers) downloadDocument(response http.ResponseWriter, request *http.Request) {
	handlers.serveDocument(response, request, "attachment")
}

// viewDocument lets the browser's built-in viewer display the stored PDF, JPEG, or PNG.
func (handlers *authHandlers) viewDocument(response http.ResponseWriter, request *http.Request) {
	handlers.serveDocument(response, request, "inline")
}

func (handlers *authHandlers) serveDocument(response http.ResponseWriter, request *http.Request, dispositionType string) {
	service, err := requestDocumentService(handlers, request)
	var artifact documents.Artifact
	if err == nil {
		artifact, err = service.Download(request.Context(), request.PathValue("documentID"))
	}
	if err != nil {
		http.Error(response, err.Error(), documentErrorStatus(err))
		return
	}
	disposition := mime.FormatMediaType(dispositionType, map[string]string{"filename": artifact.Filename})
	if disposition == "" {
		disposition = dispositionType + `; filename="document"`
	}
	response.Header().Set("Content-Type", artifact.ContentType)
	if dispositionType == "inline" && strings.HasPrefix(artifact.ContentType, "image/") {
		// Browser image viewers style the standalone image page with inline CSS.
		response.Header().Set("Content-Security-Policy", inlineImageSecurityPolicy)
	}
	response.Header().Set("Content-Disposition", disposition)
	response.Header().Set("X-Content-SHA256", artifact.SHA256)
	response.Header().Set("Cache-Control", "private, no-store")
	response.WriteHeader(http.StatusOK)
	_, _ = response.Write(artifact.Content)
}

func requestDocumentService(handlers *authHandlers, request *http.Request) (*documents.Service, error) {
	organization := currentOrganization(request.Context())
	return documents.NewService(currentTenantStore(request.Context()), handlers.documentObjects,
		currentUser(request.Context()).ID, organizations.Role(organization.Role))
}

func documentErrorStatus(err error) int {
	if errors.Is(err, documents.ErrForbidden) || errors.Is(err, documents.ErrPlanUnavailable) {
		return http.StatusForbidden
	}
	if errors.Is(err, documents.ErrNotFound) {
		return http.StatusNotFound
	}
	if errors.Is(err, documents.ErrIntegrity) {
		return http.StatusUnprocessableEntity
	}
	if errors.Is(err, http.ErrMissingFile) || strings.Contains(err.Error(), "between 1 byte") {
		return http.StatusRequestEntityTooLarge
	}
	return http.StatusUnprocessableEntity
}
