package web

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"regexp"
	"strings"
	"testing"
)

var documentDownloadPattern = regexp.MustCompile(`/app/documents/([0-9a-f-]{36})/download`)

func TestDocumentUploadAndDownloadBrowserFlow(t *testing.T) {
	fixture := newMilestoneThreeBrowserFixture(t)
	cookies := []*http.Cookie{fixture.session, fixture.csrf}
	recordPath := "/app/inventory/" + fixture.recordIDs[0]
	recordPage := performRequest(t, fixture.server, http.MethodGet, recordPath, nil, cookies)
	if recordPage.Code != http.StatusOK || !strings.Contains(recordPage.Body.String(), "No attachments") {
		t.Fatalf("expected empty attachment panel, status=%d body=%q", recordPage.Code, recordPage.Body.String())
	}

	withoutCSRF := performMultipartUpload(t, fixture.server, recordPath+"/documents", "", "denied.pdf", "application/pdf", []byte("%PDF-1.4\n%%EOF"), cookies)
	if withoutCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected document upload CSRF denial, got %d", withoutCSRF.Code)
	}
	content := []byte("%PDF-1.4\nprivate transfer document\n%%EOF")
	uploaded := performMultipartUpload(t, fixture.server, recordPath+"/documents", formToken(t, recordPage), "transfer.pdf", "application/pdf", content, cookies)
	if uploaded.Code != http.StatusSeeOther || uploaded.Header().Get("Location") != recordPath {
		t.Fatalf("expected document upload redirect, status=%d body=%q", uploaded.Code, uploaded.Body.String())
	}
	updatedPage := performRequest(t, fixture.server, http.MethodGet, recordPath, nil, cookies)
	downloadMatch := documentDownloadPattern.FindStringSubmatch(updatedPage.Body.String())
	if len(downloadMatch) != 2 || !strings.Contains(updatedPage.Body.String(), "transfer.pdf") {
		t.Fatalf("expected attachment metadata, got %q", updatedPage.Body.String())
	}
	download := performRequest(t, fixture.server, http.MethodGet, downloadMatch[0], nil, cookies)
	if download.Code != http.StatusOK || download.Header().Get("Content-Type") != "application/pdf" || download.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("unexpected document download headers: status=%d headers=%v", download.Code, download.Header())
	}
	if download.Header().Get("X-Content-SHA256") == "" || !bytes.Equal(download.Body.Bytes(), content) {
		t.Fatal("unexpected private document content or digest")
	}
	if disposition := download.Header().Get("Content-Disposition"); disposition != `attachment; filename=transfer.pdf` {
		t.Fatalf("expected attachment disposition, got %q", disposition)
	}
	viewPath := strings.TrimSuffix(downloadMatch[0], "/download") + "/view"
	if !strings.Contains(updatedPage.Body.String(), `href="`+viewPath+`" target="_blank"`) {
		t.Fatalf("expected attachment to open inline in a new tab, got %q", updatedPage.Body.String())
	}
	view := performRequest(t, fixture.server, http.MethodGet, viewPath, nil, cookies)
	if view.Code != http.StatusOK || view.Header().Get("Content-Disposition") != `inline; filename=transfer.pdf` ||
		view.Header().Get("Content-Type") != "application/pdf" || view.Header().Get("X-Content-Type-Options") != "nosniff" ||
		view.Header().Get("Cache-Control") != "private, no-store" || !bytes.Equal(view.Body.Bytes(), content) {
		t.Fatalf("unexpected inline document response: status=%d headers=%v", view.Code, view.Header())
	}
	if view.Header().Get("Content-Security-Policy") != defaultSecurityPolicy {
		t.Fatalf("expected inline PDF to keep the default policy, got %q", view.Header().Get("Content-Security-Policy"))
	}
	imageUpload := performMultipartUpload(t, fixture.server, recordPath+"/documents", formToken(t, updatedPage), "photo.png", "image/png", []byte("\x89PNG\r\n\x1a\nimage"), cookies)
	if imageUpload.Code != http.StatusSeeOther {
		t.Fatalf("expected image upload redirect, status=%d body=%q", imageUpload.Code, imageUpload.Body.String())
	}
	imagePage := performRequest(t, fixture.server, http.MethodGet, recordPath, nil, cookies)
	imageMatch := regexp.MustCompile(`/app/documents/[0-9a-f-]{36}/view" target="_blank" rel="noopener">photo.png`).FindString(imagePage.Body.String())
	if imageMatch == "" {
		t.Fatalf("expected image view link, got %q", imagePage.Body.String())
	}
	imageView := performRequest(t, fixture.server, http.MethodGet, imageMatch[:strings.Index(imageMatch, `"`)], nil, cookies)
	if imageView.Code != http.StatusOK || imageView.Header().Get("Content-Security-Policy") != inlineImageSecurityPolicy {
		t.Fatalf("unexpected inline image response: status=%d headers=%v", imageView.Code, imageView.Header())
	}

	spoofed := performMultipartUpload(t, fixture.server, recordPath+"/documents", formToken(t, updatedPage), "spoofed.pdf", "application/pdf", []byte("plain text"), cookies)
	if spoofed.Code != http.StatusUnprocessableEntity || !strings.Contains(spoofed.Body.String(), "document must be a PDF, JPEG, or PNG") || strings.Contains(spoofed.Body.String(), "spoofed.pdf</a>") {
		t.Fatalf("expected spoofed upload rejection, status=%d body=%q", spoofed.Code, spoofed.Body.String())
	}
}

func performMultipartUpload(t *testing.T, server http.Handler, target, csrfToken, filename, contentType string, content []byte, cookies []*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if csrfToken != "" {
		if err := writer.WriteField("csrf_token", csrfToken); err != nil {
			t.Fatalf("write multipart CSRF token: %v", err)
		}
	}
	header := make(textproto.MIMEHeader)
	header.Set("Content-Disposition", `form-data; name="document"; filename="`+filename+`"`)
	header.Set("Content-Type", contentType)
	part, err := writer.CreatePart(header)
	if err != nil {
		t.Fatalf("create multipart file: %v", err)
	}
	if _, err := io.Copy(part, bytes.NewReader(content)); err != nil {
		t.Fatalf("write multipart file: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close multipart body: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "http://example.com"+target, &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	return response
}
