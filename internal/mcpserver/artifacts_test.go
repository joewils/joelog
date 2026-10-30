package mcpserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/delegation"
	"github.com/joewils/joeffl/internal/documents"
	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
	"github.com/joewils/joeffl/internal/platform/database/dbtest"
	"github.com/modelcontextprotocol/go-sdk/auth"
)

type artifactObjects map[string][]byte

func (o artifactObjects) Put(_ context.Context, key string, b []byte) error {
	o[key] = bytes.Clone(b)
	return nil
}
func (o artifactObjects) Get(_ context.Context, key string) ([]byte, error) {
	b, ok := o[key]
	if !ok {
		return nil, errors.New("not found")
	}
	return bytes.Clone(b), nil
}
func (o artifactObjects) Delete(_ context.Context, key string) error { delete(o, key); return nil }

type artifactFixture struct {
	api                      *Server
	manager                  *platformdb.MariaDBManager
	ctx                      context.Context
	info                     *auth.TokenInfo
	orgID, firearmID, bookID string
	objects                  artifactObjects
}

func artifactContext(info *auth.TokenInfo) context.Context {
	var ctx context.Context
	wrapper := auth.RequireBearerToken(func(context.Context, string, *http.Request) (*auth.TokenInfo, error) { return info, nil }, nil)
	request := httptest.NewRequest(http.MethodGet, "https://mcp.example.test/mcp", nil)
	request.Header.Set("Authorization", "Bearer test")
	wrapper(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { ctx = r.Context() })).ServeHTTP(httptest.NewRecorder(), request)
	return ctx
}

func newArtifactFixture(t *testing.T) artifactFixture {
	t.Helper()
	manager := dbtest.OpenMariaDB(t)
	userID := uuid.NewString()
	if _, err := manager.Control().Exec(`INSERT INTO users (id, email, display_name, email_verified_at) VALUES (?, ?, 'Artifact Owner', '2026-10-30T00:00:00Z')`, userID, userID+"@example.test"); err != nil {
		t.Fatal(err)
	}
	orgs := organizations.NewService(manager.Control(), manager)
	org, err := orgs.Create(context.Background(), organizations.CreateInput{OwnerUserID: userID, Slug: "artifact-test", DisplayName: "Artifacts"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Control().Exec(`UPDATE organization_subscriptions SET plan = 'collector' WHERE organization_id = ?`, org.ID); err != nil {
		t.Fatal(err)
	}
	store, err := manager.OpenTenant(context.Background(), org.ID)
	if err != nil {
		t.Fatal(err)
	}
	service, err := inventory.NewService(store, userID, organizations.RoleOwner)
	if err != nil {
		t.Fatal(err)
	}
	license, err := service.CreateLicense(context.Background(), inventory.LicenseInput{DisplayName: "Artifact License", LicenseType: inventory.LicensePersonal})
	if err != nil {
		t.Fatal(err)
	}
	book, err := service.CreateBook(context.Background(), inventory.BookInput{LicenseID: license.ID, DisplayName: "Artifact Book", Category: inventory.BookHandgun})
	if err != nil {
		t.Fatal(err)
	}
	contact, err := service.CreateContact(context.Background(), inventory.ContactInput{ContactType: inventory.ContactPerson, DisplayName: "Source", AddressLine1: "1 Main St", City: "Austin", StateCode: "TX", PostalCode: "78701"})
	if err != nil {
		t.Fatal(err)
	}
	record, err := service.Acquire(context.Background(), inventory.AcquisitionInput{BookID: book.ID, SerialNumber: "ART-001", Manufacturer: "Example", Model: "Example", Caliber: "9mm", FirearmType: "Pistol", AcquisitionDate: "2026-10-01", AcquisitionContactID: contact.ID})
	if err != nil {
		t.Fatal(err)
	}
	oauth, err := delegation.NewOAuthServer(manager.Control(), "https://mcp.example.test", "https://mcp.example.test/mcp", "artifact-client", "Artifacts", "http://127.0.0.1:8765/callback")
	if err != nil {
		t.Fatal(err)
	}
	scopes := []string{"documents:read", "documents:upload", "forms:read", "forms:write"}
	grant, err := oauth.CreateGrant(context.Background(), userID, scopes, []string{org.ID})
	if err != nil {
		t.Fatal(err)
	}
	info := &auth.TokenInfo{UserID: userID, Scopes: scopes, Expiration: time.Now().Add(time.Hour), Extra: map[string]any{"grant_id": grant.ID, "organization_ids": []string{org.ID}}}
	objects := artifactObjects{}
	api := &Server{dependencies: Dependencies{OAuth: oauth, Organizations: orgs, Tenants: manager, DB: manager.Control(), Objects: objects, FormsEnabled: true, MutationsEnabled: true, Form4473Key: bytes.Repeat([]byte{0x42}, 32)}}
	return artifactFixture{api: api, manager: manager, ctx: artifactContext(info), info: info, orgID: org.ID, firearmID: record.ID, bookID: book.ID, objects: objects}
}

func prepareArtifact(t *testing.T, f artifactFixture, content []byte) artifactInput {
	t.Helper()
	digest := sha256.Sum256(content)
	input := artifactInput{OrganizationID: f.orgID, FirearmID: f.firearmID, Filename: "private.pdf", ContentType: "application/pdf", ByteSize: int64(len(content)), SHA256: hex.EncodeToString(digest[:])}
	response := f.api.artifactTool(f.ctx, "documents_prepare_upload", input)
	if !response.OK {
		t.Fatalf("prepare upload: %#v", response.Error)
	}
	input.TicketID = response.Data.(map[string]any)["ticket_id"].(string)
	return input
}

func TestArtifactFullLimitFallbackAndIsolation(t *testing.T) {
	f := newArtifactFixture(t)
	content := bytes.Repeat([]byte("x"), documents.MaxUploadBytes)
	copy(content, "%PDF-1.7\n")
	input := prepareArtifact(t, f, content)
	for offset := 0; offset < len(content); offset += artifactChunkBytes {
		end := min(offset+artifactChunkBytes, len(content))
		input.Offset, input.ContentBase64 = int64(offset), base64.StdEncoding.EncodeToString(content[offset:end])
		if result := f.api.artifactTool(f.ctx, "documents_upload_chunk", input); !result.OK {
			t.Fatalf("chunk offset %d: %#v", offset, result.Error)
		}
	}
	// A lost response can be retried without appending duplicate data.
	if result := f.api.artifactTool(f.ctx, "documents_upload_chunk", input); !result.OK {
		t.Fatalf("retry chunk: %#v", result.Error)
	}
	result := f.api.artifactTool(f.ctx, "documents_commit_upload", input)
	if !result.OK {
		t.Fatalf("commit full upload: %#v", result.Error)
	}
	document := result.Data.(documentDTO)
	if document.ByteSize != documents.MaxUploadBytes || len(f.objects) != 1 {
		t.Fatalf("full upload: %#v objects=%d", document, len(f.objects))
	}
	if replay := f.api.artifactTool(f.ctx, "documents_commit_upload", input); !replay.OK || replay.Data.(documentDTO).ID != document.ID {
		t.Fatalf("commit replay: %#v", replay)
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte("storage_key")) || bytes.Contains(encoded, []byte(f.orgID+"/")) {
		t.Fatal("private storage details exposed")
	}
	input.DocumentID = document.ID
	result = f.api.artifactTool(f.ctx, "documents_prepare_download", input)
	if !result.OK {
		t.Fatalf("prepare download: %#v", result)
	}
	input.TicketID = result.Data.(map[string]any)["ticket_id"].(string)
	var downloaded []byte
	for input.Offset = 0; input.Offset < int64(len(content)); {
		response := f.api.artifactTool(f.ctx, "documents_read_chunk", input)
		if !response.OK {
			t.Fatalf("read chunk: %#v", response)
		}
		data := response.Data.(map[string]any)
		chunk, err := base64.StdEncoding.DecodeString(data["content_base64"].(string))
		if err != nil || len(chunk) > artifactChunkBytes {
			t.Fatalf("chunk size=%d err=%v", len(chunk), err)
		}
		downloaded = append(downloaded, chunk...)
		input.Offset = data["next_offset"].(int64)
	}
	if !bytes.Equal(downloaded, content) {
		t.Fatal("full fallback download differs")
	}
	other := *f.info
	other.Extra = map[string]any{"grant_id": uuid.NewString(), "organization_ids": []string{f.orgID}}
	if result := f.api.artifactTool(artifactContext(&other), "documents_read_chunk", artifactInput{OrganizationID: f.orgID, TicketID: input.TicketID}); result.OK {
		t.Fatal("ticket crossed grant boundary")
	}
	if _, err := f.manager.Control().Exec(`DELETE FROM memberships WHERE organization_id = ? AND user_id = ?`, f.orgID, f.info.UserID); err != nil {
		t.Fatal(err)
	}
	if result := f.api.artifactTool(f.ctx, "documents_read_chunk", artifactInput{OrganizationID: f.orgID, TicketID: input.TicketID}); result.OK {
		t.Fatal("download survived membership revocation")
	}
}

func TestArtifactHTTPAndValidation(t *testing.T) {
	f := newArtifactFixture(t)
	content := bytes.Repeat([]byte("x"), documents.MaxUploadBytes)
	copy(content, "%PDF-1.7\n")
	input := prepareArtifact(t, f, content)
	bearer := auth.RequireBearerToken(func(context.Context, string, *http.Request) (*auth.TokenInfo, error) { return f.info, nil }, nil)
	mux := http.NewServeMux()
	f.api.registerArtifactRoutes(mux, bearer)
	request := httptest.NewRequest(http.MethodPut, "https://mcp.example.test/mcp/artifacts/uploads/"+input.TicketID, bytes.NewReader(content))
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("cookie-free upload status=%d", response.Code)
	}

	request = httptest.NewRequest(http.MethodPut, "https://mcp.example.test/mcp/artifacts/uploads/"+input.TicketID, bytes.NewReader(append(bytes.Clone(content), 'x')))
	request.Header.Set("Authorization", "Bearer test")
	response = httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("oversized binary upload status=%d", response.Code)
	}
	request = httptest.NewRequest(http.MethodPut, "https://mcp.example.test/mcp/artifacts/uploads/"+input.TicketID, bytes.NewReader(content))
	request.Header.Set("Authorization", "Bearer test")
	response = httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("binary upload status=%d body=%s", response.Code, response.Body)
	}
	committed := f.api.artifactTool(f.ctx, "documents_commit_upload", input)
	if !committed.OK {
		t.Fatalf("commit binary: %#v", committed)
	}
	result := f.api.artifactTool(f.ctx, "documents_prepare_download", artifactInput{OrganizationID: f.orgID, DocumentID: committed.Data.(documentDTO).ID})
	if !result.OK {
		t.Fatalf("download ticket: %#v", result)
	}
	id := result.Data.(map[string]any)["ticket_id"].(string)
	request = httptest.NewRequest(http.MethodGet, "https://mcp.example.test/mcp/artifacts/downloads/"+id, nil)
	request.Header.Set("Authorization", "Bearer test")
	response = httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !bytes.Equal(response.Body.Bytes(), content) || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("binary download status=%d", response.Code)
	}
	for key := range f.objects {
		f.objects[key] = []byte("tampered")
	}
	response = httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("tampered download status=%d", response.Code)
	}
	oversize := artifactInput{OrganizationID: f.orgID, FirearmID: f.firearmID, Filename: "oversize.pdf", ContentType: "application/pdf", ByteSize: documents.MaxUploadBytes + 1, SHA256: strings.Repeat("0", 64)}
	if result := f.api.artifactTool(f.ctx, "documents_prepare_upload", oversize); result.OK {
		t.Fatal("oversize ticket accepted")
	}
	input = prepareArtifact(t, f, []byte("not PDF"))
	input.ContentBase64 = base64.StdEncoding.EncodeToString([]byte("not PDF"))
	if result := f.api.artifactTool(f.ctx, "documents_upload_chunk", input); !result.OK {
		t.Fatal("stage spoof")
	}
	if result := f.api.artifactTool(f.ctx, "documents_commit_upload", input); result.OK {
		t.Fatal("MIME-spoofed upload committed")
	}
	input = prepareArtifact(t, f, content)
	if _, err := f.manager.Control().Exec(`UPDATE mcp_artifact_tickets SET expires_at = 1 WHERE id = ?`, input.TicketID); err != nil {
		t.Fatal(err)
	}
	if result := f.api.artifactTool(f.ctx, "documents_commit_upload", input); result.OK {
		t.Fatal("expired ticket committed")
	}
}

func TestArtifactExpiredStagingCleanupAndRevokedGrantCommit(t *testing.T) {
	f := newArtifactFixture(t)
	content := []byte("%PDF-1.7\nprivate staged data")
	expired := prepareArtifact(t, f, content)
	expired.ContentBase64 = base64.StdEncoding.EncodeToString(content)
	if result := f.api.artifactTool(f.ctx, "documents_upload_chunk", expired); !result.OK {
		t.Fatal("stage expiring upload")
	}
	if _, err := f.manager.Control().Exec(`UPDATE mcp_artifact_tickets SET expires_at = 1 WHERE id = ?`, expired.TicketID); err != nil {
		t.Fatal(err)
	}
	active := prepareArtifact(t, f, content)
	var count int
	if err := f.manager.Control().QueryRow(`SELECT COUNT(*) FROM mcp_artifact_tickets WHERE id = ?`, expired.TicketID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("expired staged blob not reclaimed: count=%d err=%v", count, err)
	}
	active.ContentBase64 = base64.StdEncoding.EncodeToString(content)
	if result := f.api.artifactTool(f.ctx, "documents_upload_chunk", active); !result.OK {
		t.Fatal("stage active upload")
	}
	if _, err := f.manager.Control().Exec(`UPDATE mcp_oauth_grants SET revoked_at = ? WHERE id = ?`, time.Now().Unix(), artifactGrant(f.info)); err != nil {
		t.Fatal(err)
	}
	if result := f.api.artifactTool(f.ctx, "documents_commit_upload", active); result.OK {
		t.Fatal("revoked grant committed a staged upload")
	}
	if len(f.objects) != 0 {
		t.Fatal("revoked upload published object content")
	}
}
