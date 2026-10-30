package mcpserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/auditlog"
	"github.com/joewils/joeffl/internal/documents"
	"github.com/joewils/joeffl/internal/organizations"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const artifactChunkBytes = 256 << 10

type artifactInput struct {
	OrganizationID string `json:"organization_id"`
	FirearmID      string `json:"firearm_id,omitempty"`
	DocumentID     string `json:"document_id,omitempty"`
	TicketID       string `json:"ticket_id,omitempty"`
	Filename       string `json:"filename,omitempty"`
	ContentType    string `json:"content_type,omitempty"`
	ByteSize       int64  `json:"byte_size,omitempty"`
	SHA256         string `json:"sha256,omitempty"`
	ContentBase64  string `json:"content_base64,omitempty"`
	Offset         int64  `json:"offset,omitempty"`
	Page           int    `json:"page,omitempty"`
	PageSize       int    `json:"page_size,omitempty"`
}

type documentDTO struct {
	ID             string `json:"id"`
	FirearmID      string `json:"firearm_id"`
	Filename       string `json:"filename"`
	ContentType    string `json:"content_type"`
	ByteSize       int64  `json:"byte_size"`
	SHA256         string `json:"sha256"`
	CreatedAt      string `json:"created_at"`
	RetentionUntil string `json:"retention_until"`
}

func toDocumentDTO(d documents.Document) documentDTO {
	return documentDTO{d.ID, d.FirearmID, d.Filename, d.ContentType, d.ByteSize, d.SHA256, d.CreatedAt, d.RetentionUntil}
}

type artifactTicket struct {
	ID, ActorID, GrantID, OrganizationID, FirearmID, DocumentID string
	Kind, Filename, ContentType, SHA256                         string
	ByteSize, ExpiresAt                                         int64
	Content                                                     []byte
	Committed                                                   bool
}

func (s *Server) registerArtifactTools(server *mcp.Server) {
	if s.dependencies.Objects == nil || s.dependencies.DB == nil {
		return
	}
	for _, spec := range []struct {
		name, description string
		write             bool
	}{
		{"documents_list", "List bounded private document metadata for a firearm.", false},
		{"documents_prepare_download", "Issue a five-minute bearer-authenticated private download ticket with verified SHA-256.", false},
		{"documents_read_chunk", "Read at most 256 KiB as base64 for clients without binary HTTP; advance offset until byte_size.", false},
		{"documents_prepare_upload", "Prepare a five-minute private PDF/JPEG/PNG upload up to 10 MiB. Supply exact decoded byte_size and SHA-256.", true},
		{"documents_upload_chunk", "Append at most 256 KiB decoded base64 at the exact current offset. Supports the full 10 MiB limit.", true},
		{"documents_commit_upload", "Verify and publish a staged upload through existing MIME, quota, retention and audit policies. Retry the same ticket safely.", true},
	} {
		if spec.write && !s.dependencies.MutationsEnabled {
			continue
		}
		name := spec.name
		mcp.AddTool(server, &mcp.Tool{Name: name, Description: spec.description,
			Annotations: &mcp.ToolAnnotations{ReadOnlyHint: !spec.write, OpenWorldHint: boolPointer(false)}},
			wrapEnvelope(func(ctx context.Context, req *mcp.CallToolRequest, input artifactInput) (*mcp.CallToolResult, toolEnvelope, error) {
				if err := rejectUnknown(req, "organization_id", "firearm_id", "document_id", "ticket_id", "filename", "content_type", "byte_size", "sha256", "content_base64", "offset", "page", "page_size"); err != nil {
					return nil, denied("invalid_arguments", "Unknown document argument.", false), nil
				}
				return nil, s.artifactTool(ctx, name, input), nil
			}))
	}
}

func (s *Server) documentAccess(ctx context.Context, orgID, scope string) (*auth.TokenInfo, *documents.Service, error) {
	info, org, err := s.resolveOrganization(ctx, orgID, scope)
	if err != nil {
		return nil, nil, err
	}
	if organizations.Role(org.Role) == organizations.RoleInspector || (scope == "documents:upload" && !organizations.Role(org.Role).CanWriteInventory()) {
		return nil, nil, documents.ErrForbidden
	}
	store, err := s.dependencies.Tenants.OpenTenant(ctx, orgID)
	if err != nil {
		return nil, nil, err
	}
	service, err := documents.NewService(store, s.dependencies.Objects, info.UserID, organizations.Role(org.Role))
	return info, service, err
}

func artifactGrant(info *auth.TokenInfo) string {
	value, _ := info.Extra["grant_id"].(string)
	return value
}

func artifactFailure() toolEnvelope {
	return denied("document_unavailable", "The private document request could not be completed. Check access, ticket expiry, size, type and digest.", false)
}

func (s *Server) artifactTool(ctx context.Context, op string, input artifactInput) toolEnvelope {
	scope := "documents:read"
	if op == "documents_prepare_upload" || op == "documents_upload_chunk" || op == "documents_commit_upload" {
		scope = "documents:upload"
		if !s.dependencies.MutationsEnabled {
			return denied("disabled", "Document mutations are disabled.", false)
		}
	}
	info, service, err := s.documentAccess(ctx, input.OrganizationID, scope)
	if err != nil {
		return artifactFailure()
	}
	clientID, _ := info.Extra["client_id"].(string)
	ctx = auditlog.WithDelegation(ctx, auditlog.Delegation{ClientID: clientID, GrantID: artifactGrant(info), RequestID: input.TicketID})
	switch op {
	case "documents_list":
		page, err := inputPage(input.Page, input.PageSize)
		if err != nil {
			return mapDomainError(err)
		}
		rows, err := service.ListForFirearm(ctx, input.FirearmID, page)
		if err != nil {
			return artifactFailure()
		}
		items := make([]documentDTO, 0, len(rows))
		for _, row := range rows {
			items = append(items, toDocumentDTO(row))
		}
		return pagedData(items, page, len(items))
	case "documents_prepare_upload", "documents_prepare_download":
		t := artifactTicket{ID: uuid.NewString(), ActorID: info.UserID, GrantID: artifactGrant(info),
			OrganizationID: input.OrganizationID, FirearmID: input.FirearmID, DocumentID: uuid.NewString(),
			Kind: "upload", Filename: input.Filename, ContentType: input.ContentType,
			ByteSize: input.ByteSize, SHA256: input.SHA256, ExpiresAt: time.Now().Add(5 * time.Minute).Unix()}
		if op == "documents_prepare_download" {
			artifact, err := service.Download(ctx, input.DocumentID)
			if err != nil {
				return artifactFailure()
			}
			t.Kind, t.DocumentID, t.FirearmID = "download", artifact.ID, artifact.FirearmID
			t.Filename, t.ContentType, t.ByteSize, t.SHA256 = artifact.Filename, artifact.ContentType, artifact.ByteSize, artifact.SHA256
		} else {
			digest, digestErr := hex.DecodeString(t.SHA256)
			if _, err := uuid.Parse(t.FirearmID); err != nil || digestErr != nil || len(digest) != 32 || t.ByteSize < 1 || t.ByteSize > documents.MaxUploadBytes ||
				len(t.Filename) == 0 || len(t.Filename) > 255 || (t.ContentType != "application/pdf" && t.ContentType != "image/jpeg" && t.ContentType != "image/png") {
				return artifactFailure()
			}
			t.SHA256 = strings.ToLower(t.SHA256)
			store, err := s.dependencies.Tenants.OpenTenant(ctx, input.OrganizationID)
			if err != nil {
				return artifactFailure()
			}
			var exists int
			err = store.DB().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM firearm_records WHERE organization_id = ? AND id = ?)`, input.OrganizationID, t.FirearmID).Scan(&exists)
			_ = store.Close()
			if err != nil || exists != 1 {
				return artifactFailure()
			}
		}
		if t.GrantID == "" || s.createArtifactTicket(ctx, t) != nil {
			return artifactFailure()
		}
		plural := "uploads"
		if t.Kind == "download" {
			plural = "downloads"
		}
		return toolEnvelope{OK: true, Data: map[string]any{"ticket_id": t.ID, "url": s.dependencies.OAuth.Issuer() + "/mcp/artifacts/" + plural + "/" + t.ID,
			"expires_at": t.ExpiresAt, "byte_size": t.ByteSize, "sha256": t.SHA256, "chunk_bytes": artifactChunkBytes, "authorization": "Bearer token required; website cookies are not accepted."}}
	default:
		t, err := s.loadArtifactTicket(ctx, info, input.OrganizationID, input.TicketID)
		if err != nil {
			return artifactFailure()
		}
		switch op {
		case "documents_upload_chunk":
			if t.Kind != "upload" || len(input.ContentBase64) > base64.StdEncoding.EncodedLen(artifactChunkBytes) {
				return artifactFailure()
			}
			content, err := base64.StdEncoding.Strict().DecodeString(input.ContentBase64)
			if err != nil || len(content) == 0 || len(content) > artifactChunkBytes || s.appendArtifactChunk(ctx, t, input.Offset, content) != nil {
				return artifactFailure()
			}
			return toolEnvelope{OK: true, Data: map[string]any{"offset": input.Offset + int64(len(content))}}
		case "documents_commit_upload":
			document, err := s.commitArtifact(ctx, info, t, service)
			if err != nil {
				return artifactFailure()
			}
			return toolEnvelope{OK: true, Data: toDocumentDTO(document)}
		case "documents_read_chunk":
			if t.Kind != "download" || input.Offset < 0 || input.Offset >= t.ByteSize {
				return artifactFailure()
			}
			artifact, err := service.Download(ctx, t.DocumentID)
			if err != nil || artifact.SHA256 != t.SHA256 || artifact.FirearmID != t.FirearmID {
				return artifactFailure()
			}
			end := min(input.Offset+artifactChunkBytes, int64(len(artifact.Content)))
			return toolEnvelope{OK: true, Data: map[string]any{"content_base64": base64.StdEncoding.EncodeToString(artifact.Content[input.Offset:end]),
				"offset": input.Offset, "next_offset": end, "byte_size": t.ByteSize, "sha256": t.SHA256}}
		}
	}
	return artifactFailure()
}

func (s *Server) createArtifactTicket(ctx context.Context, t artifactTicket) error {
	tx, err := s.dependencies.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Serialize the per-grant staging budget and immediately reclaim expired data.
	var grant string
	if err := tx.QueryRowContext(ctx, `SELECT id FROM mcp_oauth_grants WHERE id = ? AND revoked_at IS NULL AND expires_at > ? FOR UPDATE`, t.GrantID, time.Now().Unix()).Scan(&grant); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM mcp_artifact_tickets WHERE expires_at <= ? LIMIT 100`, time.Now().Unix()); err != nil {
		return err
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM mcp_artifact_tickets WHERE grant_id = ? AND organization_id = ? AND committed = FALSE`, t.GrantID, t.OrganizationID).Scan(&count); err != nil {
		return err
	}
	if count >= 4 {
		return errors.New("ticket budget exceeded")
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO mcp_artifact_tickets
		(id, actor_user_id, grant_id, organization_id, firearm_id, document_id, kind, filename, content_type, byte_size, sha256, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, t.ID, t.ActorID, t.GrantID, t.OrganizationID, t.FirearmID, t.DocumentID, t.Kind, t.Filename, t.ContentType, t.ByteSize, t.SHA256, t.ExpiresAt)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Server) loadArtifactTicket(ctx context.Context, info *auth.TokenInfo, orgID, id string) (artifactTicket, error) {
	var t artifactTicket
	err := s.dependencies.DB.QueryRowContext(ctx, `SELECT id, actor_user_id, grant_id, organization_id, firearm_id, document_id, kind, filename, content_type, byte_size, sha256, expires_at, committed
		FROM mcp_artifact_tickets WHERE id = ? AND actor_user_id = ? AND grant_id = ? AND organization_id = ? AND expires_at > ?`,
		id, info.UserID, artifactGrant(info), orgID, time.Now().Unix()).Scan(&t.ID, &t.ActorID, &t.GrantID, &t.OrganizationID, &t.FirearmID, &t.DocumentID, &t.Kind, &t.Filename, &t.ContentType, &t.ByteSize, &t.SHA256, &t.ExpiresAt, &t.Committed)
	return t, err
}

func (s *Server) appendArtifactChunk(ctx context.Context, t artifactTicket, offset int64, content []byte) error {
	if t.Kind != "upload" || offset < 0 || offset+int64(len(content)) > t.ByteSize {
		return errors.New("invalid chunk")
	}
	result, err := s.dependencies.DB.ExecContext(ctx, `UPDATE mcp_artifact_tickets SET staged_content = CONCAT(COALESCE(staged_content, ''), ?)
		WHERE id = ? AND committed = FALSE AND expires_at > ? AND COALESCE(OCTET_LENGTH(staged_content), 0) = ?`,
		content, t.ID, time.Now().Unix(), offset)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		var existing []byte
		err := s.dependencies.DB.QueryRowContext(ctx, `SELECT SUBSTRING(staged_content, ?, ?) FROM mcp_artifact_tickets
			WHERE id = ? AND committed = FALSE AND expires_at > ?`, offset+1, len(content), t.ID, time.Now().Unix()).Scan(&existing)
		if err != nil || !bytes.Equal(existing, content) {
			return errors.New("upload offset conflict")
		}
	}
	return nil
}

func (s *Server) commitArtifact(ctx context.Context, info *auth.TokenInfo, t artifactTicket, service *documents.Service) (documents.Document, error) {
	if t.Kind != "upload" {
		return documents.Document{}, errors.New("invalid ticket")
	}
	tx, err := s.dependencies.DB.BeginTx(ctx, nil)
	if err != nil {
		return documents.Document{}, err
	}
	defer tx.Rollback()
	var role organizations.Role
	if err := tx.QueryRowContext(ctx, `SELECT m.role FROM memberships m
		JOIN organizations o ON o.id = m.organization_id JOIN users u ON u.id = m.user_id
		WHERE m.organization_id = ? AND m.user_id = ? AND o.status = 'active' AND u.status = 'active' LOCK IN SHARE MODE`,
		t.OrganizationID, info.UserID).Scan(&role); err != nil || !role.CanWriteInventory() {
		return documents.Document{}, documents.ErrForbidden
	}
	var grantID string
	if err := tx.QueryRowContext(ctx, `SELECT id FROM mcp_oauth_grants
		WHERE id = ? AND user_id = ? AND revoked_at IS NULL AND expires_at > ? FOR UPDATE`,
		artifactGrant(info), info.UserID, time.Now().Unix()).Scan(&grantID); err != nil {
		return documents.Document{}, documents.ErrForbidden
	}
	if err := tx.QueryRowContext(ctx, `SELECT staged_content, committed FROM mcp_artifact_tickets WHERE id = ? AND actor_user_id = ? AND grant_id = ? AND expires_at > ? FOR UPDATE`, t.ID, info.UserID, artifactGrant(info), time.Now().Unix()).Scan(&t.Content, &t.Committed); err != nil {
		return documents.Document{}, err
	}
	if t.Committed {
		artifact, err := service.Download(ctx, t.DocumentID)
		return artifact.Document, err
	}
	digest := sha256.Sum256(t.Content)
	if int64(len(t.Content)) != t.ByteSize || hex.EncodeToString(digest[:]) != t.SHA256 {
		return documents.Document{}, documents.ErrIntegrity
	}
	document, err := service.UploadWithID(ctx, documents.UploadInput{FirearmID: t.FirearmID, Filename: t.Filename, DeclaredType: t.ContentType, Content: t.Content}, t.DocumentID)
	if err != nil {
		return documents.Document{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE mcp_artifact_tickets SET committed = TRUE, staged_content = NULL WHERE id = ?`, t.ID); err != nil {
		return documents.Document{}, err
	}
	if err := tx.Commit(); err != nil {
		return documents.Document{}, err
	}
	return document, nil
}

func (s *Server) registerArtifactRoutes(mux *http.ServeMux, bearer func(http.Handler) http.Handler) {
	if s.dependencies.Objects == nil || s.dependencies.DB == nil {
		return
	}
	mux.Handle("PUT /mcp/artifacts/uploads/{ticket}", bearer(http.HandlerFunc(s.artifactHTTP)))
	mux.Handle("GET /mcp/artifacts/downloads/{ticket}", bearer(http.HandlerFunc(s.artifactHTTP)))
}

func (s *Server) artifactHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Header.Get("Origin") != "" {
		http.Error(w, "not available", http.StatusForbidden)
		return
	}
	info, err := s.tokenInfo(r.Context())
	if err != nil {
		http.Error(w, "not available", http.StatusNotFound)
		return
	}
	var orgID string
	err = s.dependencies.DB.QueryRowContext(r.Context(), `SELECT organization_id FROM mcp_artifact_tickets WHERE id = ? AND actor_user_id = ? AND grant_id = ? AND expires_at > ?`,
		r.PathValue("ticket"), info.UserID, artifactGrant(info), time.Now().Unix()).Scan(&orgID)
	scope := "documents:read"
	if r.Method == http.MethodPut {
		scope = "documents:upload"
	}
	if err != nil || (scope == "documents:upload" && !s.dependencies.MutationsEnabled) {
		http.Error(w, "not available", http.StatusNotFound)
		return
	}
	info, service, err := s.documentAccess(r.Context(), orgID, scope)
	if err != nil {
		http.Error(w, "not available", http.StatusNotFound)
		return
	}
	t, err := s.loadArtifactTicket(r.Context(), info, orgID, r.PathValue("ticket"))
	if err != nil {
		http.Error(w, "not available", http.StatusNotFound)
		return
	}
	if r.Method == http.MethodPut {
		if t.Kind != "upload" || t.Committed {
			http.Error(w, "not available", http.StatusConflict)
			return
		}
		content, err := io.ReadAll(http.MaxBytesReader(w, r.Body, t.ByteSize))
		digest := sha256.Sum256(content)
		if err != nil || int64(len(content)) != t.ByteSize || hex.EncodeToString(digest[:]) != t.SHA256 ||
			http.DetectContentType(content) != t.ContentType || s.appendArtifactChunk(r.Context(), t, 0, content) != nil {
			http.Error(w, "invalid document content or upload offset", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if t.Kind != "download" {
		http.Error(w, "not available", http.StatusNotFound)
		return
	}
	artifact, err := service.Download(r.Context(), t.DocumentID)
	if err != nil || artifact.FirearmID != t.FirearmID || artifact.SHA256 != t.SHA256 {
		http.Error(w, "not available", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", artifact.ContentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(artifact.Content)))
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": artifact.Filename}))
	w.Header().Set("ETag", `"`+artifact.SHA256+`"`)
	digest := sha256.Sum256(artifact.Content)
	w.Header().Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(digest[:])+":")
	_, _ = w.Write(artifact.Content)
}
