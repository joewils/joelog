package documents

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/auditlog"
	"github.com/joewils/joeffl/internal/organizations"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
	"github.com/joewils/joeffl/internal/platform/malware"
)

const MaxUploadBytes = 10 << 20
const retainedIndefinitely = "9999-12-31T23:59:59Z"

var (
	ErrForbidden       = errors.New("document access denied")
	ErrNotFound        = errors.New("document not found")
	ErrInfected        = errors.New("document failed malware scan")
	ErrIntegrity       = errors.New("document content integrity check failed")
	ErrRetentionActive = errors.New("document retention period has not elapsed")
)

type ObjectStore interface {
	Put(context.Context, string, []byte) error
	Get(context.Context, string) ([]byte, error)
	Delete(context.Context, string) error
}

type UploadInput struct {
	FirearmID    string
	Filename     string
	DeclaredType string
	Content      []byte
}

type Document struct {
	ID             string
	FirearmID      string
	Filename       string
	ContentType    string
	ByteSize       int64
	SHA256         string
	StorageKey     string
	ScanEngine     string
	UploadedBy     string
	CreatedAt      string
	RetentionUntil string
	DeletedAt      string
}

type Artifact struct {
	Document
	Content []byte
}

type Service struct {
	store   *platformdb.TenantStore
	objects ObjectStore
	scanner malware.Scanner
	actorID string
	role    organizations.Role
	now     func() time.Time
}

func NewService(store *platformdb.TenantStore, objects ObjectStore, scanner malware.Scanner, actorID string, role organizations.Role) (*Service, error) {
	if store == nil || objects == nil || scanner == nil {
		return nil, errors.New("tenant store, object store, and malware scanner are required")
	}
	parsedActor, err := uuid.Parse(actorID)
	if err != nil || parsedActor.String() != actorID {
		return nil, errors.New("actor ID must be a canonical UUID")
	}
	if role != organizations.RoleOwner && role != organizations.RoleAdmin && role != organizations.RoleCollaborator && role != organizations.RoleGuest && role != organizations.RoleInspector {
		return nil, errors.New("actor role is invalid")
	}
	return &Service{store: store, objects: objects, scanner: scanner, actorID: actorID, role: role, now: time.Now}, nil
}

func (service *Service) Upload(ctx context.Context, input UploadInput) (Document, error) {
	if !service.role.CanWriteInventory() {
		return Document{}, ErrForbidden
	}
	firearmID, err := canonicalUUID(input.FirearmID, "firearm ID")
	if err != nil {
		return Document{}, err
	}
	filename, err := normalizeFilename(input.Filename)
	if err != nil {
		return Document{}, err
	}
	if len(input.Content) == 0 || len(input.Content) > MaxUploadBytes {
		return Document{}, fmt.Errorf("document must be between 1 byte and %d bytes", MaxUploadBytes)
	}
	contentType := http.DetectContentType(input.Content)
	if !allowedContentType(contentType) {
		return Document{}, errors.New("document must be a PDF, JPEG, or PNG")
	}
	declaredType := strings.TrimSpace(strings.ToLower(strings.Split(input.DeclaredType, ";")[0]))
	if declaredType != "" && declaredType != contentType {
		return Document{}, errors.New("declared document type does not match its content")
	}
	var firearmExists int
	if err := service.store.DB().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM firearm_records WHERE organization_id = ? AND id = ?)`, service.store.OrganizationID(), firearmID).Scan(&firearmExists); err != nil {
		return Document{}, fmt.Errorf("check document firearm: %w", err)
	}
	if firearmExists != 1 {
		return Document{}, ErrNotFound
	}
	scan, err := service.scanner.Scan(ctx, input.Content)
	if err != nil {
		return Document{}, fmt.Errorf("scan document: %w", err)
	}
	if scan.Infected {
		return Document{}, fmt.Errorf("%w: %s", ErrInfected, scan.Signature)
	}
	if strings.TrimSpace(scan.Engine) == "" {
		return Document{}, errors.New("malware scanner did not identify its engine")
	}
	documentID, err := uuid.NewV7()
	if err != nil {
		return Document{}, fmt.Errorf("generate document ID: %w", err)
	}
	digest := sha256.Sum256(input.Content)
	document := Document{
		ID: documentID.String(), FirearmID: firearmID, Filename: filename, ContentType: contentType,
		ByteSize: int64(len(input.Content)), SHA256: hex.EncodeToString(digest[:]),
		StorageKey: service.store.OrganizationID() + "/" + documentID.String(), ScanEngine: scan.Engine,
		UploadedBy: service.actorID, RetentionUntil: retainedIndefinitely,
	}
	if err := service.objects.Put(ctx, document.StorageKey, input.Content); err != nil {
		return Document{}, fmt.Errorf("store document: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = service.objects.Delete(context.Background(), document.StorageKey)
		}
	}()
	tx, err := service.store.DB().BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Document{}, fmt.Errorf("begin document upload: %w", err)
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `
		INSERT INTO documents (
			organization_id, id, firearm_id, original_filename, content_type, byte_size, content_sha256,
			storage_key, scan_engine, scan_result, uploaded_by_user_id, retention_until
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'clean', ?, ?)
	`, service.store.OrganizationID(), document.ID, document.FirearmID, document.Filename, document.ContentType, document.ByteSize,
		digest[:], document.StorageKey, document.ScanEngine, document.UploadedBy, document.RetentionUntil)
	if err != nil {
		return Document{}, fmt.Errorf("create document metadata: %w", err)
	}
	if err := tx.QueryRowContext(ctx, `SELECT created_at FROM documents WHERE organization_id = ? AND id = ?`, service.store.OrganizationID(), document.ID).Scan(&document.CreatedAt); err != nil {
		return Document{}, fmt.Errorf("load document creation time: %w", err)
	}
	if err := service.appendAudit(ctx, tx, "document.uploaded", document.ID, map[string]any{
		"firearm_id": document.FirearmID, "content_type": document.ContentType, "byte_size": document.ByteSize,
		"sha256": document.SHA256, "scan_engine": document.ScanEngine, "retention_until": document.RetentionUntil,
	}); err != nil {
		return Document{}, err
	}
	if err := tx.Commit(); err != nil {
		return Document{}, fmt.Errorf("commit document upload: %w", err)
	}
	committed = true
	return document, nil
}

func (service *Service) ListForFirearm(ctx context.Context, firearmID string) ([]Document, error) {
	if service.role == organizations.RoleInspector {
		return nil, ErrForbidden
	}
	firearmID, err := canonicalUUID(firearmID, "firearm ID")
	if err != nil {
		return nil, err
	}
	rows, err := service.store.DB().QueryContext(ctx, documentSelect+` WHERE organization_id = ? AND firearm_id = ? AND deleted_at IS NULL ORDER BY created_at DESC, id DESC`, service.store.OrganizationID(), firearmID)
	if err != nil {
		return nil, fmt.Errorf("list firearm documents: %w", err)
	}
	defer rows.Close()
	documents := make([]Document, 0)
	for rows.Next() {
		var document Document
		if err := scanDocument(rows, &document); err != nil {
			return nil, fmt.Errorf("scan firearm document: %w", err)
		}
		documents = append(documents, document)
	}
	return documents, rows.Err()
}

func (service *Service) Download(ctx context.Context, documentID string) (Artifact, error) {
	if service.role == organizations.RoleInspector {
		return Artifact{}, ErrForbidden
	}
	documentID, err := canonicalUUID(documentID, "document ID")
	if err != nil {
		return Artifact{}, err
	}
	var document Document
	err = scanDocument(service.store.DB().QueryRowContext(ctx, documentSelect+` WHERE organization_id = ? AND id = ? AND deleted_at IS NULL`, service.store.OrganizationID(), documentID), &document)
	if errors.Is(err, sql.ErrNoRows) {
		return Artifact{}, ErrNotFound
	}
	if err != nil {
		return Artifact{}, fmt.Errorf("load document metadata: %w", err)
	}
	content, err := service.objects.Get(ctx, document.StorageKey)
	if err != nil {
		return Artifact{}, fmt.Errorf("load document content: %w", err)
	}
	digest := sha256.Sum256(content)
	if int64(len(content)) != document.ByteSize || hex.EncodeToString(digest[:]) != document.SHA256 {
		return Artifact{}, ErrIntegrity
	}
	tx, err := service.store.DB().BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Artifact{}, fmt.Errorf("begin document download audit: %w", err)
	}
	defer tx.Rollback()
	if err := service.appendAudit(ctx, tx, "document.downloaded", document.ID, map[string]any{"firearm_id": document.FirearmID}); err != nil {
		return Artifact{}, err
	}
	if err := tx.Commit(); err != nil {
		return Artifact{}, fmt.Errorf("commit document download audit: %w", err)
	}
	return Artifact{Document: document, Content: content}, nil
}

func (service *Service) DeleteExpired(ctx context.Context, documentID string) error {
	if service.role != organizations.RoleOwner && service.role != organizations.RoleAdmin {
		return ErrForbidden
	}
	documentID, err := canonicalUUID(documentID, "document ID")
	if err != nil {
		return err
	}
	tx, err := service.store.DB().BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin document deletion: %w", err)
	}
	defer tx.Rollback()
	var storageKey, retentionUntil string
	if err := tx.QueryRowContext(ctx, `SELECT storage_key, retention_until FROM documents WHERE organization_id = ? AND id = ? AND deleted_at IS NULL`, service.store.OrganizationID(), documentID).Scan(&storageKey, &retentionUntil); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return fmt.Errorf("load retained document: %w", err)
	}
	retentionDeadline, err := time.Parse(time.RFC3339, retentionUntil)
	if err != nil {
		return fmt.Errorf("parse document retention deadline: %w", err)
	}
	if service.now().UTC().Before(retentionDeadline) {
		return ErrRetentionActive
	}
	deletedAt := service.now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `UPDATE documents SET deleted_at = ?, deleted_by_user_id = ? WHERE organization_id = ? AND id = ?`, deletedAt, service.actorID, service.store.OrganizationID(), documentID); err != nil {
		return fmt.Errorf("tombstone document: %w", err)
	}
	if err := service.appendAudit(ctx, tx, "document.deleted", documentID, map[string]any{"deleted_at": deletedAt}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit document deletion: %w", err)
	}
	if err := service.objects.Delete(ctx, storageKey); err != nil {
		return fmt.Errorf("delete retained document content: %w", err)
	}
	return nil
}

const documentSelect = `
	SELECT id, firearm_id, original_filename, content_type, byte_size, content_sha256,
	       storage_key, scan_engine, uploaded_by_user_id, created_at, retention_until,
	       COALESCE(deleted_at, '')
	FROM documents`

type rowScanner interface {
	Scan(...any) error
}

func scanDocument(row rowScanner, document *Document) error {
	var digest []byte
	if err := row.Scan(&document.ID, &document.FirearmID, &document.Filename, &document.ContentType,
		&document.ByteSize, &digest, &document.StorageKey, &document.ScanEngine, &document.UploadedBy,
		&document.CreatedAt, &document.RetentionUntil, &document.DeletedAt); err != nil {
		return err
	}
	document.SHA256 = hex.EncodeToString(digest)
	return nil
}

func (service *Service) appendAudit(ctx context.Context, tx *sql.Tx, action, documentID string, payload any) error {
	return auditlog.Append(ctx, tx, auditlog.Entry{
		OrganizationID: service.store.OrganizationID(), ActorUserID: service.actorID, Action: action, SubjectType: "document", SubjectID: documentID,
		Payload: payload, OccurredAt: service.now(),
	})
}

func canonicalUUID(value, field string) (string, error) {
	parsed, err := uuid.Parse(strings.TrimSpace(value))
	if err != nil || parsed.String() != value {
		return "", fmt.Errorf("%s must be a canonical UUID", field)
	}
	return parsed.String(), nil
}

func normalizeFilename(value string) (string, error) {
	value = strings.TrimSpace(value)
	filename := filepath.Base(value)
	if filename == "" || filename == "." || len(filename) > 255 {
		return "", errors.New("document filename must be between 1 and 255 characters")
	}
	for _, character := range filename {
		if unicode.IsControl(character) {
			return "", errors.New("document filename contains control characters")
		}
	}
	return filename, nil
}

func allowedContentType(value string) bool {
	return value == "application/pdf" || value == "image/jpeg" || value == "image/png"
}
