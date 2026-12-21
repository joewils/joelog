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
	"github.com/joewils/joeffl/internal/entitlements"
	"github.com/joewils/joeffl/internal/organizations"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
)

const MaxUploadBytes = 10 << 20
const retainedIndefinitely = "9999-12-31T23:59:59Z"

var (
	ErrForbidden       = errors.New("document access denied")
	ErrNotFound        = errors.New("document not found")
	ErrIntegrity       = errors.New("document content integrity check failed")
	ErrRetentionActive = errors.New("document retention period has not elapsed")
	ErrPlanUnavailable = errors.New("document uploads require a Collector plan")
	ErrStorageLimit    = errors.New("document storage limit reached")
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
	actorID string
	role    organizations.Role
	now     func() time.Time
}

func NewService(store *platformdb.TenantStore, objects ObjectStore, actorID string, role organizations.Role) (*Service, error) {
	if store == nil || objects == nil {
		return nil, errors.New("tenant store and object store are required")
	}
	parsedActor, err := uuid.Parse(actorID)
	if err != nil || parsedActor.String() != actorID {
		return nil, errors.New("actor ID must be a canonical UUID")
	}
	if role != organizations.RoleOwner && role != organizations.RoleAdmin && role != organizations.RoleCollaborator && role != organizations.RoleGuest && role != organizations.RoleInspector {
		return nil, errors.New("actor role is invalid")
	}
	return &Service{store: store, objects: objects, actorID: actorID, role: role, now: time.Now}, nil
}

func (service *Service) Upload(ctx context.Context, input UploadInput) (Document, error) {
	return service.upload(ctx, input, "")
}

// UploadWithID resumes an application-managed upload after an interrupted receipt
// write. A completed upload is reusable only when its immutable content matches.
func (service *Service) UploadWithID(ctx context.Context, input UploadInput, uploadID string) (Document, error) {
	if _, err := canonicalUUID(uploadID, "upload ID"); err != nil {
		return Document{}, err
	}
	return service.upload(ctx, input, uploadID)
}

func (service *Service) upload(ctx context.Context, input UploadInput, uploadID string) (Document, error) {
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
	documentID, err := uuid.NewV7()
	if err != nil {
		return Document{}, fmt.Errorf("generate document ID: %w", err)
	}
	digest := sha256.Sum256(input.Content)
	if uploadID != "" {
		documentID, _ = uuid.Parse(uploadID)
		var existing Document
		err := scanDocument(service.store.DB().QueryRowContext(ctx, documentSelect+` WHERE organization_id = ? AND id = ? AND deleted_at IS NULL`, service.store.OrganizationID(), uploadID), &existing)
		if err == nil {
			if existing.FirearmID != firearmID || existing.Filename != filename || existing.ContentType != contentType || existing.SHA256 != hex.EncodeToString(digest[:]) || existing.ByteSize != int64(len(input.Content)) || existing.UploadedBy != service.actorID {
				return Document{}, ErrIntegrity
			}
			return existing, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return Document{}, fmt.Errorf("load resumed upload: %w", err)
		}
	}
	document := Document{
		ID: documentID.String(), FirearmID: firearmID, Filename: filename, ContentType: contentType,
		ByteSize: int64(len(input.Content)), SHA256: hex.EncodeToString(digest[:]),
		StorageKey: service.store.OrganizationID() + "/" + documentID.String(),
		UploadedBy: service.actorID, RetentionUntil: retainedIndefinitely,
	}
	if err := service.reserveStorage(ctx, document.ID, document.ByteSize); err != nil {
		return Document{}, err
	}
	if err := service.objects.Put(ctx, document.StorageKey, input.Content); err != nil {
		service.releaseStorage(context.Background(), document.ID)
		return Document{}, fmt.Errorf("store document: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = service.objects.Delete(context.Background(), document.StorageKey)
			service.releaseStorage(context.Background(), document.ID)
		}
	}()
	tx, err := service.store.DB().BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Document{}, fmt.Errorf("begin document upload: %w", err)
	}
	defer tx.Rollback()
	var reservedBytes int64
	if err := tx.QueryRowContext(ctx, `
		SELECT byte_size
		FROM document_storage_reservations
		WHERE organization_id = ? AND id = ?
		FOR UPDATE
	`, service.store.OrganizationID(), document.ID).Scan(&reservedBytes); err != nil {
		return Document{}, fmt.Errorf("load document storage reservation: %w", err)
	}
	if reservedBytes != document.ByteSize {
		return Document{}, errors.New("document storage reservation does not match upload")
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO documents (
			organization_id, id, firearm_id, original_filename, content_type, byte_size, content_sha256,
			storage_key, uploaded_by_user_id, retention_until
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, service.store.OrganizationID(), document.ID, document.FirearmID, document.Filename, document.ContentType, document.ByteSize,
		digest[:], document.StorageKey, document.UploadedBy, document.RetentionUntil)
	if err != nil {
		return Document{}, fmt.Errorf("create document metadata: %w", err)
	}
	if err := tx.QueryRowContext(ctx, `SELECT created_at FROM documents WHERE organization_id = ? AND id = ?`, service.store.OrganizationID(), document.ID).Scan(&document.CreatedAt); err != nil {
		return Document{}, fmt.Errorf("load document creation time: %w", err)
	}
	if err := service.appendAudit(ctx, tx, "document.uploaded", document.ID, map[string]any{
		"firearm_id": document.FirearmID, "content_type": document.ContentType, "byte_size": document.ByteSize,
		"sha256": document.SHA256, "retention_until": document.RetentionUntil,
	}); err != nil {
		return Document{}, err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE organization_usage
		SET document_bytes = document_bytes + ?,
		    reserved_document_bytes = reserved_document_bytes - ?,
		    updated_at = DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')
		WHERE organization_id = ?
	`, document.ByteSize, document.ByteSize, service.store.OrganizationID()); err != nil {
		return Document{}, fmt.Errorf("commit document storage usage: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM document_storage_reservations WHERE organization_id = ? AND id = ?`, service.store.OrganizationID(), document.ID); err != nil {
		return Document{}, fmt.Errorf("remove document storage reservation: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Document{}, fmt.Errorf("commit document upload: %w", err)
	}
	committed = true
	return document, nil
}

func (service *Service) reserveStorage(ctx context.Context, reservationID string, byteSize int64) error {
	tx, err := service.store.DB().BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin document storage reservation: %w", err)
	}
	defer tx.Rollback()
	plan, err := entitlements.LoadForUpdate(ctx, tx, service.store.OrganizationID(), service.now())
	if err != nil {
		return err
	}
	if !plan.CanUploadDocuments {
		return ErrPlanUnavailable
	}
	var committedBytes, reservedBytes int64
	if err := tx.QueryRowContext(ctx, `
		SELECT document_bytes, reserved_document_bytes
		FROM organization_usage
		WHERE organization_id = ?
		FOR UPDATE
	`, service.store.OrganizationID()).Scan(&committedBytes, &reservedBytes); err != nil {
		return fmt.Errorf("load organization document usage: %w", err)
	}
	now := service.now().UTC()
	var expiredBytes int64
	if err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(byte_size), 0)
		FROM document_storage_reservations
		WHERE organization_id = ? AND expires_at <= ?
	`, service.store.OrganizationID(), now.Format(time.RFC3339Nano)).Scan(&expiredBytes); err != nil {
		return fmt.Errorf("load expired document reservations: %w", err)
	}
	if expiredBytes > 0 {
		if _, err := tx.ExecContext(ctx, `DELETE FROM document_storage_reservations WHERE organization_id = ? AND expires_at <= ?`, service.store.OrganizationID(), now.Format(time.RFC3339Nano)); err != nil {
			return fmt.Errorf("remove expired document reservations: %w", err)
		}
		if expiredBytes > reservedBytes {
			reservedBytes = 0
		} else {
			reservedBytes -= expiredBytes
		}
		if _, err := tx.ExecContext(ctx, `UPDATE organization_usage SET reserved_document_bytes = ? WHERE organization_id = ?`, reservedBytes, service.store.OrganizationID()); err != nil {
			return fmt.Errorf("reconcile expired document reservations: %w", err)
		}
	}
	otherUsage, err := entitlements.OtherOwnedUsage(ctx, tx, plan, service.store.OrganizationID(), now)
	if err != nil {
		return err
	}
	if committedBytes+reservedBytes+otherUsage.DocumentBytes+otherUsage.ReservedDocumentBytes+byteSize > plan.DocumentByteLimit {
		return ErrStorageLimit
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO document_storage_reservations (organization_id, id, byte_size, expires_at)
		VALUES (?, ?, ?, ?)
	`, service.store.OrganizationID(), reservationID, byteSize, now.Add(15*time.Minute).Format(time.RFC3339Nano)); err != nil {
		return fmt.Errorf("create document storage reservation: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE organization_usage
		SET reserved_document_bytes = reserved_document_bytes + ?, updated_at = DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')
		WHERE organization_id = ?
	`, byteSize, service.store.OrganizationID()); err != nil {
		return fmt.Errorf("reserve organization document usage: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit document storage reservation: %w", err)
	}
	return nil
}

func (service *Service) releaseStorage(ctx context.Context, reservationID string) {
	tx, err := service.store.DB().BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return
	}
	defer tx.Rollback()
	var byteSize int64
	err = tx.QueryRowContext(ctx, `
		SELECT byte_size FROM document_storage_reservations
		WHERE organization_id = ? AND id = ? FOR UPDATE
	`, service.store.OrganizationID(), reservationID).Scan(&byteSize)
	if errors.Is(err, sql.ErrNoRows) {
		return
	}
	if err != nil {
		return
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM document_storage_reservations WHERE organization_id = ? AND id = ?`, service.store.OrganizationID(), reservationID); err != nil {
		return
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE organization_usage
		SET reserved_document_bytes = reserved_document_bytes - ?, updated_at = DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')
		WHERE organization_id = ?
	`, byteSize, service.store.OrganizationID()); err != nil {
		return
	}
	_ = tx.Commit()
}

func (service *Service) ListForFirearm(ctx context.Context, firearmID string, pages ...platformdb.Page) ([]Document, error) {
	if service.role == organizations.RoleInspector {
		return nil, ErrForbidden
	}
	firearmID, err := canonicalUUID(firearmID, "firearm ID")
	if err != nil {
		return nil, err
	}
	query, err := platformdb.PageQuery(documentSelect+` WHERE organization_id = ? AND firearm_id = ? AND deleted_at IS NULL ORDER BY created_at DESC, id DESC`, pages...)
	if err != nil {
		return nil, err
	}
	rows, err := service.store.DB().QueryContext(ctx, query, service.store.OrganizationID(), firearmID)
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
	var byteSize int64
	if err := tx.QueryRowContext(ctx, `SELECT storage_key, retention_until, byte_size FROM documents WHERE organization_id = ? AND id = ? AND deleted_at IS NULL`, service.store.OrganizationID(), documentID).Scan(&storageKey, &retentionUntil, &byteSize); errors.Is(err, sql.ErrNoRows) {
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
	if _, err := tx.ExecContext(ctx, `
		UPDATE organization_usage
		SET document_bytes = document_bytes - ?, updated_at = DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')
		WHERE organization_id = ? AND document_bytes >= ?
	`, byteSize, service.store.OrganizationID(), byteSize); err != nil {
		return fmt.Errorf("release document storage usage: %w", err)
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
	       storage_key, uploaded_by_user_id, created_at, retention_until,
	       COALESCE(deleted_at, '')
	FROM documents`

type rowScanner interface {
	Scan(...any) error
}

func scanDocument(row rowScanner, document *Document) error {
	var digest []byte
	if err := row.Scan(&document.ID, &document.FirearmID, &document.Filename, &document.ContentType,
		&document.ByteSize, &digest, &document.StorageKey, &document.UploadedBy,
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
