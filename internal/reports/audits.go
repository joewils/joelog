package reports

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/organizations"
)

type InventoryAudit struct {
	ID           string
	DisplayName  string
	BookID       string
	BookName     string
	Status       string
	PendingCount int
	FoundCount   int
	MissingCount int
	TotalCount   int
	CreatedAt    string
	CompletedAt  string
}

type InventoryAuditItem struct {
	FirearmID                string
	ExpectedVersion          int64
	RecordNumber             int64
	SerialNumber             string
	Manufacturer             string
	Model                    string
	ExpectedPossessionStatus string
	ExpectedLocationPath     string
	Result                   string
	Note                     string
	CheckedAt                string
}

type InventoryAuditDetail struct {
	InventoryAudit
	Items []InventoryAuditItem
}

func (service *Service) CreateInventoryAudit(ctx context.Context, displayName, bookID string) (InventoryAuditDetail, error) {
	if !service.role.CanWriteInventory() {
		return InventoryAuditDetail{}, ErrForbidden
	}
	displayName = strings.TrimSpace(displayName)
	if displayName == "" || len(displayName) > 120 {
		return InventoryAuditDetail{}, errors.New("audit name must be between 1 and 120 characters")
	}
	bookID, err := canonicalUUID(bookID, "bound book ID")
	if err != nil {
		return InventoryAuditDetail{}, err
	}
	auditID, err := newUUID()
	if err != nil {
		return InventoryAuditDetail{}, err
	}
	tx, err := service.store.DB().BeginTx(ctx, nil)
	if err != nil {
		return InventoryAuditDetail{}, fmt.Errorf("begin inventory audit: %w", err)
	}
	defer tx.Rollback()
	var bookName string
	if err := tx.QueryRowContext(ctx, `SELECT display_name FROM bound_books WHERE id = ? AND status = 'active'`, bookID).Scan(&bookName); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return InventoryAuditDetail{}, errors.New("active bound book not found")
		}
		return InventoryAuditDetail{}, fmt.Errorf("load audit bound book: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO inventory_audits (id, display_name, book_id, created_by_user_id)
		VALUES (?, ?, ?, ?)
	`, auditID, displayName, bookID, service.actorID); err != nil {
		return InventoryAuditDetail{}, fmt.Errorf("create inventory audit: %w", err)
	}
	result, err := tx.ExecContext(ctx, `
		WITH RECURSIVE location_paths(id, path) AS (
			SELECT id, name FROM storage_locations WHERE parent_id IS NULL
			UNION ALL
			SELECT children.id, location_paths.path || ' / ' || children.name
			FROM storage_locations children
			JOIN location_paths ON location_paths.id = children.parent_id
		)
		INSERT INTO inventory_audit_items (
			audit_id, firearm_id, expected_version, record_number, serial_number, manufacturer, model,
			expected_possession_status, expected_location_path
		)
		SELECT ?, records.id, records.current_version, records.record_number,
		       versions.serial_number, versions.manufacturer, versions.model,
		       possession.status, COALESCE(location_paths.path, '')
		FROM firearm_records records
		JOIN firearm_record_versions versions
		  ON versions.firearm_id = records.id AND versions.version = records.current_version
		JOIN firearm_possession_states possession ON possession.firearm_id = records.id
		LEFT JOIN location_paths ON location_paths.id = possession.current_location_id
		WHERE records.book_id = ? AND records.status = 'on_hand'
		ORDER BY records.record_number
	`, auditID, bookID)
	if err != nil {
		return InventoryAuditDetail{}, fmt.Errorf("snapshot inventory audit: %w", err)
	}
	total, err := result.RowsAffected()
	if err != nil {
		return InventoryAuditDetail{}, fmt.Errorf("count inventory audit snapshot: %w", err)
	}
	if err := service.appendAudit(ctx, tx, "inventory_audit.created", "inventory_audit", auditID, map[string]any{
		"book_id": bookID, "record_count": total,
	}); err != nil {
		return InventoryAuditDetail{}, err
	}
	if err := tx.Commit(); err != nil {
		return InventoryAuditDetail{}, fmt.Errorf("commit inventory audit: %w", err)
	}
	return service.InventoryAuditByID(ctx, auditID)
}

func (service *Service) MarkAuditItemFound(ctx context.Context, auditID, barcodeValue string) error {
	return service.setAuditItemResult(ctx, auditID, barcodeValue, "found", "")
}

func (service *Service) MarkAuditItemNotLocated(ctx context.Context, auditID, firearmID, note string) error {
	note = strings.TrimSpace(note)
	if len(note) > 500 {
		return errors.New("audit item note must not exceed 500 characters")
	}
	return service.setAuditItemResult(ctx, auditID, firearmID, "not_located", note)
}

func (service *Service) ResetAuditItem(ctx context.Context, auditID, firearmID string) error {
	if !service.role.CanWriteInventory() {
		return ErrForbidden
	}
	auditID, firearmID, err := normalizeAuditItemIDs(auditID, firearmID)
	if err != nil {
		return err
	}
	tx, err := service.store.DB().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin audit item reset: %w", err)
	}
	defer tx.Rollback()
	if err := requireOpenAudit(ctx, tx, auditID); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE inventory_audit_items
		SET result = 'pending', note = NULL, checked_by_user_id = NULL, checked_at = NULL
		WHERE audit_id = ? AND firearm_id = ?
	`, auditID, firearmID)
	if err != nil {
		return fmt.Errorf("reset audit item: %w", err)
	}
	if affected, _ := result.RowsAffected(); affected != 1 {
		return ErrAuditItemNotFound
	}
	if err := service.appendAudit(ctx, tx, "inventory_audit.item_reset", "firearm", firearmID, map[string]any{"audit_id": auditID}); err != nil {
		return err
	}
	return tx.Commit()
}

func (service *Service) CompleteInventoryAudit(ctx context.Context, auditID string) (InventoryAuditDetail, error) {
	if !service.role.CanWriteInventory() {
		return InventoryAuditDetail{}, ErrForbidden
	}
	auditID, err := canonicalUUID(auditID, "inventory audit ID")
	if err != nil {
		return InventoryAuditDetail{}, err
	}
	tx, err := service.store.DB().BeginTx(ctx, nil)
	if err != nil {
		return InventoryAuditDetail{}, fmt.Errorf("begin inventory audit completion: %w", err)
	}
	defer tx.Rollback()
	if err := requireOpenAudit(ctx, tx, auditID); err != nil {
		return InventoryAuditDetail{}, err
	}
	completedAt := service.now().UTC().Format("2006-01-02T15:04:05.999999999Z07:00")
	if _, err := tx.ExecContext(ctx, `
		UPDATE inventory_audit_items
		SET result = 'not_located', checked_by_user_id = ?, checked_at = ?
		WHERE audit_id = ? AND result = 'pending'
	`, service.actorID, completedAt, auditID); err != nil {
		return InventoryAuditDetail{}, fmt.Errorf("close pending audit items: %w", err)
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE inventory_audits
		SET status = 'completed', completed_by_user_id = ?, completed_at = ?
		WHERE id = ? AND status = 'open'
	`, service.actorID, completedAt, auditID)
	if err != nil {
		return InventoryAuditDetail{}, fmt.Errorf("complete inventory audit: %w", err)
	}
	if affected, _ := result.RowsAffected(); affected != 1 {
		return InventoryAuditDetail{}, ErrAuditClosed
	}
	var found, missing int
	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(*) FILTER (WHERE result = 'found'), COUNT(*) FILTER (WHERE result = 'not_located')
		FROM inventory_audit_items WHERE audit_id = ?
	`, auditID).Scan(&found, &missing); err != nil {
		return InventoryAuditDetail{}, fmt.Errorf("summarize completed inventory audit: %w", err)
	}
	if err := service.appendAudit(ctx, tx, "inventory_audit.completed", "inventory_audit", auditID, map[string]any{
		"found_count": found, "not_located_count": missing,
	}); err != nil {
		return InventoryAuditDetail{}, err
	}
	if err := tx.Commit(); err != nil {
		return InventoryAuditDetail{}, fmt.Errorf("commit inventory audit completion: %w", err)
	}
	return service.InventoryAuditByID(ctx, auditID)
}

func (service *Service) ListInventoryAudits(ctx context.Context) ([]InventoryAudit, error) {
	if service.role == organizations.RoleInspector {
		return nil, ErrForbidden
	}
	rows, err := service.store.DB().QueryContext(ctx, auditSelect+` GROUP BY audits.id ORDER BY audits.created_at DESC, audits.id DESC`)
	if err != nil {
		return nil, fmt.Errorf("list inventory audits: %w", err)
	}
	defer rows.Close()
	audits := make([]InventoryAudit, 0)
	for rows.Next() {
		var audit InventoryAudit
		if err := scanInventoryAudit(rows, &audit); err != nil {
			return nil, fmt.Errorf("scan inventory audit: %w", err)
		}
		audits = append(audits, audit)
	}
	return audits, rows.Err()
}

func (service *Service) InventoryAuditByID(ctx context.Context, auditID string) (InventoryAuditDetail, error) {
	if service.role == organizations.RoleInspector {
		return InventoryAuditDetail{}, ErrForbidden
	}
	auditID, err := canonicalUUID(auditID, "inventory audit ID")
	if err != nil {
		return InventoryAuditDetail{}, err
	}
	var detail InventoryAuditDetail
	if err := scanInventoryAudit(service.store.DB().QueryRowContext(ctx, auditSelect+` WHERE audits.id = ? GROUP BY audits.id`, auditID), &detail.InventoryAudit); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return InventoryAuditDetail{}, ErrAuditNotFound
		}
		return InventoryAuditDetail{}, fmt.Errorf("load inventory audit: %w", err)
	}
	rows, err := service.store.DB().QueryContext(ctx, `
		SELECT firearm_id, expected_version, record_number, serial_number, manufacturer, model,
		       expected_possession_status, expected_location_path,
		       result, COALESCE(note, ''), COALESCE(checked_at, '')
		FROM inventory_audit_items WHERE audit_id = ?
		ORDER BY record_number, firearm_id
	`, auditID)
	if err != nil {
		return InventoryAuditDetail{}, fmt.Errorf("load inventory audit items: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var item InventoryAuditItem
		if err := rows.Scan(&item.FirearmID, &item.ExpectedVersion, &item.RecordNumber, &item.SerialNumber,
			&item.Manufacturer, &item.Model, &item.ExpectedPossessionStatus, &item.ExpectedLocationPath,
			&item.Result, &item.Note, &item.CheckedAt); err != nil {
			return InventoryAuditDetail{}, fmt.Errorf("scan inventory audit item: %w", err)
		}
		detail.Items = append(detail.Items, item)
	}
	return detail, rows.Err()
}

func (service *Service) setAuditItemResult(ctx context.Context, auditID, firearmID, result, note string) error {
	if !service.role.CanWriteInventory() {
		return ErrForbidden
	}
	auditID, firearmID, err := normalizeAuditItemIDs(auditID, firearmID)
	if err != nil {
		return err
	}
	tx, err := service.store.DB().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin audit item check: %w", err)
	}
	defer tx.Rollback()
	if err := requireOpenAudit(ctx, tx, auditID); err != nil {
		return err
	}
	checkedAt := service.now().UTC().Format("2006-01-02T15:04:05.999999999Z07:00")
	update, err := tx.ExecContext(ctx, `
		UPDATE inventory_audit_items
		SET result = ?, note = NULLIF(?, ''), checked_by_user_id = ?, checked_at = ?
		WHERE audit_id = ? AND firearm_id = ?
	`, result, note, service.actorID, checkedAt, auditID, firearmID)
	if err != nil {
		return fmt.Errorf("check audit item: %w", err)
	}
	if affected, _ := update.RowsAffected(); affected != 1 {
		return ErrAuditItemNotFound
	}
	if err := service.appendAudit(ctx, tx, "inventory_audit.item_"+result, "firearm", firearmID, map[string]any{"audit_id": auditID}); err != nil {
		return err
	}
	return tx.Commit()
}

func requireOpenAudit(ctx context.Context, tx *sql.Tx, auditID string) error {
	var status string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM inventory_audits WHERE id = ?`, auditID).Scan(&status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrAuditNotFound
		}
		return fmt.Errorf("load inventory audit status: %w", err)
	}
	if status != "open" {
		return ErrAuditClosed
	}
	return nil
}

func normalizeAuditItemIDs(auditID, firearmID string) (string, string, error) {
	auditID, err := canonicalUUID(auditID, "inventory audit ID")
	if err != nil {
		return "", "", err
	}
	firearmID, err = canonicalUUID(firearmID, "firearm ID")
	if err != nil {
		return "", "", err
	}
	return auditID, firearmID, nil
}

func newUUID() (string, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return "", fmt.Errorf("generate ID: %w", err)
	}
	return id.String(), nil
}

var auditSelect = `
	SELECT audits.id, audits.display_name, audits.book_id, books.display_name, audits.status,
	       COUNT(items.firearm_id) FILTER (WHERE items.result = 'pending'),
	       COUNT(items.firearm_id) FILTER (WHERE items.result = 'found'),
	       COUNT(items.firearm_id) FILTER (WHERE items.result = 'not_located'),
	       COUNT(items.firearm_id), audits.created_at, COALESCE(audits.completed_at, '')
	FROM inventory_audits audits
	JOIN bound_books books ON books.id = audits.book_id
	LEFT JOIN inventory_audit_items items ON items.audit_id = audits.id
`

type auditScanner interface{ Scan(...any) error }

func scanInventoryAudit(scanner auditScanner, audit *InventoryAudit) error {
	return scanner.Scan(&audit.ID, &audit.DisplayName, &audit.BookID, &audit.BookName, &audit.Status,
		&audit.PendingCount, &audit.FoundCount, &audit.MissingCount, &audit.TotalCount,
		&audit.CreatedAt, &audit.CompletedAt)
}
