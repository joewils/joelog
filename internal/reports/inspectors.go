package reports

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/joewils/joeffl/internal/organizations"
)

const maxInspectorGrantDuration = 30 * 24 * time.Hour

type InspectorGrantInput struct {
	InspectorUserID string
	BookIDs         []string
	ExpiresAt       time.Time
}

type InspectorGrant struct {
	ID              string
	InspectorUserID string
	StartsAt        string
	ExpiresAt       string
	RevokedAt       string
	BookIDs         []string
	BookNames       []string
}

type InspectorRecord struct {
	ID              string
	BookID          string
	BookName        string
	RecordNumber    int64
	Status          string
	SerialNumber    string
	Manufacturer    string
	Model           string
	Caliber         string
	FirearmType     string
	AcquisitionDate string
	DispositionDate string
}

func (service *Service) CreateInspectorGrant(ctx context.Context, input InspectorGrantInput) (InspectorGrant, error) {
	if !service.canManageReports() {
		return InspectorGrant{}, ErrForbidden
	}
	inspectorID, err := canonicalUUID(input.InspectorUserID, "inspector user ID")
	if err != nil {
		return InspectorGrant{}, err
	}
	if len(input.BookIDs) == 0 || len(input.BookIDs) > 100 {
		return InspectorGrant{}, errors.New("inspector grant must include between 1 and 100 bound books")
	}
	startsAt := service.now().UTC()
	expiresAt := input.ExpiresAt.UTC()
	if !expiresAt.After(startsAt) || expiresAt.Sub(startsAt) > maxInspectorGrantDuration {
		return InspectorGrant{}, errors.New("inspector grant must expire within 30 days")
	}
	bookIDs := make([]string, 0, len(input.BookIDs))
	seen := make(map[string]struct{}, len(input.BookIDs))
	for _, bookID := range input.BookIDs {
		bookID, err = canonicalUUID(bookID, "bound book ID")
		if err != nil {
			return InspectorGrant{}, err
		}
		if _, exists := seen[bookID]; exists {
			continue
		}
		seen[bookID] = struct{}{}
		bookIDs = append(bookIDs, bookID)
	}
	grantID, err := newUUID()
	if err != nil {
		return InspectorGrant{}, err
	}
	tx, err := service.store.DB().BeginTx(ctx, nil)
	if err != nil {
		return InspectorGrant{}, fmt.Errorf("begin inspector grant: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO inspector_grants (id, inspector_user_id, starts_at, expires_at, created_by_user_id)
		VALUES (?, ?, ?, ?, ?)
	`, grantID, inspectorID, startsAt.Format(time.RFC3339Nano), expiresAt.Format(time.RFC3339Nano), service.actorID); err != nil {
		return InspectorGrant{}, fmt.Errorf("create inspector grant: %w", err)
	}
	bookNames := make([]string, 0, len(bookIDs))
	for _, bookID := range bookIDs {
		var bookName string
		if err := tx.QueryRowContext(ctx, `SELECT display_name FROM bound_books WHERE id = ?`, bookID).Scan(&bookName); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return InspectorGrant{}, errors.New("inspector grant bound book not found")
			}
			return InspectorGrant{}, fmt.Errorf("load inspector grant book: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO inspector_grant_books (grant_id, book_id) VALUES (?, ?)`, grantID, bookID); err != nil {
			return InspectorGrant{}, fmt.Errorf("scope inspector grant: %w", err)
		}
		bookNames = append(bookNames, bookName)
	}
	if err := service.appendAudit(ctx, tx, "inspector_grant.created", "inspector_grant", grantID, map[string]any{
		"inspector_user_id": inspectorID, "book_ids": bookIDs, "expires_at": expiresAt.Format(time.RFC3339Nano),
	}); err != nil {
		return InspectorGrant{}, err
	}
	if err := tx.Commit(); err != nil {
		return InspectorGrant{}, fmt.Errorf("commit inspector grant: %w", err)
	}
	return InspectorGrant{ID: grantID, InspectorUserID: inspectorID, StartsAt: startsAt.Format(time.RFC3339Nano),
		ExpiresAt: expiresAt.Format(time.RFC3339Nano), BookIDs: bookIDs, BookNames: bookNames}, nil
}

func (service *Service) RevokeInspectorGrant(ctx context.Context, grantID string) error {
	if !service.canManageReports() {
		return ErrForbidden
	}
	grantID, err := canonicalUUID(grantID, "inspector grant ID")
	if err != nil {
		return err
	}
	tx, err := service.store.DB().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin inspector grant revocation: %w", err)
	}
	defer tx.Rollback()
	revokedAt := service.now().UTC().Format(time.RFC3339Nano)
	result, err := tx.ExecContext(ctx, `UPDATE inspector_grants SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`, revokedAt, grantID)
	if err != nil {
		return fmt.Errorf("revoke inspector grant: %w", err)
	}
	if affected, _ := result.RowsAffected(); affected != 1 {
		return ErrGrantNotFound
	}
	if err := service.appendAudit(ctx, tx, "inspector_grant.revoked", "inspector_grant", grantID, map[string]any{"revoked_at": revokedAt}); err != nil {
		return err
	}
	return tx.Commit()
}

func (service *Service) ListInspectorGrants(ctx context.Context) ([]InspectorGrant, error) {
	if !service.canManageReports() {
		return nil, ErrForbidden
	}
	rows, err := service.store.DB().QueryContext(ctx, `
		SELECT grants.id, grants.inspector_user_id, grants.starts_at, grants.expires_at,
		       COALESCE(grants.revoked_at, ''), books.id, books.display_name
		FROM inspector_grants grants
		JOIN inspector_grant_books scope ON scope.grant_id = grants.id
		JOIN bound_books books ON books.id = scope.book_id
		ORDER BY grants.created_at DESC, grants.id DESC, books.display_name COLLATE NOCASE
	`)
	if err != nil {
		return nil, fmt.Errorf("list inspector grants: %w", err)
	}
	defer rows.Close()
	grants := make([]InspectorGrant, 0)
	indexes := make(map[string]int)
	for rows.Next() {
		var grant InspectorGrant
		var bookID, bookName string
		if err := rows.Scan(&grant.ID, &grant.InspectorUserID, &grant.StartsAt, &grant.ExpiresAt, &grant.RevokedAt, &bookID, &bookName); err != nil {
			return nil, fmt.Errorf("scan inspector grant: %w", err)
		}
		index, exists := indexes[grant.ID]
		if !exists {
			index = len(grants)
			indexes[grant.ID] = index
			grants = append(grants, grant)
		}
		grants[index].BookIDs = append(grants[index].BookIDs, bookID)
		grants[index].BookNames = append(grants[index].BookNames, bookName)
	}
	return grants, rows.Err()
}

func (service *Service) InspectorInventory(ctx context.Context) ([]InspectorRecord, error) {
	if service.role != organizations.RoleInspector {
		return nil, ErrForbidden
	}
	return service.queryInspectorRecords(ctx, "", false)
}

func (service *Service) FindInspectorRecord(ctx context.Context, barcodeOrSerial string) (InspectorRecord, error) {
	if service.role != organizations.RoleInspector {
		return InspectorRecord{}, ErrForbidden
	}
	value := strings.TrimSpace(barcodeOrSerial)
	if value == "" || len(value) > 100 {
		return InspectorRecord{}, errors.New("scan value is invalid")
	}
	records, err := service.queryInspectorRecords(ctx, value, true)
	if err != nil {
		return InspectorRecord{}, err
	}
	if len(records) == 0 {
		return InspectorRecord{}, ErrAuditItemNotFound
	}
	return records[0], nil
}

func (service *Service) queryInspectorRecords(ctx context.Context, value string, exact bool) ([]InspectorRecord, error) {
	now := service.now().UTC().Format(time.RFC3339Nano)
	filter := ""
	args := []any{service.actorID, now, now}
	if exact {
		filter = ` AND (records.id = ? OR versions.serial_number = ? COLLATE NOCASE)`
		args = append(args, value, value)
	}
	rows, err := service.store.DB().QueryContext(ctx, `
		SELECT DISTINCT records.id, records.book_id, books.display_name, records.record_number, records.status,
		       versions.serial_number, versions.manufacturer, versions.model, versions.caliber,
		       versions.firearm_type, versions.acquisition_date, COALESCE(versions.disposition_date, '')
		FROM inspector_grants grants
		JOIN inspector_grant_books scope ON scope.grant_id = grants.id
		JOIN firearm_records records ON records.book_id = scope.book_id
		JOIN bound_books books ON books.id = records.book_id
		JOIN firearm_record_versions versions
		  ON versions.firearm_id = records.id AND versions.version = records.current_version
		WHERE grants.inspector_user_id = ? AND grants.revoked_at IS NULL
		  AND unixepoch(grants.starts_at) <= unixepoch(?) AND unixepoch(grants.expires_at) > unixepoch(?)
	`+filter+` ORDER BY books.display_name COLLATE NOCASE, records.record_number`, args...)
	if err != nil {
		return nil, fmt.Errorf("query inspector inventory: %w", err)
	}
	defer rows.Close()
	records := make([]InspectorRecord, 0)
	for rows.Next() {
		var record InspectorRecord
		if err := rows.Scan(&record.ID, &record.BookID, &record.BookName, &record.RecordNumber, &record.Status,
			&record.SerialNumber, &record.Manufacturer, &record.Model, &record.Caliber, &record.FirearmType,
			&record.AcquisitionDate, &record.DispositionDate); err != nil {
			return nil, fmt.Errorf("scan inspector inventory: %w", err)
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate inspector inventory: %w", err)
	}
	if len(records) == 0 && !exact {
		var grants int
		if err := service.store.DB().QueryRowContext(ctx, `
			SELECT COUNT(*) FROM inspector_grants
			WHERE inspector_user_id = ? AND revoked_at IS NULL
			  AND unixepoch(starts_at) <= unixepoch(?) AND unixepoch(expires_at) > unixepoch(?)
		`, service.actorID, now, now).Scan(&grants); err != nil {
			return nil, fmt.Errorf("check active inspector grant: %w", err)
		}
		if grants == 0 {
			return nil, ErrNoActiveGrant
		}
	}
	return records, nil
}
