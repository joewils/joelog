package inventory

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/entitlements"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
)

var (
	ErrBookNotFound    = errors.New("bound book not found")
	ErrContactNotFound = errors.New("contact not found")
	ErrRecordNotFound  = errors.New("firearm record not found")
	ErrAlreadyDisposed = errors.New("firearm is already disposed")
)

type AcquisitionInput struct {
	BookID               string `json:"book_id"`
	InitialLocationID    string `json:"initial_location_id,omitempty"`
	SerialNumber         string `json:"serial_number"`
	Manufacturer         string `json:"manufacturer"`
	Importer             string `json:"importer,omitempty"`
	Model                string `json:"model"`
	Caliber              string `json:"caliber"`
	FirearmType          string `json:"firearm_type"`
	AcquisitionDate      string `json:"acquisition_date"`
	AcquisitionContactID string `json:"acquisition_contact_id"`
	PurchasePriceCents   *int64 `json:"purchase_price_cents,omitempty"`
}

type DispositionInput struct {
	ExpectedVersion      int64  `json:"expected_version"`
	RecordID             string `json:"record_id"`
	DispositionDate      string `json:"disposition_date"`
	DispositionContactID string `json:"disposition_contact_id"`
	SalePriceCents       *int64 `json:"sale_price_cents,omitempty"`
}

type CorrectionInput struct {
	ExpectedVersion      int64  `json:"expected_version"`
	RecordID             string `json:"record_id"`
	Reason               string `json:"reason"`
	SerialNumber         string `json:"serial_number"`
	Manufacturer         string `json:"manufacturer"`
	Importer             string `json:"importer,omitempty"`
	Model                string `json:"model"`
	Caliber              string `json:"caliber"`
	FirearmType          string `json:"firearm_type"`
	AcquisitionDate      string `json:"acquisition_date"`
	AcquisitionContactID string `json:"acquisition_contact_id"`
	PurchasePriceCents   *int64 `json:"purchase_price_cents,omitempty"`
}

type Record struct {
	ID                     string
	BookID                 string
	BookName               string
	RecordNumber           int64
	Status                 string
	Version                int64
	ChangeKind             string
	ChangeReason           string
	SerialNumber           string
	Manufacturer           string
	Importer               string
	Model                  string
	Caliber                string
	FirearmType            string
	AcquisitionDate        string
	AcquisitionContactID   string
	AcquisitionContactName string
	PurchasePriceCents     *int64
	DispositionDate        string
	DispositionContactID   string
	DispositionContactName string
	SalePriceCents         *int64
	PossessionStatus       PossessionStatus
	CurrentLocationID      string
	CurrentLocationName    string
	CurrentCustodianID     string
	CurrentCustodianName   string
	PossessionVersion      int64
	CreatedAt              string
}

type RecordVersion struct {
	Record
	SupersedesVersion int64
	CreatedByUserID   string
}

type RecordHistoryPage struct {
	Records    []RecordVersion
	Page       int
	PageSize   int
	TotalItems int
	TotalPages int
}

func (service *Service) Acquire(ctx context.Context, input AcquisitionInput) (Record, error) {
	if !service.role.CanWriteInventory() {
		return Record{}, ErrForbidden
	}
	normalized, err := normalizeAcquisitionInput(input)
	if err != nil {
		return Record{}, err
	}
	recordID, err := uuid.NewV7()
	if err != nil {
		return Record{}, fmt.Errorf("generate firearm record ID: %w", err)
	}
	tx, commit, rollback, err := platformdb.BeginTransaction(ctx, service.store.DB(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Record{}, fmt.Errorf("begin acquisition: %w", err)
	}
	defer rollback()
	plan, err := entitlements.LoadForUpdate(ctx, tx, service.store.OrganizationID(), service.now())
	if err != nil {
		return Record{}, err
	}
	var lifetimeCount int64
	if err := tx.QueryRowContext(ctx, `
		SELECT lifetime_firearm_count
		FROM organization_usage
		WHERE organization_id = ?
		FOR UPDATE
	`, service.store.OrganizationID()).Scan(&lifetimeCount); err != nil {
		return Record{}, fmt.Errorf("load organization firearm usage: %w", err)
	}
	if plan.LifetimeFirearmLimit > 0 {
		otherUsage, err := entitlements.OtherOwnedUsage(ctx, tx, plan, service.store.OrganizationID(), service.now())
		if err != nil {
			return Record{}, err
		}
		if lifetimeCount+otherUsage.LifetimeFirearmCount >= plan.LifetimeFirearmLimit {
			return Record{}, ErrLifetimeLimit
		}
	}
	if exists, err := activeBookExists(ctx, tx, service.store.OrganizationID(), normalized.BookID); err != nil {
		return Record{}, err
	} else if !exists {
		return Record{}, ErrBookNotFound
	}
	if exists, err := contactExists(ctx, tx, service.store.OrganizationID(), normalized.AcquisitionContactID); err != nil {
		return Record{}, err
	} else if !exists {
		return Record{}, ErrContactNotFound
	}
	if normalized.InitialLocationID != "" {
		if _, err := loadLocation(ctx, tx, service.store.OrganizationID(), normalized.InitialLocationID, true); err != nil {
			return Record{}, err
		}
	}
	var recordNumber int64
	if err := tx.QueryRowContext(ctx, `
		SELECT next_record_number
		FROM book_sequences
		WHERE organization_id = ? AND book_id = ?
		FOR UPDATE
	`, service.store.OrganizationID(), normalized.BookID).Scan(&recordNumber); err != nil {
		return Record{}, fmt.Errorf("allocate bound book record number: %w", err)
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE book_sequences
		SET next_record_number = next_record_number + 1
		WHERE organization_id = ? AND book_id = ?
	`, service.store.OrganizationID(), normalized.BookID)
	if err != nil {
		return Record{}, fmt.Errorf("advance bound book record number: %w", err)
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return Record{}, fmt.Errorf("advance bound book record number: sequence not found")
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO firearm_records (organization_id, id, book_id, record_number, status, current_version, created_by_user_id)
		VALUES (?, ?, ?, ?, 'on_hand', 1, ?)
	`, service.store.OrganizationID(), recordID.String(), normalized.BookID, recordNumber, service.actorID); err != nil {
		return Record{}, fmt.Errorf("create firearm record: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE organization_usage
		SET lifetime_firearm_count = lifetime_firearm_count + 1, updated_at = DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ')
		WHERE organization_id = ?
	`, service.store.OrganizationID()); err != nil {
		return Record{}, fmt.Errorf("increment organization firearm usage: %w", err)
	}
	if err := insertRecordVersion(ctx, tx, service.store.OrganizationID(), recordVersionInput{
		RecordID: recordID.String(), Version: 1, ChangeKind: "acquisition",
		AcquisitionInput: normalized, CreatedByUserID: service.actorID,
	}); err != nil {
		return Record{}, err
	}
	if err := service.upsertManagedValues(ctx, tx, normalized); err != nil {
		return Record{}, err
	}
	possessionEvent, err := service.initializePossession(ctx, tx, recordID.String(), normalized.InitialLocationID)
	if err != nil {
		return Record{}, err
	}
	if err := service.appendAudit(ctx, tx, "firearm.acquired", "firearm", recordID.String(), map[string]any{
		"book_id": normalized.BookID, "record_number": recordNumber, "serial_number": normalized.SerialNumber,
		"possession_event_id": possessionEvent.ID, "possession_event_sha256": hex.EncodeToString(possessionEvent.ContentSHA256),
	}); err != nil {
		return Record{}, err
	}
	if err := commit(); err != nil {
		return Record{}, fmt.Errorf("commit acquisition: %w", err)
	}
	return service.RecordByID(ctx, recordID.String())
}

func (service *Service) Dispose(ctx context.Context, input DispositionInput) (Record, error) {
	if !service.role.CanWriteInventory() {
		return Record{}, ErrForbidden
	}
	recordID, dispositionDate, contactID, err := normalizeDispositionInput(input)
	if err != nil {
		return Record{}, err
	}
	tx, commit, rollback, err := platformdb.BeginTransaction(ctx, service.store.DB(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Record{}, fmt.Errorf("begin disposition: %w", err)
	}
	defer rollback()
	if err := lockFirearmRecord(ctx, tx, service.store.OrganizationID(), recordID); err != nil {
		return Record{}, err
	}
	current, err := loadCurrentRecord(ctx, tx, service.store.OrganizationID(), recordID)
	if err != nil {
		return Record{}, err
	}
	if input.ExpectedVersion > 0 && current.Version != input.ExpectedVersion {
		return Record{}, ErrInventoryConflict
	}
	if current.Status == "disposed" {
		return Record{}, ErrAlreadyDisposed
	}
	if dateBefore(dispositionDate, current.AcquisitionDate) {
		return Record{}, errors.New("disposition date must not precede acquisition date")
	}
	if exists, err := contactExists(ctx, tx, service.store.OrganizationID(), contactID); err != nil {
		return Record{}, err
	} else if !exists {
		return Record{}, ErrContactNotFound
	}
	if err := lockPossessionState(ctx, tx, service.store.OrganizationID(), recordID); err != nil {
		return Record{}, err
	}
	possession, err := loadPossessionState(ctx, tx, service.store.OrganizationID(), recordID)
	if err != nil {
		return Record{}, err
	}
	nextVersion := current.Version + 1
	if err := insertRecordVersion(ctx, tx, service.store.OrganizationID(), recordVersionInput{
		RecordID: recordID, Version: nextVersion, ChangeKind: "disposition", SupersedesVersion: current.Version,
		AcquisitionInput: acquisitionFromRecord(current), DispositionDate: dispositionDate,
		DispositionContactID: contactID, SalePriceCents: input.SalePriceCents, CreatedByUserID: service.actorID,
	}); err != nil {
		return Record{}, err
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE firearm_records SET status = 'disposed', current_version = ?
		WHERE organization_id = ? AND id = ? AND status = 'on_hand' AND current_version = ?
	`, nextVersion, service.store.OrganizationID(), recordID, current.Version)
	if err != nil {
		return Record{}, fmt.Errorf("mark firearm disposed: %w", err)
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return Record{}, ErrAlreadyDisposed
	}
	possessionEvent, err := service.linkDispositionPossession(ctx, tx, possession, contactID)
	if err != nil {
		return Record{}, err
	}
	if err := service.appendAudit(ctx, tx, "firearm.disposed", "firearm", recordID, map[string]any{
		"contact_id": contactID, "disposition_date": dispositionDate, "version": nextVersion,
		"possession_event_id": possessionEvent.ID, "possession_event_sha256": hex.EncodeToString(possessionEvent.ContentSHA256),
	}); err != nil {
		return Record{}, err
	}
	if err := commit(); err != nil {
		return Record{}, fmt.Errorf("commit disposition: %w", err)
	}
	return service.RecordByID(ctx, recordID)
}

func (service *Service) Correct(ctx context.Context, input CorrectionInput) (Record, error) {
	if !service.role.CanWriteInventory() {
		return Record{}, ErrForbidden
	}
	recordID, reason, normalized, err := normalizeCorrectionInput(input)
	if err != nil {
		return Record{}, err
	}
	tx, commit, rollback, err := platformdb.BeginTransaction(ctx, service.store.DB(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Record{}, fmt.Errorf("begin firearm correction: %w", err)
	}
	defer rollback()
	if err := lockFirearmRecord(ctx, tx, service.store.OrganizationID(), recordID); err != nil {
		return Record{}, err
	}
	current, err := loadCurrentRecord(ctx, tx, service.store.OrganizationID(), recordID)
	if err != nil {
		return Record{}, err
	}
	if input.ExpectedVersion > 0 && current.Version != input.ExpectedVersion {
		return Record{}, ErrInventoryConflict
	}
	if current.Status == "disposed" && dateBefore(current.DispositionDate, normalized.AcquisitionDate) {
		return Record{}, errors.New("acquisition date must not follow disposition date")
	}
	if exists, err := contactExists(ctx, tx, service.store.OrganizationID(), normalized.AcquisitionContactID); err != nil {
		return Record{}, err
	} else if !exists {
		return Record{}, ErrContactNotFound
	}
	nextVersion := current.Version + 1
	if err := insertRecordVersion(ctx, tx, service.store.OrganizationID(), recordVersionInput{
		RecordID: recordID, Version: nextVersion, ChangeKind: "correction", ChangeReason: reason,
		SupersedesVersion: current.Version, AcquisitionInput: normalized,
		DispositionDate: current.DispositionDate, DispositionContactID: current.DispositionContactID,
		SalePriceCents: current.SalePriceCents, CreatedByUserID: service.actorID,
	}); err != nil {
		return Record{}, err
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE firearm_records SET current_version = ?
		WHERE organization_id = ? AND id = ? AND current_version = ?
	`, nextVersion, service.store.OrganizationID(), recordID, current.Version)
	if err != nil {
		return Record{}, fmt.Errorf("advance corrected firearm version: %w", err)
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		return Record{}, errors.New("firearm record changed during correction")
	}
	if err := service.upsertManagedValues(ctx, tx, normalized); err != nil {
		return Record{}, err
	}
	if err := service.appendAudit(ctx, tx, "firearm.corrected", "firearm", recordID, map[string]any{
		"new_version": nextVersion, "previous_version": current.Version, "reason": reason,
	}); err != nil {
		return Record{}, err
	}
	if err := commit(); err != nil {
		return Record{}, fmt.Errorf("commit firearm correction: %w", err)
	}
	return service.RecordByID(ctx, recordID)
}

func (service *Service) CloneTemplate(ctx context.Context, recordID string) (AcquisitionInput, error) {
	record, err := service.RecordByID(ctx, recordID)
	if err != nil {
		return AcquisitionInput{}, err
	}
	return AcquisitionInput{
		BookID: record.BookID, Manufacturer: record.Manufacturer, Importer: record.Importer,
		Model: record.Model, Caliber: record.Caliber, FirearmType: record.FirearmType,
	}, nil
}

func (service *Service) RecordByID(ctx context.Context, recordID string) (Record, error) {
	recordID, err := canonicalUUID(recordID, "firearm record ID")
	if err != nil {
		return Record{}, err
	}
	record, err := loadCurrentRecord(ctx, platformdb.Executor(ctx, service.store.DB()), service.store.OrganizationID(), recordID)
	if err != nil {
		return Record{}, err
	}
	service.redactPossessionRecord(&record)
	return record, nil
}

func (service *Service) RecordHistory(ctx context.Context, recordID string) ([]RecordVersion, error) {
	recordID, err := canonicalUUID(recordID, "firearm record ID")
	if err != nil {
		return nil, err
	}
	rows, err := service.store.DB().QueryContext(ctx, recordSelect+`
		WHERE records.organization_id = ? AND records.id = ?
		ORDER BY versions.version DESC
	`, service.store.OrganizationID(), recordID)
	if err != nil {
		return nil, fmt.Errorf("query firearm history: %w", err)
	}
	defer rows.Close()
	history := make([]RecordVersion, 0)
	for rows.Next() {
		var version RecordVersion
		if err := scanRecord(rows, &version.Record, &version.SupersedesVersion, &version.CreatedByUserID); err != nil {
			return nil, fmt.Errorf("scan firearm history: %w", err)
		}
		history = append(history, version)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate firearm history: %w", err)
	}
	if len(history) == 0 {
		return nil, ErrRecordNotFound
	}
	for index := range history {
		service.redactPossessionRecord(&history[index].Record)
	}
	return history, nil
}

// RecordHistoryPage returns a stable, bounded version-history page. MCP uses
// this method rather than loading an unbounded history slice and truncating it.
func (service *Service) RecordHistoryPage(ctx context.Context, recordID string, page, pageSize int) (RecordHistoryPage, error) {
	recordID, err := canonicalUUID(recordID, "firearm record ID")
	if err != nil {
		return RecordHistoryPage{}, err
	}
	if page == 0 {
		page = 1
	}
	if page < 1 {
		return RecordHistoryPage{}, errors.New("history page must be at least one")
	}
	if pageSize == 0 {
		pageSize = 25
	}
	if pageSize < 1 || pageSize > 100 {
		return RecordHistoryPage{}, errors.New("history page size must be between 1 and 100")
	}

	var total int
	if err := service.store.DB().QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM firearm_record_versions
		WHERE organization_id = ? AND firearm_id = ?
	`, service.store.OrganizationID(), recordID).Scan(&total); err != nil {
		return RecordHistoryPage{}, fmt.Errorf("count firearm history: %w", err)
	}
	if total == 0 {
		return RecordHistoryPage{}, ErrRecordNotFound
	}
	rows, err := service.store.DB().QueryContext(ctx, recordSelect+`
		WHERE records.organization_id = ? AND records.id = ?
		ORDER BY versions.version DESC
		LIMIT ? OFFSET ?
	`, service.store.OrganizationID(), recordID, pageSize, (page-1)*pageSize)
	if err != nil {
		return RecordHistoryPage{}, fmt.Errorf("query bounded firearm history: %w", err)
	}
	defer rows.Close()
	versions := make([]RecordVersion, 0, pageSize)
	for rows.Next() {
		var version RecordVersion
		if err := scanRecord(rows, &version.Record, &version.SupersedesVersion, &version.CreatedByUserID); err != nil {
			return RecordHistoryPage{}, fmt.Errorf("scan bounded firearm history: %w", err)
		}
		service.redactPossessionRecord(&version.Record)
		versions = append(versions, version)
	}
	if err := rows.Err(); err != nil {
		return RecordHistoryPage{}, fmt.Errorf("iterate bounded firearm history: %w", err)
	}
	totalPages := int(math.Ceil(float64(total) / float64(pageSize)))
	return RecordHistoryPage{
		Records: versions, Page: page, PageSize: pageSize, TotalItems: total, TotalPages: totalPages,
	}, nil
}

func (service *Service) redactPossessionRecord(record *Record) {
	if service.role.CanViewLocations() {
		return
	}
	record.PossessionStatus = ""
	record.CurrentLocationID = ""
	record.CurrentLocationName = ""
	record.CurrentCustodianID = ""
	record.CurrentCustodianName = ""
	record.PossessionVersion = 0
}

type recordQueryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func loadCurrentRecord(ctx context.Context, queryer recordQueryer, organizationID, recordID string) (Record, error) {
	row := queryer.QueryRowContext(ctx, recordSelect+`
		WHERE records.organization_id = ? AND records.id = ? AND versions.version = records.current_version
	`, organizationID, recordID)
	var record Record
	var supersedesVersion int64
	var createdByUserID string
	if err := scanRecord(row, &record, &supersedesVersion, &createdByUserID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Record{}, ErrRecordNotFound
		}
		return Record{}, fmt.Errorf("load current firearm record: %w", err)
	}
	return record, nil
}

type recordScanner interface {
	Scan(...any) error
}

func scanRecord(scanner recordScanner, record *Record, supersedesVersion *int64, createdByUserID *string) error {
	return scanner.Scan(
		&record.ID, &record.BookID, &record.BookName, &record.RecordNumber, &record.Status,
		&record.Version, &record.ChangeKind, &record.ChangeReason, supersedesVersion,
		&record.SerialNumber, &record.Manufacturer, &record.Importer, &record.Model,
		&record.Caliber, &record.FirearmType, &record.AcquisitionDate,
		&record.AcquisitionContactID, &record.AcquisitionContactName, &record.PurchasePriceCents,
		&record.DispositionDate, &record.DispositionContactID, &record.DispositionContactName,
		&record.SalePriceCents, &record.PossessionStatus, &record.CurrentLocationID,
		&record.CurrentLocationName, &record.CurrentCustodianID, &record.CurrentCustodianName,
		&record.PossessionVersion, createdByUserID, &record.CreatedAt,
	)
}

const recordSelect = `
	SELECT records.id, records.book_id, books.display_name, records.record_number, records.status,
	       versions.version, versions.change_kind, COALESCE(versions.change_reason, ''),
	       COALESCE(versions.supersedes_version, 0), versions.serial_number,
	       versions.manufacturer, COALESCE(versions.importer, ''), versions.model,
	       versions.caliber, versions.firearm_type, versions.acquisition_date,
	       versions.acquisition_contact_id, acquisition_contacts.display_name,
	       versions.purchase_price_cents, COALESCE(versions.disposition_date, ''),
	       COALESCE(versions.disposition_contact_id, ''), COALESCE(disposition_contacts.display_name, ''),
	       versions.sale_price_cents, possession.status, COALESCE(possession.current_location_id, ''),
	       COALESCE(current_location.name, ''), COALESCE(possession.current_custodian_contact_id, ''),
	       COALESCE(current_custodian.display_name, ''), possession.version,
	       versions.created_by_user_id, versions.created_at
	FROM firearm_records records
	JOIN bound_books books
	  ON books.organization_id = records.organization_id AND books.id = records.book_id
	JOIN firearm_record_versions versions
	  ON versions.organization_id = records.organization_id AND versions.firearm_id = records.id
	JOIN contacts acquisition_contacts
	  ON acquisition_contacts.organization_id = versions.organization_id AND acquisition_contacts.id = versions.acquisition_contact_id
	LEFT JOIN contacts disposition_contacts
	  ON disposition_contacts.organization_id = versions.organization_id AND disposition_contacts.id = versions.disposition_contact_id
	JOIN firearm_possession_states possession
	  ON possession.organization_id = records.organization_id AND possession.firearm_id = records.id
	LEFT JOIN storage_locations current_location
	  ON current_location.organization_id = possession.organization_id AND current_location.id = possession.current_location_id
	LEFT JOIN contacts current_custodian
	  ON current_custodian.organization_id = possession.organization_id AND current_custodian.id = possession.current_custodian_contact_id
`

type recordVersionInput struct {
	RecordID          string
	Version           int64
	ChangeKind        string
	ChangeReason      string
	SupersedesVersion int64
	AcquisitionInput
	DispositionDate      string
	DispositionContactID string
	SalePriceCents       *int64
	CreatedByUserID      string
}

func insertRecordVersion(ctx context.Context, tx *sql.Tx, organizationID string, input recordVersionInput) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO firearm_record_versions (
			organization_id, firearm_id, version, change_kind, change_reason, supersedes_version,
			serial_number, manufacturer, importer, model, caliber, firearm_type,
			acquisition_date, acquisition_contact_id, purchase_price_cents,
			disposition_date, disposition_contact_id, sale_price_cents, created_by_user_id
		) VALUES (?, ?, ?, ?, NULLIF(?, ''), NULLIF(?, 0), ?, ?, NULLIF(?, ''), ?, ?, ?, ?, ?, ?, NULLIF(?, ''), NULLIF(?, ''), ?, ?)
	`, organizationID, input.RecordID, input.Version, input.ChangeKind, input.ChangeReason, input.SupersedesVersion,
		input.SerialNumber, input.Manufacturer, input.Importer, input.Model, input.Caliber, input.FirearmType,
		input.AcquisitionDate, input.AcquisitionContactID, nullableCents(input.PurchasePriceCents),
		input.DispositionDate, input.DispositionContactID, nullableCents(input.SalePriceCents), input.CreatedByUserID)
	if err != nil {
		return fmt.Errorf("append firearm record version: %w", err)
	}
	return nil
}

func (service *Service) upsertManagedValues(ctx context.Context, tx *sql.Tx, input AcquisitionInput) error {
	values := []struct{ kind, value string }{
		{"manufacturer", input.Manufacturer}, {"importer", input.Importer}, {"model", input.Model},
		{"caliber", input.Caliber}, {"firearm_type", input.FirearmType},
	}
	for _, managed := range values {
		if managed.value == "" {
			continue
		}
		id, err := uuid.NewV7()
		if err != nil {
			return fmt.Errorf("generate managed value ID: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO managed_list_values (organization_id, id, kind, value, normalized_value)
			VALUES (?, ?, ?, ?, ?)
			ON DUPLICATE KEY UPDATE value = VALUES(value), active = 1
		`, service.store.OrganizationID(), id.String(), managed.kind, managed.value, strings.ToLower(managed.value)); err != nil {
			return fmt.Errorf("upsert managed %s: %w", managed.kind, err)
		}
	}
	return nil
}

func normalizeAcquisitionInput(input AcquisitionInput) (AcquisitionInput, error) {
	bookID, err := canonicalUUID(input.BookID, "bound book ID")
	if err != nil {
		return AcquisitionInput{}, err
	}
	contactID, err := canonicalUUID(input.AcquisitionContactID, "acquisition contact ID")
	if err != nil {
		return AcquisitionInput{}, err
	}
	input.BookID = bookID
	input.AcquisitionContactID = contactID
	if input.InitialLocationID != "" {
		locationID, err := canonicalUUID(input.InitialLocationID, "initial storage location ID")
		if err != nil {
			return AcquisitionInput{}, err
		}
		input.InitialLocationID = locationID
	}
	return normalizeAcquisitionSnapshot(input)
}

func normalizeAcquisitionSnapshot(input AcquisitionInput) (AcquisitionInput, error) {
	input.SerialNumber = strings.ToUpper(strings.TrimSpace(input.SerialNumber))
	input.Manufacturer = strings.TrimSpace(input.Manufacturer)
	input.Importer = strings.TrimSpace(input.Importer)
	input.Model = strings.TrimSpace(input.Model)
	input.Caliber = strings.TrimSpace(input.Caliber)
	input.FirearmType = strings.TrimSpace(input.FirearmType)
	input.AcquisitionDate = strings.TrimSpace(input.AcquisitionDate)
	if input.SerialNumber == "" || len(input.SerialNumber) > 100 {
		return AcquisitionInput{}, errors.New("serial number must be between 1 and 100 characters")
	}
	for name, value := range map[string]string{"manufacturer": input.Manufacturer, "model": input.Model, "caliber": input.Caliber, "firearm type": input.FirearmType} {
		if value == "" || len(value) > 120 {
			return AcquisitionInput{}, fmt.Errorf("%s must be between 1 and 120 characters", name)
		}
	}
	if len(input.Importer) > 120 {
		return AcquisitionInput{}, errors.New("importer must not exceed 120 characters")
	}
	if _, err := time.Parse("2006-01-02", input.AcquisitionDate); err != nil {
		return AcquisitionInput{}, errors.New("acquisition date is invalid")
	}
	if input.PurchasePriceCents != nil && *input.PurchasePriceCents < 0 {
		return AcquisitionInput{}, errors.New("purchase price must not be negative")
	}
	return input, nil
}

func normalizeDispositionInput(input DispositionInput) (string, string, string, error) {
	recordID, err := canonicalUUID(input.RecordID, "firearm record ID")
	if err != nil {
		return "", "", "", err
	}
	contactID, err := canonicalUUID(input.DispositionContactID, "disposition contact ID")
	if err != nil {
		return "", "", "", err
	}
	dispositionDate := strings.TrimSpace(input.DispositionDate)
	if _, err := time.Parse("2006-01-02", dispositionDate); err != nil {
		return "", "", "", errors.New("disposition date is invalid")
	}
	if input.SalePriceCents != nil && *input.SalePriceCents < 0 {
		return "", "", "", errors.New("sale price must not be negative")
	}
	return recordID, dispositionDate, contactID, nil
}

func normalizeCorrectionInput(input CorrectionInput) (string, string, AcquisitionInput, error) {
	recordID, err := canonicalUUID(input.RecordID, "firearm record ID")
	if err != nil {
		return "", "", AcquisitionInput{}, err
	}
	reason := strings.TrimSpace(input.Reason)
	if len(reason) < 3 || len(reason) > 500 {
		return "", "", AcquisitionInput{}, errors.New("correction reason must be between 3 and 500 characters")
	}
	contactID, err := canonicalUUID(input.AcquisitionContactID, "acquisition contact ID")
	if err != nil {
		return "", "", AcquisitionInput{}, err
	}
	normalized, err := normalizeAcquisitionSnapshot(AcquisitionInput{
		SerialNumber: input.SerialNumber, Manufacturer: input.Manufacturer, Importer: input.Importer,
		Model: input.Model, Caliber: input.Caliber, FirearmType: input.FirearmType,
		AcquisitionDate: input.AcquisitionDate, AcquisitionContactID: contactID,
		PurchasePriceCents: input.PurchasePriceCents,
	})
	if err != nil {
		return "", "", AcquisitionInput{}, err
	}
	return recordID, reason, normalized, nil
}

func canonicalUUID(value, name string) (string, error) {
	parsed, err := uuid.Parse(value)
	if err != nil || parsed.String() != value {
		return "", fmt.Errorf("%s must be a canonical UUID", name)
	}
	return value, nil
}

func nullableCents(value *int64) any {
	if value == nil {
		return nil
	}
	return *value
}

func acquisitionFromRecord(record Record) AcquisitionInput {
	return AcquisitionInput{
		BookID: record.BookID, SerialNumber: record.SerialNumber, Manufacturer: record.Manufacturer,
		Importer: record.Importer, Model: record.Model, Caliber: record.Caliber, FirearmType: record.FirearmType,
		AcquisitionDate: record.AcquisitionDate, AcquisitionContactID: record.AcquisitionContactID,
		PurchasePriceCents: record.PurchasePriceCents,
	}
}

func activeBookExists(ctx context.Context, tx *sql.Tx, organizationID, bookID string) (bool, error) {
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM bound_books WHERE organization_id = ? AND id = ? AND status = 'active')`, organizationID, bookID).Scan(&exists); err != nil {
		return false, fmt.Errorf("check active bound book: %w", err)
	}
	return exists == 1, nil
}

func contactExists(ctx context.Context, tx *sql.Tx, organizationID, contactID string) (bool, error) {
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM contacts WHERE organization_id = ? AND id = ?)`, organizationID, contactID).Scan(&exists); err != nil {
		return false, fmt.Errorf("check contact: %w", err)
	}
	return exists == 1, nil
}

func lockFirearmRecord(ctx context.Context, tx *sql.Tx, organizationID, recordID string) error {
	var storedID string
	err := tx.QueryRowContext(ctx, `
		SELECT id FROM firearm_records
		WHERE organization_id = ? AND id = ?
		FOR UPDATE
	`, organizationID, recordID).Scan(&storedID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrRecordNotFound
	}
	if err != nil {
		return fmt.Errorf("lock firearm record: %w", err)
	}
	return nil
}
