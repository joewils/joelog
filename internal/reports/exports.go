package reports

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"github.com/joewils/joeffl/internal/entitlements"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
	"image"
	"image/draw"
	"image/png"
	"strconv"
	"strings"
	"time"

	"github.com/boombuler/barcode"
	"github.com/boombuler/barcode/code128"
	"github.com/phpdave11/gofpdf"
)

const BoundBookFormatVersion = "joeffl-bound-book-v1"
const CollectionInventoryFormatVersion = "joelog-collection-inventory-v1"

type ReportRun struct {
	ID            string
	ReportKind    string
	Format        string
	FormatVersion string
	BookID        string
	BookName      string
	Status        string
	RequestedAt   string
	CompletedAt   string
	RowCount      int
	Filename      string
	LastError     string
	OptionsJSON   string
}

type ReportArtifact struct {
	ReportRun
	ContentType string
	Content     []byte
	SHA256      []byte
}

type BoundBookExport struct {
	XMLName       xml.Name       `json:"-" xml:"bound-book"`
	FormatVersion string         `json:"format_version" xml:"format-version,attr"`
	BookID        string         `json:"book_id" xml:"book-id"`
	BookName      string         `json:"book_name" xml:"book-name"`
	LicenseName   string         `json:"license_name" xml:"license-name"`
	LicenseNumber string         `json:"license_number,omitempty" xml:"license-number,omitempty"`
	Records       []BoundBookRow `json:"records" xml:"records>record"`
}

type BoundBookRow struct {
	RecordID           string `json:"record_id" xml:"record-id"`
	RecordNumber       int64  `json:"record_number" xml:"record-number"`
	CurrentVersion     int64  `json:"current_version" xml:"current-version"`
	Status             string `json:"status" xml:"status"`
	SerialNumber       string `json:"serial_number" xml:"serial-number"`
	Manufacturer       string `json:"manufacturer" xml:"manufacturer"`
	Importer           string `json:"importer,omitempty" xml:"importer,omitempty"`
	Model              string `json:"model" xml:"model"`
	Caliber            string `json:"caliber" xml:"caliber"`
	FirearmType        string `json:"firearm_type" xml:"firearm-type"`
	AcquisitionDate    string `json:"acquisition_date" xml:"acquisition-date"`
	AcquisitionContact string `json:"acquisition_contact" xml:"acquisition-contact"`
	AcquisitionFFL     string `json:"acquisition_ffl,omitempty" xml:"acquisition-ffl,omitempty"`
	DispositionDate    string `json:"disposition_date,omitempty" xml:"disposition-date,omitempty"`
	DispositionContact string `json:"disposition_contact,omitempty" xml:"disposition-contact,omitempty"`
	DispositionFFL     string `json:"disposition_ffl,omitempty" xml:"disposition-ffl,omitempty"`
}

type CollectionInventoryExport struct {
	FormatVersion    string                   `json:"format_version"`
	BookID           string                   `json:"book_id"`
	BookName         string                   `json:"book_name"`
	IncludesLocation bool                     `json:"includes_location"`
	Records          []CollectionInventoryRow `json:"records"`
}

type CollectionInventoryRow struct {
	RecordID         string `json:"record_id"`
	RecordNumber     int64  `json:"record_number"`
	LegalStatus      string `json:"legal_status"`
	SerialNumber     string `json:"serial_number"`
	Manufacturer     string `json:"manufacturer"`
	Importer         string `json:"importer,omitempty"`
	Model            string `json:"model"`
	Caliber          string `json:"caliber"`
	FirearmType      string `json:"firearm_type"`
	AcquisitionDate  string `json:"acquisition_date"`
	PossessionStatus string `json:"possession_status,omitempty"`
	LocationPath     string `json:"location_path,omitempty"`
	Custodian        string `json:"custodian,omitempty"`
}

type reportOptions struct {
	IncludeLocation bool `json:"include_location,omitempty"`
}

func (service *Service) RequestBoundBookReport(ctx context.Context, bookID, format string) (ReportRun, error) {
	return service.requestReport(ctx, "bound_book", bookID, format, reportOptions{})
}

func (service *Service) RequestBarcodeLabels(ctx context.Context, bookID string) (ReportRun, error) {
	return service.requestReport(ctx, "barcode_labels", bookID, "pdf", reportOptions{})
}

func (service *Service) RequestCollectionInventoryReport(ctx context.Context, bookID, format string, includeLocation bool) (ReportRun, error) {
	return service.requestReport(ctx, "collection_inventory", bookID, format, reportOptions{IncludeLocation: includeLocation})
}

func (service *Service) requestReport(ctx context.Context, reportKind, bookID, format string, options reportOptions) (ReportRun, error) {
	if !service.canManageReports() {
		return ReportRun{}, ErrForbidden
	}
	bookID, err := canonicalUUID(bookID, "bound book ID")
	if err != nil {
		return ReportRun{}, err
	}
	format = strings.ToLower(strings.TrimSpace(format))
	if reportKind != "bound_book" && reportKind != "barcode_labels" && reportKind != "collection_inventory" {
		return ReportRun{}, errors.New("report kind is invalid")
	}
	if reportKind == "barcode_labels" && format != "pdf" || reportKind == "bound_book" && !validReportFormat(format) ||
		reportKind == "collection_inventory" && format != "csv" && format != "json" && format != "pdf" {
		return ReportRun{}, errors.New("report format is invalid")
	}
	reportID, err := newUUID()
	if err != nil {
		return ReportRun{}, err
	}
	organizationID := service.store.OrganizationID()
	tx, commit, rollback, err := service.beginTx(ctx)
	if err != nil {
		return ReportRun{}, fmt.Errorf("begin report request: %w", err)
	}
	defer rollback()
	plan, err := entitlements.LoadForUpdate(ctx, tx, service.store.OrganizationID(), service.now())
	if err != nil {
		return ReportRun{}, err
	}
	if plan.Plan == entitlements.PlanStarter && (reportKind != "collection_inventory" || format != "csv") {
		return ReportRun{}, ErrPlanUnavailable
	}
	var bookName string
	if err := tx.QueryRowContext(ctx, `
		SELECT display_name
		FROM bound_books
		WHERE organization_id = ? AND id = ?
	`, organizationID, bookID).Scan(&bookName); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ReportRun{}, errors.New("bound book not found")
		}
		return ReportRun{}, fmt.Errorf("load report bound book: %w", err)
	}
	requestedAt := service.now().UTC().Format(time.RFC3339Nano)
	optionsJSON, err := json.Marshal(options)
	if err != nil {
		return ReportRun{}, fmt.Errorf("encode report options: %w", err)
	}
	formatVersion := BoundBookFormatVersion
	if reportKind == "collection_inventory" {
		formatVersion = CollectionInventoryFormatVersion
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO report_runs (
			organization_id, id, report_kind, format, format_version, book_id, options_json, requested_by_user_id, requested_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, organizationID, reportID, reportKind, format, formatVersion, bookID, string(optionsJSON), service.actorID, requestedAt); err != nil {
		return ReportRun{}, fmt.Errorf("queue bound book report: %w", err)
	}
	payload, _ := json.Marshal(map[string]string{"report_id": reportID})
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO jobs (organization_id, id, kind, payload, available_at)
		VALUES (?, ?, 'generate_report', ?, ?)
	`, organizationID, reportID, string(payload), requestedAt); err != nil {
		return ReportRun{}, fmt.Errorf("queue report job: %w", err)
	}
	if err := service.appendAudit(ctx, tx, "report.requested", "report", reportID, map[string]any{
		"book_id": bookID, "kind": reportKind, "format": format, "format_version": formatVersion, "options": options,
	}); err != nil {
		return ReportRun{}, err
	}
	if err := commit(); err != nil {
		return ReportRun{}, fmt.Errorf("commit report request: %w", err)
	}
	return ReportRun{ID: reportID, ReportKind: reportKind, Format: format, FormatVersion: formatVersion,
		BookID: bookID, BookName: bookName, Status: "pending", RequestedAt: requestedAt, OptionsJSON: string(optionsJSON)}, nil
}

func (service *Service) ProcessReport(ctx context.Context, reportID string) (ReportArtifact, error) {
	if !service.canManageReports() {
		return ReportArtifact{}, ErrForbidden
	}
	reportID, err := canonicalUUID(reportID, "report ID")
	if err != nil {
		return ReportArtifact{}, err
	}
	run, err := service.claimReport(ctx, reportID)
	if err != nil {
		return ReportArtifact{}, err
	}
	var content []byte
	var contentType, extension string
	rowCount := 0
	if run.ReportKind == "collection_inventory" {
		var options reportOptions
		if err = json.Unmarshal([]byte(run.OptionsJSON), &options); err == nil {
			var export CollectionInventoryExport
			export, err = service.loadCollectionInventoryExport(ctx, run.BookID, options.IncludeLocation)
			if err == nil {
				content, contentType, extension, err = encodeCollectionInventory(run.Format, export)
				rowCount = len(export.Records)
			}
		}
	} else {
		var export BoundBookExport
		export, err = service.loadBoundBookExport(ctx, run.BookID)
		if err == nil {
			if run.ReportKind == "barcode_labels" {
				content, err = encodeBarcodeLabelsPDF(export)
				contentType, extension = "application/pdf", "pdf"
			} else {
				content, contentType, extension, err = encodeBoundBook(run.Format, export)
			}
			rowCount = len(export.Records)
		}
	}
	if err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return ReportArtifact{}, errors.Join(err, service.failReport(cleanup, run.ID, err))
	}
	digest := sha256.Sum256(content)
	filename := run.ReportKind + "-" + run.BookID + "." + extension
	completedAt := service.now().UTC().Format(time.RFC3339Nano)
	organizationID := service.store.OrganizationID()
	tx, commit, rollback, err := service.beginTx(ctx)
	if err != nil {
		return ReportArtifact{}, fmt.Errorf("begin report completion: %w", err)
	}
	defer rollback()
	result, err := tx.ExecContext(ctx, `
		UPDATE report_runs
		SET status = 'completed', completed_at = ?, row_count = ?, content_type = ?, filename = ?, content = ?, content_sha256 = ?
		WHERE organization_id = ? AND id = ? AND status = 'running'
	`, completedAt, rowCount, contentType, filename, content, digest[:], organizationID, run.ID)
	if err != nil {
		return ReportArtifact{}, fmt.Errorf("complete report: %w", err)
	}
	if affected, _ := result.RowsAffected(); affected != 1 {
		return ReportArtifact{}, errors.New("report is not running")
	}
	jobResult, err := tx.ExecContext(ctx, `
		UPDATE jobs
		SET status = 'completed', completed_at = ?, updated_at = ?
		WHERE organization_id = ? AND id = ? AND status = 'running'
	`, completedAt, completedAt, organizationID, run.ID)
	if err != nil {
		return ReportArtifact{}, fmt.Errorf("complete report job: %w", err)
	}
	if affected, err := jobResult.RowsAffected(); err != nil {
		return ReportArtifact{}, fmt.Errorf("confirm report job completion: %w", err)
	} else if affected != 1 {
		return ReportArtifact{}, errors.New("report job is not running")
	}
	if err := service.appendAudit(ctx, tx, "report.completed", "report", run.ID, map[string]any{
		"row_count": rowCount, "sha256": fmt.Sprintf("%x", digest),
	}); err != nil {
		return ReportArtifact{}, err
	}
	if err := commit(); err != nil {
		return ReportArtifact{}, fmt.Errorf("commit report completion: %w", err)
	}
	run.Status, run.CompletedAt, run.RowCount, run.Filename = "completed", completedAt, rowCount, filename
	return ReportArtifact{ReportRun: run, ContentType: contentType, Content: content, SHA256: digest[:]}, nil
}

func (service *Service) ListReports(ctx context.Context, pages ...platformdb.Page) ([]ReportRun, error) {
	if !service.canManageReports() {
		return nil, ErrForbidden
	}
	query, err := platformdb.PageQuery(`
		SELECT reports.id, reports.report_kind, reports.format, reports.format_version,
		       reports.book_id, books.display_name, reports.status, reports.requested_at,
		       COALESCE(reports.completed_at, ''), COALESCE(reports.row_count, 0),
		       COALESCE(reports.filename, ''), COALESCE(reports.last_error, '')
		FROM report_runs reports
		JOIN bound_books books
		  ON books.organization_id = reports.organization_id
		 AND books.id = reports.book_id
		WHERE reports.organization_id = ?
		ORDER BY reports.requested_at DESC, reports.id DESC
	`, pages...)
	if err != nil {
		return nil, err
	}
	rows, err := service.store.DB().QueryContext(ctx, query, service.store.OrganizationID())
	if err != nil {
		return nil, fmt.Errorf("list reports: %w", err)
	}
	defer rows.Close()
	runs := make([]ReportRun, 0)
	for rows.Next() {
		var run ReportRun
		if err := scanReportRun(rows, &run); err != nil {
			return nil, fmt.Errorf("scan report: %w", err)
		}
		runs = append(runs, run)
	}
	return runs, rows.Err()
}

func (service *Service) ReportArtifactByID(ctx context.Context, reportID string) (ReportArtifact, error) {
	if !service.canManageReports() {
		return ReportArtifact{}, ErrForbidden
	}
	reportID, err := canonicalUUID(reportID, "report ID")
	if err != nil {
		return ReportArtifact{}, err
	}
	var artifact ReportArtifact
	err = service.store.DB().QueryRowContext(ctx, `
		SELECT reports.id, reports.report_kind, reports.format, reports.format_version,
		       reports.book_id, books.display_name, reports.status, reports.requested_at,
		       reports.completed_at, reports.row_count, reports.filename, COALESCE(reports.last_error, ''),
		       reports.content_type, reports.content, reports.content_sha256
		FROM report_runs reports
		JOIN bound_books books
		  ON books.organization_id = reports.organization_id
		 AND books.id = reports.book_id
		WHERE reports.organization_id = ? AND reports.id = ? AND reports.status = 'completed'
	`, service.store.OrganizationID(), reportID).Scan(
		&artifact.ID, &artifact.ReportKind, &artifact.Format, &artifact.FormatVersion,
		&artifact.BookID, &artifact.BookName, &artifact.Status, &artifact.RequestedAt,
		&artifact.CompletedAt, &artifact.RowCount, &artifact.Filename, &artifact.LastError,
		&artifact.ContentType, &artifact.Content, &artifact.SHA256,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return ReportArtifact{}, ErrReportNotFound
	}
	if err != nil {
		return ReportArtifact{}, fmt.Errorf("load report artifact: %w", err)
	}
	return artifact, nil
}

func (service *Service) claimReport(ctx context.Context, reportID string) (ReportRun, error) {
	organizationID := service.store.OrganizationID()
	tx, commit, rollback, err := service.beginTx(ctx)
	if err != nil {
		return ReportRun{}, fmt.Errorf("begin report claim: %w", err)
	}
	defer rollback()
	startedAt := service.now().UTC().Format(time.RFC3339Nano)
	var run ReportRun
	err = tx.QueryRowContext(ctx, `
		SELECT reports.id, reports.report_kind, reports.format, reports.format_version,
		       reports.book_id, reports.options_json, reports.requested_at
		FROM report_runs reports
		JOIN jobs
		  ON jobs.organization_id = reports.organization_id
		 AND jobs.id = reports.id
		WHERE reports.organization_id = ? AND reports.id = ?
		  AND reports.status = 'pending' AND jobs.status = 'pending' AND jobs.kind = 'generate_report'
		FOR UPDATE
	`, organizationID, reportID).Scan(&run.ID, &run.ReportKind, &run.Format, &run.FormatVersion, &run.BookID, &run.OptionsJSON, &run.RequestedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ReportRun{}, ErrReportNotFound
	}
	if err != nil {
		return ReportRun{}, fmt.Errorf("lock report claim: %w", err)
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE report_runs
		SET status = 'running', started_at = ?
		WHERE organization_id = ? AND id = ? AND status = 'pending'
	`, startedAt, organizationID, reportID)
	if err != nil {
		return ReportRun{}, fmt.Errorf("claim report: %w", err)
	}
	if affected, err := result.RowsAffected(); err != nil {
		return ReportRun{}, fmt.Errorf("confirm report claim: %w", err)
	} else if affected != 1 {
		return ReportRun{}, errors.New("report is no longer pending")
	}
	result, err = tx.ExecContext(ctx, `
		UPDATE jobs
		SET status = 'running', attempts = attempts + 1, locked_at = ?, updated_at = ?
		WHERE organization_id = ? AND id = ? AND status = 'pending'
	`, startedAt, startedAt, organizationID, reportID)
	if err != nil {
		return ReportRun{}, fmt.Errorf("claim report job: %w", err)
	}
	if affected, err := result.RowsAffected(); err != nil {
		return ReportRun{}, fmt.Errorf("confirm report job claim: %w", err)
	} else if affected != 1 {
		return ReportRun{}, errors.New("report job is no longer pending")
	}
	if err := commit(); err != nil {
		return ReportRun{}, fmt.Errorf("commit report claim: %w", err)
	}
	run.Status = "running"
	return run, nil
}

func (service *Service) failReport(ctx context.Context, reportID string, failure error) error {
	completedAt := service.now().UTC().Format(time.RFC3339Nano)
	message := failure.Error()
	if len(message) > 1000 {
		message = message[:1000]
	}
	tx, commit, rollback, err := service.beginTx(ctx)
	if err != nil {
		return fmt.Errorf("begin report failure recording: %w", err)
	}
	defer rollback()
	organizationID := service.store.OrganizationID()
	if _, err := tx.ExecContext(ctx, `
		UPDATE report_runs
		SET status = 'failed', completed_at = ?, last_error = ?
		WHERE organization_id = ? AND id = ? AND status = 'running'
	`, completedAt, message, organizationID, reportID); err != nil {
		return fmt.Errorf("record report failure: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE jobs
		SET status = 'failed', completed_at = ?, last_error = ?, updated_at = ?
		WHERE organization_id = ? AND id = ? AND status = 'running'
	`, completedAt, message, completedAt, organizationID, reportID); err != nil {
		return fmt.Errorf("record report job failure: %w", err)
	}
	return commit()
}

func (service *Service) loadBoundBookExport(ctx context.Context, bookID string) (BoundBookExport, error) {
	organizationID := service.store.OrganizationID()
	export := BoundBookExport{FormatVersion: BoundBookFormatVersion, BookID: bookID, Records: make([]BoundBookRow, 0)}
	err := service.store.DB().QueryRowContext(ctx, `
		SELECT books.display_name, licenses.display_name, COALESCE(licenses.license_number, '')
		FROM bound_books books
		JOIN licenses
		  ON licenses.organization_id = books.organization_id
		 AND licenses.id = books.license_id
		WHERE books.organization_id = ? AND books.id = ?
	`, organizationID, bookID).Scan(&export.BookName, &export.LicenseName, &export.LicenseNumber)
	if err != nil {
		return BoundBookExport{}, fmt.Errorf("load bound book export heading: %w", err)
	}
	rows, err := service.store.DB().QueryContext(ctx, `
		SELECT records.id, records.record_number, records.current_version, records.status,
		       versions.serial_number, versions.manufacturer, COALESCE(versions.importer, ''),
		       versions.model, versions.caliber, versions.firearm_type, versions.acquisition_date,
		       acquisition.display_name, COALESCE(acquisition.ffl_number, ''),
		       COALESCE(versions.disposition_date, ''), COALESCE(disposition.display_name, ''),
		       COALESCE(disposition.ffl_number, '')
		FROM firearm_records records
		JOIN firearm_record_versions versions
		  ON versions.organization_id = records.organization_id
		 AND versions.firearm_id = records.id
		 AND versions.version = records.current_version
		JOIN contacts acquisition
		  ON acquisition.organization_id = records.organization_id
		 AND acquisition.id = versions.acquisition_contact_id
		LEFT JOIN contacts disposition
		  ON disposition.organization_id = records.organization_id
		 AND disposition.id = versions.disposition_contact_id
		WHERE records.organization_id = ? AND records.book_id = ?
		ORDER BY records.record_number, records.id
	`, organizationID, bookID)
	if err != nil {
		return BoundBookExport{}, fmt.Errorf("query bound book export: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var row BoundBookRow
		if err := rows.Scan(&row.RecordID, &row.RecordNumber, &row.CurrentVersion, &row.Status,
			&row.SerialNumber, &row.Manufacturer, &row.Importer, &row.Model, &row.Caliber,
			&row.FirearmType, &row.AcquisitionDate, &row.AcquisitionContact, &row.AcquisitionFFL,
			&row.DispositionDate, &row.DispositionContact, &row.DispositionFFL); err != nil {
			return BoundBookExport{}, fmt.Errorf("scan bound book export: %w", err)
		}
		export.Records = append(export.Records, row)
	}
	if err := rows.Err(); err != nil {
		return BoundBookExport{}, fmt.Errorf("iterate bound book export: %w", err)
	}
	return export, nil
}

func (service *Service) loadCollectionInventoryExport(ctx context.Context, bookID string, includeLocation bool) (CollectionInventoryExport, error) {
	organizationID := service.store.OrganizationID()
	export := CollectionInventoryExport{
		FormatVersion: CollectionInventoryFormatVersion, BookID: bookID,
		IncludesLocation: includeLocation, Records: make([]CollectionInventoryRow, 0),
	}
	if err := service.store.DB().QueryRowContext(ctx, `
		SELECT display_name
		FROM bound_books
		WHERE organization_id = ? AND id = ?
	`, organizationID, bookID).Scan(&export.BookName); err != nil {
		return CollectionInventoryExport{}, fmt.Errorf("load collection inventory heading: %w", err)
	}
	rows, err := service.store.DB().QueryContext(ctx, `
		WITH RECURSIVE location_paths(organization_id, id, path) AS (
			SELECT organization_id, id, name
			FROM storage_locations
			WHERE organization_id = ? AND parent_id IS NULL
			UNION ALL
			SELECT child.organization_id, child.id, CONCAT(parent.path, ' / ', child.name)
			FROM storage_locations child
			JOIN location_paths parent
			  ON parent.organization_id = child.organization_id
			 AND parent.id = child.parent_id
			WHERE child.organization_id = ?
		)
		SELECT records.id, records.record_number, records.status,
		       versions.serial_number, versions.manufacturer, COALESCE(versions.importer, ''),
		       versions.model, versions.caliber, versions.firearm_type, versions.acquisition_date,
		       CASE WHEN ? THEN possession.status ELSE '' END,
		       CASE WHEN ? THEN COALESCE(paths.path, '') ELSE '' END,
		       CASE WHEN ? THEN COALESCE(custodian.display_name, '') ELSE '' END
		FROM firearm_records records
		JOIN firearm_record_versions versions
		  ON versions.organization_id = records.organization_id
		 AND versions.firearm_id = records.id
		 AND versions.version = records.current_version
		LEFT JOIN firearm_possession_states possession
		  ON possession.organization_id = records.organization_id
		 AND possession.firearm_id = records.id
		LEFT JOIN location_paths paths
		  ON paths.organization_id = possession.organization_id
		 AND paths.id = possession.current_location_id
		LEFT JOIN contacts custodian
		  ON custodian.organization_id = records.organization_id
		 AND custodian.id = possession.current_custodian_contact_id
		WHERE records.organization_id = ? AND records.book_id = ?
		ORDER BY records.record_number, records.id
	`, organizationID, organizationID, includeLocation, includeLocation, includeLocation, organizationID, bookID)
	if err != nil {
		return CollectionInventoryExport{}, fmt.Errorf("query collection inventory export: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var row CollectionInventoryRow
		if err := rows.Scan(&row.RecordID, &row.RecordNumber, &row.LegalStatus, &row.SerialNumber,
			&row.Manufacturer, &row.Importer, &row.Model, &row.Caliber, &row.FirearmType,
			&row.AcquisitionDate, &row.PossessionStatus, &row.LocationPath, &row.Custodian); err != nil {
			return CollectionInventoryExport{}, fmt.Errorf("scan collection inventory export: %w", err)
		}
		export.Records = append(export.Records, row)
	}
	if err := rows.Err(); err != nil {
		return CollectionInventoryExport{}, fmt.Errorf("iterate collection inventory export: %w", err)
	}
	return export, nil
}

func encodeCollectionInventory(format string, export CollectionInventoryExport) ([]byte, string, string, error) {
	switch format {
	case "csv":
		var buffer bytes.Buffer
		writer := csv.NewWriter(&buffer)
		headers := []string{"format_version", "book_id", "record_id", "record_number", "legal_status", "serial_number", "manufacturer", "importer", "model", "caliber", "firearm_type", "acquisition_date"}
		if export.IncludesLocation {
			headers = append(headers, "possession_status", "location_path", "custodian")
		}
		_ = writer.Write(headers)
		for _, row := range export.Records {
			values := []string{export.FormatVersion, export.BookID, row.RecordID, strconv.FormatInt(row.RecordNumber, 10), row.LegalStatus,
				row.SerialNumber, row.Manufacturer, row.Importer, row.Model, row.Caliber, row.FirearmType, row.AcquisitionDate}
			if export.IncludesLocation {
				values = append(values, row.PossessionStatus, row.LocationPath, row.Custodian)
			}
			_ = writer.Write(values)
		}
		writer.Flush()
		return buffer.Bytes(), "text/csv; charset=utf-8", "csv", writer.Error()
	case "json":
		content, err := json.MarshalIndent(export, "", "  ")
		return append(content, '\n'), "application/json", "json", err
	case "pdf":
		content, err := encodeCollectionInventoryPDF(export)
		return content, "application/pdf", "pdf", err
	default:
		return nil, "", "", errors.New("report format is invalid")
	}
}

func encodeCollectionInventoryPDF(export CollectionInventoryExport) ([]byte, error) {
	pdf := gofpdf.New("L", "mm", "Letter", "")
	pdf.SetCompression(false)
	pdf.SetCreationDate(time.Unix(0, 0).UTC())
	pdf.SetTitle("Collection Inventory - "+export.BookName, false)
	pdf.AddPage()
	pdf.SetFont("Helvetica", "B", 18)
	pdf.CellFormat(0, 10, "JOELOG COLLECTION INVENTORY", "", 1, "L", false, 0, "")
	pdf.SetFont("Helvetica", "", 10)
	pdf.CellFormat(0, 6, export.BookName, "", 1, "L", false, 0, "")
	pdf.Ln(3)
	for _, row := range export.Records {
		pdf.SetFont("Helvetica", "B", 9)
		pdf.CellFormat(0, 5, fmt.Sprintf("#%d  %s  %s %s", row.RecordNumber, row.SerialNumber, row.Manufacturer, row.Model), "", 1, "L", false, 0, "")
		pdf.SetFont("Helvetica", "", 8)
		detail := row.FirearmType + " | " + row.Caliber + " | acquired " + row.AcquisitionDate
		if export.IncludesLocation {
			detail += " | " + row.PossessionStatus
			if row.LocationPath != "" {
				detail += " | " + row.LocationPath
			}
			if row.Custodian != "" {
				detail += " | " + row.Custodian
			}
		}
		pdf.CellFormat(0, 5, detail, "", 1, "L", false, 0, "")
		pdf.Ln(1)
	}
	var buffer bytes.Buffer
	if err := pdf.Output(&buffer); err != nil {
		return nil, fmt.Errorf("render collection inventory PDF: %w", err)
	}
	return buffer.Bytes(), nil
}

func encodeBoundBook(format string, export BoundBookExport) ([]byte, string, string, error) {
	switch format {
	case "csv":
		content, err := encodeBoundBookCSV(export)
		return content, "text/csv; charset=utf-8", "csv", err
	case "json":
		content, err := json.MarshalIndent(export, "", "  ")
		return append(content, '\n'), "application/json", "json", err
	case "xml":
		content, err := xml.MarshalIndent(export, "", "  ")
		return append([]byte(xml.Header), append(content, '\n')...), "application/xml", "xml", err
	case "atf_ascii":
		return encodeBoundBookASCII(export), "text/plain; charset=utf-8", "txt", nil
	case "pdf":
		content, err := encodeBoundBookPDF(export)
		return content, "application/pdf", "pdf", err
	default:
		return nil, "", "", errors.New("report format is invalid")
	}
}

func encodeBoundBookCSV(export BoundBookExport) ([]byte, error) {
	var buffer bytes.Buffer
	writer := csv.NewWriter(&buffer)
	_ = writer.Write(boundBookHeaders())
	for _, row := range export.Records {
		_ = writer.Write(boundBookValues(export.FormatVersion, export.BookID, row))
	}
	writer.Flush()
	return buffer.Bytes(), writer.Error()
}

func encodeBoundBookASCII(export BoundBookExport) []byte {
	var builder strings.Builder
	builder.WriteString("#JOEFFL-BOUND-BOOK|1|")
	builder.WriteString(asciiEscape(export.BookID))
	builder.WriteByte('|')
	builder.WriteString(asciiEscape(export.BookName))
	builder.WriteByte('\n')
	builder.WriteString(strings.Join(boundBookHeaders(), "|"))
	builder.WriteByte('\n')
	for _, row := range export.Records {
		values := boundBookValues(export.FormatVersion, export.BookID, row)
		for index := range values {
			values[index] = asciiEscape(values[index])
		}
		builder.WriteString(strings.Join(values, "|"))
		builder.WriteByte('\n')
	}
	return []byte(builder.String())
}

func encodeBoundBookPDF(export BoundBookExport) ([]byte, error) {
	pdf := gofpdf.New("L", "mm", "Letter", "")
	pdf.SetCompression(false)
	pdf.SetCreationDate(time.Unix(0, 0).UTC())
	pdf.SetTitle("Bound Book - "+export.BookName, false)
	pdf.AddPage()
	pdf.SetFont("Helvetica", "B", 18)
	pdf.CellFormat(0, 10, "JOELOG BOUND BOOK EXPORT v1", "", 1, "L", false, 0, "")
	pdf.SetFont("Helvetica", "", 10)
	pdf.CellFormat(0, 6, export.BookName+" | "+export.LicenseName+" | "+export.LicenseNumber, "", 1, "L", false, 0, "")
	pdf.Ln(3)
	widths := []float64{12, 29, 28, 27, 27, 23, 20, 34, 20, 34}
	headers := []string{"No.", "Serial", "Manufacturer", "Model", "Importer", "Type", "Caliber", "Acquired", "Date", "Disposed"}
	pdf.SetFont("Helvetica", "B", 7)
	for index, header := range headers {
		pdf.CellFormat(widths[index], 7, header, "1", 0, "L", false, 0, "")
	}
	pdf.Ln(-1)
	pdf.SetFont("Helvetica", "", 7)
	for _, row := range export.Records {
		values := []string{strconv.FormatInt(row.RecordNumber, 10), row.SerialNumber, row.Manufacturer, row.Model,
			row.Importer, row.FirearmType, row.Caliber, row.AcquisitionContact, row.AcquisitionDate, row.DispositionContact}
		for index, value := range values {
			pdf.CellFormat(widths[index], 7, truncatePDF(value, 26), "1", 0, "L", false, 0, "")
		}
		pdf.Ln(-1)
	}
	pdf.SetY(-16)
	pdf.SetFont("Helvetica", "", 7)
	pdf.CellFormat(0, 5, "Format "+export.FormatVersion+" | Records "+strconv.Itoa(len(export.Records)), "", 0, "R", false, 0, "")
	var buffer bytes.Buffer
	if err := pdf.Output(&buffer); err != nil {
		return nil, fmt.Errorf("render bound book PDF: %w", err)
	}
	return buffer.Bytes(), nil
}

func encodeBarcodeLabelsPDF(export BoundBookExport) ([]byte, error) {
	pdf := gofpdf.New("P", "mm", "Letter", "")
	pdf.SetCompression(false)
	pdf.SetCreationDate(time.Unix(0, 0).UTC())
	pdf.SetTitle("Barcode Labels - "+export.BookName, false)
	pdf.SetMargins(10, 10, 10)
	const labelWidth, labelHeight = 63.5, 33.8
	for index, row := range export.Records {
		position := index % 24
		if position == 0 {
			pdf.AddPage()
		}
		column, line := position%3, position/3
		x, y := 10+float64(column)*labelWidth, 10+float64(line)*labelHeight
		code, err := code128.Encode(row.RecordID)
		if err != nil {
			return nil, fmt.Errorf("encode record barcode: %w", err)
		}
		scaled, err := barcode.Scale(code, 600, 96)
		if err != nil {
			return nil, fmt.Errorf("scale record barcode: %w", err)
		}
		gray := image.NewGray(scaled.Bounds())
		draw.Draw(gray, gray.Bounds(), scaled, scaled.Bounds().Min, draw.Src)
		var image bytes.Buffer
		if err := png.Encode(&image, gray); err != nil {
			return nil, fmt.Errorf("render record barcode: %w", err)
		}
		imageName := "barcode-" + strconv.Itoa(index)
		pdf.RegisterImageOptionsReader(imageName, gofpdf.ImageOptions{ImageType: "PNG", ReadDpi: true}, bytes.NewReader(image.Bytes()))
		pdf.ImageOptions(imageName, x+2, y+3, labelWidth-4, 12, false, gofpdf.ImageOptions{ImageType: "PNG", ReadDpi: true}, 0, "")
		pdf.SetXY(x+2, y+17)
		pdf.SetFont("Helvetica", "B", 9)
		pdf.CellFormat(labelWidth-4, 4, row.SerialNumber, "", 1, "C", false, 0, "")
		pdf.SetX(x + 2)
		pdf.SetFont("Helvetica", "", 7)
		pdf.CellFormat(labelWidth-4, 4, row.Manufacturer+" "+row.Model+" | "+row.Caliber, "", 1, "C", false, 0, "")
		pdf.SetX(x + 2)
		pdf.CellFormat(labelWidth-4, 4, export.BookName+" #"+strconv.FormatInt(row.RecordNumber, 10), "", 0, "C", false, 0, "")
	}
	if len(export.Records) == 0 {
		pdf.AddPage()
		pdf.SetFont("Helvetica", "", 12)
		pdf.CellFormat(0, 10, "No bound-book records to label", "", 1, "C", false, 0, "")
	}
	var buffer bytes.Buffer
	if err := pdf.Output(&buffer); err != nil {
		return nil, fmt.Errorf("render barcode labels PDF: %w", err)
	}
	return buffer.Bytes(), nil
}

func boundBookHeaders() []string {
	return []string{"format_version", "book_id", "record_id", "record_number", "current_version", "status", "serial_number",
		"manufacturer", "importer", "model", "caliber", "firearm_type", "acquisition_date", "acquisition_contact",
		"acquisition_ffl", "disposition_date", "disposition_contact", "disposition_ffl"}
}

func boundBookValues(formatVersion, bookID string, row BoundBookRow) []string {
	return []string{formatVersion, bookID, row.RecordID, strconv.FormatInt(row.RecordNumber, 10), strconv.FormatInt(row.CurrentVersion, 10),
		row.Status, row.SerialNumber, row.Manufacturer, row.Importer, row.Model, row.Caliber, row.FirearmType,
		row.AcquisitionDate, row.AcquisitionContact, row.AcquisitionFFL, row.DispositionDate, row.DispositionContact, row.DispositionFFL}
}

func asciiEscape(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, "\r\n", `\n`)
	value = strings.ReplaceAll(value, "\n", `\n`)
	return strings.ReplaceAll(value, "|", `\|`)
}

func truncatePDF(value string, limit int) string {
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit-1]) + "..."
}

func validReportFormat(format string) bool {
	return format == "pdf" || format == "csv" || format == "json" || format == "xml" || format == "atf_ascii"
}

type reportScanner interface{ Scan(...any) error }

func scanReportRun(scanner reportScanner, run *ReportRun) error {
	return scanner.Scan(&run.ID, &run.ReportKind, &run.Format, &run.FormatVersion,
		&run.BookID, &run.BookName, &run.Status, &run.RequestedAt, &run.CompletedAt,
		&run.RowCount, &run.Filename, &run.LastError)
}
