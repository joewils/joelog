package demo

import (
	"context"
	"database/sql"
	_ "embed"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/auditlog"
	"github.com/joewils/joeffl/internal/documents"
	"github.com/joewils/joeffl/internal/entitlements"
	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
	"github.com/joewils/joeffl/internal/reports"
)

//go:embed assets/firearm.jpg
var firearmJPEG []byte

//go:embed assets/firearm.png
var firearmPNG []byte

//go:embed assets/receipt.pdf
var receiptPDF []byte

func (service *Service) createCollection(ctx context.Context, spec collectionSpec, ownerID, inspectorID string) (string, error) {
	generatedID, err := uuid.NewV7()
	if err != nil {
		return "", fmt.Errorf("generate demo organization ID: %w", err)
	}
	organizationID := generatedID.String()
	slug := "demo-" + spec.key + "-" + strings.ReplaceAll(organizationID, "-", "")
	if _, err := service.manager.Control().ExecContext(ctx, `
		INSERT INTO organizations (id, slug, display_name, time_zone, status)
		VALUES (?, ?, ?, 'UTC', 'provisioning')
	`, organizationID, slug, spec.displayName); err != nil {
		return "", fmt.Errorf("create demo organization: %w", err)
	}
	if err := service.manager.ProvisionOrganization(ctx, organizationID); err != nil {
		return organizationID, fmt.Errorf("provision demo organization: %w", err)
	}

	now := service.now().UTC()
	timestamp := formatTime(now)
	tx, err := service.manager.Control().BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return organizationID, fmt.Errorf("begin demo organization activation: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `
		UPDATE organizations SET status = 'active', updated_at = ? WHERE id = ?
	`, timestamp, organizationID); err != nil {
		return organizationID, fmt.Errorf("activate demo organization: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO user_subscriptions (user_id, plan, status, current_period_end, created_at, updated_at)
		VALUES (?, ?, 'active', NULL, ?, ?)
		ON DUPLICATE KEY UPDATE plan = VALUES(plan), status = 'active', current_period_end = NULL,
		                        version = version + 1, updated_at = VALUES(updated_at)
	`, ownerID, entitlements.PlanCollectorPlus, timestamp, timestamp); err != nil {
		return organizationID, fmt.Errorf("assign demo owner plan: %w", err)
	}
	for _, membership := range []struct {
		userID string
		role   organizations.Role
	}{{ownerID, organizations.RoleOwner}, {inspectorID, organizations.RoleInspector}} {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO memberships (organization_id, user_id, role, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?)
		`, organizationID, membership.userID, membership.role, timestamp, timestamp); err != nil {
			return organizationID, fmt.Errorf("create demo %s membership: %w", membership.role, err)
		}
	}
	if err := auditlog.Append(ctx, tx, auditlog.Entry{
		OrganizationID: organizationID, ActorUserID: ownerID, Action: "demo.collection_created",
		SubjectType: "organization", SubjectID: organizationID, OccurredAt: now,
		Payload: map[string]any{"collection": spec.key},
	}); err != nil {
		return organizationID, err
	}
	if err := tx.Commit(); err != nil {
		return organizationID, fmt.Errorf("commit demo organization activation: %w", err)
	}
	return organizationID, nil
}

func (service *Service) seedCollection(ctx context.Context, organizationID string, spec collectionSpec, ownerID, inspectorID string) error {
	store, err := service.manager.ForOrganization(ctx, organizationID)
	if err != nil {
		return fmt.Errorf("open demo organization: %w", err)
	}
	inv, err := inventory.NewService(store, ownerID, organizations.RoleOwner)
	if err != nil {
		return fmt.Errorf("create demo inventory service: %w", err)
	}

	license, err := inv.CreateLicense(ctx, inventory.LicenseInput{DisplayName: spec.licenseName, LicenseType: inventory.LicensePersonal})
	if err != nil {
		return fmt.Errorf("create demo license: %w", err)
	}
	books := map[string]inventory.BoundBook{}
	for _, desired := range []struct {
		key      string
		name     string
		category inventory.BookCategory
	}{{"long_gun", spec.longGunBook, inventory.BookLongGun}, {"handgun", spec.handgunBook, inventory.BookHandgun}} {
		book, err := inv.CreateBook(ctx, inventory.BookInput{LicenseID: license.ID, DisplayName: desired.name, Category: desired.category})
		if err != nil {
			return fmt.Errorf("create demo book %s: %w", desired.name, err)
		}
		books[desired.key] = book
	}

	contacts := map[string]inventory.Contact{}
	for _, seed := range spec.contacts {
		contact, err := inv.CreateContact(ctx, seed.input)
		if err != nil {
			return fmt.Errorf("create demo contact %s: %w", seed.input.DisplayName, err)
		}
		contacts[seed.key] = contact
	}

	locations := map[string]inventory.StorageLocation{}
	for _, seed := range spec.locations {
		input := seed.input
		if seed.parent != "" {
			input.ParentID = locations[seed.parent].ID
		}
		location, err := inv.CreateLocation(ctx, input)
		if err != nil {
			return fmt.Errorf("create demo location %s: %w", input.Name, err)
		}
		locations[seed.key] = location
	}

	firearms := spec.firearms()
	records := make([]inventory.Record, len(firearms))
	for index, firearm := range firearms {
		price := firearm.price
		source := contacts["dealer"].ID
		if index%4 == 1 {
			source = contacts["seller"].ID
		}
		input := inventory.AcquisitionInput{
			BookID: books[firearm.book].ID, SerialNumber: firearm.serial,
			Manufacturer: firearm.entry.manufacturer, Model: firearm.entry.model, Caliber: firearm.entry.caliber,
			FirearmType: firearm.entry.firearmType, AcquisitionDate: firearm.date,
			AcquisitionContactID: source, PurchasePriceCents: &price,
		}
		if firearm.store != "" {
			input.InitialLocationID = locations[firearm.store].ID
		}
		record, err := inv.Acquire(ctx, input)
		if err != nil {
			return fmt.Errorf("acquire demo firearm %s: %w", firearm.serial, err)
		}
		records[index] = record
	}

	for _, seed := range spec.possession {
		record := records[seed.index]
		current, err := inv.CurrentPossession(ctx, record.ID)
		if err != nil {
			return fmt.Errorf("load demo possession for %s: %w", record.SerialNumber, err)
		}
		input := inventory.ChangePossessionInput{
			RecordID: record.ID, ExpectedVersion: current.Version, Status: seed.status,
			EffectiveAt: service.now().UTC(), Notes: seed.notes,
		}
		if seed.locationKey != "" {
			input.LocationID = locations[seed.locationKey].ID
		}
		if seed.custodianKey != "" {
			input.CustodianContactID = contacts[seed.custodianKey].ID
		}
		if _, err := inv.ChangePossession(ctx, input); err != nil {
			return fmt.Errorf("change demo possession for %s: %w", record.SerialNumber, err)
		}
	}

	today := service.now().UTC().Format("2006-01-02")
	for _, seed := range spec.dispositions {
		price := seed.price
		if _, err := inv.Dispose(ctx, inventory.DispositionInput{
			RecordID: records[seed.index].ID, DispositionDate: today,
			DispositionContactID: contacts[seed.contactKey].ID, SalePriceCents: &price,
		}); err != nil {
			return fmt.Errorf("dispose demo firearm %s: %w", records[seed.index].SerialNumber, err)
		}
	}

	corrected := records[spec.correction]
	if _, err := inv.Correct(ctx, inventory.CorrectionInput{
		RecordID: corrected.ID, Reason: "Corrected model name after reviewing the original receipt.",
		SerialNumber: corrected.SerialNumber, Manufacturer: corrected.Manufacturer, Importer: corrected.Importer,
		Model: corrected.Model + " (Custom Shop)", Caliber: corrected.Caliber, FirearmType: corrected.FirearmType,
		AcquisitionDate: corrected.AcquisitionDate, AcquisitionContactID: corrected.AcquisitionContactID,
		PurchasePriceCents: corrected.PurchasePriceCents,
	}); err != nil {
		return fmt.Errorf("correct demo firearm %s: %w", corrected.SerialNumber, err)
	}

	documentService, err := documents.NewService(store, service.objects, ownerID, organizations.RoleOwner)
	if err != nil {
		return fmt.Errorf("create demo document service: %w", err)
	}
	for position, index := range spec.documents {
		uploads := []documents.UploadInput{{FirearmID: records[index].ID, Filename: "receipt.pdf", DeclaredType: "application/pdf", Content: receiptPDF}}
		if position%2 == 0 {
			uploads = append(uploads, documents.UploadInput{FirearmID: records[index].ID, Filename: "photo.jpg", DeclaredType: "image/jpeg", Content: firearmJPEG})
		} else {
			uploads = append(uploads, documents.UploadInput{FirearmID: records[index].ID, Filename: "photo.png", DeclaredType: "image/png", Content: firearmPNG})
		}
		for _, upload := range uploads {
			if _, err := documentService.Upload(ctx, upload); err != nil {
				return fmt.Errorf("upload demo document for %s: %w", records[index].SerialNumber, err)
			}
		}
	}

	reportService, err := reports.NewService(store, ownerID, organizations.RoleOwner)
	if err != nil {
		return fmt.Errorf("create demo reports service: %w", err)
	}
	if _, err := reportService.CreateInspectorGrant(ctx, reports.InspectorGrantInput{
		InspectorUserID: inspectorID,
		BookIDs:         []string{books["long_gun"].ID},
		ExpiresAt:       service.now().UTC().Add(29 * 24 * time.Hour),
	}); err != nil {
		return fmt.Errorf("create demo inspector grant: %w", err)
	}
	audit, err := reportService.CreateInventoryAudit(ctx, spec.auditName, books["long_gun"].ID)
	if err != nil {
		return fmt.Errorf("create demo inventory audit: %w", err)
	}
	for index, item := range audit.Items {
		if index%6 == 5 {
			continue
		}
		if err := reportService.MarkAuditItemFound(ctx, audit.ID, item.FirearmID); err != nil {
			return fmt.Errorf("check demo audit item %s: %w", item.SerialNumber, err)
		}
	}
	if _, err := reportService.CompleteInventoryAudit(ctx, audit.ID); err != nil {
		return fmt.Errorf("complete demo inventory audit: %w", err)
	}
	if _, err := reportService.CreateInventoryAudit(ctx, spec.auditName+" (In Progress)", books["handgun"].ID); err != nil {
		return fmt.Errorf("create open demo inventory audit: %w", err)
	}
	for _, request := range []func() (reports.ReportRun, error){
		func() (reports.ReportRun, error) {
			return reportService.RequestCollectionInventoryReport(ctx, books["long_gun"].ID, "pdf", false)
		},
		func() (reports.ReportRun, error) {
			return reportService.RequestBoundBookReport(ctx, books["handgun"].ID, "csv")
		},
	} {
		run, err := request()
		if err != nil {
			return fmt.Errorf("request demo report: %w", err)
		}
		if _, err := reportService.ProcessReport(ctx, run.ID); err != nil {
			return fmt.Errorf("process demo report: %w", err)
		}
	}
	return nil
}
