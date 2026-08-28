package reports

import (
	"context"
	"errors"
	"testing"

	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
)

func TestPhysicalInventoryAuditSnapshotsTracksAndLocksResults(t *testing.T) {
	fixture := newReportsFixture(t, 2)
	inventoryService, _ := inventory.NewService(fixture.store, reportsOwnerID, organizations.RoleOwner)
	location, err := inventoryService.CreateLocation(context.Background(), inventory.LocationInput{
		Name: "Main Vault", Kind: inventory.LocationPremises,
	})
	if err != nil {
		t.Fatalf("create audit location: %v", err)
	}
	if _, err := inventoryService.ChangePossession(context.Background(), inventory.ChangePossessionInput{
		RecordID: fixture.records[0].ID, ExpectedVersion: 1, Status: inventory.PossessionStored, LocationID: location.ID,
	}); err != nil {
		t.Fatalf("locate audit firearm: %v", err)
	}
	audit, err := fixture.service.CreateInventoryAudit(context.Background(), "August count", fixture.book.ID)
	if err != nil {
		t.Fatalf("create inventory audit: %v", err)
	}
	if audit.TotalCount != 2 || audit.PendingCount != 2 || audit.Status != "open" {
		t.Fatalf("unexpected initial audit: %#v", audit)
	}
	if audit.Items[0].ExpectedPossessionStatus != "stored" || audit.Items[0].ExpectedLocationPath != "Main Vault" || audit.Items[1].ExpectedPossessionStatus != "unknown" {
		t.Fatalf("expected possession snapshot in physical audit, got %#v", audit.Items)
	}

	if _, err := inventoryService.Acquire(context.Background(), inventory.AcquisitionInput{
		BookID: fixture.book.ID, SerialNumber: "AFTER-SNAPSHOT", Manufacturer: "Colt", Model: "Python",
		Caliber: ".357", FirearmType: "Revolver", AcquisitionDate: "2026-08-27",
		AcquisitionContactID: fixture.contact.ID,
	}); err != nil {
		t.Fatalf("create post-snapshot record: %v", err)
	}

	if err := fixture.service.MarkAuditItemFound(context.Background(), audit.ID, fixture.records[0].ID); err != nil {
		t.Fatalf("mark audit item found: %v", err)
	}
	if err := fixture.service.MarkAuditItemNotLocated(context.Background(), audit.ID, fixture.records[1].ID, "Not in display case"); err != nil {
		t.Fatalf("mark audit item not located: %v", err)
	}
	if err := fixture.service.ResetAuditItem(context.Background(), audit.ID, fixture.records[1].ID); err != nil {
		t.Fatalf("reset audit item: %v", err)
	}
	completed, err := fixture.service.CompleteInventoryAudit(context.Background(), audit.ID)
	if err != nil {
		t.Fatalf("complete inventory audit: %v", err)
	}
	if completed.Status != "completed" || completed.TotalCount != 2 || completed.FoundCount != 1 || completed.MissingCount != 1 || completed.PendingCount != 0 {
		t.Fatalf("unexpected completed audit: %#v", completed)
	}
	if err := fixture.service.MarkAuditItemFound(context.Background(), audit.ID, fixture.records[1].ID); !errors.Is(err, ErrAuditClosed) {
		t.Fatalf("expected completed audit denial, got %v", err)
	}
	if _, err := fixture.store.DB().Exec(`
		UPDATE inventory_audit_items
		SET result = 'found'
		WHERE organization_id = ? AND audit_id = ?
	`, fixture.store.OrganizationID(), audit.ID); err == nil {
		t.Fatal("expected MariaDB to reject completed audit mutation")
	}
	if len(completed.Items) != 2 || completed.Items[1].Result != "not_located" {
		t.Fatalf("expected fixed snapshot with unresolved item closed, got %#v", completed.Items)
	}
}

func TestPhysicalInventoryAuditRequiresWriteRole(t *testing.T) {
	fixture := newReportsFixture(t, 1)
	guest, _ := NewService(fixture.store, reportsInspectorID, organizations.RoleGuest)
	if _, err := guest.CreateInventoryAudit(context.Background(), "Denied", fixture.book.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected guest audit creation denial, got %v", err)
	}
	inspector, _ := NewService(fixture.store, reportsInspectorID, organizations.RoleInspector)
	if _, err := inspector.ListInventoryAudits(context.Background()); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected inspector internal audit-list denial, got %v", err)
	}
}
