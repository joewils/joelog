package reports

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
)

func TestInspectorGrantScopesScansAndRevokesImmediately(t *testing.T) {
	fixture := newReportsFixture(t, 1)
	fixedNow := time.Date(2026, 8, 27, 12, 0, 0, 0, time.UTC)
	fixture.service.now = func() time.Time { return fixedNow }
	inventoryService, _ := inventory.NewService(fixture.store, reportsOwnerID, organizations.RoleOwner)
	secondLicense, err := inventoryService.CreateLicense(context.Background(), inventory.LicenseInput{
		DisplayName: "Ungrant License", LicenseType: inventory.LicensePersonal,
	})
	if err != nil {
		t.Fatalf("create ungranted license: %v", err)
	}
	secondBook, err := inventoryService.CreateBook(context.Background(), inventory.BookInput{
		LicenseID: secondLicense.ID, DisplayName: "Ungrant Book", Category: inventory.BookMixed,
	})
	if err != nil {
		t.Fatalf("create ungranted book: %v", err)
	}
	ungranted, err := inventoryService.Acquire(context.Background(), inventory.AcquisitionInput{
		BookID: secondBook.ID, SerialNumber: "NOT-GRANTED", Manufacturer: "Colt", Model: "Python",
		Caliber: ".357", FirearmType: "Revolver", AcquisitionDate: "2026-08-27",
		AcquisitionContactID: fixture.contact.ID,
	})
	if err != nil {
		t.Fatalf("create ungranted record: %v", err)
	}

	grant, err := fixture.service.CreateInspectorGrant(context.Background(), InspectorGrantInput{
		InspectorUserID: reportsInspectorID, BookIDs: []string{fixture.book.ID}, ExpiresAt: fixedNow.Add(8 * time.Hour),
	})
	if err != nil {
		t.Fatalf("create inspector grant: %v", err)
	}
	inspector, _ := NewService(fixture.store, reportsInspectorID, organizations.RoleInspector)
	inspector.now = func() time.Time { return fixedNow }
	records, err := inspector.InspectorInventory(context.Background())
	if err != nil || len(records) != 1 || records[0].ID != fixture.records[0].ID {
		t.Fatalf("expected only granted record, records=%#v error=%v", records, err)
	}
	for _, code := range []string{fixture.records[0].ID, fixture.records[0].SerialNumber} {
		found, err := inspector.FindInspectorRecord(context.Background(), code)
		if err != nil || found.ID != fixture.records[0].ID {
			t.Fatalf("scan %q: record=%#v error=%v", code, found, err)
		}
	}
	if _, err := inspector.FindInspectorRecord(context.Background(), ungranted.ID); !errors.Is(err, ErrAuditItemNotFound) {
		t.Fatalf("expected ungranted record denial, got %v", err)
	}
	if err := fixture.service.RevokeInspectorGrant(context.Background(), grant.ID); err != nil {
		t.Fatalf("revoke inspector grant: %v", err)
	}
	if _, err := inspector.InspectorInventory(context.Background()); !errors.Is(err, ErrNoActiveGrant) {
		t.Fatalf("expected immediate revocation, got %v", err)
	}
}

func TestInspectorGrantExpiresAndCannotCrossTenantFiles(t *testing.T) {
	fixture := newReportsFixture(t, 1)
	fixedNow := time.Date(2026, 8, 27, 12, 0, 0, 0, time.UTC)
	fixture.service.now = func() time.Time { return fixedNow }
	if _, err := fixture.service.CreateInspectorGrant(context.Background(), InspectorGrantInput{
		InspectorUserID: reportsInspectorID, BookIDs: []string{fixture.book.ID}, ExpiresAt: fixedNow.Add(time.Hour),
	}); err != nil {
		t.Fatalf("create expiring grant: %v", err)
	}
	inspector, _ := NewService(fixture.store, reportsInspectorID, organizations.RoleInspector)
	inspector.now = func() time.Time { return fixedNow.Add(2 * time.Hour) }
	if _, err := inspector.InspectorInventory(context.Background()); !errors.Is(err, ErrNoActiveGrant) {
		t.Fatalf("expected expired grant denial, got %v", err)
	}

	manager := reportsTestManager(t)
	secondStore := provisionReportsTenant(t, manager, secondReportsOrganizationID, "second-reports")
	defer secondStore.Close()
	otherTenantInspector, _ := NewService(secondStore, reportsInspectorID, organizations.RoleInspector)
	otherTenantInspector.now = func() time.Time { return fixedNow }
	if _, err := otherTenantInspector.InspectorInventory(context.Background()); !errors.Is(err, ErrNoActiveGrant) {
		t.Fatalf("expected physical tenant grant isolation, got %v", err)
	}
}
