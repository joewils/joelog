package reports

import (
	"context"
	"testing"

	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
	"github.com/joewils/joeffl/internal/platform/database/dbtest"
)

const (
	reportsOrganizationID       = "018f1f70-2e7a-7b24-8b50-444444444444"
	secondReportsOrganizationID = "018f1f70-2e7a-7b24-8b50-555555555555"
	reportsOwnerID              = "018f1f70-2e7a-7b24-8b50-666666666666"
	reportsInspectorID          = "018f1f70-2e7a-7b24-8b50-777777777777"
)

type reportsFixture struct {
	manager *platformdb.MariaDBManager
	store   *platformdb.TenantStore
	service *Service
	book    inventory.BoundBook
	contact inventory.Contact
	records []inventory.Record
}

func newReportsFixture(t *testing.T, recordCount int) reportsFixture {
	t.Helper()
	manager := reportsTestManager(t)
	store := provisionReportsTenant(t, manager, reportsOrganizationID, "reports")
	service, err := NewService(store, reportsOwnerID, organizations.RoleOwner)
	if err != nil {
		t.Fatalf("create reports service: %v", err)
	}
	inventoryService, err := inventory.NewService(store, reportsOwnerID, organizations.RoleOwner)
	if err != nil {
		t.Fatalf("create inventory service: %v", err)
	}
	license, err := inventoryService.CreateLicense(context.Background(), inventory.LicenseInput{
		DisplayName: "Reports License", LicenseType: inventory.LicensePersonal,
	})
	if err != nil {
		t.Fatalf("create reports license: %v", err)
	}
	book, err := inventoryService.CreateBook(context.Background(), inventory.BookInput{
		LicenseID: license.ID, DisplayName: "Reports Book", Category: inventory.BookMixed,
	})
	if err != nil {
		t.Fatalf("create reports book: %v", err)
	}
	contact, err := inventoryService.CreateContact(context.Background(), inventory.ContactInput{
		ContactType: inventory.ContactBusiness, DisplayName: "Reports Contact",
		AddressLine1: "10 Main Street", City: "Austin", StateCode: "TX", PostalCode: "78701",
	})
	if err != nil {
		t.Fatalf("create reports contact: %v", err)
	}
	records := make([]inventory.Record, 0, recordCount)
	for index := 1; index <= recordCount; index++ {
		record, err := inventoryService.Acquire(context.Background(), inventory.AcquisitionInput{
			BookID: book.ID, SerialNumber: "REPORT-" + string(rune('0'+index)), Manufacturer: "Ruger",
			Model: "Mark IV", Caliber: ".22 LR", FirearmType: "Pistol",
			AcquisitionDate: "2026-08-27", AcquisitionContactID: contact.ID,
		})
		if err != nil {
			t.Fatalf("create report record %d: %v", index, err)
		}
		records = append(records, record)
	}
	t.Cleanup(func() { _ = store.Close() })
	return reportsFixture{manager: manager, store: store, service: service, book: book, contact: contact, records: records}
}

func reportsTestManager(t *testing.T) *platformdb.MariaDBManager {
	t.Helper()
	return dbtest.OpenMariaDB(t)
}

func provisionReportsTenant(t *testing.T, manager *platformdb.MariaDBManager, organizationID, slug string) *platformdb.TenantStore {
	t.Helper()
	if _, err := manager.Control().Exec(`
		INSERT INTO organizations (id, slug, display_name, status) VALUES (?, ?, ?, 'active')
	`, organizationID, slug, slug); err != nil {
		t.Fatalf("create reports organization: %v", err)
	}
	if err := manager.ProvisionTenant(context.Background(), organizationID); err != nil {
		t.Fatalf("provision reports tenant: %v", err)
	}
	if _, err := manager.Control().Exec(`UPDATE organization_subscriptions SET plan = 'collector' WHERE organization_id = ?`, organizationID); err != nil {
		t.Fatalf("set reports test plan: %v", err)
	}
	store, err := manager.OpenTenant(context.Background(), organizationID)
	if err != nil {
		t.Fatalf("open reports tenant: %v", err)
	}
	return store
}
