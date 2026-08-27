package inventory

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/joewils/joeffl/internal/organizations"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
)

const (
	firstOrganizationID  = "018f1f70-2e7a-7b24-8b50-111111111111"
	secondOrganizationID = "018f1f70-2e7a-7b24-8b50-222222222222"
	ownerID              = "018f1f70-2e7a-7b24-8b50-333333333333"
)

func TestCreateAndListLicenseWithBoundBookAndAuditChain(t *testing.T) {
	manager := inventoryTestManager(t)
	store := provisionInventoryTenant(t, manager, firstOrganizationID, "first")
	defer store.Close()
	service, err := NewService(store, ownerID, organizations.RoleOwner)
	if err != nil {
		t.Fatalf("create inventory service: %v", err)
	}

	license, err := service.CreateLicense(context.Background(), LicenseInput{
		DisplayName:     "Main Dealer License",
		LicenseNumber:   " 1-23-456-78-9a-12345 ",
		LicenseType:     LicenseDealer,
		ExpirationDate:  "2028-08-01",
		PremisesAddress: "100 Main Street",
		City:            "Austin",
		StateCode:       "tx",
		PostalCode:      "78701",
	})
	if err != nil {
		t.Fatalf("create license: %v", err)
	}
	if license.LicenseNumber != "1-23-456-78-9A-12345" || license.StateCode != "TX" {
		t.Fatalf("expected normalized license, got %#v", license)
	}
	book, err := service.CreateBook(context.Background(), BookInput{
		LicenseID:   license.ID,
		DisplayName: "Handguns 2026",
		Category:    BookHandgun,
	})
	if err != nil {
		t.Fatalf("create bound book: %v", err)
	}
	if book.NextRecordNumber != 1 || book.Status != "active" {
		t.Fatalf("expected initialized active book, got %#v", book)
	}

	licenses, err := service.ListLicenses(context.Background())
	if err != nil {
		t.Fatalf("list licenses: %v", err)
	}
	if len(licenses) != 1 || len(licenses[0].Books) != 1 || licenses[0].Books[0].ID != book.ID {
		t.Fatalf("expected license and book, got %#v", licenses)
	}
	var sequence int64
	if err := store.DB().QueryRow(`SELECT next_record_number FROM book_sequences WHERE book_id = ?`, book.ID).Scan(&sequence); err != nil || sequence != 1 {
		t.Fatalf("expected sequence 1, value=%d error=%v", sequence, err)
	}
	var events, linkedEvents int
	if err := store.DB().QueryRow(`SELECT COUNT(*), COUNT(previous_hash) FROM audit_events`).Scan(&events, &linkedEvents); err != nil {
		t.Fatalf("count audit events: %v", err)
	}
	if events != 2 || linkedEvents != 1 {
		t.Fatalf("expected two chained events, events=%d linked=%d", events, linkedEvents)
	}
}

func TestBootstrapPersonalCollectionCreatesReadyBook(t *testing.T) {
	manager := inventoryTestManager(t)
	store := provisionInventoryTenant(t, manager, firstOrganizationID, "bootstrap")
	defer store.Close()
	service, err := NewService(store, ownerID, organizations.RoleOwner)
	if err != nil {
		t.Fatalf("create inventory service: %v", err)
	}

	license, book, err := service.BootstrapPersonalCollection(context.Background())
	if err != nil {
		t.Fatalf("bootstrap personal collection: %v", err)
	}
	if license.DisplayName != "Personal Collection" || license.LicenseType != LicensePersonal || license.LicenseNumber != "" {
		t.Fatalf("expected personal license profile, got %#v", license)
	}
	if book.DisplayName != "Personal Firearms" || book.Category != BookMixed || book.Status != "active" || book.NextRecordNumber != 1 {
		t.Fatalf("expected ready mixed book, got %#v", book)
	}
	licenses, err := service.ListLicenses(context.Background())
	if err != nil {
		t.Fatalf("list bootstrapped inventory: %v", err)
	}
	if len(licenses) != 1 || len(licenses[0].Books) != 1 || licenses[0].Books[0].ID != book.ID {
		t.Fatalf("expected one bootstrapped profile and book, got %#v", licenses)
	}
	var events, linkedEvents int
	if err := store.DB().QueryRow(`SELECT COUNT(*), COUNT(previous_hash) FROM audit_events`).Scan(&events, &linkedEvents); err != nil {
		t.Fatalf("count bootstrap audit events: %v", err)
	}
	if events != 2 || linkedEvents != 1 {
		t.Fatalf("expected two chained bootstrap events, events=%d linked=%d", events, linkedEvents)
	}
}

func TestInventoryWritesRequireRoleAndValidTenantRecords(t *testing.T) {
	manager := inventoryTestManager(t)
	store := provisionInventoryTenant(t, manager, firstOrganizationID, "first")
	defer store.Close()
	guest, err := NewService(store, ownerID, organizations.RoleGuest)
	if err != nil {
		t.Fatalf("create guest service: %v", err)
	}
	if _, err := guest.CreateLicense(context.Background(), LicenseInput{DisplayName: "Denied", LicenseType: LicensePersonal}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected guest write denial, got %v", err)
	}
	owner, err := NewService(store, ownerID, organizations.RoleOwner)
	if err != nil {
		t.Fatalf("create owner service: %v", err)
	}
	if _, err := owner.CreateLicense(context.Background(), LicenseInput{DisplayName: "Missing number", LicenseType: LicenseDealer}); err == nil {
		t.Fatal("expected dealer license number validation")
	}
	if _, err := owner.CreateBook(context.Background(), BookInput{LicenseID: firstOrganizationID, DisplayName: "Missing", Category: BookMixed}); !errors.Is(err, ErrLicenseNotFound) {
		t.Fatalf("expected missing license error, got %v", err)
	}
}

func TestTenantBoundInventoryCannotCrossFiles(t *testing.T) {
	manager := inventoryTestManager(t)
	first := provisionInventoryTenant(t, manager, firstOrganizationID, "first")
	defer first.Close()
	second := provisionInventoryTenant(t, manager, secondOrganizationID, "second")
	defer second.Close()
	firstService, _ := NewService(first, ownerID, organizations.RoleOwner)
	secondService, _ := NewService(second, ownerID, organizations.RoleOwner)
	if _, err := firstService.CreateLicense(context.Background(), LicenseInput{DisplayName: "First Personal Collection", LicenseType: LicensePersonal}); err != nil {
		t.Fatalf("create first tenant license: %v", err)
	}
	secondLicenses, err := secondService.ListLicenses(context.Background())
	if err != nil {
		t.Fatalf("list second tenant: %v", err)
	}
	if len(secondLicenses) != 0 {
		t.Fatalf("expected physically isolated second tenant, got %#v", secondLicenses)
	}
}

func inventoryTestManager(t *testing.T) *platformdb.Manager {
	t.Helper()
	manager, err := platformdb.Open(context.Background(), platformdb.Options{
		DataDir:          filepath.Join(t.TempDir(), "data"),
		MaxTenantHandles: 4,
		BusyTimeout:      time.Second,
	})
	if err != nil {
		t.Fatalf("open inventory test manager: %v", err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	return manager
}

func provisionInventoryTenant(t *testing.T, manager *platformdb.Manager, organizationID, slug string) *platformdb.TenantStore {
	t.Helper()
	if _, err := manager.Control().Exec(`
		INSERT INTO organizations (id, slug, display_name, status) VALUES (?, ?, ?, 'active')
	`, organizationID, slug, slug); err != nil {
		t.Fatalf("create inventory test organization: %v", err)
	}
	if err := manager.ProvisionTenant(context.Background(), organizationID); err != nil {
		t.Fatalf("provision inventory test tenant: %v", err)
	}
	store, err := manager.OpenTenant(context.Background(), organizationID)
	if err != nil {
		t.Fatalf("open inventory test tenant: %v", err)
	}
	return store
}
