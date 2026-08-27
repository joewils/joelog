package inventory

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/joewils/joeffl/internal/organizations"
)

func TestInventorySearchPaginationManagedValuesAndDashboardStats(t *testing.T) {
	manager := inventoryTestManager(t)
	store := provisionInventoryTenant(t, manager, firstOrganizationID, "queries")
	defer store.Close()
	service, _ := NewService(store, ownerID, organizations.RoleOwner)
	service.now = func() time.Time { return time.Date(2026, 8, 27, 12, 0, 0, 0, time.UTC) }
	book, contact := createRecordFixtures(t, service)
	warningContact, err := service.CreateContact(context.Background(), ContactInput{
		ContactType: ContactBusiness, DisplayName: "Expiring Transfer", FFLNumber: "1-23-WARN",
		FFLExpirationDate: "2026-09-10", AddressLine1: "20 Main Street", City: "Austin",
		StateCode: "TX", PostalCode: "78701",
	})
	if err != nil {
		t.Fatalf("create warning contact: %v", err)
	}
	if _, err := service.CreateLicense(context.Background(), LicenseInput{
		DisplayName: "Expiring Dealer", LicenseType: LicenseDealer, LicenseNumber: "1-23-EXP",
		ExpirationDate: "2026-09-15", PremisesAddress: "30 Main Street", City: "Austin",
		StateCode: "TX", PostalCode: "78701",
	}); err != nil {
		t.Fatalf("create warning license: %v", err)
	}

	first := acquireQueryRecord(t, service, book.ID, contact.ID, "RUGER-001", "Ruger", "10/22", "2026-08-27")
	acquireQueryRecord(t, service, book.ID, contact.ID, "COLT-001", "Colt", "Python", "2026-08-27")
	acquireQueryRecord(t, service, book.ID, contact.ID, "OLD-001", "Winchester", "70", "2026-08-20")
	if _, err := service.Dispose(context.Background(), DispositionInput{
		RecordID: first.ID, DispositionDate: "2026-08-27", DispositionContactID: warningContact.ID,
	}); err != nil {
		t.Fatalf("dispose query record: %v", err)
	}

	onHand, err := service.SearchRecords(context.Background(), InventoryQuery{})
	if err != nil {
		t.Fatalf("search default inventory: %v", err)
	}
	if onHand.TotalItems != 2 || len(onHand.Records) != 2 {
		t.Fatalf("expected two default on-hand records, got %#v", onHand)
	}
	unknown, err := service.SearchRecords(context.Background(), InventoryQuery{PossessionStatus: "unknown"})
	if err != nil || unknown.TotalItems != 2 {
		t.Fatalf("expected two on-hand records with unknown location, page=%#v error=%v", unknown, err)
	}
	all, err := service.SearchRecords(context.Background(), InventoryQuery{Status: "all", PageSize: 2, Page: 1})
	if err != nil {
		t.Fatalf("search paginated inventory: %v", err)
	}
	if all.TotalItems != 3 || all.TotalPages != 2 || len(all.Records) != 2 {
		t.Fatalf("expected three records over two pages, got %#v", all)
	}
	disposed, err := service.SearchRecords(context.Background(), InventoryQuery{Search: "Ruger", Status: "disposed", BookID: book.ID})
	if err != nil {
		t.Fatalf("search disposed inventory: %v", err)
	}
	if disposed.TotalItems != 1 || disposed.Records[0].ID != first.ID {
		t.Fatalf("expected disposed Ruger record, got %#v", disposed)
	}
	values, err := service.ListManagedValues(context.Background())
	if err != nil {
		t.Fatalf("list managed values: %v", err)
	}
	if len(values.Manufacturers) != 3 || len(values.Models) != 3 || len(values.FirearmTypes) != 1 {
		t.Fatalf("expected grouped autocomplete values, got %#v", values)
	}
	stats, err := service.DashboardStats(context.Background())
	if err != nil {
		t.Fatalf("load dashboard stats: %v", err)
	}
	if stats.OnHand != 2 || stats.ReceivedToday != 2 || stats.ReceivedWeek != 2 || stats.DisposedToday != 1 || stats.DisposedWeek != 1 || stats.NeedsReview != 2 || stats.UnknownLocation != 2 || stats.AwayFromStorage != 0 || stats.Missing != 0 {
		t.Fatalf("unexpected dashboard stats: %#v", stats)
	}
}

func TestInventoryQueriesDoNotLeakCustodyDataToGuests(t *testing.T) {
	manager := inventoryTestManager(t)
	store := provisionInventoryTenant(t, manager, firstOrganizationID, "query-privacy")
	defer store.Close()
	owner, _ := NewService(store, ownerID, organizations.RoleOwner)
	book, contact := createRecordFixtures(t, owner)
	location, err := owner.CreateLocation(context.Background(), LocationInput{
		Name: "Secret Vault", Kind: LocationPremises,
		AddressLine1: "1 Private Road", City: "Austin", StateCode: "TX", PostalCode: "78701", CountryCode: "US",
	})
	if err != nil {
		t.Fatalf("create private location: %v", err)
	}
	record := acquireQueryRecord(t, owner, book.ID, contact.ID, "PRIVATE-001", "Ruger", "10/22", "2026-08-27")
	if _, err := owner.ChangePossession(context.Background(), ChangePossessionInput{
		RecordID: record.ID, ExpectedVersion: 1, Status: PossessionStored, LocationID: location.ID,
	}); err != nil {
		t.Fatalf("store private record: %v", err)
	}

	guest, _ := NewService(store, ownerID, organizations.RoleGuest)
	if _, err := guest.SearchRecords(context.Background(), InventoryQuery{PossessionStatus: string(PossessionStored)}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected possession filter denial, got %v", err)
	}
	if _, err := guest.SearchRecords(context.Background(), InventoryQuery{LocationID: location.ID}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected location filter denial, got %v", err)
	}
	search, err := guest.SearchRecords(context.Background(), InventoryQuery{Search: "Secret Vault"})
	if err != nil || search.TotalItems != 0 {
		t.Fatalf("guest location-name search leaked custody data: page=%#v error=%v", search, err)
	}
	stats, err := guest.DashboardStats(context.Background())
	if err != nil {
		t.Fatalf("load guest dashboard stats: %v", err)
	}
	if stats.OnHand != 1 || stats.UnknownLocation != 0 || stats.AwayFromStorage != 0 || stats.Missing != 0 {
		t.Fatalf("guest dashboard disclosed custody metrics: %#v", stats)
	}
}

func acquireQueryRecord(t *testing.T, service *Service, bookID, contactID, serial, manufacturer, model, date string) Record {
	t.Helper()
	record, err := service.Acquire(context.Background(), AcquisitionInput{
		BookID: bookID, SerialNumber: serial, Manufacturer: manufacturer, Model: model,
		Caliber: ".22 LR", FirearmType: "Rifle", AcquisitionDate: date,
		AcquisitionContactID: contactID,
	})
	if err != nil {
		t.Fatalf("acquire query record %s: %v", serial, err)
	}
	return record
}
