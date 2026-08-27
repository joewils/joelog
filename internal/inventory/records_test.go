package inventory

import (
	"context"
	"errors"
	"testing"

	"github.com/joewils/joeffl/internal/organizations"
)

func TestFirearmLifecyclePreservesVersionsAndBookSequence(t *testing.T) {
	manager := inventoryTestManager(t)
	store := provisionInventoryTenant(t, manager, firstOrganizationID, "records")
	defer store.Close()
	service, _ := NewService(store, ownerID, organizations.RoleOwner)
	book, contact := createRecordFixtures(t, service)

	first, err := service.Acquire(context.Background(), AcquisitionInput{
		BookID: book.ID, SerialNumber: " sn-001 ", Manufacturer: "Colt", Model: "Python",
		Caliber: ".357 Magnum", FirearmType: "Revolver", AcquisitionDate: "2026-08-01",
		AcquisitionContactID: contact.ID,
	})
	if err != nil {
		t.Fatalf("acquire first firearm: %v", err)
	}
	second, err := service.Acquire(context.Background(), AcquisitionInput{
		BookID: book.ID, SerialNumber: "SN-002", Manufacturer: "Colt", Model: "Python",
		Caliber: ".357 Magnum", FirearmType: "Revolver", AcquisitionDate: "2026-08-02",
		AcquisitionContactID: contact.ID,
	})
	if err != nil {
		t.Fatalf("acquire second firearm: %v", err)
	}
	if first.RecordNumber != 1 || second.RecordNumber != 2 || first.SerialNumber != "SN-001" {
		t.Fatalf("expected normalized sequential acquisitions, first=%#v second=%#v", first, second)
	}
	clone, err := service.CloneTemplate(context.Background(), first.ID)
	if err != nil {
		t.Fatalf("clone acquisition template: %v", err)
	}
	if clone.SerialNumber != "" || clone.AcquisitionContactID != "" || clone.Manufacturer != "Colt" || clone.BookID != book.ID {
		t.Fatalf("clone must retain descriptive fields and clear unique transaction fields: %#v", clone)
	}

	corrected, err := service.Correct(context.Background(), CorrectionInput{
		RecordID: first.ID, Reason: "Corrected model from source paperwork", SerialNumber: first.SerialNumber,
		Manufacturer: first.Manufacturer, Model: "Python Target", Caliber: first.Caliber,
		FirearmType: first.FirearmType, AcquisitionDate: first.AcquisitionDate,
		AcquisitionContactID: first.AcquisitionContactID,
	})
	if err != nil {
		t.Fatalf("correct firearm: %v", err)
	}
	if corrected.Version != 2 || corrected.Model != "Python Target" || corrected.ChangeKind != "correction" {
		t.Fatalf("expected corrected current version, got %#v", corrected)
	}
	disposed, err := service.Dispose(context.Background(), DispositionInput{
		RecordID: first.ID, DispositionDate: "2026-08-20", DispositionContactID: contact.ID,
	})
	if err != nil {
		t.Fatalf("dispose firearm: %v", err)
	}
	if disposed.Status != "disposed" || disposed.Version != 3 || disposed.ChangeKind != "disposition" {
		t.Fatalf("expected disposed version 3, got %#v", disposed)
	}
	possession, err := service.CurrentPossession(context.Background(), first.ID)
	if err != nil || possession.Status != PossessionDisposed || possession.LocationID != "" || possession.Version != 2 {
		t.Fatalf("expected linked disposed possession state, state=%#v error=%v", possession, err)
	}
	if _, err := service.Dispose(context.Background(), DispositionInput{
		RecordID: first.ID, DispositionDate: "2026-08-21", DispositionContactID: contact.ID,
	}); !errors.Is(err, ErrAlreadyDisposed) {
		t.Fatalf("expected duplicate disposition denial, got %v", err)
	}

	history, err := service.RecordHistory(context.Background(), first.ID)
	if err != nil {
		t.Fatalf("load immutable history: %v", err)
	}
	if len(history) != 3 || history[0].Version != 3 || history[1].Version != 2 || history[2].Version != 1 {
		t.Fatalf("expected three descending versions, got %#v", history)
	}
	if history[2].Model != "Python" || history[2].DispositionDate != "" || history[1].ChangeReason == "" {
		t.Fatalf("expected untouched acquisition and reasoned correction, got %#v", history)
	}
	if _, err := store.DB().Exec(`UPDATE firearm_record_versions SET model = 'mutated' WHERE firearm_id = ? AND version = 1`, first.ID); err == nil {
		t.Fatal("expected database to reject direct firearm version mutation")
	}
	if _, err := store.DB().Exec(`DELETE FROM firearm_record_versions WHERE firearm_id = ? AND version = 1`, first.ID); err == nil {
		t.Fatal("expected database to reject direct firearm version deletion")
	}
	var managedValues, nextRecordNumber int
	if err := store.DB().QueryRow(`SELECT COUNT(*) FROM managed_list_values`).Scan(&managedValues); err != nil || managedValues != 5 {
		t.Fatalf("expected deduplicated managed values, count=%d error=%v", managedValues, err)
	}
	if err := store.DB().QueryRow(`SELECT next_record_number FROM book_sequences WHERE book_id = ?`, book.ID).Scan(&nextRecordNumber); err != nil || nextRecordNumber != 3 {
		t.Fatalf("expected next record number 3, value=%d error=%v", nextRecordNumber, err)
	}
}

func TestFirearmWritesRequireRoleAndRecordsStayTenantBound(t *testing.T) {
	manager := inventoryTestManager(t)
	firstStore := provisionInventoryTenant(t, manager, firstOrganizationID, "first-records")
	defer firstStore.Close()
	firstService, _ := NewService(firstStore, ownerID, organizations.RoleOwner)
	book, contact := createRecordFixtures(t, firstService)
	record, err := firstService.Acquire(context.Background(), AcquisitionInput{
		BookID: book.ID, SerialNumber: "TENANT-1", Manufacturer: "Ruger", Model: "10/22",
		Caliber: ".22 LR", FirearmType: "Rifle", AcquisitionDate: "2026-08-01",
		AcquisitionContactID: contact.ID,
	})
	if err != nil {
		t.Fatalf("acquire first tenant record: %v", err)
	}
	guest, _ := NewService(firstStore, ownerID, organizations.RoleGuest)
	if _, err := guest.Acquire(context.Background(), AcquisitionInput{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected guest acquisition denial, got %v", err)
	}
	if _, err := guest.Correct(context.Background(), CorrectionInput{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected guest correction denial, got %v", err)
	}

	secondStore := provisionInventoryTenant(t, manager, secondOrganizationID, "second-records")
	defer secondStore.Close()
	secondService, _ := NewService(secondStore, ownerID, organizations.RoleOwner)
	if _, err := secondService.RecordByID(context.Background(), record.ID); !errors.Is(err, ErrRecordNotFound) {
		t.Fatalf("expected tenant-bound record lookup denial, got %v", err)
	}
}

func createRecordFixtures(t *testing.T, service *Service) (BoundBook, Contact) {
	t.Helper()
	license, err := service.CreateLicense(context.Background(), LicenseInput{
		DisplayName: "Record Test License", LicenseType: LicensePersonal,
	})
	if err != nil {
		t.Fatalf("create record fixture license: %v", err)
	}
	book, err := service.CreateBook(context.Background(), BookInput{
		LicenseID: license.ID, DisplayName: "Record Test Book", Category: BookMixed,
	})
	if err != nil {
		t.Fatalf("create record fixture book: %v", err)
	}
	contact, err := service.CreateContact(context.Background(), ContactInput{
		ContactType: ContactBusiness, DisplayName: "Record Test Contact", AddressLine1: "10 Main Street",
		City: "Austin", StateCode: "TX", PostalCode: "78701",
	})
	if err != nil {
		t.Fatalf("create record fixture contact: %v", err)
	}
	return book, contact
}
