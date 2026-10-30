package inventory

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"testing"

	"github.com/joewils/joeffl/internal/entitlements"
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
	historyPage, err := service.RecordHistoryPage(context.Background(), first.ID, 1, 2)
	if err != nil {
		t.Fatalf("load first bounded history page: %v", err)
	}
	if historyPage.TotalItems != 3 || historyPage.TotalPages != 2 || len(historyPage.Records) != 2 ||
		historyPage.Records[0].Version != 3 || historyPage.Records[1].Version != 2 {
		t.Fatalf("unexpected first bounded history page: %#v", historyPage)
	}
	secondHistoryPage, err := service.RecordHistoryPage(context.Background(), first.ID, 2, 2)
	if err != nil || len(secondHistoryPage.Records) != 1 || secondHistoryPage.Records[0].Version != 1 {
		t.Fatalf("unexpected second bounded history page: page=%#v error=%v", secondHistoryPage, err)
	}
	if _, err := service.RecordHistoryPage(context.Background(), first.ID, 1, 101); err == nil {
		t.Fatal("expected oversize history pages to be rejected")
	}
	if _, err := store.DB().Exec(`UPDATE firearm_record_versions SET model = 'mutated' WHERE organization_id = ? AND firearm_id = ? AND version = 1`, firstOrganizationID, first.ID); err == nil {
		t.Fatal("expected database to reject direct firearm version mutation")
	}
	if _, err := store.DB().Exec(`DELETE FROM firearm_record_versions WHERE organization_id = ? AND firearm_id = ? AND version = 1`, firstOrganizationID, first.ID); err == nil {
		t.Fatal("expected database to reject direct firearm version deletion")
	}
	var managedValues, nextRecordNumber int
	if err := store.DB().QueryRow(`SELECT COUNT(*) FROM managed_list_values WHERE organization_id = ?`, firstOrganizationID).Scan(&managedValues); err != nil || managedValues != 5 {
		t.Fatalf("expected deduplicated managed values, count=%d error=%v", managedValues, err)
	}
	if err := store.DB().QueryRow(`SELECT next_record_number FROM book_sequences WHERE organization_id = ? AND book_id = ?`, firstOrganizationID, book.ID).Scan(&nextRecordNumber); err != nil || nextRecordNumber != 3 {
		t.Fatalf("expected next record number 3, value=%d error=%v", nextRecordNumber, err)
	}
}

func TestConcurrentAcquisitionsAllocateUniqueRecordNumbers(t *testing.T) {
	manager := inventoryTestManager(t)
	store := provisionInventoryTenant(t, manager, firstOrganizationID, "concurrent-records")
	defer store.Close()
	service, _ := NewService(store, ownerID, organizations.RoleOwner)
	book, contact := createRecordFixtures(t, service)

	const acquisitionCount = 8
	recordNumbers := make(chan int64, acquisitionCount)
	errorsFound := make(chan error, acquisitionCount)
	var waitGroup sync.WaitGroup
	for index := 0; index < acquisitionCount; index++ {
		waitGroup.Add(1)
		go func(index int) {
			defer waitGroup.Done()
			record, err := service.Acquire(context.Background(), AcquisitionInput{
				BookID: book.ID, SerialNumber: fmt.Sprintf("CONCURRENT-%02d", index),
				Manufacturer: "Maker", Model: "Model", Caliber: "9mm", FirearmType: "Pistol",
				AcquisitionDate: "2026-08-27", AcquisitionContactID: contact.ID,
			})
			if err != nil {
				errorsFound <- err
				return
			}
			recordNumbers <- record.RecordNumber
		}(index)
	}
	waitGroup.Wait()
	close(recordNumbers)
	close(errorsFound)
	for err := range errorsFound {
		t.Errorf("concurrent acquisition: %v", err)
	}

	numbers := make([]int, 0, acquisitionCount)
	for number := range recordNumbers {
		numbers = append(numbers, int(number))
	}
	sort.Ints(numbers)
	if len(numbers) != acquisitionCount {
		t.Fatalf("expected %d acquisitions, got record numbers %v", acquisitionCount, numbers)
	}
	for index, number := range numbers {
		if number != index+1 {
			t.Fatalf("expected contiguous record numbers 1-%d, got %v", acquisitionCount, numbers)
		}
	}
}

func TestStarterLifetimeFirearmLimitDisabledDuringBeta(t *testing.T) {
	manager := inventoryTestManager(t)
	store := provisionInventoryTenant(t, manager, firstOrganizationID, "starter-limit")
	defer store.Close()
	service, _ := NewService(store, ownerID, organizations.RoleOwner)
	book, contact := createRecordFixtures(t, service)
	if _, err := store.DB().Exec(`UPDATE organization_usage SET lifetime_firearm_count = 25 WHERE organization_id = ?`, firstOrganizationID); err != nil {
		t.Fatalf("set Starter usage: %v", err)
	}

	record, err := service.Acquire(context.Background(), AcquisitionInput{
		BookID: book.ID, SerialNumber: "LIMIT-26", Manufacturer: "Maker", Model: "Model",
		Caliber: "9mm", FirearmType: "Pistol", AcquisitionDate: "2026-08-28", AcquisitionContactID: contact.ID,
	})
	if err != nil {
		t.Fatalf("acquire beyond the disabled Starter limit: %v", err)
	}
	var recordCount int
	if err := store.DB().QueryRow(`SELECT COUNT(*) FROM firearm_records WHERE organization_id = ?`, firstOrganizationID).Scan(&recordCount); err != nil {
		t.Fatalf("count records after acquisition: %v", err)
	}
	if recordCount != 1 || record.RecordNumber != 1 {
		t.Fatalf("expected the beta acquisition to succeed, records=%d record=%#v", recordCount, record)
	}
}

func TestUsageReconciliationDetectsDrift(t *testing.T) {
	manager := inventoryTestManager(t)
	store := provisionInventoryTenant(t, manager, firstOrganizationID, "usage-reconciliation")
	defer store.Close()
	if err := entitlements.CheckUsage(context.Background(), store.DB(), firstOrganizationID); err != nil {
		t.Fatalf("check reconciled usage: %v", err)
	}
	if _, err := store.DB().Exec(`UPDATE organization_usage SET lifetime_firearm_count = 1 WHERE organization_id = ?`, firstOrganizationID); err != nil {
		t.Fatalf("create usage drift: %v", err)
	}
	var drift *entitlements.UsageDriftError
	if err := entitlements.CheckUsage(context.Background(), store.DB(), firstOrganizationID); !errors.As(err, &drift) {
		t.Fatalf("usage check error=%v, want drift", err)
	}
}

func TestConcurrentStarterAcquisitionsAllowedDuringBeta(t *testing.T) {
	manager := inventoryTestManager(t)
	store := provisionInventoryTenant(t, manager, firstOrganizationID, "concurrent-starter-limit")
	defer store.Close()
	service, _ := NewService(store, ownerID, organizations.RoleOwner)
	book, contact := createRecordFixtures(t, service)
	if _, err := store.DB().Exec(`UPDATE organization_usage SET lifetime_firearm_count = 24 WHERE organization_id = ?`, firstOrganizationID); err != nil {
		t.Fatalf("set Starter usage: %v", err)
	}

	start := make(chan struct{})
	results := make(chan error, 2)
	var workers sync.WaitGroup
	for index := range 2 {
		workers.Add(1)
		go func(index int) {
			defer workers.Done()
			<-start
			_, err := service.Acquire(context.Background(), AcquisitionInput{
				BookID: book.ID, SerialNumber: fmt.Sprintf("LIMIT-CONCURRENT-%d", index),
				Manufacturer: "Maker", Model: "Model", Caliber: "9mm", FirearmType: "Pistol",
				AcquisitionDate: "2026-08-28", AcquisitionContactID: contact.ID,
			})
			results <- err
		}(index)
	}
	close(start)
	workers.Wait()
	close(results)

	var succeeded int
	for err := range results {
		if err != nil {
			t.Fatalf("unexpected concurrent acquisition error: %v", err)
		}
		succeeded++
	}
	if succeeded != 2 {
		t.Fatalf("concurrent Starter acquisitions succeeded=%d, want 2", succeeded)
	}
	var lifetimeCount int64
	if err := store.DB().QueryRow(`SELECT lifetime_firearm_count FROM organization_usage WHERE organization_id = ?`, firstOrganizationID).Scan(&lifetimeCount); err != nil || lifetimeCount != 26 {
		t.Fatalf("lifetime count=%d error=%v, want 26", lifetimeCount, err)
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
