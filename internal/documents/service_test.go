package documents

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/entitlements"
	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
	"github.com/joewils/joeffl/internal/platform/database/dbtest"
)

func TestUploadWithIDRecoversPublicationWithoutDuplicatingStorage(t *testing.T) {
	fixture := newDocumentsFixture(t, documentsOrganizationID)
	input := UploadInput{FirearmID: fixture.firearm.ID, Filename: "resumable.pdf", DeclaredType: "application/pdf", Content: []byte("%PDF-1.7\nrecoverable")}
	id := uuid.NewString()
	document, err := fixture.service.UploadWithID(context.Background(), input, id)
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := fixture.service.UploadWithID(context.Background(), input, id)
	if err != nil || replayed.ID != document.ID || len(fixture.objects.content) != 1 {
		t.Fatalf("resumed upload=%#v objects=%d err=%v", replayed, len(fixture.objects.content), err)
	}
	var documentBytes, reservedBytes int64
	if err := fixture.store.DB().QueryRow(`SELECT document_bytes, reserved_document_bytes FROM organization_usage WHERE organization_id = ?`, documentsOrganizationID).Scan(&documentBytes, &reservedBytes); err != nil || documentBytes != int64(len(input.Content)) || reservedBytes != 0 {
		t.Fatalf("resumed usage=%d reserved=%d err=%v", documentBytes, reservedBytes, err)
	}
	input.Content = []byte("%PDF-1.7\nchanged")
	if _, err := fixture.service.UploadWithID(context.Background(), input, id); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("ID reused for different content: %v", err)
	}
}

const documentsOwnerID = "018f47f0-7b5a-7c36-a9a1-ec295b719310"
const documentsGuestID = "018f47f0-7b5a-7c36-a9a1-ec295b719311"
const documentsInspectorID = "018f47f0-7b5a-7c36-a9a1-ec295b719312"
const documentsOrganizationID = "018f47f0-7b5a-7c36-a9a1-ec295b719313"

type memoryObjects struct {
	content map[string][]byte
}

func (objects *memoryObjects) Put(_ context.Context, key string, content []byte) error {
	objects.content[key] = append([]byte(nil), content...)
	return nil
}

func (objects *memoryObjects) Get(_ context.Context, key string) ([]byte, error) {
	content, ok := objects.content[key]
	if !ok {
		return nil, errors.New("not found")
	}
	return append([]byte(nil), content...), nil
}

func (objects *memoryObjects) Delete(_ context.Context, key string) error {
	delete(objects.content, key)
	return nil
}

type documentsFixture struct {
	manager *platformdb.MariaDBManager
	store   *platformdb.TenantStore
	objects *memoryObjects
	service *Service
	firearm inventory.Record
}

func TestUploadPublishesAuditsAndDownloads(t *testing.T) {
	fixture := newDocumentsFixture(t, documentsOrganizationID)
	content := []byte("%PDF-1.4\nclean attachment\n%%EOF")
	document, err := fixture.service.Upload(context.Background(), UploadInput{
		FirearmID: fixture.firearm.ID, Filename: "../invoice.pdf", DeclaredType: "application/pdf", Content: content,
	})
	if err != nil {
		t.Fatalf("upload document: %v", err)
	}
	if document.Filename != "invoice.pdf" || document.RetentionUntil != retainedIndefinitely {
		t.Fatalf("unexpected document metadata: %#v", document)
	}
	listed, err := fixture.service.ListForFirearm(context.Background(), fixture.firearm.ID)
	if err != nil || len(listed) != 1 || listed[0].ID != document.ID {
		t.Fatalf("list document: documents=%#v error=%v", listed, err)
	}
	artifact, err := fixture.service.Download(context.Background(), document.ID)
	if err != nil || string(artifact.Content) != string(content) {
		t.Fatalf("download document: artifact=%#v error=%v", artifact, err)
	}
	var auditCount int
	if err := fixture.store.DB().QueryRow(`SELECT COUNT(*) FROM audit_events WHERE organization_id = ? AND subject_id = ?`, fixture.store.OrganizationID(), document.ID).Scan(&auditCount); err != nil || auditCount != 2 {
		t.Fatalf("expected upload and download audits, count=%d error=%v", auditCount, err)
	}
	if _, err := fixture.store.DB().Exec(`UPDATE documents SET byte_size = byte_size + 1 WHERE organization_id = ? AND id = ?`, fixture.store.OrganizationID(), document.ID); err == nil {
		t.Fatal("expected immutable document metadata trigger")
	}
	if _, err := fixture.store.DB().Exec(`DELETE FROM documents WHERE organization_id = ? AND id = ?`, fixture.store.OrganizationID(), document.ID); err == nil {
		t.Fatal("expected document deletion trigger")
	}
}

func TestUploadRejectsSpoofedContentBeforePublication(t *testing.T) {
	fixture := newDocumentsFixture(t, documentsOrganizationID)
	input := UploadInput{FirearmID: fixture.firearm.ID, Filename: "spoofed.pdf", DeclaredType: "application/pdf", Content: []byte("plain text")}
	if _, err := fixture.service.Upload(context.Background(), input); err == nil {
		t.Fatal("expected spoofed upload to fail")
	}
	if len(fixture.objects.content) != 0 {
		t.Fatalf("rejected content was published: %#v", fixture.objects.content)
	}
}

func TestUploadEnforcesPlanAndStorageLimit(t *testing.T) {
	fixture := newDocumentsFixture(t, documentsOrganizationID)
	content := []byte("%PDF-1.4\nlimited attachment\n%%EOF")
	dbtest.SetOrganizationPlan(t, fixture.manager.Control(), documentsOrganizationID, "starter")
	if _, err := fixture.service.Upload(context.Background(), UploadInput{FirearmID: fixture.firearm.ID, Filename: "starter.pdf", Content: content}); !errors.Is(err, ErrPlanUnavailable) {
		t.Fatalf("Starter upload error=%v, want plan denial", err)
	}
	dbtest.SetOrganizationPlan(t, fixture.manager.Control(), documentsOrganizationID, "collector")
	if _, err := fixture.manager.Control().Exec(`UPDATE organization_usage SET document_bytes = ? WHERE organization_id = ?`, entitlements.CollectorDocumentBytes-int64(len(content))+1, documentsOrganizationID); err != nil {
		t.Fatalf("set Collector storage usage: %v", err)
	}
	if _, err := fixture.service.Upload(context.Background(), UploadInput{FirearmID: fixture.firearm.ID, Filename: "full.pdf", Content: content}); !errors.Is(err, ErrStorageLimit) {
		t.Fatalf("Collector full upload error=%v, want storage denial", err)
	}
	if len(fixture.objects.content) != 0 {
		t.Fatalf("denied upload published object: %#v", fixture.objects.content)
	}
	var reservations, reservedBytes int64
	if err := fixture.store.DB().QueryRow(`SELECT COUNT(*) FROM document_storage_reservations WHERE organization_id = ?`, documentsOrganizationID).Scan(&reservations); err != nil {
		t.Fatalf("count denied reservations: %v", err)
	}
	if err := fixture.store.DB().QueryRow(`SELECT reserved_document_bytes FROM organization_usage WHERE organization_id = ?`, documentsOrganizationID).Scan(&reservedBytes); err != nil {
		t.Fatalf("load denied reserved bytes: %v", err)
	}
	if reservations != 0 || reservedBytes != 0 {
		t.Fatalf("denied upload retained reservations=%d bytes=%d", reservations, reservedBytes)
	}
}

func TestConcurrentStorageReservationsCannotExceedQuota(t *testing.T) {
	fixture := newDocumentsFixture(t, documentsOrganizationID)
	const reservationSize int64 = 1024
	if _, err := fixture.manager.Control().Exec(`
		UPDATE organization_usage SET document_bytes = ? WHERE organization_id = ?
	`, entitlements.CollectorDocumentBytes-reservationSize, documentsOrganizationID); err != nil {
		t.Fatalf("set Collector storage usage: %v", err)
	}

	start := make(chan struct{})
	results := make(chan error, 2)
	var workers sync.WaitGroup
	for _, reservationID := range []string{
		"018f47f0-7b5a-7c36-a9a1-ec295b719320",
		"018f47f0-7b5a-7c36-a9a1-ec295b719321",
	} {
		workers.Add(1)
		go func(reservationID string) {
			defer workers.Done()
			<-start
			results <- fixture.service.reserveStorage(context.Background(), reservationID, reservationSize)
		}(reservationID)
	}
	close(start)
	workers.Wait()
	close(results)

	var succeeded, limited int
	for err := range results {
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrStorageLimit):
			limited++
		default:
			t.Fatalf("unexpected concurrent reservation error: %v", err)
		}
	}
	if succeeded != 1 || limited != 1 {
		t.Fatalf("concurrent reservations succeeded=%d limited=%d", succeeded, limited)
	}
	var reservations, reservedBytes int64
	if err := fixture.store.DB().QueryRow(`
		SELECT COUNT(*), COALESCE(SUM(byte_size), 0)
		FROM document_storage_reservations WHERE organization_id = ?
	`, documentsOrganizationID).Scan(&reservations, &reservedBytes); err != nil {
		t.Fatalf("load reservations: %v", err)
	}
	if reservations != 1 || reservedBytes != reservationSize {
		t.Fatalf("reservations=%d reserved bytes=%d", reservations, reservedBytes)
	}
}

func TestDowngradePreservesExistingDocumentDownload(t *testing.T) {
	fixture := newDocumentsFixture(t, documentsOrganizationID)
	document, err := fixture.service.Upload(context.Background(), UploadInput{
		FirearmID: fixture.firearm.ID, Filename: "retained.pdf", Content: []byte("%PDF-1.4\nretained after downgrade\n%%EOF"),
	})
	if err != nil {
		t.Fatalf("upload before downgrade: %v", err)
	}
	dbtest.SetOrganizationPlan(t, fixture.manager.Control(), documentsOrganizationID, "starter")
	artifact, err := fixture.service.Download(context.Background(), document.ID)
	if err != nil || artifact.ID != document.ID {
		t.Fatalf("download after downgrade: artifact=%#v error=%v", artifact.Document, err)
	}
}

func TestDocumentRolesIntegrityAndTenantIsolation(t *testing.T) {
	fixture := newDocumentsFixture(t, documentsOrganizationID)
	document, err := fixture.service.Upload(context.Background(), UploadInput{
		FirearmID: fixture.firearm.ID, Filename: "photo.jpg", DeclaredType: "image/jpeg", Content: []byte{0xff, 0xd8, 0xff, 0xdb, 0x00, 0x43, 0x00},
	})
	if err != nil {
		t.Fatalf("upload document: %v", err)
	}
	guest, _ := NewService(fixture.store, fixture.objects, documentsGuestID, organizations.RoleGuest)
	if _, err := guest.Download(context.Background(), document.ID); err != nil {
		t.Fatalf("guest download: %v", err)
	}
	if _, err := guest.Upload(context.Background(), UploadInput{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected guest upload denial, got %v", err)
	}
	inspector, _ := NewService(fixture.store, fixture.objects, documentsInspectorID, organizations.RoleInspector)
	if _, err := inspector.Download(context.Background(), document.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected inspector document denial, got %v", err)
	}
	fixture.objects.content[document.StorageKey][0] ^= 0xff
	if _, err := fixture.service.Download(context.Background(), document.ID); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("expected tamper detection, got %v", err)
	}

	other := newDocumentsFixtureWithManager(t, fixture.manager, "018f47f0-7b5a-7c36-a9a1-ec295b719399")
	other.objects = fixture.objects
	other.service, _ = NewService(other.store, other.objects, documentsOwnerID, organizations.RoleOwner)
	if _, err := other.service.Download(context.Background(), document.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected cross-tenant document denial, got %v", err)
	}
}

func newDocumentsFixture(t *testing.T, organizationID string) documentsFixture {
	t.Helper()
	return newDocumentsFixtureWithManager(t, dbtest.OpenMariaDB(t), organizationID)
}

func newDocumentsFixtureWithManager(t *testing.T, manager *platformdb.MariaDBManager, organizationID string) documentsFixture {
	t.Helper()
	if _, err := manager.Control().Exec(`
		INSERT INTO organizations (id, slug, display_name, status) VALUES (?, ?, 'Document Test', 'active')
	`, organizationID, "documents-"+organizationID[len(organizationID)-4:]); err != nil {
		t.Fatalf("create document test organization: %v", err)
	}
	if err := manager.ProvisionTenant(context.Background(), organizationID); err != nil {
		t.Fatalf("provision tenant: %v", err)
	}
	dbtest.SetOrganizationPlan(t, manager.Control(), organizationID, "collector")
	store, err := manager.OpenTenant(context.Background(), organizationID)
	if err != nil {
		t.Fatalf("open tenant: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	inventoryService, _ := inventory.NewService(store, documentsOwnerID, organizations.RoleOwner)
	license, err := inventoryService.CreateLicense(context.Background(), inventory.LicenseInput{DisplayName: "Document License", LicenseType: inventory.LicensePersonal})
	if err != nil {
		t.Fatalf("create license: %v", err)
	}
	book, err := inventoryService.CreateBook(context.Background(), inventory.BookInput{LicenseID: license.ID, DisplayName: "Document Book", Category: inventory.BookHandgun})
	if err != nil {
		t.Fatalf("create book: %v", err)
	}
	contact, err := inventoryService.CreateContact(context.Background(), inventory.ContactInput{
		ContactType: inventory.ContactBusiness, DisplayName: "Document Source", AddressLine1: "1 Main St",
		City: "Austin", StateCode: "TX", PostalCode: "78701", CountryCode: "US",
	})
	if err != nil {
		t.Fatalf("create contact: %v", err)
	}
	firearm, err := inventoryService.Acquire(context.Background(), inventory.AcquisitionInput{
		BookID: book.ID, SerialNumber: "DOC-001", Manufacturer: "Ruger", Model: "Mark IV", Caliber: ".22 LR",
		FirearmType: "Pistol", AcquisitionDate: "2026-08-27", AcquisitionContactID: contact.ID,
	})
	if err != nil {
		t.Fatalf("create firearm: %v", err)
	}
	objects := &memoryObjects{content: make(map[string][]byte)}
	service, err := NewService(store, objects, documentsOwnerID, organizations.RoleOwner)
	if err != nil {
		t.Fatalf("create document service: %v", err)
	}
	return documentsFixture{manager: manager, store: store, objects: objects, service: service, firearm: firearm}
}

func TestStorageLimitSpansOwnerCollections(t *testing.T) {
	fixture := newDocumentsFixture(t, documentsOrganizationID)
	content := []byte("%PDF-1.4\nshared quota attachment\n%%EOF")
	db := fixture.manager.Control()
	var ownerID string
	if err := db.QueryRow(`SELECT user_id FROM memberships WHERE organization_id = ? AND role = 'owner'`, documentsOrganizationID).Scan(&ownerID); err != nil {
		t.Fatalf("load fixture owner: %v", err)
	}
	siblingID := uuid.NewString()
	if _, err := db.Exec(`INSERT INTO organizations (id, slug, display_name, status) VALUES (?, 'documents-sibling', 'Sibling', 'active')`, siblingID); err != nil {
		t.Fatal(err)
	}
	if err := fixture.manager.ProvisionTenant(context.Background(), siblingID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO memberships (organization_id, user_id, role) VALUES (?, ?, 'owner')`, siblingID, ownerID); err != nil {
		t.Fatal(err)
	}

	if _, err := db.Exec(`UPDATE organization_usage SET document_bytes = ? WHERE organization_id = ?`, entitlements.CollectorDocumentBytes-int64(len(content))+1, siblingID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.Upload(context.Background(), UploadInput{FirearmID: fixture.firearm.ID, Filename: "over.pdf", Content: content}); !errors.Is(err, ErrStorageLimit) {
		t.Fatalf("upload over combined quota error=%v, want storage denial", err)
	}

	// Expired reservations in another collection do not consume the shared quota.
	if _, err := db.Exec(`UPDATE organization_usage SET document_bytes = 0, reserved_document_bytes = ? WHERE organization_id = ?`, entitlements.CollectorDocumentBytes, siblingID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO document_storage_reservations (organization_id, id, byte_size, expires_at) VALUES (?, ?, ?, '2000-01-01T00:00:00Z')`, siblingID, uuid.NewString(), entitlements.CollectorDocumentBytes); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.Upload(context.Background(), UploadInput{FirearmID: fixture.firearm.ID, Filename: "fits.pdf", Content: content}); err != nil {
		t.Fatalf("upload within combined quota: %v", err)
	}

	// Collections owned by someone else never count toward this owner's quota.
	if _, err := db.Exec(`DELETE FROM document_storage_reservations WHERE organization_id = ?`, siblingID); err != nil {
		t.Fatal(err)
	}
	otherOwner := uuid.NewString()
	if _, err := db.Exec(`INSERT INTO users (id, email, display_name) VALUES (?, 'other-owner@example.test', 'Other')`, otherOwner); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE memberships SET user_id = ? WHERE organization_id = ?`, otherOwner, siblingID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE organization_usage SET document_bytes = ?, reserved_document_bytes = 0 WHERE organization_id = ?`, entitlements.CollectorDocumentBytes, siblingID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.Upload(context.Background(), UploadInput{FirearmID: fixture.firearm.ID, Filename: "independent.pdf", Content: content}); err != nil {
		t.Fatalf("unrelated owner's usage blocked upload: %v", err)
	}
}
