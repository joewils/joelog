package documents

import (
	"context"
	"errors"
	"testing"

	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
	"github.com/joewils/joeffl/internal/platform/database/dbtest"
	"github.com/joewils/joeffl/internal/platform/malware"
)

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

func TestUploadScansPublishesAuditsAndDownloads(t *testing.T) {
	fixture := newDocumentsFixture(t, documentsOrganizationID)
	content := []byte("%PDF-1.4\nclean attachment\n%%EOF")
	document, err := fixture.service.Upload(context.Background(), UploadInput{
		FirearmID: fixture.firearm.ID, Filename: "../invoice.pdf", DeclaredType: "application/pdf", Content: content,
	})
	if err != nil {
		t.Fatalf("upload document: %v", err)
	}
	if document.Filename != "invoice.pdf" || document.ScanEngine != "development-eicar-only" || document.RetentionUntil != retainedIndefinitely {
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

func TestUploadRejectsSpoofedAndInfectedContentBeforePublication(t *testing.T) {
	fixture := newDocumentsFixture(t, documentsOrganizationID)
	for _, input := range []UploadInput{
		{FirearmID: fixture.firearm.ID, Filename: "spoofed.pdf", DeclaredType: "application/pdf", Content: []byte("plain text")},
		{FirearmID: fixture.firearm.ID, Filename: "infected.pdf", DeclaredType: "application/pdf", Content: []byte("%PDF-1.4\nEICAR-STANDARD-ANTIVIRUS-TEST-FILE")},
	} {
		if _, err := fixture.service.Upload(context.Background(), input); err == nil {
			t.Fatalf("expected upload %q to fail", input.Filename)
		}
	}
	if len(fixture.objects.content) != 0 {
		t.Fatalf("rejected content was published: %#v", fixture.objects.content)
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
	guest, _ := NewService(fixture.store, fixture.objects, malware.DevelopmentScanner{}, documentsGuestID, organizations.RoleGuest)
	if _, err := guest.Download(context.Background(), document.ID); err != nil {
		t.Fatalf("guest download: %v", err)
	}
	if _, err := guest.Upload(context.Background(), UploadInput{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected guest upload denial, got %v", err)
	}
	inspector, _ := NewService(fixture.store, fixture.objects, malware.DevelopmentScanner{}, documentsInspectorID, organizations.RoleInspector)
	if _, err := inspector.Download(context.Background(), document.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected inspector document denial, got %v", err)
	}
	fixture.objects.content[document.StorageKey][0] ^= 0xff
	if _, err := fixture.service.Download(context.Background(), document.ID); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("expected tamper detection, got %v", err)
	}

	other := newDocumentsFixtureWithManager(t, fixture.manager, "018f47f0-7b5a-7c36-a9a1-ec295b719399")
	other.objects = fixture.objects
	other.service, _ = NewService(other.store, other.objects, malware.DevelopmentScanner{}, documentsOwnerID, organizations.RoleOwner)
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
	service, err := NewService(store, objects, malware.DevelopmentScanner{}, documentsOwnerID, organizations.RoleOwner)
	if err != nil {
		t.Fatalf("create document service: %v", err)
	}
	return documentsFixture{manager: manager, store: store, objects: objects, service: service, firearm: firearm}
}
