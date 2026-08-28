package forms4473

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/joewils/joeffl/internal/auditlog"
	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
	"github.com/joewils/joeffl/internal/platform/database/dbtest"
)

const (
	formOrganizationID      = "018f47f0-7b5a-7c36-a9a1-ec295b719510"
	otherFormOrganizationID = "018f47f0-7b5a-7c36-a9a1-ec295b719511"
	formOwnerID             = "018f47f0-7b5a-7c36-a9a1-ec295b719512"
	formGuestID             = "018f47f0-7b5a-7c36-a9a1-ec295b719513"
	formDocumentID          = "018f47f0-7b5a-7c36-a9a1-ec295b719514"
)

var formTestKey = bytes.Repeat([]byte{0x42}, 32)

type formFixture struct {
	manager *platformdb.MariaDBManager
	store   *platformdb.TenantStore
	service *Service
	records []inventory.Record
}

func TestEncryptedForm4473LifecycleAndCorrection(t *testing.T) {
	fixture := newFormFixture(t, formOrganizationID, 2)
	responses := completeResponses()
	form, err := fixture.service.CreateDraft(context.Background(), DraftInput{
		TransactionNumber: "TX-4473-001",
		Responses:         responses,
		Firearms: []FirearmSelection{
			{FirearmID: fixture.records[0].ID},
			{FirearmID: fixture.records[1].ID, PrivatelyMade: true},
		},
	})
	if err != nil {
		t.Fatalf("create Form 4473: %v", err)
	}
	if form.Status != "draft" || form.DefinitionStatus != "draft" || len(form.Firearms) != 2 || !form.Firearms[1].PrivatelyMade {
		t.Fatalf("unexpected draft: %#v", form)
	}
	var ciphertext []byte
	if err := fixture.store.DB().QueryRow(`SELECT response_ciphertext FROM form_4473_versions WHERE organization_id = ? AND form_id = ? AND version = 1`, fixture.store.OrganizationID(), form.ID).Scan(&ciphertext); err != nil {
		t.Fatalf("read encrypted responses: %v", err)
	}
	if bytes.Contains(ciphertext, []byte(responses.SectionB.FullName)) || bytes.Contains(ciphertext, []byte(responses.SectionB.SocialSecurity)) {
		t.Fatal("sensitive Form 4473 responses must be encrypted at rest")
	}
	if err := fixture.service.Finalize(context.Background(), form.ID, "Dealer User"); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("expected certification ordering, got %v", err)
	}
	if err := fixture.service.CertifyTransferee(context.Background(), form.ID, responses.SectionB.FullName); err != nil {
		t.Fatalf("certify transferee: %v", err)
	}
	if err := fixture.service.Finalize(context.Background(), form.ID, "Dealer User"); !errors.Is(err, ErrIncomplete) {
		t.Fatalf("expected NICS requirement, got %v", err)
	}
	if _, err := fixture.service.RecordNICS(context.Background(), form.ID, NICSInput{Status: "delayed", ContactedAt: "2026-08-27"}); err != nil {
		t.Fatalf("record delayed NICS result: %v", err)
	}
	if err := fixture.service.Finalize(context.Background(), form.ID, "Dealer User"); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("expected delayed NICS to prevent finalization, got %v", err)
	}
	if _, err := fixture.service.RecordNICS(context.Background(), form.ID, NICSInput{Status: "proceed", TransactionNumber: "NICS-123", ContactedAt: "2026-08-27", ResponseAt: "2026-08-27"}); err != nil {
		t.Fatalf("record proceed NICS result: %v", err)
	}
	if err := fixture.service.Finalize(context.Background(), form.ID, "Dealer User"); err != nil {
		t.Fatalf("finalize Form 4473: %v", err)
	}
	finalized, err := fixture.service.Get(context.Background(), form.ID)
	if err != nil || finalized.Status != "finalized" || len(finalized.Signatures) != 2 || len(finalized.NICSChecks) != 2 {
		t.Fatalf("unexpected finalized form: %#v error=%v", finalized, err)
	}

	responses.SectionB.Address = "200 Corrected Avenue"
	corrected, err := fixture.service.Correct(context.Background(), form.ID, CorrectionInput{
		Reason: "Corrected the transferee street address from the source identification.", SignerName: "Dealer User",
		Responses: responses, Firearms: []FirearmSelection{{FirearmID: fixture.records[0].ID}, {FirearmID: fixture.records[1].ID, PrivatelyMade: true}},
	})
	if err != nil {
		t.Fatalf("correct finalized Form 4473: %v", err)
	}
	if corrected.CurrentVersion != 2 || corrected.Responses.SectionB.Address != responses.SectionB.Address || len(corrected.Signatures) != 3 {
		t.Fatalf("unexpected correction: %#v", corrected)
	}
	if _, err := fixture.store.DB().Exec(`UPDATE form_4473_versions SET response_ciphertext = X'00' WHERE organization_id = ? AND form_id = ? AND version = 1`, fixture.store.OrganizationID(), form.ID); err == nil {
		t.Fatal("expected immutable Form 4473 version trigger")
	}
	if _, err := fixture.store.DB().Exec(`DELETE FROM form_4473_signatures WHERE organization_id = ? AND form_id = ?`, fixture.store.OrganizationID(), form.ID); err == nil {
		t.Fatal("expected immutable Form 4473 signature trigger")
	}
	if _, err := fixture.store.DB().Exec(`DELETE FROM form_4473_records WHERE organization_id = ? AND id = ?`, fixture.store.OrganizationID(), form.ID); err == nil {
		t.Fatal("expected retained Form 4473 trigger")
	}
	if _, err := auditlog.Verify(context.Background(), fixture.store.DB(), fixture.store.OrganizationID()); err != nil {
		t.Fatalf("verify Form 4473 audit chain: %v", err)
	}
}

func TestForm4473RolesDocumentsAndTenantIsolation(t *testing.T) {
	fixture := newFormFixture(t, formOrganizationID, 1)
	form, err := fixture.service.CreateDraft(context.Background(), DraftInput{
		Responses: completeResponses(), Firearms: []FirearmSelection{{FirearmID: fixture.records[0].ID}},
	})
	if err != nil {
		t.Fatalf("create Form 4473: %v", err)
	}
	guest, _ := NewService(fixture.store, formGuestID, organizations.RoleGuest, formTestKey)
	if _, err := guest.List(context.Background()); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected guest Form 4473 denial, got %v", err)
	}
	if _, err := guest.CreateDraft(context.Background(), DraftInput{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected guest draft denial, got %v", err)
	}

	digest := sha256.Sum256([]byte("supporting document"))
	_, err = fixture.store.DB().Exec(`
		INSERT INTO documents (organization_id, id, firearm_id, original_filename, content_type, byte_size, content_sha256, storage_key, scan_engine, scan_result, uploaded_by_user_id, retention_until)
		VALUES (?, ?, ?, 'permit.pdf', 'application/pdf', 19, ?, ?, 'test', 'clean', ?, '9999-12-31T23:59:59Z')
	`, fixture.store.OrganizationID(), formDocumentID, fixture.records[0].ID, digest[:], formOrganizationID+"/"+formDocumentID, formOwnerID)
	if err != nil {
		t.Fatalf("seed supporting document: %v", err)
	}
	if err := fixture.service.LinkDocument(context.Background(), form.ID, formDocumentID); err != nil {
		t.Fatalf("link supporting document: %v", err)
	}
	loaded, err := fixture.service.Get(context.Background(), form.ID)
	if err != nil || len(loaded.Documents) != 1 || loaded.Documents[0].ID != formDocumentID {
		t.Fatalf("load linked Form 4473 document: %#v error=%v", loaded.Documents, err)
	}

	other := newFormFixtureWithManager(t, fixture.manager, otherFormOrganizationID, 1)
	if _, err := other.service.Get(context.Background(), form.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected cross-tenant Form 4473 denial, got %v", err)
	}
	if err := fixture.service.Void(context.Background(), form.ID, "Transaction was cancelled before certification."); err != nil {
		t.Fatalf("void draft: %v", err)
	}
	if _, err := fixture.service.SaveDraft(context.Background(), form.ID, completeResponses(), []FirearmSelection{{FirearmID: fixture.records[0].ID}}); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("expected voided form to stay locked, got %v", err)
	}
}

func newFormFixture(t *testing.T, organizationID string, firearmCount int) formFixture {
	t.Helper()
	return newFormFixtureWithManager(t, dbtest.OpenMariaDB(t), organizationID, firearmCount)
}

func newFormFixtureWithManager(t *testing.T, manager *platformdb.MariaDBManager, organizationID string, firearmCount int) formFixture {
	t.Helper()
	if _, err := manager.Control().Exec(`INSERT INTO organizations (id, slug, display_name, status) VALUES (?, ?, 'Form Test', 'active')`, organizationID, "forms-"+organizationID[len(organizationID)-4:]); err != nil {
		t.Fatalf("create Form 4473 organization: %v", err)
	}
	if err := manager.ProvisionTenant(context.Background(), organizationID); err != nil {
		t.Fatalf("provision Form 4473 tenant: %v", err)
	}
	store, err := manager.OpenTenant(context.Background(), organizationID)
	if err != nil {
		t.Fatalf("open Form 4473 tenant: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	inventoryService, _ := inventory.NewService(store, formOwnerID, organizations.RoleOwner)
	license, err := inventoryService.CreateLicense(context.Background(), inventory.LicenseInput{DisplayName: "Form License", LicenseType: inventory.LicensePersonal})
	if err != nil {
		t.Fatal(err)
	}
	book, err := inventoryService.CreateBook(context.Background(), inventory.BookInput{LicenseID: license.ID, DisplayName: "Form Book", Category: inventory.BookMixed})
	if err != nil {
		t.Fatal(err)
	}
	contact, err := inventoryService.CreateContact(context.Background(), inventory.ContactInput{ContactType: inventory.ContactPerson, DisplayName: "Form Source", AddressLine1: "1 Main St", City: "Austin", StateCode: "TX", PostalCode: "78701"})
	if err != nil {
		t.Fatal(err)
	}
	var records []inventory.Record
	for index := 0; index < firearmCount; index++ {
		record, err := inventoryService.Acquire(context.Background(), inventory.AcquisitionInput{BookID: book.ID, SerialNumber: "FORM-00" + string(rune('1'+index)), Manufacturer: "Example Arms", Model: "Model X", Caliber: "9mm", FirearmType: "Pistol", AcquisitionDate: "2026-08-27", AcquisitionContactID: contact.ID})
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, record)
	}
	service, err := NewService(store, formOwnerID, organizations.RoleOwner, formTestKey)
	if err != nil {
		t.Fatal(err)
	}
	return formFixture{manager: manager, store: store, service: service, records: records}
}

func completeResponses() Responses {
	answers := make(map[string]string, len(CurrentDefinition.Questions))
	for _, question := range CurrentDefinition.Questions {
		answers[question.ID] = "no"
	}
	answers["21.a"] = "yes"
	return Responses{
		SectionB: Transferee{
			FullName: "Taylor Example", Address: "100 Main Street", City: "Austin", State: "TX", PostalCode: "78701", County: "Travis",
			ResidenceInCity: "yes", BirthDate: "1990-01-02", BirthPlace: "Texas", Sex: "non-binary", Height: "5 ft 8 in", Weight: "160 lb",
			Citizenship: "United States", SocialSecurity: "111-22-3333", Ethnicity: "Not Hispanic or Latino", Race: "Declined",
		},
		Eligibility: answers,
		SectionD:    TransferorReview{TransferDate: "2026-08-27", TransactionType: "sale"},
	}
}
