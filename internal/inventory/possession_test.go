package inventory

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/joewils/joeffl/internal/organizations"
	"github.com/pressly/goose/v3"
)

func TestPossessionTransitionsAppendImmutableHistory(t *testing.T) {
	manager := inventoryTestManager(t)
	store := provisionInventoryTenant(t, manager, firstOrganizationID, "possession")
	defer store.Close()
	service, _ := NewService(store, ownerID, organizations.RoleOwner)
	service.now = func() time.Time { return time.Date(2026, 8, 27, 12, 0, 0, 0, time.UTC) }
	book, contact := createRecordFixtures(t, service)
	record, err := service.Acquire(context.Background(), AcquisitionInput{
		BookID: book.ID, SerialNumber: "POS-1", Manufacturer: "Maker", Model: "Model",
		Caliber: "9mm", FirearmType: "Pistol", AcquisitionDate: "2026-08-01", AcquisitionContactID: contact.ID,
	})
	if err != nil {
		t.Fatalf("acquire firearm: %v", err)
	}
	initial, err := service.CurrentPossession(context.Background(), record.ID)
	if err != nil || initial.Status != PossessionUnknown || initial.Version != 1 {
		t.Fatalf("expected atomic unknown possession initialization, state=%#v error=%v", initial, err)
	}
	if _, err := service.ChangePossession(context.Background(), ChangePossessionInput{
		RecordID: record.ID, ExpectedVersion: initial.Version, Status: PossessionUnknown,
	}); err == nil {
		t.Fatal("ordinary possession movement should not select unknown")
	}
	location, err := service.CreateLocation(context.Background(), LocationInput{Name: "Home", Kind: LocationPremises})
	if err != nil {
		t.Fatalf("create storage location: %v", err)
	}

	stored, err := service.ChangePossession(context.Background(), ChangePossessionInput{
		RecordID: record.ID, ExpectedVersion: initial.Version, Status: PossessionStored, LocationID: location.ID,
		EffectiveAt: time.Date(2026, 8, 27, 13, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("store firearm: %v", err)
	}
	if stored.Status != PossessionStored || stored.LocationPath != "Home" || stored.Version != 2 {
		t.Fatalf("unexpected stored state: %#v", stored)
	}
	gunsmith, err := service.ChangePossession(context.Background(), ChangePossessionInput{
		RecordID: record.ID, ExpectedVersion: stored.Version, Status: PossessionWithGunsmith,
		CustodianContactID: contact.ID, EffectiveAt: time.Date(2026, 8, 27, 14, 0, 0, 0, time.UTC),
		Notes: "Barrel service",
	})
	if err != nil {
		t.Fatalf("send firearm to gunsmith: %v", err)
	}
	if gunsmith.Status != PossessionWithGunsmith || gunsmith.CustodianName != contact.DisplayName || gunsmith.Version != 3 {
		t.Fatalf("unexpected gunsmith state: %#v", gunsmith)
	}
	history, err := service.PossessionHistory(context.Background(), record.ID)
	if err != nil {
		t.Fatalf("load possession history: %v", err)
	}
	if len(history) != 3 || history[0].EventType != PossessionTemporaryTransfer || history[0].FromLocationPath != "Home" || history[0].PartyAddressLine1 != contact.AddressLine1 {
		t.Fatalf("expected snapshotted possession history, got %#v", history)
	}
	if count, err := service.VerifyPossessionProjection(context.Background()); err != nil || count != 1 {
		t.Fatalf("verify possession projection: count=%d error=%v", count, err)
	}
	if _, err := service.ChangePossession(context.Background(), ChangePossessionInput{
		RecordID: record.ID, ExpectedVersion: 2, Status: PossessionStored, LocationID: location.ID,
	}); !errors.Is(err, ErrInventoryConflict) {
		t.Fatalf("expected stale version conflict, got %v", err)
	}
	if _, err := store.DB().Exec(`UPDATE firearm_possession_events SET notes = 'changed' WHERE firearm_id = ?`, record.ID); err == nil {
		t.Fatal("expected direct event mutation to fail")
	}
	corrected, err := service.CorrectPossession(context.Background(), CorrectPossessionInput{
		ChangePossessionInput: ChangePossessionInput{
			RecordID: record.ID, ExpectedVersion: gunsmith.Version, Status: PossessionUnknown,
			EffectiveAt: time.Date(2026, 8, 27, 15, 0, 0, 0, time.UTC), Notes: "Remove incorrect custody entry",
		},
		CorrectsEventID: history[0].ID,
	})
	if err != nil || corrected.Status != PossessionUnknown || corrected.Version != 4 {
		t.Fatalf("correct possession to unknown: state=%#v error=%v", corrected, err)
	}

	collaborator, _ := NewService(store, ownerID, organizations.RoleCollaborator)
	redactedHistory, err := collaborator.PossessionHistory(context.Background(), record.ID)
	if err != nil || redactedHistory[1].PartyAddressLine1 != "" || redactedHistory[1].FromLocationSnapshot != "" || redactedHistory[1].FromLocationPath != "Home" {
		t.Fatalf("expected collaborator snapshot redaction with location path, history=%#v error=%v", redactedHistory, err)
	}
	if _, err := collaborator.ChangePossession(context.Background(), ChangePossessionInput{
		RecordID: record.ID, ExpectedVersion: corrected.Version, Status: PossessionLost,
	}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected collaborator incident denial, got %v", err)
	}
	guest, _ := NewService(store, ownerID, organizations.RoleGuest)
	if _, err := guest.CurrentPossession(context.Background(), record.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected guest possession denial, got %v", err)
	}
	guestRecord, err := guest.RecordByID(context.Background(), record.ID)
	if err != nil || guestRecord.PossessionStatus != "" || guestRecord.CurrentLocationName != "" || guestRecord.CurrentCustodianName != "" {
		t.Fatalf("expected guest record possession redaction, record=%#v error=%v", guestRecord, err)
	}
}

func TestVerifyPossessionProjectionAcceptsMigrationBackfill(t *testing.T) {
	manager := inventoryTestManager(t)
	store := provisionInventoryTenant(t, manager, firstOrganizationID, "possession-backfill")
	defer store.Close()
	goose.SetBaseFS(os.DirFS("../platform/database"))
	if err := goose.SetDialect("sqlite3"); err != nil {
		t.Fatalf("set migration dialect: %v", err)
	}
	if err := goose.DownToContext(context.Background(), store.DB(), "migrations/tenant", 6); err != nil {
		t.Fatalf("downgrade tenant before backfill: %v", err)
	}
	if _, err := store.DB().Exec(`
		INSERT INTO licenses (id, display_name, license_type, created_by_user_id)
		VALUES ('018f1f70-2e7a-7b24-8b50-444444444444', 'Migration License', 'personal', ?);
		INSERT INTO bound_books (id, license_id, display_name, category, created_by_user_id)
		VALUES ('018f1f70-2e7a-7b24-8b50-555555555555', '018f1f70-2e7a-7b24-8b50-444444444444', 'Migration Book', 'mixed', ?);
		INSERT INTO contacts (id, contact_type, display_name, address_line1, city, state_code, postal_code, created_by_user_id)
		VALUES ('018f1f70-2e7a-7b24-8b50-666666666666', 'person', 'Migration Contact', '1 Main Street', 'Austin', 'TX', '78701', ?);
		INSERT INTO firearm_records (id, book_id, record_number, status, current_version, created_by_user_id)
		VALUES ('018f1f70-2e7a-7b24-8b50-777777777777', '018f1f70-2e7a-7b24-8b50-555555555555', 1, 'on_hand', 1, ?);
		INSERT INTO firearm_record_versions (
			firearm_id, version, change_kind, serial_number, manufacturer, model, caliber,
			firearm_type, acquisition_date, acquisition_contact_id, created_by_user_id
		) VALUES (
			'018f1f70-2e7a-7b24-8b50-777777777777', 1, 'acquisition', 'MIG-VERIFY',
			'Maker', 'Model', '9mm', 'Pistol', '2026-01-01', '018f1f70-2e7a-7b24-8b50-666666666666', ?
		)
	`, ownerID, ownerID, ownerID, ownerID, ownerID); err != nil {
		t.Fatalf("seed pre-possession record: %v", err)
	}
	if err := goose.UpContext(context.Background(), store.DB(), "migrations/tenant"); err != nil {
		t.Fatalf("migrate tenant with possession backfill: %v", err)
	}
	service, _ := NewService(store, ownerID, organizations.RoleOwner)
	if count, err := service.VerifyPossessionProjection(context.Background()); err != nil || count != 1 {
		t.Fatalf("verify migration-backfilled projection: count=%d error=%v", count, err)
	}
}

func TestAllowedPossessionTransitions(t *testing.T) {
	tests := []struct {
		from, to PossessionStatus
		allowed  bool
	}{
		{PossessionUnknown, PossessionStored, true},
		{PossessionStored, PossessionOnConsignment, true},
		{PossessionOnConsignment, PossessionStored, true},
		{PossessionLost, PossessionStored, true},
		{PossessionDestroyed, PossessionStored, false},
		{PossessionStored, PossessionDisposed, false},
		{PossessionWithGunsmith, PossessionOnConsignment, false},
	}
	for _, test := range tests {
		if got := allowedPossessionTransition(test.from, test.to); got != test.allowed {
			t.Errorf("transition %s -> %s: expected %t, got %t", test.from, test.to, test.allowed, got)
		}
	}
}
