package inventory

import (
	"context"
	"testing"
	"time"

	"github.com/joewils/joeffl/internal/organizations"
)

func TestContactDirectoryNormalizesFFLAndReportsExpiration(t *testing.T) {
	manager := inventoryTestManager(t)
	store := provisionInventoryTenant(t, manager, firstOrganizationID, "contacts")
	defer store.Close()
	service, err := NewService(store, ownerID, organizations.RoleOwner)
	if err != nil {
		t.Fatalf("create service: %v", err)
	}
	service.now = func() time.Time { return time.Date(2026, 8, 27, 12, 0, 0, 0, time.UTC) }
	contact, err := service.CreateContact(context.Background(), ContactInput{
		ContactType: ContactBusiness, DisplayName: "Transfer Dealer", FFLNumber: " 1-23-abc ",
		FFLExpirationDate: "2026-09-15", AddressLine1: "10 Main Street", City: "Austin",
		StateCode: "tx", PostalCode: "78701",
	})
	if err != nil {
		t.Fatalf("create contact: %v", err)
	}
	if contact.FFLNumber != "1-23-ABC" || contact.FFLStatus != "expiring" || contact.StateCode != "TX" {
		t.Fatalf("expected normalized expiring FFL, got %#v", contact)
	}
	contacts, err := service.ListContacts(context.Background())
	if err != nil || len(contacts) != 1 || contacts[0].FFLStatus != "expiring" {
		t.Fatalf("expected contact directory warning, contacts=%#v error=%v", contacts, err)
	}
}

func TestContactIDsAndUniqueValuesAreScopedByOrganization(t *testing.T) {
	manager := inventoryTestManager(t)
	firstStore := provisionInventoryTenant(t, manager, firstOrganizationID, "first-contacts")
	defer firstStore.Close()
	secondStore := provisionInventoryTenant(t, manager, secondOrganizationID, "second-contacts")
	defer secondStore.Close()
	const sharedContactID = "018f1f70-2e7a-7b24-8b50-444444444444"
	if _, err := manager.DB().Exec(`
		INSERT INTO contacts (
			organization_id, id, contact_type, display_name, ffl_number,
			address_line1, city, state_code, postal_code, country_code, created_by_user_id
		) VALUES
			(?, ?, 'business', 'First Organization Contact', 'SAME-FFL', '1 First Street', 'Austin', 'TX', '78701', 'US', ?),
			(?, ?, 'business', 'Second Organization Contact', 'SAME-FFL', '2 Second Street', 'Dallas', 'TX', '75201', 'US', ?)
	`, firstOrganizationID, sharedContactID, ownerID, secondOrganizationID, sharedContactID, ownerID); err != nil {
		t.Fatalf("insert same-ID organization contacts: %v", err)
	}

	firstService, _ := NewService(firstStore, ownerID, organizations.RoleOwner)
	secondService, _ := NewService(secondStore, ownerID, organizations.RoleOwner)
	firstContacts, err := firstService.ListContacts(context.Background())
	if err != nil {
		t.Fatalf("list first organization contacts: %v", err)
	}
	secondContacts, err := secondService.ListContacts(context.Background())
	if err != nil {
		t.Fatalf("list second organization contacts: %v", err)
	}
	if len(firstContacts) != 1 || firstContacts[0].ID != sharedContactID || firstContacts[0].DisplayName != "First Organization Contact" {
		t.Fatalf("unexpected first organization contacts: %#v", firstContacts)
	}
	if len(secondContacts) != 1 || secondContacts[0].ID != sharedContactID || secondContacts[0].DisplayName != "Second Organization Contact" {
		t.Fatalf("unexpected second organization contacts: %#v", secondContacts)
	}
}
