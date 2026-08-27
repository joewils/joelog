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
