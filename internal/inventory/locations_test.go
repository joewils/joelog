package inventory

import (
	"context"
	"errors"
	"testing"

	"github.com/joewils/joeffl/internal/organizations"
)

func TestStorageLocationHierarchyAndRetirement(t *testing.T) {
	manager := inventoryTestManager(t)
	store := provisionInventoryTenant(t, manager, firstOrganizationID, "locations")
	defer store.Close()
	service, _ := NewService(store, ownerID, organizations.RoleOwner)

	root, err := service.CreateLocation(context.Background(), LocationInput{
		Name: "Home", Kind: LocationPremises, AddressLine1: "10 Main Street",
		City: "Austin", StateCode: "tx", PostalCode: "78701",
	})
	if err != nil {
		t.Fatalf("create root location: %v", err)
	}
	safe, err := service.CreateLocation(context.Background(), LocationInput{
		ParentID: root.ID, Name: "Liberty Safe", Kind: LocationContainer,
	})
	if err != nil {
		t.Fatalf("create child location: %v", err)
	}
	shelf, err := service.CreateLocation(context.Background(), LocationInput{
		ParentID: safe.ID, Name: "Top Shelf", Kind: LocationPosition,
	})
	if err != nil {
		t.Fatalf("create position: %v", err)
	}
	if shelf.Path != "Home / Liberty Safe / Top Shelf" || root.CountryCode != "US" {
		t.Fatalf("expected inherited hierarchy and normalized address, root=%#v shelf=%#v", root, shelf)
	}
	updatedRoot, err := service.UpdateLocation(context.Background(), root.ID, LocationInput{
		Name: "Primary Home", Kind: LocationPremises, AddressLine1: "11 Main Street",
		City: "Austin", StateCode: "TX", PostalCode: "78701", CountryCode: "US",
	})
	if err != nil || updatedRoot.Name != "Primary Home" || updatedRoot.AddressLine1 != "11 Main Street" {
		t.Fatalf("update root location: location=%#v error=%v", updatedRoot, err)
	}
	if _, err := service.CreateLocation(context.Background(), LocationInput{
		ParentID: root.ID, Name: "Bad Safe", Kind: LocationContainer, AddressLine1: "20 Other Street",
	}); err == nil {
		t.Fatal("expected nested address to be rejected")
	}
	if _, err := service.CreateLocation(context.Background(), LocationInput{
		ParentID: root.ID, Name: "Liberty Safe", Kind: LocationContainer,
	}); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("expected duplicate sibling rejection, got %v", err)
	}
	if err := service.DeactivateLocation(context.Background(), root.ID); !errors.Is(err, ErrLocationInUse) {
		t.Fatalf("expected active parent retirement denial, got %v", err)
	}
	if err := service.DeactivateLocation(context.Background(), shelf.ID); err != nil {
		t.Fatalf("deactivate unused position: %v", err)
	}
	locations, err := service.ListLocations(context.Background(), false)
	if err != nil {
		t.Fatalf("list active locations: %v", err)
	}
	if len(locations) != 2 {
		t.Fatalf("expected two active locations, got %#v", locations)
	}
	allLocations, err := service.ListLocations(context.Background(), true)
	if err != nil || len(allLocations) != 3 {
		t.Fatalf("expected manager to see retired location, locations=%#v error=%v", allLocations, err)
	}

	collaborator, _ := NewService(store, ownerID, organizations.RoleCollaborator)
	redacted, err := collaborator.ListLocations(context.Background(), true)
	if err != nil {
		t.Fatalf("expected collaborator location visibility: %v", err)
	}
	if len(redacted) != 2 {
		t.Fatalf("collaborator should not see retired locations: %#v", redacted)
	}
	if redacted[0].AddressLine1 != "" || redacted[0].LicenseID != "" || redacted[0].ContactID != "" {
		t.Fatalf("expected collaborator location metadata redaction, got %#v", redacted[0])
	}
	if _, err := collaborator.CreateLocation(context.Background(), LocationInput{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected collaborator location management denial, got %v", err)
	}
	guest, _ := NewService(store, ownerID, organizations.RoleGuest)
	if _, err := guest.ListLocations(context.Background(), false); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected guest location visibility denial, got %v", err)
	}

	normalized, err := normalizeLocationInput(LocationInput{Name: "Address optional", Kind: LocationPremises, CountryCode: "US"})
	if err != nil || normalized.CountryCode != "" {
		t.Fatalf("country-only form default should not create an address: input=%#v error=%v", normalized, err)
	}
}
