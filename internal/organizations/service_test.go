package organizations

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/joewils/joeffl/internal/identity"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
)

func TestCreateProvisionsTenantAndScopesOrganizationLists(t *testing.T) {
	manager := openTestManager(t)
	users := identity.NewRepository(manager.Control())
	firstOwner, err := users.CreateUser(context.Background(), identity.CreateUserInput{Email: "first@example.com", DisplayName: "First Owner"})
	if err != nil {
		t.Fatalf("create first owner: %v", err)
	}
	secondOwner, err := users.CreateUser(context.Background(), identity.CreateUserInput{Email: "second@example.com", DisplayName: "Second Owner"})
	if err != nil {
		t.Fatalf("create second owner: %v", err)
	}

	service := NewService(manager.Control(), manager)
	firstOrganization, err := service.Create(context.Background(), CreateInput{
		OwnerUserID: firstOwner.ID,
		Slug:        "first-ffl",
		DisplayName: "First FFL",
		TimeZone:    "America/Chicago",
	})
	if err != nil {
		t.Fatalf("create first organization: %v", err)
	}
	secondOrganization, err := service.Create(context.Background(), CreateInput{
		OwnerUserID: secondOwner.ID,
		Slug:        "second-ffl",
		DisplayName: "Second FFL",
	})
	if err != nil {
		t.Fatalf("create second organization: %v", err)
	}

	firstOrganizations, err := service.ListForUser(context.Background(), firstOwner.ID)
	if err != nil {
		t.Fatalf("list first owner's organizations: %v", err)
	}
	if len(firstOrganizations) != 1 || firstOrganizations[0].ID != firstOrganization.ID || firstOrganizations[0].Role != "owner" {
		t.Fatalf("expected only first owner organization, got %#v", firstOrganizations)
	}
	secondOrganizations, err := service.ListForUser(context.Background(), secondOwner.ID)
	if err != nil {
		t.Fatalf("list second owner's organizations: %v", err)
	}
	if len(secondOrganizations) != 1 || secondOrganizations[0].ID != secondOrganization.ID {
		t.Fatalf("expected only second owner organization, got %#v", secondOrganizations)
	}

	firstTenant, err := manager.OpenTenant(context.Background(), firstOrganization.ID)
	if err != nil {
		t.Fatalf("open first tenant: %v", err)
	}
	defer firstTenant.Close()
	secondTenant, err := manager.OpenTenant(context.Background(), secondOrganization.ID)
	if err != nil {
		t.Fatalf("open second tenant: %v", err)
	}
	defer secondTenant.Close()
	if firstTenant.OrganizationID() == secondTenant.OrganizationID() {
		t.Fatal("expected independently bound tenant stores")
	}
}

func TestForUserRequiresExactActiveMembership(t *testing.T) {
	manager := openTestManager(t)
	service := NewService(manager.Control(), manager)
	users := identity.NewRepository(manager.Control())
	owner, err := users.CreateUser(context.Background(), identity.CreateUserInput{Email: "owner@example.com", DisplayName: "Owner"})
	if err != nil {
		t.Fatalf("create owner: %v", err)
	}
	other, err := users.CreateUser(context.Background(), identity.CreateUserInput{Email: "other@example.com", DisplayName: "Other"})
	if err != nil {
		t.Fatalf("create other user: %v", err)
	}
	organization, err := service.Create(context.Background(), CreateInput{
		OwnerUserID: owner.ID,
		Slug:        "owner-ffl",
		DisplayName: "Owner FFL",
		TimeZone:    "UTC",
	})
	if err != nil {
		t.Fatalf("create organization: %v", err)
	}
	resolved, err := service.ForUser(context.Background(), owner.ID, organization.ID)
	if err != nil || resolved.ID != organization.ID {
		t.Fatalf("resolve owner organization: organization=%q error=%v", resolved.ID, err)
	}
	if _, err := service.ForUser(context.Background(), other.ID, organization.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected unrelated user denial, got %v", err)
	}
}

func TestCreateMarksOrganizationFailedWhenProvisioningFails(t *testing.T) {
	manager := openTestManager(t)
	users := identity.NewRepository(manager.Control())
	owner, err := users.CreateUser(context.Background(), identity.CreateUserInput{Email: "owner@example.com", DisplayName: "Owner"})
	if err != nil {
		t.Fatalf("create owner: %v", err)
	}

	service := NewService(manager.Control(), failingProvisioner{})
	organization, err := service.Create(context.Background(), CreateInput{
		OwnerUserID: owner.ID,
		Slug:        "failed-ffl",
		DisplayName: "Failed FFL",
	})
	if err == nil {
		t.Fatal("expected provisioning failure")
	}
	if organization.Status != "failed" {
		t.Fatalf("expected failed status, got %q", organization.Status)
	}

	organizations, err := service.ListForUser(context.Background(), owner.ID)
	if err != nil {
		t.Fatalf("list organizations: %v", err)
	}
	if len(organizations) != 0 {
		t.Fatalf("expected failed organization to be hidden, got %#v", organizations)
	}
}

func TestCreateRejectsInvalidOrganizationInput(t *testing.T) {
	manager := openTestManager(t)
	service := NewService(manager.Control(), manager)
	if _, err := service.Create(context.Background(), CreateInput{OwnerUserID: "invalid", Slug: "ok-slug", DisplayName: "Name"}); err == nil {
		t.Fatal("expected invalid owner ID to be rejected")
	}
}

type failingProvisioner struct{}

func (failingProvisioner) ProvisionTenant(context.Context, string) error {
	return errors.New("provisioning unavailable")
}

func openTestManager(t *testing.T) *platformdb.Manager {
	t.Helper()
	manager, err := platformdb.Open(context.Background(), platformdb.Options{
		DataDir:          filepath.Join(t.TempDir(), "data"),
		MaxTenantHandles: 4,
		BusyTimeout:      time.Second,
	})
	if err != nil {
		t.Fatalf("open database manager: %v", err)
	}
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Errorf("close database manager: %v", err)
		}
	})
	return manager
}
