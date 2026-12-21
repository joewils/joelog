package organizations

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/joewils/joeffl/internal/entitlements"
	"github.com/joewils/joeffl/internal/identity"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
	"github.com/joewils/joeffl/internal/platform/database/dbtest"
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
	if firstOrganizations[0].Plan != entitlements.PlanStarter {
		t.Fatalf("new organization plan=%q, want Starter", firstOrganizations[0].Plan)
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
	dbtest.SetOrganizationPlan(t, manager.Control(), organization.ID, "collector_plus")
	resolved, err = service.ForUser(context.Background(), owner.ID, organization.ID)
	if err != nil || resolved.Plan != entitlements.PlanCollectorPlus {
		t.Fatalf("resolve upgraded organization plan=%q error=%v", resolved.Plan, err)
	}
}

func TestListForUserPageUsesStableBoundedPagination(t *testing.T) {
	manager := openTestManager(t)
	users := identity.NewRepository(manager.Control())
	owner, err := users.CreateUser(context.Background(), identity.CreateUserInput{Email: "page-owner@example.com", DisplayName: "Page Owner"})
	if err != nil {
		t.Fatalf("create owner: %v", err)
	}
	service := NewService(manager.Control(), manager)
	organizationIDs := make(map[string]string, 3)
	for _, entry := range []struct{ slug, name string }{
		{"page-bravo", "Bravo"}, {"page-alpha", "Alpha"}, {"page-charlie", "Charlie"},
	} {
		organization, err := service.Create(context.Background(), CreateInput{
			OwnerUserID: owner.ID, Slug: entry.slug, DisplayName: entry.name,
		})
		if err != nil {
			t.Fatalf("create organization %q: %v", entry.slug, err)
		}
		organizationIDs[entry.name] = organization.ID
	}

	first, err := service.ListForUserPage(context.Background(), owner.ID, 0, 2)
	if err != nil {
		t.Fatalf("list first page: %v", err)
	}
	if first.Page != 1 || first.PageSize != 2 || first.TotalItems != 3 || first.TotalPages != 2 ||
		len(first.Organizations) != 2 || first.Organizations[0].DisplayName != "Alpha" ||
		first.Organizations[1].DisplayName != "Bravo" {
		t.Fatalf("unexpected first organization page: %#v", first)
	}
	second, err := service.ListForUserPage(context.Background(), owner.ID, 2, 2)
	if err != nil {
		t.Fatalf("list second page: %v", err)
	}
	if len(second.Organizations) != 1 || second.Organizations[0].DisplayName != "Charlie" {
		t.Fatalf("unexpected second organization page: %#v", second)
	}
	if _, err := service.ListForUserPage(context.Background(), owner.ID, 1, 101); err == nil {
		t.Fatal("expected an over-limit page size to be rejected")
	}

	restricted, err := service.ListForUserPageRestricted(context.Background(), owner.ID,
		[]string{organizationIDs["Charlie"], organizationIDs["Bravo"]}, 1, 1)
	if err != nil {
		t.Fatalf("list only granted organizations: %v", err)
	}
	if restricted.TotalItems != 2 || len(restricted.Organizations) != 1 ||
		restricted.Organizations[0].DisplayName != "Bravo" {
		t.Fatalf("ungranted collections affected restricted pagination: %#v", restricted)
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

func openTestManager(t *testing.T) *platformdb.MariaDBManager {
	t.Helper()
	return dbtest.OpenMariaDB(t)
}

func TestOwnerPlanAppliesToEveryOwnedCollection(t *testing.T) {
	manager := openTestManager(t)
	users := identity.NewRepository(manager.Control())
	owner, err := users.CreateUser(context.Background(), identity.CreateUserInput{Email: "multi@example.com", DisplayName: "Multi Owner"})
	if err != nil {
		t.Fatalf("create owner: %v", err)
	}
	service := NewService(manager.Control(), manager)
	var created []Organization
	for _, slug := range []string{"multi-one", "multi-two", "multi-three", "multi-four"} {
		organization, err := service.Create(context.Background(), CreateInput{OwnerUserID: owner.ID, Slug: slug, DisplayName: slug})
		if err != nil {
			t.Fatalf("create collection %s: %v", slug, err)
		}
		created = append(created, organization)
	}
	if _, err := manager.Control().Exec(`
		INSERT INTO user_subscriptions (user_id, plan, status) VALUES (?, 'collector_plus', 'active')
	`, owner.ID); err != nil {
		t.Fatalf("assign owner plan: %v", err)
	}
	listed, err := service.ListForUser(context.Background(), owner.ID)
	if err != nil || len(listed) != len(created) {
		t.Fatalf("list owned collections: count=%d error=%v", len(listed), err)
	}
	for _, organization := range listed {
		if organization.Plan != entitlements.PlanCollectorPlus {
			t.Fatalf("collection %s plan=%q, want owner's Collector Plus", organization.Slug, organization.Plan)
		}
	}
	tx, err := manager.Control().Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, organization := range created {
		plan, err := entitlements.LoadForUpdate(context.Background(), tx, organization.ID, time.Now())
		if err != nil || !plan.CanCollaborate {
			t.Fatalf("collection %s entitlements=%+v error=%v", organization.Slug, plan, err)
		}
	}
}
