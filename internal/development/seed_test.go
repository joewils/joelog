package development

import (
	"context"
	"testing"

	"github.com/joewils/joeffl/internal/administration"
	"github.com/joewils/joeffl/internal/entitlements"
	"github.com/joewils/joeffl/internal/identity"
	"github.com/joewils/joeffl/internal/organizations"
	"github.com/joewils/joeffl/internal/platform/database/dbtest"
)

func TestSeedCreatesDevelopmentDatasetIdempotently(t *testing.T) {
	manager := dbtest.OpenMariaDB(t)
	ctx := context.Background()

	first, err := Seed(ctx, "test", manager, SeedOptions{})
	if err != nil {
		t.Fatalf("seed development data: %v", err)
	}
	if first.Organization != "Test Organization" || first.AdminEmail != "joe@joecode.com" || first.Collaborator != "amy@joecode.com" {
		t.Fatalf("unexpected development seed result: %#v", first)
	}
	if first.FirearmsCreated != 13 || first.FirearmsTotal != 13 {
		t.Fatalf("first seed created=%d total=%d, want 13 and 13", first.FirearmsCreated, first.FirearmsTotal)
	}

	auth, err := identity.NewAuthService(manager.Control())
	if err != nil {
		t.Fatalf("create authentication service: %v", err)
	}
	for _, expected := range []struct {
		email string
		role  string
	}{{"joe@joecode.com", "owner"}, {"amy@joecode.com", "collaborator"}} {
		user, err := auth.Authenticate(ctx, expected.email, developmentPassword)
		if err != nil {
			t.Fatalf("authenticate %s: %v", expected.email, err)
		}
		if !user.EmailVerifiedAt.Valid {
			t.Fatalf("development user %s is not verified", expected.email)
		}
		if expected.email == "joe@joecode.com" {
			userOrganizations, err := organizations.NewService(manager.Control(), manager).ListForUser(ctx, user.ID)
			if err != nil {
				t.Fatalf("list seeded administrator organizations: %v", err)
			}
			if len(userOrganizations) != 1 || userOrganizations[0].ID != first.OrganizationID || userOrganizations[0].Plan != entitlements.PlanCollectorPlus {
				t.Fatalf("seeded administrator organizations=%#v, want Collector Plus organization %s", userOrganizations, first.OrganizationID)
			}
		}
		var role string
		if err := manager.Control().QueryRowContext(ctx, `
			SELECT role FROM memberships WHERE organization_id = ? AND user_id = ?
		`, first.OrganizationID, user.ID).Scan(&role); err != nil {
			t.Fatalf("load %s membership: %v", expected.email, err)
		}
		if role != expected.role {
			t.Fatalf("%s role=%q, want %q", expected.email, role, expected.role)
		}
	}

	var rifles, pistols int
	if err := manager.Control().QueryRowContext(ctx, `
		SELECT
			COALESCE(SUM(books.category = 'long_gun'), 0),
			COALESCE(SUM(books.category = 'handgun'), 0)
		FROM firearm_records records
		JOIN bound_books books
		  ON books.organization_id = records.organization_id AND books.id = records.book_id
		WHERE records.organization_id = ?
	`, first.OrganizationID).Scan(&rifles, &pistols); err != nil {
		t.Fatalf("count seeded firearm books: %v", err)
	}
	if rifles != 7 || pistols != 6 {
		t.Fatalf("seeded rifles=%d pistols=%d, want 7 and 6", rifles, pistols)
	}
	administrationService, err := administration.NewService(manager.Control(), auth, manager)
	if err != nil {
		t.Fatalf("create administration service: %v", err)
	}
	grants, err := administrationService.ListGrants(ctx)
	if err != nil {
		t.Fatalf("list seeded superuser grants: %v", err)
	}
	if len(grants) != 1 || grants[0].Email != "joe@joecode.com" || grants[0].RevokedAt.Valid {
		t.Fatalf("seeded superuser grants=%#v, want active joe@joecode.com grant", grants)
	}

	if first.FirearmsDisposed != 2 {
		t.Fatalf("seed disposed=%d, want 2", first.FirearmsDisposed)
	}
	if first.ContactsTotal != 5 {
		t.Fatalf("seed contacts=%d, want 5", first.ContactsTotal)
	}
	if first.LocationsTotal != 5 {
		t.Fatalf("seed locations=%d, want 5", first.LocationsTotal)
	}
	if first.DocumentsTotal != 3 {
		t.Fatalf("seed documents=%d, want 3", first.DocumentsTotal)
	}
	if first.PossessionEvents != 4 {
		t.Fatalf("seed possession events=%d, want 4", first.PossessionEvents)
	}
	if first.Forms4473Total != 1 {
		t.Fatalf("seed forms 4473=%d, want 1", first.Forms4473Total)
	}
	if first.InspectorGrants < 1 {
		t.Fatalf("seed inspector grants=%d, want at least 1", first.InspectorGrants)
	}
	if first.AuditsTotal < 1 {
		t.Fatalf("seed audits=%d, want at least 1", first.AuditsTotal)
	}

	for _, expected := range []struct {
		email string
		role  string
	}{{"dana@joecode.com", "admin"}, {"gary@joecode.com", "guest"}, {"ivan@joecode.com", "inspector"}} {
		user, err := auth.Authenticate(ctx, expected.email, developmentPassword)
		if err != nil {
			t.Fatalf("authenticate %s: %v", expected.email, err)
		}
		var role string
		if err := manager.Control().QueryRowContext(ctx, `
			SELECT role FROM memberships WHERE organization_id = ? AND user_id = ?
		`, first.OrganizationID, user.ID).Scan(&role); err != nil {
			t.Fatalf("load %s membership: %v", expected.email, err)
		}
		if role != expected.role {
			t.Fatalf("%s role=%q, want %q", expected.email, role, expected.role)
		}
	}

	var pendingInvites int
	if err := manager.Control().QueryRowContext(ctx, `
		SELECT COUNT(*) FROM invitations
		WHERE organization_id = ? AND email = ? AND accepted_at IS NULL AND revoked_at IS NULL
	`, first.OrganizationID, "pending@joecode.com").Scan(&pendingInvites); err != nil {
		t.Fatalf("count pending invitations: %v", err)
	}
	if pendingInvites != 1 {
		t.Fatalf("pending invitations=%d, want 1", pendingInvites)
	}

	second, err := Seed(ctx, "test", manager, SeedOptions{})
	if err != nil {
		t.Fatalf("rerun development seed: %v", err)
	}
	if second.OrganizationID != first.OrganizationID || second.FirearmsCreated != 0 || second.FirearmsTotal != 13 {
		t.Fatalf("unexpected repeated seed result: %#v", second)
	}
	if second.FirearmsDisposed != first.FirearmsDisposed || second.DocumentsTotal != first.DocumentsTotal ||
		second.PossessionEvents != first.PossessionEvents || second.Forms4473Total != first.Forms4473Total ||
		second.ContactsTotal != first.ContactsTotal || second.LocationsTotal != first.LocationsTotal ||
		second.InspectorGrants != first.InspectorGrants || second.AuditsTotal != first.AuditsTotal {
		t.Fatalf("second seed diverged from first: %#v vs %#v", second, first)
	}
}

func TestSeedRejectsProduction(t *testing.T) {
	_, err := Seed(context.Background(), "production", nil, SeedOptions{})
	if err == nil {
		t.Fatalf("expected production seed rejection, got %v", err)
	}
}

func TestSeedRejectsNilManager(t *testing.T) {
	_, err := Seed(context.Background(), "test", nil, SeedOptions{})
	if err == nil {
		t.Fatal("expected nil database manager rejection")
	}
	if err.Error() != "database manager must not be nil" {
		t.Fatalf("nil database manager error=%q, want %q", err, "database manager must not be nil")
	}
}
