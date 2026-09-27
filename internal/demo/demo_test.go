package demo

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/joewils/joeffl/internal/auditlog"
	"github.com/joewils/joeffl/internal/entitlements"
	"github.com/joewils/joeffl/internal/identity"
	"github.com/joewils/joeffl/internal/organizations"
	"github.com/joewils/joeffl/internal/platform/database"
	"github.com/joewils/joeffl/internal/platform/database/dbtest"
	"github.com/joewils/joeffl/internal/platform/storage"
)

const testOwnerEmail = "aubergine@example.com"
const testOwnerPassword = "demo owner long password"

type fixture struct {
	manager *database.MariaDBManager
	auth    *identity.AuthService
	service *Service
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	manager := dbtest.OpenMariaDB(t)
	auth, err := identity.NewAuthService(manager.Control())
	if err != nil {
		t.Fatalf("create authentication service: %v", err)
	}
	objects, err := storage.NewLocalStore(t.TempDir())
	if err != nil {
		t.Fatalf("open object storage: %v", err)
	}
	service, err := NewService(manager, auth, Options{OwnerEmail: testOwnerEmail, OwnerPassword: testOwnerPassword, Objects: objects})
	if err != nil {
		t.Fatalf("create demo service: %v", err)
	}
	return fixture{manager: manager, auth: auth, service: service}
}

func (f fixture) register(t *testing.T, email string) identity.User {
	t.Helper()
	user, err := f.auth.Register(context.Background(), identity.RegistrationInput{Email: email, DisplayName: email, Password: "registrant long password"})
	if err != nil {
		t.Fatalf("register %s: %v", email, err)
	}
	return user
}

func TestSeedCreatesCollectorPlusCollectionsIdempotently(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	first, err := f.service.Seed(ctx)
	if err != nil {
		t.Fatalf("seed demo: %v", err)
	}
	if !first.Created || first.Generation != 1 || len(first.Collections) != 2 {
		t.Fatalf("unexpected first seed result: %#v", first)
	}
	firearms, locations := 0, 0
	for _, collection := range first.Collections {
		firearms += collection.Firearms
		locations += collection.Locations
		if collection.Documents == 0 || collection.Reports != 2 || collection.Audits != 2 || collection.Disposed != 5 {
			t.Fatalf("collection %s missing history: %#v", collection.Name, collection)
		}
	}
	if firearms < 100 || locations < 24 {
		t.Fatalf("demo seeded firearms=%d locations=%d", firearms, locations)
	}

	second, err := f.service.Seed(ctx)
	if err != nil {
		t.Fatalf("reseed demo: %v", err)
	}
	if second.Created || second.Generation != 1 || second.Collections[0].OrganizationID != first.Collections[0].OrganizationID {
		t.Fatalf("second seed should reuse collections: %#v", second)
	}

	owner, err := f.auth.Authenticate(ctx, testOwnerEmail, testOwnerPassword)
	if err != nil || !owner.EmailVerifiedAt.Valid {
		t.Fatalf("demo owner should authenticate and be verified: %v", err)
	}
	ownerOrganizations, err := organizations.NewService(f.manager.Control(), f.manager).ListForUser(ctx, owner.ID)
	if err != nil {
		t.Fatalf("list owner organizations: %v", err)
	}
	if len(ownerOrganizations) != 2 {
		t.Fatalf("owner organizations=%#v, want Personal and Family", ownerOrganizations)
	}
	names := map[string]bool{}
	for _, organization := range ownerOrganizations {
		names[organization.DisplayName] = true
		if organization.Role != "owner" || organization.Plan != entitlements.PlanCollectorPlus {
			t.Fatalf("unexpected owner organization: %#v", organization)
		}
		if _, err := auditlog.Verify(ctx, f.manager.Control(), organization.ID); err != nil {
			t.Fatalf("verify demo audit chain: %v", err)
		}
	}
	if !names["Personal"] || !names["Family"] {
		t.Fatalf("owner collection names=%v", names)
	}
	var forms int
	if err := f.manager.Control().QueryRowContext(ctx, `SELECT COUNT(*) FROM form_4473_records`).Scan(&forms); err != nil || forms != 0 {
		t.Fatalf("demo must not seed Form 4473 records: count=%d err=%v", forms, err)
	}
}

func TestSeedRejectsExistingOwnerWithDifferentPassword(t *testing.T) {
	f := newFixture(t)
	f.register(t, testOwnerEmail)
	if _, err := f.service.Seed(context.Background()); err == nil {
		t.Fatal("expected seed to reject an owner registered with another password")
	}
}

func TestShareIsHiddenAndCarriedAcrossResets(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	first, err := f.service.Seed(ctx)
	if err != nil {
		t.Fatalf("seed demo: %v", err)
	}
	alice := f.register(t, "alice@example.com")
	bob := f.register(t, "bob@example.com")
	for _, user := range []identity.User{alice, bob, alice} {
		if err := f.service.ShareWithNewUser(ctx, user.ID); err != nil {
			t.Fatalf("share demo with %s: %v", user.Email, err)
		}
	}
	for _, collection := range first.Collections {
		assertAutoShared(t, f, collection.OrganizationID, alice.ID)
		assertAutoShared(t, f, collection.OrganizationID, bob.ID)
	}

	owner, err := identity.NewRepository(f.manager.Control()).UserByEmail(ctx, testOwnerEmail)
	if err != nil {
		t.Fatalf("load owner: %v", err)
	}
	team, err := organizations.NewCollaborationService(f.manager.Control()).Team(ctx, owner.ID, first.Collections[0].OrganizationID)
	if err != nil {
		t.Fatalf("load demo team: %v", err)
	}
	for _, member := range team.Members {
		if member.UserID == alice.ID || member.UserID == bob.ID {
			t.Fatalf("auto-shared member %s must be hidden from the team page", member.Email)
		}
	}

	if _, err := f.service.Reset(ctx, false); !errors.Is(err, ErrNotDue) {
		t.Fatalf("expected fresh demo reset to be refused, got %v", err)
	}
	second, err := f.service.Reset(ctx, true)
	if err != nil {
		t.Fatalf("force demo reset: %v", err)
	}
	if second.Generation != 2 || second.Collections[0].OrganizationID == first.Collections[0].OrganizationID {
		t.Fatalf("reset should rotate collections: %#v", second)
	}
	for index, collection := range second.Collections {
		assertAutoShared(t, f, collection.OrganizationID, alice.ID)
		assertAutoShared(t, f, collection.OrganizationID, bob.ID)
		var status string
		if err := f.manager.Control().QueryRowContext(ctx, `SELECT status FROM organizations WHERE id = ?`, first.Collections[index].OrganizationID).Scan(&status); err != nil || status != "suspended" {
			t.Fatalf("previous demo collection status=%q err=%v", status, err)
		}
	}
	aliceOrganizations, err := organizations.NewService(f.manager.Control(), f.manager).ListForUser(ctx, alice.ID)
	if err != nil || len(aliceOrganizations) != 2 {
		t.Fatalf("alice should see only the current demo collections: %#v err=%v", aliceOrganizations, err)
	}
}

func TestResetTriggerRunsOnceWhenStale(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	first, err := f.service.Seed(ctx)
	if err != nil {
		t.Fatalf("seed demo: %v", err)
	}
	var mu sync.Mutex
	clock := time.Now()
	f.service.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return clock
	}
	trigger := f.service.ResetTrigger()
	handler := trigger.Middleware(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusNoContent)
	}))
	visit := func(path string) {
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
		trigger.wait()
	}

	visit("/app")
	if generation(t, f) != first.Generation {
		t.Fatal("fresh demo should not reset")
	}

	mu.Lock()
	clock = clock.Add(ResetInterval + time.Minute)
	mu.Unlock()
	visit("/static/css/app.css")
	if generation(t, f) != first.Generation {
		t.Fatal("static requests must not trigger a reset")
	}
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/app", nil))
		}()
	}
	wg.Wait()
	trigger.wait()
	if got := generation(t, f); got != first.Generation+1 {
		t.Fatalf("stale demo generation=%d, want one reset to %d", got, first.Generation+1)
	}

	other := f.service.ResetTrigger()
	other.maybeReset()
	other.wait()
	if got := generation(t, f); got != first.Generation+1 {
		t.Fatalf("second process should not reset a fresh demo, generation=%d", got)
	}
}

func TestStaleClaimIsRetried(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.service.Seed(ctx); err != nil {
		t.Fatalf("seed demo: %v", err)
	}
	past := formatTime(time.Now().Add(-ResetInterval - time.Hour))
	if _, err := f.manager.Control().ExecContext(ctx, `
		UPDATE demo_state SET seeded_at = ?, reset_started_at = ?, reset_claim = '00000000-0000-4000-8000-000000000000'
		WHERE id = 1
	`, past, formatTime(time.Now())); err != nil {
		t.Fatalf("simulate running claim: %v", err)
	}
	if _, err := f.service.Reset(ctx, false); !errors.Is(err, ErrNotDue) {
		t.Fatalf("expected active claim to block reset, got %v", err)
	}
	if _, err := f.manager.Control().ExecContext(ctx, `UPDATE demo_state SET reset_started_at = ? WHERE id = 1`, formatTime(time.Now().Add(-staleClaimAfter-time.Minute))); err != nil {
		t.Fatalf("age claim: %v", err)
	}
	if _, err := f.service.Reset(ctx, false); err != nil {
		t.Fatalf("stale claim should be retried: %v", err)
	}
}

func assertAutoShared(t *testing.T, f fixture, organizationID, userID string) {
	t.Helper()
	var role string
	var autoShared bool
	if err := f.manager.Control().QueryRowContext(context.Background(), `
		SELECT role, auto_shared FROM memberships WHERE organization_id = ? AND user_id = ?
	`, organizationID, userID).Scan(&role, &autoShared); err != nil {
		t.Fatalf("load auto-shared membership: %v", err)
	}
	if role != "collaborator" || !autoShared {
		t.Fatalf("membership role=%q auto_shared=%t", role, autoShared)
	}
}

func generation(t *testing.T, f fixture) int64 {
	t.Helper()
	current, err := f.service.loadState(context.Background(), f.manager.Control())
	if err != nil {
		t.Fatalf("load demo state: %v", err)
	}
	return current.generation
}
