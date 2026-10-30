package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/delegation"
	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
	"github.com/joewils/joeffl/internal/platform/database/dbtest"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mutationFixture struct {
	server  *Server
	manager *platformdb.MariaDBManager
	ctx     context.Context
	actor   string
	orgID   string
	grantID string
}

func newMutationFixture(t *testing.T) mutationFixture {
	t.Helper()
	manager := dbtest.OpenMariaDB(t)
	actor, orgID := uuid.NewString(), uuid.NewString()
	if _, err := manager.DB().Exec(`INSERT INTO users (id,email,display_name,email_verified_at) VALUES (?, ?, 'Owner', '2026-01-01T00:00:00Z')`, actor, actor+"@example.test"); err != nil {
		t.Fatal(err)
	}
	orgService := organizations.NewService(manager.DB(), manager)
	org, err := orgService.Create(context.Background(), organizations.CreateInput{OwnerUserID: actor, Slug: "mutation-tests", DisplayName: "Mutation tests"})
	if err != nil {
		t.Fatal(err)
	}
	orgID = org.ID
	oauth, err := delegation.NewOAuthServer(manager.DB(), "https://mcp.example.test", "https://mcp.example.test/mcp", "test-client", "Test Client", "http://127.0.0.1:8765/callback")
	if err != nil {
		t.Fatal(err)
	}
	scopes := []string{"inventory:read", "inventory:write", "locations:manage", "possession:write", "team:read", "team:manage", "organizations:create", "invitations:accept", "connections:revoke"}
	grant, err := oauth.CreateGrant(context.Background(), actor, scopes, []string{orgID})
	if err != nil {
		t.Fatal(err)
	}
	info := &auth.TokenInfo{UserID: actor, Scopes: scopes, Expiration: time.Now().Add(time.Hour), Extra: map[string]any{
		"organization_ids": []string{orgID}, "grant_id": grant.ID,
	}}
	var ctx context.Context
	middleware := auth.RequireBearerToken(func(context.Context, string, *http.Request) (*auth.TokenInfo, error) { return info, nil }, nil)
	request := httptest.NewRequest(http.MethodPost, "https://mcp.example.test/mcp", nil)
	request.Header.Set("Authorization", "Bearer test")
	middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { ctx = r.Context() })).ServeHTTP(httptest.NewRecorder(), request)
	if ctx == nil {
		t.Fatal("authentication context not initialized")
	}
	return mutationFixture{
		server:  &Server{dependencies: Dependencies{DB: manager.DB(), OAuth: oauth, Organizations: orgService, Tenants: manager, MutationsEnabled: true}},
		manager: manager, ctx: ctx, actor: actor, orgID: orgID, grantID: grant.ID,
	}
}

func (fixture mutationFixture) service(t *testing.T) *inventory.Service {
	t.Helper()
	store, err := fixture.manager.OpenTenant(context.Background(), fixture.orgID)
	if err != nil {
		t.Fatal(err)
	}
	service, err := inventory.NewService(store, fixture.actor, organizations.RoleOwner)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func (fixture mutationFixture) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var count int
	if err := fixture.manager.DB().QueryRow(query, args...).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func (fixture mutationFixture) confirmation(t *testing.T, operation string, input any) string {
	t.Helper()
	payload, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	value := confirmationInput{OrganizationID: fixture.orgID, Operation: operation, Input: payload}
	args, _ := json.Marshal(value)
	_, result, err := fixture.server.prepareConfirmation(fixture.ctx, &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Arguments: args}}, value)
	if err != nil || !result.OK {
		t.Fatalf("prepare confirmation: result=%+v err=%v", result, err)
	}
	return result.Data.(map[string]any)["confirmation"].(string)
}

func TestMutationConcurrentReceiptAndRollback(t *testing.T) {
	fixture := newMutationFixture(t)
	input := inventory.LicenseInput{DisplayName: "Personal", LicenseType: inventory.LicensePersonal}
	run := func(ctx context.Context, service *inventory.Service) (any, error) {
		return service.CreateLicense(ctx, input)
	}
	var wg sync.WaitGroup
	results := make(chan toolEnvelope, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- fixture.server.mutate(fixture.ctx, fixture.orgID, "inventory:write", "license_create", input, "same-key", "", false, run)
		}()
	}
	wg.Wait()
	close(results)
	var expected string
	for result := range results {
		if !result.OK {
			t.Fatalf("concurrent retry failed: %+v", result)
		}
		encoded, _ := canonicalMutationInput(result)
		if expected == "" {
			expected = string(encoded)
		} else if expected != string(encoded) {
			t.Fatalf("retry result changed: %s != %s", expected, encoded)
		}
	}
	if fixture.count(t, `SELECT COUNT(*) FROM licenses WHERE organization_id = ?`, fixture.orgID) != 1 ||
		fixture.count(t, `SELECT COUNT(*) FROM audit_events WHERE organization_id = ?`, fixture.orgID) != 1 ||
		fixture.count(t, `SELECT COUNT(*) FROM mcp_mutation_receipts WHERE organization_id = ?`, fixture.orgID) != 1 {
		t.Fatal("concurrent retry duplicated a business, audit, or receipt effect")
	}
	changed := input
	changed.DisplayName = "Changed"
	result := fixture.server.mutate(fixture.ctx, fixture.orgID, "inventory:write", "license_create", changed, "same-key", "", false, run)
	if result.OK || result.Error.Code != "idempotency_conflict" {
		t.Fatalf("changed-input retry accepted: %+v", result)
	}
	result = fixture.server.mutate(fixture.ctx, fixture.orgID, "inventory:write", "license_create", input, "rollback-key", "", false,
		func(ctx context.Context, service *inventory.Service) (any, error) {
			if _, err := service.CreateLicense(ctx, inventory.LicenseInput{DisplayName: "Rollback", LicenseType: inventory.LicensePersonal}); err != nil {
				return nil, err
			}
			return nil, errors.New("injected failure after business change")
		})
	if result.OK || fixture.count(t, `SELECT COUNT(*) FROM licenses WHERE organization_id = ?`, fixture.orgID) != 1 ||
		fixture.count(t, `SELECT COUNT(*) FROM audit_events WHERE organization_id = ?`, fixture.orgID) != 1 ||
		fixture.count(t, `SELECT COUNT(*) FROM mcp_mutation_receipts WHERE organization_id = ?`, fixture.orgID) != 1 {
		t.Fatal("domain write, audit, and receipt did not roll back together")
	}
	_, err := fixture.manager.DB().Exec(`UPDATE memberships SET role = 'guest' WHERE organization_id = ? AND user_id = ?`, fixture.orgID, fixture.actor)
	if err != nil {
		t.Fatal(err)
	}
	result = fixture.server.mutate(fixture.ctx, fixture.orgID, "inventory:write", "license_create", input, "same-key", "", false, run)
	if result.OK {
		t.Fatal("receipt replay ignored reduced live role")
	}
}

func TestMutationConfirmationAtomicityReplayAndStaleVersion(t *testing.T) {
	fixture := newMutationFixture(t)
	service := fixture.service(t)
	_, book, err := service.BootstrapPersonalCollection(fixture.ctx)
	if err != nil {
		t.Fatal(err)
	}
	contact, err := service.CreateContact(fixture.ctx, inventory.ContactInput{ContactType: inventory.ContactPerson, DisplayName: "Seller", AddressLine1: "123 Main Street", City: "Austin", StateCode: "TX", PostalCode: "78701"})
	if err != nil {
		t.Fatal(err)
	}
	record, err := service.Acquire(fixture.ctx, inventory.AcquisitionInput{
		BookID: book.ID, SerialNumber: "CONFIRM-1", Manufacturer: "Colt", Model: "Python", Caliber: ".357", FirearmType: "Revolver", AcquisitionDate: "2026-01-01", AcquisitionContactID: contact.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	input := inventory.CorrectionInput{
		ExpectedVersion: 1, RecordID: record.ID, Reason: "Correct model from paperwork", SerialNumber: record.SerialNumber,
		Manufacturer: record.Manufacturer, Model: "Python Target", Caliber: record.Caliber, FirearmType: record.FirearmType,
		AcquisitionDate: record.AcquisitionDate, AcquisitionContactID: contact.ID,
	}
	token := fixture.confirmation(t, "inventory_correct", input)
	run := func(ctx context.Context, service *inventory.Service) (any, error) { return service.Correct(ctx, input) }
	failedResult := fixture.server.mutate(fixture.ctx, fixture.orgID, "inventory:write", "inventory_correct", input, "correction", token, true,
		func(ctx context.Context, service *inventory.Service) (any, error) {
			if _, err := run(ctx, service); err != nil {
				return nil, err
			}
			return nil, errors.New("injected failure")
		})
	if failedResult.OK || fixture.count(t, `SELECT COUNT(*) FROM mcp_mutation_confirmations WHERE consumed_at IS NOT NULL`) != 0 {
		t.Fatal("failed write consumed confirmation")
	}
	result := fixture.server.mutate(fixture.ctx, fixture.orgID, "inventory:write", "inventory_correct", input, "correction", token, true, run)
	if !result.OK {
		t.Fatalf("correction failed: %+v", result)
	}
	retry := fixture.server.mutate(fixture.ctx, fixture.orgID, "inventory:write", "inventory_correct", input, "correction", token, true, run)
	if !retry.OK {
		t.Fatalf("identical retry required consumed confirmation: %+v", retry)
	}
	replay := fixture.server.mutate(fixture.ctx, fixture.orgID, "inventory:write", "inventory_correct", input, "new-key", token, true, run)
	if replay.OK || replay.Error.Code != "confirmation_required" {
		t.Fatalf("confirmation replay accepted: %+v", replay)
	}
	staleToken := fixture.confirmation(t, "inventory_correct", input)
	stale := fixture.server.mutate(fixture.ctx, fixture.orgID, "inventory:write", "inventory_correct", input, "stale-key", staleToken, true, run)
	if stale.OK || stale.Error.Code != "stale_version" {
		t.Fatalf("stale correction accepted: %+v", stale)
	}
	substituted := input
	substituted.Model = "Substituted"
	substitution := fixture.server.mutate(fixture.ctx, fixture.orgID, "inventory:write", "inventory_correct", substituted, "substitution-key", staleToken, true, run)
	if substitution.OK || substitution.Error.Code != "confirmation_required" {
		t.Fatalf("confirmation payload substitution accepted: %+v", substitution)
	}
}

func TestAccountOrganizationProvisioningSharesReceiptTransaction(t *testing.T) {
	fixture := newMutationFixture(t)
	input := organizationCreateInput{Slug: "atomic-organization", DisplayName: "Atomic"}
	run := func(ctx context.Context) (any, error) {
		return fixture.server.dependencies.Organizations.Create(ctx, organizations.CreateInput{OwnerUserID: fixture.actor, Slug: input.Slug, DisplayName: input.DisplayName})
	}
	result := fixture.server.mutateAccount(fixture.ctx, "organizations:create", "organization_create", input, "create-org", "", false, func(ctx context.Context) (any, error) {
		if _, err := run(ctx); err != nil {
			return nil, err
		}
		return nil, errors.New("fail after provisioning")
	})
	if result.OK || fixture.count(t, `SELECT COUNT(*) FROM organizations WHERE slug = 'atomic-organization'`) != 0 ||
		fixture.count(t, `SELECT COUNT(*) FROM organization_usage`) != 1 {
		t.Fatal("organization provisioning did not roll back with receipt")
	}
	result = fixture.server.mutateAccount(fixture.ctx, "organizations:create", "organization_create", input, "create-org", "", false, run)
	if !result.OK || fixture.count(t, `SELECT COUNT(*) FROM organizations WHERE slug = 'atomic-organization' AND status = 'active'`) != 1 {
		t.Fatalf("atomic organization creation failed: %+v", result)
	}
	result = fixture.server.mutateAccount(fixture.ctx, "organizations:create", "organization_create", input, "create-org", "", false, run)
	if !result.OK || fixture.count(t, `SELECT COUNT(*) FROM organizations WHERE slug = 'atomic-organization'`) != 1 {
		t.Fatal("organization creation retry duplicated organization")
	}
}

func TestCanonicalMutationInputStableObjectOrdering(t *testing.T) {
	left, err := canonicalMutationInput(json.RawMessage(`{"b":9007199254740993,"a":{"z":2,"c":1}}`))
	if err != nil {
		t.Fatal(err)
	}

	right, err := canonicalMutationInput(json.RawMessage(` { "a": { "c":1, "z":2 }, "b":9007199254740993 } `))
	if err != nil || string(left) != string(right) {
		t.Fatalf("canonical input mismatch: %s != %s (%v)", left, right, err)
	}
}

func TestLocationMutationChecksLockedRevision(t *testing.T) {
	fixture := newMutationFixture(t)
	service := fixture.service(t)
	location, err := service.CreateLocation(fixture.ctx, inventory.LocationInput{Name: "Main premises", Kind: inventory.LocationPremises})
	if err != nil {
		t.Fatal(err)
	}
	input := locationUpdateInput{
		LocationID: location.ID, ExpectedUpdatedAt: location.UpdatedAt,
		Location: inventory.LocationInput{Name: "Renamed safe", Kind: location.Kind},
	}
	run := func(ctx context.Context, service *inventory.Service) (any, error) {
		return service.UpdateLocationChecked(ctx, input.LocationID, input.Location, input.ExpectedUpdatedAt)
	}
	result := fixture.server.mutate(fixture.ctx, fixture.orgID, "locations:manage", "location_update", input, "location-update", "", false, run)
	if !result.OK {
		t.Fatalf("location update failed: %+v", result.Error)
	}
	stale := fixture.server.mutate(fixture.ctx, fixture.orgID, "locations:manage", "location_update", input, "location-stale", "", false, run)
	if stale.OK || stale.Error.Code != "stale_version" {
		t.Fatalf("stale location update accepted: %+v", stale.Error)
	}
}
