package web

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/joewils/joeffl/internal/identity"
	"github.com/joewils/joeffl/internal/organizations"
	"github.com/joewils/joeffl/internal/platform/database/dbtest"
	"github.com/joewils/joeffl/internal/platform/storage"
)

type recordingSharer struct {
	mu      sync.Mutex
	userIDs []string
}

func (sharer *recordingSharer) ShareWithNewUser(_ context.Context, userID string) error {
	sharer.mu.Lock()
	defer sharer.mu.Unlock()
	sharer.userIDs = append(sharer.userIDs, userID)
	return nil
}

func TestDemoRegistrationSharesCollectionsAndShowsNotice(t *testing.T) {
	manager := dbtest.OpenMariaDB(t)
	authService, err := identity.NewAuthService(manager.Control())
	if err != nil {
		t.Fatalf("create auth service: %v", err)
	}
	objectStore, err := storage.NewLocalStore(filepath.Join(t.TempDir(), "objects"))
	if err != nil {
		t.Fatalf("create test object store: %v", err)
	}
	sharer := &recordingSharer{}
	server := NewServer(Dependencies{
		Logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:            authService,
		Organizations:   organizations.NewService(manager.Control(), manager),
		Collaboration:   organizations.NewCollaborationService(manager.Control()),
		Tenants:         manager,
		DocumentObjects: objectStore,
		PublicBaseURL:   "http://example.com",
		ExposeDevTokens: true,
		DemoSharer:      sharer,
	})

	registerPage := performRequest(t, server, http.MethodGet, "/register", nil, nil)
	if !strings.Contains(registerPage.Body.String(), "public demo") {
		t.Fatalf("expected demo notice on registration page: %q", registerPage.Body.String())
	}
	loginPage := performRequest(t, server, http.MethodGet, "/login", nil, nil)
	if strings.Contains(loginPage.Body.String(), "public demo") {
		t.Fatal("demo notice should only appear on registration")
	}
	registration := performRequest(t, server, http.MethodPost, "/register", url.Values{
		"csrf_token":   {formToken(t, registerPage)},
		"email":        {"visitor@example.com"},
		"display_name": {"Visitor"},
		"password":     {"correct horse battery staple"},
	}, []*http.Cookie{responseCookie(t, registerPage, csrfCookieName)})
	if registration.Code != http.StatusSeeOther {
		t.Fatalf("register demo visitor: status=%d body=%q", registration.Code, registration.Body.String())
	}
	user, err := identity.NewRepository(manager.Control()).UserByEmail(context.Background(), "visitor@example.com")
	if err != nil {
		t.Fatalf("load visitor: %v", err)
	}
	if len(sharer.userIDs) != 1 || sharer.userIDs[0] != user.ID {
		t.Fatalf("shared user IDs=%v, want [%s]", sharer.userIDs, user.ID)
	}
}

func TestRetiredOrganizationSelectionFallsBackOnlyForReads(t *testing.T) {
	server := authenticatedTestServer(t, false)
	sessionCookie, csrfCookie := registerBrowserUser(t, server, "owner@example.com", "Owner")
	createBrowserOrganization(t, server, sessionCookie, csrfCookie, "Owner Collection", "owner-collection")
	createBrowserOrganization(t, server, sessionCookie, csrfCookie, "Retired Collection", "retired-collection")
	manager := server.(authenticatedBrowserServer).manager
	var retiredID string
	if err := manager.Control().QueryRow(`SELECT id FROM organizations WHERE slug = 'retired-collection'`).Scan(&retiredID); err != nil {
		t.Fatalf("load retired organization: %v", err)
	}
	if _, err := manager.Control().Exec(`
		UPDATE organizations SET status = 'suspended', suspended_at = '2026-01-01T00:00:00.000000Z', suspension_reason = 'Replaced by demo reset'
		WHERE id = ?
	`, retiredID); err != nil {
		t.Fatalf("retire organization: %v", err)
	}
	retired := &http.Cookie{Name: organizationCookieName, Value: retiredID}

	dashboard := performRequest(t, server, http.MethodGet, "/app", nil, []*http.Cookie{sessionCookie, csrfCookie, retired})
	if dashboard.Code != http.StatusOK || !strings.Contains(dashboard.Body.String(), "Owner Collection") {
		t.Fatalf("expected read to fall back to a current collection, got status=%d", dashboard.Code)
	}
	if selection := responseCookie(t, dashboard, organizationCookieName); selection.Value == retired.Value {
		t.Fatal("expected organization selection to be replaced")
	}
	write := performRequest(t, server, http.MethodPost, "/app/locations", url.Values{
		"csrf_token": {formToken(t, dashboard)}, "name": {"Vault"}, "kind": {"premises"},
	}, []*http.Cookie{sessionCookie, csrfCookie, retired})
	if write.Code != http.StatusForbidden {
		t.Fatalf("expected write with retired selection to be refused, got %d", write.Code)
	}
}
