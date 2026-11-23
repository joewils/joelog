package web

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/joewils/joeffl/internal/delegation"
	"github.com/joewils/joeffl/internal/entitlements"
	"github.com/joewils/joeffl/internal/identity"
	"github.com/joewils/joeffl/internal/organizations"
	"github.com/joewils/joeffl/internal/platform/database"
	"github.com/joewils/joeffl/internal/platform/database/dbtest"
	"github.com/joewils/joeffl/internal/platform/storage"
	"github.com/pquerna/otp/totp"
)

var csrfInputPattern = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
var teamLinkPattern = regexp.MustCompile(`/organizations/([0-9a-f-]{36})/members`)
var inviteLinkPattern = regexp.MustCompile(`/invitations/([A-Za-z0-9_-]{43})`)
var removeMemberPattern = regexp.MustCompile(`/members/([0-9a-f-]{36})/remove`)
var resetLinkPattern = regexp.MustCompile(`/reset-password/([A-Za-z0-9_-]{43})`)
var mfaSecretPattern = regexp.MustCompile(`id="mfa-secret"[^>]*>([A-Z2-7]+)</p>`)
var licenseOptionPattern = regexp.MustCompile(`<option value="([0-9a-f-]{36})">Main Dealer License</option>`)
var bookOptionPattern = regexp.MustCompile(`<option value="([0-9a-f-]{36})">Handguns 2026</option>`)
var contactOptionPattern = regexp.MustCompile(`<option value="([0-9a-f-]{36})">Acme Transfers</option>`)
var inventoryRecordLocationPattern = regexp.MustCompile(`/app/inventory/([0-9a-f-]{36})`)
var storageLocationOptionPattern = regexp.MustCompile(`<option value="([0-9a-f-]{36})">Home Vault</option>`)

func TestRegistrationOrganizationLogoutAndLoginFlow(t *testing.T) {
	server := authenticatedTestServer(t, false)

	registerPage := performRequest(t, server, http.MethodGet, "/register", nil, nil)
	csrfCookie := responseCookie(t, registerPage, csrfCookieName)
	csrfToken := formToken(t, registerPage)
	if !csrfCookie.HttpOnly || csrfCookie.Domain != "" || csrfCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected CSRF cookie policy: %#v", csrfCookie)
	}

	registration := performRequest(t, server, http.MethodPost, "/register", url.Values{
		"csrf_token":   {csrfToken},
		"email":        {"owner@example.com"},
		"display_name": {"Morgan Owner"},
		"password":     {"correct horse battery staple"},
	}, []*http.Cookie{csrfCookie})
	if registration.Code != http.StatusSeeOther || !strings.HasPrefix(registration.Header().Get("Location"), "/verify-email?") {
		t.Fatalf("expected verification redirect, got status=%d location=%q body=%q", registration.Code, registration.Header().Get("Location"), registration.Body.String())
	}
	sessionCookie := responseCookie(t, registration, sessionCookieName)
	if !sessionCookie.HttpOnly || sessionCookie.Domain != "" || sessionCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("unexpected session cookie policy: %#v", sessionCookie)
	}
	verifyRegisteredEmail(t, server, registration, sessionCookie, csrfCookie)

	organizationPage := performRequest(t, server, http.MethodGet, "/organizations/new", nil, []*http.Cookie{sessionCookie, csrfCookie})
	csrfToken = formToken(t, organizationPage)
	createdOrganization := performRequest(t, server, http.MethodPost, "/organizations", url.Values{
		"csrf_token":   {csrfToken},
		"display_name": {"Morgan Firearms"},
		"slug":         {"morgan-firearms"},
		"time_zone":    {"America/Chicago"},
	}, []*http.Cookie{sessionCookie, csrfCookie})
	if createdOrganization.Code != http.StatusSeeOther || createdOrganization.Header().Get("Location") != "/app/inventory" {
		t.Fatalf("expected inventory redirect, got status=%d body=%q", createdOrganization.Code, createdOrganization.Body.String())
	}
	organizationCookie := responseCookie(t, createdOrganization, organizationCookieName)
	inventoryPage := performRequest(t, server, http.MethodGet, "/app/inventory", nil, []*http.Cookie{sessionCookie, csrfCookie, organizationCookie})
	if inventoryPage.Code != http.StatusOK || !strings.Contains(inventoryPage.Body.String(), "Personal Firearms") || !strings.Contains(inventoryPage.Body.String(), "add a contact") || strings.Contains(inventoryPage.Body.String(), "Add a bound book") || strings.Contains(inventoryPage.Body.String(), "Forms 4473") {
		t.Fatalf("expected ready personal inventory without Forms 4473 navigation, got status=%d body=%q", inventoryPage.Code, inventoryPage.Body.String())
	}

	dashboard := performRequest(t, server, http.MethodGet, "/app", nil, []*http.Cookie{sessionCookie, csrfCookie, organizationCookie})
	if dashboard.Code != http.StatusOK || !strings.Contains(dashboard.Body.String(), "Morgan Firearms") || !strings.Contains(dashboard.Body.String(), "Morgan Owner") {
		t.Fatalf("expected authenticated dashboard, got status=%d body=%q", dashboard.Code, dashboard.Body.String())
	}
	csrfToken = formToken(t, dashboard)
	logout := performRequest(t, server, http.MethodPost, "/logout", url.Values{"csrf_token": {csrfToken}}, []*http.Cookie{sessionCookie, csrfCookie})
	if logout.Code != http.StatusSeeOther || logout.Header().Get("Location") != "/login" {
		t.Fatalf("expected login redirect after logout, got status=%d", logout.Code)
	}

	unauthorized := performRequest(t, server, http.MethodGet, "/app", nil, []*http.Cookie{sessionCookie})
	if unauthorized.Code != http.StatusSeeOther || unauthorized.Header().Get("Location") != "/login" {
		t.Fatalf("expected revoked session rejection, got status=%d", unauthorized.Code)
	}

	loginPage := performRequest(t, server, http.MethodGet, "/login", nil, []*http.Cookie{csrfCookie})
	csrfToken = formToken(t, loginPage)
	login := performRequest(t, server, http.MethodPost, "/login", url.Values{
		"csrf_token": {csrfToken},
		"email":      {"owner@example.com"},
		"password":   {"correct horse battery staple"},
	}, []*http.Cookie{csrfCookie})
	if login.Code != http.StatusSeeOther || login.Header().Get("Location") != "/app" {
		t.Fatalf("expected dashboard redirect after login, got status=%d body=%q", login.Code, login.Body.String())
	}
	newSessionCookie := responseCookie(t, login, sessionCookieName)
	if newSessionCookie.Value == sessionCookie.Value {
		t.Fatal("expected login to rotate the session token")
	}
}

func TestRegistrationClearsPreviousOrganizationSelection(t *testing.T) {
	server := authenticatedTestServer(t, false)
	registerPage := performRequest(t, server, http.MethodGet, "/register", nil, nil)
	csrfCookie := responseCookie(t, registerPage, csrfCookieName)
	staleSelection := &http.Cookie{Name: organizationCookieName, Value: "01a04501-6786-7236-9c96-e097cdff6711"}

	registration := performRequest(t, server, http.MethodPost, "/register", url.Values{
		"csrf_token":   {formToken(t, registerPage)},
		"email":        {"new-owner@example.com"},
		"display_name": {"New Owner"},
		"password":     {"correct horse battery staple"},
	}, []*http.Cookie{csrfCookie, staleSelection})

	if registration.Code != http.StatusSeeOther {
		t.Fatalf("expected registration redirect, got status=%d body=%q", registration.Code, registration.Body.String())
	}
	clearedSelection := responseCookie(t, registration, organizationCookieName)
	if clearedSelection.MaxAge != -1 || clearedSelection.Value != "" {
		t.Fatalf("expected stale organization selection to be cleared, got %#v", clearedSelection)
	}
}

func TestStateChangingRoutesRequireCSRF(t *testing.T) {
	server := authenticatedTestServer(t, false)
	response := performRequest(t, server, http.MethodPost, "/register", url.Values{
		"email":        {"owner@example.com"},
		"display_name": {"Owner"},
		"password":     {"correct horse battery staple"},
	}, nil)
	if response.Code != http.StatusForbidden {
		t.Fatalf("expected CSRF rejection, got %d", response.Code)
	}
}

func TestUnauthenticatedHTMXRequestRedirectsWholeBrowser(t *testing.T) {
	server := authenticatedTestServer(t, false)
	request := httptest.NewRequest(http.MethodGet, "http://example.com/app/dashboard/stats", nil)
	request.Header.Set("HX-Request", "true")
	response := httptest.NewRecorder()

	server.ServeHTTP(response, request)

	if response.Code != http.StatusUnauthorized || response.Header().Get("HX-Redirect") != "/login" {
		t.Fatalf("expected HTMX login redirect, got status=%d HX-Redirect=%q", response.Code, response.Header().Get("HX-Redirect"))
	}
}

func TestSessionCannotCrossHostnames(t *testing.T) {
	server := authenticatedTestServer(t, false)
	registerPage := performRequest(t, server, http.MethodGet, "/register", nil, nil)
	csrfCookie := responseCookie(t, registerPage, csrfCookieName)
	registration := performRequest(t, server, http.MethodPost, "/register", url.Values{
		"csrf_token":   {formToken(t, registerPage)},
		"email":        {"owner@example.com"},
		"display_name": {"Owner"},
		"password":     {"correct horse battery staple"},
	}, []*http.Cookie{csrfCookie})
	sessionCookie := responseCookie(t, registration, sessionCookieName)

	request := httptest.NewRequest(http.MethodGet, "http://other.example/app", nil)
	request.AddCookie(sessionCookie)
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/login" {
		t.Fatalf("expected cross-host session rejection, got %d", response.Code)
	}
}

func TestProductionCookiesRequireHTTPS(t *testing.T) {
	server := authenticatedTestServer(t, true)
	registerPage := performRequest(t, server, http.MethodGet, "/register", nil, nil)
	if cookie := responseCookie(t, registerPage, csrfCookieName); !cookie.Secure {
		t.Fatal("expected production CSRF cookie to require HTTPS")
	}
}

func TestInvitationAcceptanceAndMemberRemovalFlow(t *testing.T) {
	server := authenticatedTestServer(t, false)
	ownerSession, ownerCSRF := registerBrowserUser(t, server, "owner@example.com", "Owner")
	createBrowserOrganization(t, server, ownerSession, ownerCSRF, "Owner FFL", "owner-ffl")
	setBrowserOrganizationPlan(t, server, "owner-ffl", entitlements.PlanCollectorPlus)

	ownerDashboard := performRequest(t, server, http.MethodGet, "/app", nil, []*http.Cookie{ownerSession, ownerCSRF})
	teamMatch := teamLinkPattern.FindStringSubmatch(ownerDashboard.Body.String())
	if len(teamMatch) != 2 {
		t.Fatalf("expected team link in dashboard: %q", ownerDashboard.Body.String())
	}
	teamPath := "/organizations/" + teamMatch[1] + "/members"
	teamPage := performRequest(t, server, http.MethodGet, teamPath, nil, []*http.Cookie{ownerSession, ownerCSRF})
	invitationResponse := performRequest(t, server, http.MethodPost, "/organizations/"+teamMatch[1]+"/invitations", url.Values{
		"csrf_token": {formToken(t, teamPage)},
		"email":      {"guest@example.com"},
		"role":       {"guest"},
	}, []*http.Cookie{ownerSession, ownerCSRF})
	if invitationResponse.Code != http.StatusCreated {
		t.Fatalf("expected invitation creation, got status=%d body=%q", invitationResponse.Code, invitationResponse.Body.String())
	}
	inviteMatch := inviteLinkPattern.FindStringSubmatch(invitationResponse.Body.String())
	if len(inviteMatch) != 2 {
		t.Fatalf("expected one-time invitation URL, got %q", invitationResponse.Body.String())
	}

	guestSession, guestCSRF := registerBrowserUser(t, server, "guest@example.com", "Guest")
	invitationPath := "/invitations/" + inviteMatch[1]
	invitationPage := performRequest(t, server, http.MethodGet, invitationPath, nil, []*http.Cookie{guestSession, guestCSRF})
	accepted := performRequest(t, server, http.MethodPost, invitationPath+"/accept", url.Values{
		"csrf_token": {formToken(t, invitationPage)},
	}, []*http.Cookie{guestSession, guestCSRF})
	if accepted.Code != http.StatusSeeOther || accepted.Header().Get("Location") != "/app" {
		t.Fatalf("expected invitation acceptance redirect, got status=%d body=%q", accepted.Code, accepted.Body.String())
	}
	guestDashboard := performRequest(t, server, http.MethodGet, "/app", nil, []*http.Cookie{guestSession, guestCSRF})
	if guestDashboard.Code != http.StatusOK || !strings.Contains(guestDashboard.Body.String(), "Owner FFL") {
		t.Fatalf("expected guest organization access, got status=%d body=%q", guestDashboard.Code, guestDashboard.Body.String())
	}
	guestTeam := performRequest(t, server, http.MethodGet, teamPath, nil, []*http.Cookie{guestSession, guestCSRF})
	if guestTeam.Code != http.StatusForbidden {
		t.Fatalf("expected guest team management denial, got %d", guestTeam.Code)
	}

	refreshedTeam := performRequest(t, server, http.MethodGet, teamPath, nil, []*http.Cookie{ownerSession, ownerCSRF})
	memberMatch := removeMemberPattern.FindStringSubmatch(refreshedTeam.Body.String())
	if len(memberMatch) != 2 {
		t.Fatalf("expected removable guest member, got %q", refreshedTeam.Body.String())
	}
	removed := performRequest(t, server, http.MethodPost, "/organizations/"+teamMatch[1]+"/members/"+memberMatch[1]+"/remove", url.Values{
		"csrf_token": {formToken(t, refreshedTeam)},
	}, []*http.Cookie{ownerSession, ownerCSRF})
	if removed.Code != http.StatusSeeOther {
		t.Fatalf("expected member removal redirect, got status=%d body=%q", removed.Code, removed.Body.String())
	}
	guestAfterRemoval := performRequest(t, server, http.MethodGet, "/app", nil, []*http.Cookie{guestSession, guestCSRF})
	if guestAfterRemoval.Code != http.StatusSeeOther || guestAfterRemoval.Header().Get("Location") != "/login" {
		t.Fatalf("expected removed member session rejection, got %d", guestAfterRemoval.Code)
	}
}

func TestInvitationTokensAreRedactedFromLogPaths(t *testing.T) {
	if path := safeLogPath("/invitations/secret-token/accept"); path != "/invitations/[redacted]/accept" {
		t.Fatalf("expected invitation token redaction, got %q", path)
	}
}

func TestEmailVerificationRequiresCSRFBeforeOrganizationAccess(t *testing.T) {
	server := authenticatedTestServer(t, false)
	registerPage := performRequest(t, server, http.MethodGet, "/register", nil, nil)
	csrfCookie := responseCookie(t, registerPage, csrfCookieName)
	registration := performRequest(t, server, http.MethodPost, "/register", url.Values{
		"csrf_token":   {formToken(t, registerPage)},
		"email":        {"unverified@example.com"},
		"display_name": {"Unverified"},
		"password":     {"correct horse battery staple"},
	}, []*http.Cookie{csrfCookie})
	sessionCookie := responseCookie(t, registration, sessionCookieName)
	blocked := performRequest(t, server, http.MethodGet, "/organizations/new", nil, []*http.Cookie{sessionCookie, csrfCookie})
	if blocked.Code != http.StatusSeeOther || blocked.Header().Get("Location") != "/verify-email" {
		t.Fatalf("expected unverified organization denial, got status=%d location=%q", blocked.Code, blocked.Header().Get("Location"))
	}
	location, _ := url.Parse(registration.Header().Get("Location"))
	confirmationPath := "/verify-email/confirm/" + location.Query().Get("development_token")
	withoutCSRF := performRequest(t, server, http.MethodPost, confirmationPath, nil, []*http.Cookie{sessionCookie})
	if withoutCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected verification CSRF denial, got %d", withoutCSRF.Code)
	}
	confirmationPage := performRequest(t, server, http.MethodGet, confirmationPath, nil, []*http.Cookie{sessionCookie, csrfCookie})
	confirmed := performRequest(t, server, http.MethodPost, confirmationPath, url.Values{"csrf_token": {formToken(t, confirmationPage)}}, []*http.Cookie{sessionCookie, csrfCookie})
	if confirmed.Code != http.StatusSeeOther || confirmed.Header().Get("Location") != "/app" {
		t.Fatalf("expected verification completion, got status=%d body=%q", confirmed.Code, confirmed.Body.String())
	}
}

func TestPasswordResetRevokesBrowserSession(t *testing.T) {
	server := authenticatedTestServer(t, false)
	sessionCookie, csrfCookie := registerBrowserUser(t, server, "reset@example.com", "Reset User")
	forgotPage := performRequest(t, server, http.MethodGet, "/forgot-password", nil, []*http.Cookie{csrfCookie})
	requested := performRequest(t, server, http.MethodPost, "/forgot-password", url.Values{
		"csrf_token": {formToken(t, forgotPage)},
		"email":      {"reset@example.com"},
	}, []*http.Cookie{csrfCookie})
	resetMatch := resetLinkPattern.FindStringSubmatch(requested.Body.String())
	if len(resetMatch) != 2 {
		t.Fatalf("expected development reset link, got %q", requested.Body.String())
	}
	resetPath := "/reset-password/" + resetMatch[1]
	resetPage := performRequest(t, server, http.MethodGet, resetPath, nil, []*http.Cookie{csrfCookie})
	reset := performRequest(t, server, http.MethodPost, resetPath, url.Values{
		"csrf_token": {formToken(t, resetPage)},
		"password":   {"a new correct horse battery staple"},
	}, []*http.Cookie{csrfCookie})
	if reset.Code != http.StatusSeeOther || reset.Header().Get("Location") != "/login" {
		t.Fatalf("expected reset completion, got status=%d body=%q", reset.Code, reset.Body.String())
	}
	oldSession := performRequest(t, server, http.MethodGet, "/app", nil, []*http.Cookie{sessionCookie, csrfCookie})
	if oldSession.Code != http.StatusSeeOther || oldSession.Header().Get("Location") != "/login" {
		t.Fatalf("expected reset session revocation, got %d", oldSession.Code)
	}
	loginPage := performRequest(t, server, http.MethodGet, "/login", nil, []*http.Cookie{csrfCookie})
	login := performRequest(t, server, http.MethodPost, "/login", url.Values{
		"csrf_token": {formToken(t, loginPage)},
		"email":      {"reset@example.com"},
		"password":   {"a new correct horse battery staple"},
	}, []*http.Cookie{csrfCookie})
	if login.Code != http.StatusSeeOther || login.Header().Get("Location") != "/app" {
		t.Fatalf("expected new password login, got status=%d body=%q", login.Code, login.Body.String())
	}
}

func TestMFAEnrollmentRequiresCodeAtNextLogin(t *testing.T) {
	server := authenticatedTestServer(t, false)
	sessionCookie, csrfCookie := registerBrowserUser(t, server, "mfa@example.com", "MFA User")
	createBrowserOrganization(t, server, sessionCookie, csrfCookie, "MFA FFL", "mfa-ffl")
	mfaPage := performRequest(t, server, http.MethodGet, "/account/mfa", nil, []*http.Cookie{sessionCookie, csrfCookie})
	enrollment := performRequest(t, server, http.MethodPost, "/account/mfa/enroll", url.Values{
		"csrf_token": {formToken(t, mfaPage)},
		"password":   {"correct horse battery staple"},
	}, []*http.Cookie{sessionCookie, csrfCookie})
	secretMatch := mfaSecretPattern.FindStringSubmatch(enrollment.Body.String())
	if len(secretMatch) != 2 {
		t.Fatalf("expected MFA setup secret, got %q", enrollment.Body.String())
	}
	code, err := totp.GenerateCode(secretMatch[1], time.Now())
	if err != nil {
		t.Fatalf("generate TOTP: %v", err)
	}
	confirmed := performRequest(t, server, http.MethodPost, "/account/mfa/confirm", url.Values{
		"csrf_token": {formToken(t, enrollment)},
		"code":       {code},
	}, []*http.Cookie{sessionCookie, csrfCookie})
	if confirmed.Code != http.StatusOK || !strings.Contains(confirmed.Body.String(), "Save these recovery codes now") {
		t.Fatalf("expected MFA recovery codes, got status=%d body=%q", confirmed.Code, confirmed.Body.String())
	}
	dashboard := performRequest(t, server, http.MethodGet, "/app", nil, []*http.Cookie{sessionCookie, csrfCookie})
	logout := performRequest(t, server, http.MethodPost, "/logout", url.Values{"csrf_token": {formToken(t, dashboard)}}, []*http.Cookie{sessionCookie, csrfCookie})
	if logout.Code != http.StatusSeeOther {
		t.Fatalf("expected logout, got %d", logout.Code)
	}
	loginPage := performRequest(t, server, http.MethodGet, "/login", nil, []*http.Cookie{csrfCookie})
	withoutCode := performRequest(t, server, http.MethodPost, "/login", url.Values{
		"csrf_token": {formToken(t, loginPage)}, "email": {"mfa@example.com"}, "password": {"correct horse battery staple"},
	}, []*http.Cookie{csrfCookie})
	if withoutCode.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected MFA login denial, got %d", withoutCode.Code)
	}
	login := performRequest(t, server, http.MethodPost, "/login", url.Values{
		"csrf_token": {formToken(t, withoutCode)}, "email": {"mfa@example.com"}, "password": {"correct horse battery staple"}, "mfa_code": {code},
	}, []*http.Cookie{csrfCookie})
	if login.Code != http.StatusSeeOther || login.Header().Get("Location") != "/app" {
		t.Fatalf("expected MFA login, got status=%d body=%q", login.Code, login.Body.String())
	}
}

func TestOrganizationSwitchingAndForgedSelectionDenial(t *testing.T) {
	server := authenticatedTestServer(t, false)
	sessionCookie, csrfCookie := registerBrowserUser(t, server, "switch@example.com", "Switch User")
	createBrowserOrganization(t, server, sessionCookie, csrfCookie, "First FFL", "switch-first")
	firstDashboard := performRequest(t, server, http.MethodGet, "/app", nil, []*http.Cookie{sessionCookie, csrfCookie})
	firstTeam := teamLinkPattern.FindStringSubmatch(firstDashboard.Body.String())
	if len(firstTeam) != 2 {
		t.Fatalf("expected first organization ID, got %q", firstDashboard.Body.String())
	}
	secondPage := performRequest(t, server, http.MethodGet, "/organizations/new", nil, []*http.Cookie{sessionCookie, csrfCookie})
	secondCreated := performRequest(t, server, http.MethodPost, "/organizations", url.Values{
		"csrf_token": {formToken(t, secondPage)}, "display_name": {"Second FFL"}, "slug": {"switch-second"}, "time_zone": {"UTC"},
	}, []*http.Cookie{sessionCookie, csrfCookie})
	secondSelection := responseCookie(t, secondCreated, organizationCookieName)
	secondDashboard := performRequest(t, server, http.MethodGet, "/app", nil, []*http.Cookie{sessionCookie, csrfCookie, secondSelection})
	if !strings.Contains(secondDashboard.Body.String(), "Second FFL") {
		t.Fatalf("expected second organization selection, got %q", secondDashboard.Body.String())
	}
	for _, expected := range []string{`src="/static/js/organization-switcher.js"`, `type="submit">Switch</button>`} {
		if !strings.Contains(secondDashboard.Body.String(), expected) {
			t.Errorf("expected collection switcher to contain %q", expected)
		}
	}
	if strings.Contains(secondDashboard.Body.String(), "onchange=") {
		t.Error("collection switcher must not use a CSP-blocked inline event handler")
	}
	switched := performRequest(t, server, http.MethodPost, "/organizations/switch", url.Values{
		"csrf_token": {formToken(t, secondDashboard)}, "organization_id": {firstTeam[1]},
	}, []*http.Cookie{sessionCookie, csrfCookie, secondSelection})
	firstSelection := responseCookie(t, switched, organizationCookieName)
	selectedDashboard := performRequest(t, server, http.MethodGet, "/app", nil, []*http.Cookie{sessionCookie, csrfCookie, firstSelection})
	if !strings.Contains(selectedDashboard.Body.String(), "First FFL") {
		t.Fatalf("expected first organization after switch, got %q", selectedDashboard.Body.String())
	}

	otherSession, otherCSRF := registerBrowserUser(t, server, "other-switch@example.com", "Other User")
	createBrowserOrganization(t, server, otherSession, otherCSRF, "Other FFL", "switch-other")
	forged := &http.Cookie{Name: organizationCookieName, Value: firstTeam[1]}
	denied := performRequest(t, server, http.MethodGet, "/app", nil, []*http.Cookie{otherSession, otherCSRF, forged})
	if denied.Code != http.StatusForbidden {
		t.Fatalf("expected forged tenant selection denial, got status=%d body=%q", denied.Code, denied.Body.String())
	}
}

func TestLicenseAndBoundBookBrowserFlow(t *testing.T) {
	server := authenticatedTestServer(t, false)
	sessionCookie, csrfCookie := registerBrowserUser(t, server, "inventory@example.com", "Inventory User")
	createBrowserOrganization(t, server, sessionCookie, csrfCookie, "Inventory FFL", "inventory-ffl")

	setupPage := performRequest(t, server, http.MethodGet, "/app/books", nil, []*http.Cookie{sessionCookie, csrfCookie})
	if setupPage.Code != http.StatusOK || !strings.Contains(setupPage.Body.String(), "Personal Collection") || !strings.Contains(setupPage.Body.String(), "Personal Firearms") {
		t.Fatalf("expected default personal inventory setup, got status=%d body=%q", setupPage.Code, setupPage.Body.String())
	}
	withoutCSRF := performRequest(t, server, http.MethodPost, "/app/licenses", url.Values{"display_name": {"Denied"}}, []*http.Cookie{sessionCookie})
	if withoutCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected license CSRF denial, got %d", withoutCSRF.Code)
	}
	createdLicense := performRequest(t, server, http.MethodPost, "/app/licenses", url.Values{
		"csrf_token":      {formToken(t, setupPage)},
		"display_name":    {"Main Dealer License"},
		"license_type":    {"dealer"},
		"license_number":  {"1-23-456-78-9a-12345"},
		"expiration_date": {"2028-08-01"},
		"state_code":      {"tx"},
	}, []*http.Cookie{sessionCookie, csrfCookie})
	if createdLicense.Code != http.StatusSeeOther || createdLicense.Header().Get("Location") != "/app/books" {
		t.Fatalf("expected license redirect, got status=%d body=%q", createdLicense.Code, createdLicense.Body.String())
	}

	licensePage := performRequest(t, server, http.MethodGet, "/app/books", nil, []*http.Cookie{sessionCookie, csrfCookie})
	licenseMatch := licenseOptionPattern.FindStringSubmatch(licensePage.Body.String())
	if len(licenseMatch) != 2 || !strings.Contains(licensePage.Body.String(), "1-23-456-78-9A-12345") {
		t.Fatalf("expected normalized license profile, got %q", licensePage.Body.String())
	}
	withoutBookCSRF := performRequest(t, server, http.MethodPost, "/app/books", url.Values{"license_id": {licenseMatch[1]}}, []*http.Cookie{sessionCookie})
	if withoutBookCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected bound-book CSRF denial, got %d", withoutBookCSRF.Code)
	}
	createdBook := performRequest(t, server, http.MethodPost, "/app/books", url.Values{
		"csrf_token":   {formToken(t, licensePage)},
		"license_id":   {licenseMatch[1]},
		"display_name": {"Handguns 2026"},
		"category":     {"handgun"},
	}, []*http.Cookie{sessionCookie, csrfCookie})
	if createdBook.Code != http.StatusSeeOther || createdBook.Header().Get("Location") != "/app/books" {
		t.Fatalf("expected bound-book redirect, got status=%d body=%q", createdBook.Code, createdBook.Body.String())
	}
	bookPage := performRequest(t, server, http.MethodGet, "/app/books", nil, []*http.Cookie{sessionCookie, csrfCookie})
	if !strings.Contains(bookPage.Body.String(), "Handguns 2026") || !strings.Contains(bookPage.Body.String(), "Next no.") {
		t.Fatalf("expected initialized bound book, got %q", bookPage.Body.String())
	}

	contactsPage := performRequest(t, server, http.MethodGet, "/app/contacts", nil, []*http.Cookie{sessionCookie, csrfCookie})
	createdContact := performRequest(t, server, http.MethodPost, "/app/contacts", url.Values{
		"csrf_token": {formToken(t, contactsPage)}, "contact_type": {"business"}, "display_name": {"Acme Transfers"},
		"ffl_number": {"1-23-acme"}, "ffl_expiration_date": {time.Now().AddDate(0, 1, 0).Format("2006-01-02")},
		"address_line1": {"100 Transfer Street"}, "city": {"Austin"}, "state_code": {"tx"},
		"postal_code": {"78701"}, "country_code": {"US"},
	}, []*http.Cookie{sessionCookie, csrfCookie})
	if createdContact.Code != http.StatusSeeOther || createdContact.Header().Get("Location") != "/app/contacts" {
		t.Fatalf("expected contact redirect, got status=%d body=%q", createdContact.Code, createdContact.Body.String())
	}
	contactDirectory := performRequest(t, server, http.MethodGet, "/app/contacts", nil, []*http.Cookie{sessionCookie, csrfCookie})
	if !strings.Contains(contactDirectory.Body.String(), "Acme Transfers") || !strings.Contains(contactDirectory.Body.String(), "1-23-ACME") {
		t.Fatalf("expected normalized contact, got %q", contactDirectory.Body.String())
	}
	locationsPage := performRequest(t, server, http.MethodGet, "/app/locations", nil, []*http.Cookie{sessionCookie, csrfCookie})
	withoutLocationCSRF := performRequest(t, server, http.MethodPost, "/app/locations", url.Values{"name": {"Denied"}}, []*http.Cookie{sessionCookie})
	if withoutLocationCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected location CSRF denial, got %d", withoutLocationCSRF.Code)
	}
	createdLocation := performRequest(t, server, http.MethodPost, "/app/locations", url.Values{
		"csrf_token": {formToken(t, locationsPage)}, "name": {"Home Vault"}, "location_kind": {"premises"},
		"address_line1": {"10 Private Way"}, "city": {"Austin"}, "state_code": {"TX"},
		"postal_code": {"78701"}, "country_code": {"US"},
	}, []*http.Cookie{sessionCookie, csrfCookie})
	if createdLocation.Code != http.StatusSeeOther || createdLocation.Header().Get("Location") != "/app/locations" {
		t.Fatalf("expected location redirect, got status=%d body=%q", createdLocation.Code, createdLocation.Body.String())
	}

	inventoryPage := performRequest(t, server, http.MethodGet, "/app/inventory", nil, []*http.Cookie{sessionCookie, csrfCookie})
	bookMatch := bookOptionPattern.FindStringSubmatch(inventoryPage.Body.String())
	contactMatch := contactOptionPattern.FindStringSubmatch(inventoryPage.Body.String())
	locationMatch := storageLocationOptionPattern.FindStringSubmatch(inventoryPage.Body.String())
	if len(bookMatch) != 2 || len(contactMatch) != 2 || len(locationMatch) != 2 {
		t.Fatalf("expected acquisition book, contact, and location options, got %q", inventoryPage.Body.String())
	}
	withoutAcquisitionCSRF := performRequest(t, server, http.MethodPost, "/app/inventory/acquisitions", url.Values{
		"book_id": {bookMatch[1]}, "serial_number": {"DENIED"},
	}, []*http.Cookie{sessionCookie})
	if withoutAcquisitionCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected acquisition CSRF denial, got %d", withoutAcquisitionCSRF.Code)
	}
	today := time.Now().UTC().Format("2006-01-02")
	acquired := performRequest(t, server, http.MethodPost, "/app/inventory/acquisitions", url.Values{
		"csrf_token": {formToken(t, inventoryPage)}, "book_id": {bookMatch[1]}, "serial_number": {"sn-browser-1"},
		"manufacturer": {"Ruger"}, "model": {"Mark IV"}, "caliber": {".22 LR"}, "firearm_type": {"Pistol"},
		"acquisition_date": {today}, "acquisition_contact_id": {contactMatch[1]}, "initial_location_id": {locationMatch[1]}, "purchase_price": {"425.50"},
	}, []*http.Cookie{sessionCookie, csrfCookie})
	recordMatch := inventoryRecordLocationPattern.FindStringSubmatch(acquired.Header().Get("Location"))
	if acquired.Code != http.StatusSeeOther || len(recordMatch) != 2 {
		t.Fatalf("expected firearm detail redirect, status=%d location=%q body=%q", acquired.Code, acquired.Header().Get("Location"), acquired.Body.String())
	}
	recordPath := "/app/inventory/" + recordMatch[1]

	search := performRequest(t, server, http.MethodGet, "/app/inventory?q=Ruger&status=all", nil, []*http.Cookie{sessionCookie, csrfCookie})
	if search.Code != http.StatusOK || !strings.Contains(search.Body.String(), "SN-BROWSER-1") || !strings.Contains(search.Body.String(), "1 matching") {
		t.Fatalf("expected searchable acquisition, got status=%d body=%q", search.Code, search.Body.String())
	}
	clone := performRequest(t, server, http.MethodGet, recordPath+"/clone", nil, []*http.Cookie{sessionCookie, csrfCookie})
	if clone.Code != http.StatusOK || !strings.Contains(clone.Body.String(), `name="serial_number" value=""`) || !strings.Contains(clone.Body.String(), `name="manufacturer" value="Ruger"`) {
		t.Fatalf("expected clone template with cleared serial, got status=%d body=%q", clone.Code, clone.Body.String())
	}

	detail := performRequest(t, server, http.MethodGet, recordPath, nil, []*http.Cookie{sessionCookie, csrfCookie})
	if !strings.Contains(detail.Body.String(), "Physical custody") || !strings.Contains(detail.Body.String(), "Home Vault") || !strings.Contains(detail.Body.String(), "stored") {
		t.Fatalf("expected initial stored possession, got %q", detail.Body.String())
	}
	moved := performRequest(t, server, http.MethodPost, recordPath+"/possession", url.Values{
		"csrf_token": {formToken(t, detail)}, "expected_version": {"1"}, "possession_status": {"with_gunsmith"},
		"custodian_contact_id": {contactMatch[1]}, "notes": {"Barrel service"},
	}, []*http.Cookie{sessionCookie, csrfCookie})
	if moved.Code != http.StatusSeeOther || moved.Header().Get("Location") != recordPath {
		t.Fatalf("expected possession redirect, got status=%d body=%q", moved.Code, moved.Body.String())
	}
	detail = performRequest(t, server, http.MethodGet, recordPath, nil, []*http.Cookie{sessionCookie, csrfCookie})
	if !strings.Contains(detail.Body.String(), "with_gunsmith") || !strings.Contains(detail.Body.String(), "Barrel service") || !strings.Contains(detail.Body.String(), "Acme Transfers") {
		t.Fatalf("expected gunsmith custody timeline, got %q", detail.Body.String())
	}
	corrected := performRequest(t, server, http.MethodPost, recordPath+"/corrections", url.Values{
		"csrf_token": {formToken(t, detail)}, "reason": {"Corrected model from source document"},
		"serial_number": {"SN-BROWSER-1"}, "manufacturer": {"Ruger"}, "model": {"Mark IV Target"},
		"caliber": {".22 LR"}, "firearm_type": {"Pistol"}, "acquisition_date": {today},
		"acquisition_contact_id": {contactMatch[1]}, "purchase_price": {"425.50"},
	}, []*http.Cookie{sessionCookie, csrfCookie})
	if corrected.Code != http.StatusSeeOther || corrected.Header().Get("Location") != recordPath {
		t.Fatalf("expected correction redirect, got status=%d body=%q", corrected.Code, corrected.Body.String())
	}
	correctedDetail := performRequest(t, server, http.MethodGet, recordPath, nil, []*http.Cookie{sessionCookie, csrfCookie})
	if !strings.Contains(correctedDetail.Body.String(), "Mark IV Target") || !strings.Contains(correctedDetail.Body.String(), "Corrected model from source document") || !strings.Contains(correctedDetail.Body.String(), ">1</td>") {
		t.Fatalf("expected immutable correction history, got %q", correctedDetail.Body.String())
	}
	disposed := performRequest(t, server, http.MethodPost, recordPath+"/disposition", url.Values{
		"csrf_token": {formToken(t, correctedDetail)}, "disposition_date": {today},
		"disposition_contact_id": {contactMatch[1]}, "sale_price": {"525.00"},
	}, []*http.Cookie{sessionCookie, csrfCookie})
	if disposed.Code != http.StatusSeeOther || disposed.Header().Get("Location") != recordPath {
		t.Fatalf("expected disposition redirect, got status=%d body=%q", disposed.Code, disposed.Body.String())
	}
	disposedDetail := performRequest(t, server, http.MethodGet, recordPath, nil, []*http.Cookie{sessionCookie, csrfCookie})
	if !strings.Contains(disposedDetail.Body.String(), ">disposed</span>") || !strings.Contains(disposedDetail.Body.String(), ">3</p>") {
		t.Fatalf("expected disposed current version, got %q", disposedDetail.Body.String())
	}
	stats := performRequest(t, server, http.MethodGet, "/app/dashboard/stats", nil, []*http.Cookie{sessionCookie, csrfCookie})
	if stats.Code != http.StatusOK || !strings.Contains(stats.Body.String(), "1 this week") || !strings.Contains(stats.Body.String(), "License and FFL warnings") {
		t.Fatalf("expected real dashboard counts, got status=%d body=%q", stats.Code, stats.Body.String())
	}
}

func TestCollaborationMutationsRequireCSRF(t *testing.T) {
	server := authenticatedTestServer(t, false)
	ownerSession, ownerCSRF := registerBrowserUser(t, server, "owner@example.com", "Owner")
	createBrowserOrganization(t, server, ownerSession, ownerCSRF, "Owner FFL", "owner-ffl")
	dashboard := performRequest(t, server, http.MethodGet, "/app", nil, []*http.Cookie{ownerSession, ownerCSRF})
	teamMatch := teamLinkPattern.FindStringSubmatch(dashboard.Body.String())
	if len(teamMatch) != 2 {
		t.Fatalf("expected team link in dashboard: %q", dashboard.Body.String())
	}

	resourceID := "018f47f0-7b5a-7c36-a9a1-ec295b719310"
	paths := []string{
		"/organizations/" + teamMatch[1] + "/invitations",
		"/organizations/" + teamMatch[1] + "/invitations/" + resourceID + "/revoke",
		"/organizations/" + teamMatch[1] + "/members/" + resourceID + "/remove",
		"/invitations/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/accept",
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			response := performRequest(t, server, http.MethodPost, path, nil, []*http.Cookie{ownerSession})
			if response.Code != http.StatusForbidden {
				t.Fatalf("expected CSRF rejection for %s, got %d", path, response.Code)
			}
		})
	}
}

func TestOrganizationOwnerCannotManageAnotherOrganization(t *testing.T) {
	server := authenticatedTestServer(t, false)
	firstSession, firstCSRF := registerBrowserUser(t, server, "first@example.com", "First Owner")
	createBrowserOrganization(t, server, firstSession, firstCSRF, "First FFL", "first-ffl")
	firstDashboard := performRequest(t, server, http.MethodGet, "/app", nil, []*http.Cookie{firstSession, firstCSRF})
	firstTeam := teamLinkPattern.FindStringSubmatch(firstDashboard.Body.String())
	if len(firstTeam) != 2 {
		t.Fatalf("expected first organization team link: %q", firstDashboard.Body.String())
	}

	secondSession, secondCSRF := registerBrowserUser(t, server, "second@example.com", "Second Owner")
	createBrowserOrganization(t, server, secondSession, secondCSRF, "Second FFL", "second-ffl")
	response := performRequest(t, server, http.MethodGet, "/organizations/"+firstTeam[1]+"/members", nil, []*http.Cookie{secondSession, secondCSRF})
	if response.Code != http.StatusForbidden {
		t.Fatalf("expected cross-organization denial, got status=%d body=%q", response.Code, response.Body.String())
	}
}

func authenticatedTestServer(t *testing.T, secureCookies bool) http.Handler {
	return authenticatedTestServerWithMCP(t, secureCookies, false)
}

func authenticatedMCPTestServer(t *testing.T) authenticatedBrowserServer {
	t.Helper()
	server, ok := authenticatedTestServerWithMCP(t, false, true).(authenticatedBrowserServer)
	if !ok {
		t.Fatal("expected MCP test server to expose its database manager")
	}
	return server
}

func authenticatedTestServerWithMCP(t *testing.T, secureCookies, mcpEnabled bool, dcrEnabled ...bool) http.Handler {
	t.Helper()
	manager := dbtest.OpenMariaDB(t)
	authService, err := identity.NewAuthService(manager.Control())
	if err != nil {
		t.Fatalf("create auth service: %v", err)
	}
	objectStore, err := storage.NewLocalStore(filepath.Join(t.TempDir(), "objects"))
	if err != nil {
		t.Fatalf("create test object store: %v", err)
	}
	dependencies := Dependencies{
		HealthChecker:   manager,
		Logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:            authService,
		Organizations:   organizations.NewService(manager.Control(), manager),
		Collaboration:   organizations.NewCollaborationService(manager.Control()),
		Tenants:         manager,
		DocumentObjects: objectStore,
		PublicBaseURL:   "http://example.com",
		Form4473Key:     []byte("0123456789abcdef0123456789abcdef"),
		ExposeDevTokens: true,
		SecureCookies:   secureCookies,
	}
	if mcpEnabled {
		dependencies.ControlDB = manager.Control()
		dependencies.MCPEnabled = true
		dependencies.MCPClientID = "test-client"
		dependencies.MCPClientName = "Test MCP Client"
		dependencies.MCPRedirectURI = "http://127.0.0.1:8765/callback"
		dependencies.MCPDCREnabled = len(dcrEnabled) == 1 && dcrEnabled[0]
		if err := delegation.ImportLegacyClient(context.Background(), manager.Control(), dependencies.MCPClientID, dependencies.MCPClientName, dependencies.MCPRedirectURI); err != nil {
			t.Fatal(err)
		}
	}
	return authenticatedBrowserServer{Handler: NewServer(dependencies), manager: manager}
}

type authenticatedBrowserServer struct {
	http.Handler
	manager *database.MariaDBManager
}

func setBrowserOrganizationPlan(t *testing.T, server http.Handler, slug string, plan entitlements.Plan) {
	t.Helper()
	testServer, ok := server.(authenticatedBrowserServer)
	if !ok {
		t.Fatal("browser server does not expose its database manager")
	}
	result, err := testServer.manager.Control().Exec(`
		UPDATE organization_subscriptions
		SET plan = ?
		WHERE organization_id = (SELECT id FROM organizations WHERE slug = ?)
	`, plan, slug)
	if err != nil {
		t.Fatalf("set organization plan: %v", err)
	}
	rows, err := result.RowsAffected()
	if err != nil || rows != 1 {
		t.Fatalf("set organization plan affected %d rows: %v", rows, err)
	}
}

func registerBrowserUser(t *testing.T, server http.Handler, email, displayName string) (*http.Cookie, *http.Cookie) {
	t.Helper()
	registerPage := performRequest(t, server, http.MethodGet, "/register", nil, nil)
	csrfCookie := responseCookie(t, registerPage, csrfCookieName)
	registration := performRequest(t, server, http.MethodPost, "/register", url.Values{
		"csrf_token":   {formToken(t, registerPage)},
		"email":        {email},
		"display_name": {displayName},
		"password":     {"correct horse battery staple"},
	}, []*http.Cookie{csrfCookie})
	if registration.Code != http.StatusSeeOther {
		t.Fatalf("register browser user: status=%d body=%q", registration.Code, registration.Body.String())
	}
	sessionCookie := responseCookie(t, registration, sessionCookieName)
	verifyRegisteredEmail(t, server, registration, sessionCookie, csrfCookie)
	return sessionCookie, csrfCookie
}

func verifyRegisteredEmail(t *testing.T, server http.Handler, registration *httptest.ResponseRecorder, sessionCookie, csrfCookie *http.Cookie) {
	t.Helper()
	location, err := url.Parse(registration.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse verification redirect: %v", err)
	}
	verificationToken := location.Query().Get("development_token")
	if verificationToken == "" {
		t.Fatalf("expected development verification token in %q", location.String())
	}
	confirmationPath := "/verify-email/confirm/" + verificationToken
	confirmationPage := performRequest(t, server, http.MethodGet, confirmationPath, nil, []*http.Cookie{sessionCookie, csrfCookie})
	confirmation := performRequest(t, server, http.MethodPost, confirmationPath, url.Values{
		"csrf_token": {formToken(t, confirmationPage)},
	}, []*http.Cookie{sessionCookie, csrfCookie})
	if confirmation.Code != http.StatusSeeOther || confirmation.Header().Get("Location") != "/app" {
		t.Fatalf("verify registered email: status=%d body=%q", confirmation.Code, confirmation.Body.String())
	}
}

func createBrowserOrganization(t *testing.T, server http.Handler, sessionCookie, csrfCookie *http.Cookie, displayName, slug string) {
	t.Helper()
	page := performRequest(t, server, http.MethodGet, "/organizations/new", nil, []*http.Cookie{sessionCookie, csrfCookie})
	response := performRequest(t, server, http.MethodPost, "/organizations", url.Values{
		"csrf_token":   {formToken(t, page)},
		"display_name": {displayName},
		"slug":         {slug},
		"time_zone":    {"UTC"},
	}, []*http.Cookie{sessionCookie, csrfCookie})
	if response.Code != http.StatusSeeOther {
		t.Fatalf("create browser organization: status=%d body=%q", response.Code, response.Body.String())
	}
}

func performRequest(t *testing.T, server http.Handler, method, target string, form url.Values, cookies []*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	request := httptest.NewRequest(method, "http://example.com"+target, body)
	if form != nil {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	return response
}

func formToken(t *testing.T, response *httptest.ResponseRecorder) string {
	t.Helper()
	match := csrfInputPattern.FindStringSubmatch(response.Body.String())
	if len(match) != 2 {
		t.Fatalf("expected CSRF form input in %q", response.Body.String())
	}
	return match[1]
}

func responseCookie(t *testing.T, response *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	t.Fatalf("expected %s cookie", name)
	return nil
}
