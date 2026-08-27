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

	"github.com/joewils/joeffl/internal/identity"
	"github.com/joewils/joeffl/internal/organizations"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
	"github.com/pquerna/otp/totp"
)

var csrfInputPattern = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
var teamLinkPattern = regexp.MustCompile(`/organizations/([0-9a-f-]{36})/members`)
var inviteLinkPattern = regexp.MustCompile(`/invitations/([A-Za-z0-9_-]{43})`)
var removeMemberPattern = regexp.MustCompile(`/members/([0-9a-f-]{36})/remove`)
var resetLinkPattern = regexp.MustCompile(`/reset-password/([A-Za-z0-9_-]{43})`)
var mfaSecretPattern = regexp.MustCompile(`id="mfa-secret"[^>]*>([A-Z2-7]+)</p>`)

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
	if createdOrganization.Code != http.StatusSeeOther || createdOrganization.Header().Get("Location") != "/app" {
		t.Fatalf("expected dashboard redirect, got status=%d body=%q", createdOrganization.Code, createdOrganization.Body.String())
	}

	dashboard := performRequest(t, server, http.MethodGet, "/app", nil, []*http.Cookie{sessionCookie, csrfCookie})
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
	t.Helper()
	manager, err := platformdb.Open(context.Background(), platformdb.Options{
		DataDir:          filepath.Join(t.TempDir(), "data"),
		MaxTenantHandles: 4,
		BusyTimeout:      time.Second,
	})
	if err != nil {
		t.Fatalf("open database manager: %v", err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	authService, err := identity.NewAuthService(manager.Control())
	if err != nil {
		t.Fatalf("create auth service: %v", err)
	}
	return NewServer(Dependencies{
		HealthChecker:   manager,
		Logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:            authService,
		Organizations:   organizations.NewService(manager.Control(), manager),
		Collaboration:   organizations.NewCollaborationService(manager.Control()),
		Tenants:         manager,
		PublicBaseURL:   "http://example.com",
		ExposeDevTokens: true,
		SecureCookies:   secureCookies,
	})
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
