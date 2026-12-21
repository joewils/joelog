package adminweb

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/joewils/joeffl/internal/administration"
	"github.com/joewils/joeffl/internal/identity"
	"github.com/joewils/joeffl/internal/platform/database/dbtest"
	"github.com/pquerna/otp/totp"
)

func TestAdminLoginRequiresMFAAndLiveGrant(t *testing.T) {
	server, auth, service, operator := adminWebFixture(t, true)
	if _, err := service.GrantSuperuser(context.Background(), operator.ID, "", "Initial operator", "test"); err != nil {
		t.Fatalf("grant operator: %v", err)
	}
	loginPage := adminRequest(t, server, http.MethodGet, "/admin/login", nil, nil)
	csrfCookie := findCookie(t, loginPage, "joeffl_admin_csrf")
	withoutMFA := adminRequest(t, server, http.MethodPost, "/admin/login", url.Values{
		"csrf_token": {csrfCookie.Value}, "email": {operator.Email},
		"password": {"correct horse battery staple"}, "return_to": {"/admin"},
	}, []*http.Cookie{csrfCookie})
	if withoutMFA.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected MFA-less login rejection, got %d", withoutMFA.Code)
	}
	recoveryCode := enableAdminMFA(t, auth, operator)
	loginPage = adminRequest(t, server, http.MethodGet, "/admin/login", nil, nil)
	csrfCookie = findCookie(t, loginPage, "joeffl_admin_csrf")
	login := adminRequest(t, server, http.MethodPost, "/admin/login", url.Values{
		"csrf_token": {csrfCookie.Value}, "email": {operator.Email},
		"password": {"correct horse battery staple"}, "mfa_code": {recoveryCode}, "return_to": {"/admin"},
	}, []*http.Cookie{csrfCookie})
	if login.Code != http.StatusSeeOther {
		t.Fatalf("expected admin login redirect, got %d body=%s", login.Code, login.Body.String())
	}
	adminCookie := findCookie(t, login, adminSessionCookie)
	dashboard := adminRequest(t, server, http.MethodGet, "/admin", nil, []*http.Cookie{adminCookie, csrfCookie})
	if dashboard.Code != http.StatusOK || !strings.Contains(dashboard.Body.String(), "Platform control plane") {
		t.Fatalf("expected administration dashboard, got %d body=%s", dashboard.Code, dashboard.Body.String())
	}
	users := adminRequest(t, server, http.MethodGet, "/admin/users?status=active", nil, []*http.Cookie{adminCookie, csrfCookie})
	if users.Code != http.StatusOK || !strings.Contains(users.Body.String(), "Operator Web") {
		t.Fatalf("expected user list, got %d body=%s", users.Code, users.Body.String())
	}
	organizations := adminRequest(t, server, http.MethodGet, "/admin/organizations?status=active", nil, []*http.Cookie{adminCookie, csrfCookie})
	if organizations.Code != http.StatusOK || !strings.Contains(organizations.Body.String(), "No organizations matched") {
		t.Fatalf("expected organization list, got %d body=%s", organizations.Code, organizations.Body.String())
	}
	audit := adminRequest(t, server, http.MethodGet, "/admin/audit?q=platform.superuser.granted", nil, []*http.Cookie{adminCookie, csrfCookie})
	if audit.Code != http.StatusOK || !strings.Contains(audit.Body.String(), "platform.superuser.granted") {
		t.Fatalf("expected filtered platform audit, got %d body=%s", audit.Code, audit.Body.String())
	}
}

func TestCustomerSessionCannotAuthenticateAdminRoutes(t *testing.T) {
	server, auth, _, operator := adminWebFixture(t, true)
	customerSession, err := auth.StartSession(context.Background(), operator.ID, "admin.example.com")
	if err != nil {
		t.Fatalf("start customer session: %v", err)
	}
	response := adminRequest(t, server, http.MethodGet, "/admin", nil, []*http.Cookie{{
		Name: adminSessionCookie, Value: customerSession.Token,
	}})
	if response.Code != http.StatusSeeOther || !strings.HasPrefix(response.Header().Get("Location"), "/admin/login") {
		t.Fatalf("expected isolated customer session rejection, got %d location=%q", response.Code, response.Header().Get("Location"))
	}
}

func TestAdminMutationsRequireCSRFAndFeatureGate(t *testing.T) {
	server, auth, service, operator := adminWebFixture(t, false)
	if _, err := service.GrantSuperuser(context.Background(), operator.ID, "", "Initial operator", "test"); err != nil {
		t.Fatalf("grant operator: %v", err)
	}
	recoveryCode := enableAdminMFA(t, auth, operator)
	loginPage := adminRequest(t, server, http.MethodGet, "/admin/login", nil, nil)
	csrfCookie := findCookie(t, loginPage, "joeffl_admin_csrf")
	login := adminRequest(t, server, http.MethodPost, "/admin/login", url.Values{
		"csrf_token": {csrfCookie.Value}, "email": {operator.Email}, "password": {"correct horse battery staple"},
		"mfa_code": {recoveryCode}, "return_to": {"/admin"},
	}, []*http.Cookie{csrfCookie})
	adminCookie := findCookie(t, login, adminSessionCookie)
	target, err := auth.Register(context.Background(), identity.RegistrationInput{
		Email: "target-web@example.com", DisplayName: "Target Web", Password: "correct horse battery staple",
	})
	if err != nil {
		t.Fatalf("register target: %v", err)
	}
	blocked := adminRequest(t, server, http.MethodPost, "/admin/users/"+target.ID+"/sessions/revoke", url.Values{
		"csrf_token": {csrfCookie.Value}, "confirm": {"yes"}, "reason": {"Test revocation"},
	}, []*http.Cookie{adminCookie, csrfCookie})
	if blocked.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected read-only gate, got %d", blocked.Code)
	}

	mutableServer := NewServer(Dependencies{Service: service, SecureCookies: false, MutationsEnabled: true})
	missingCSRF := adminRequest(t, mutableServer, http.MethodPost, "/admin/users/"+target.ID+"/sessions/revoke", url.Values{
		"confirm": {"yes"}, "reason": {"Test revocation"},
	}, []*http.Cookie{adminCookie})
	if missingCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected CSRF rejection, got %d", missingCSRF.Code)
	}
}

func TestMutationReauthenticationReturnsToDetailPage(t *testing.T) {
	tests := []struct {
		name      string
		pathValue string
		value     string
		want      string
	}{
		{name: "user", pathValue: "userID", value: "user-123", want: "/admin/users/user-123"},
		{name: "organization", pathValue: "organizationID", value: "organization-123", want: "/admin/organizations/organization-123"},
		{name: "unknown", want: "/admin"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "http://admin.example.com/admin/action", nil)
			if test.pathValue != "" {
				request.SetPathValue(test.pathValue, test.value)
			}
			if got := mutationReturnTo(request); got != test.want {
				t.Fatalf("expected return path %q, got %q", test.want, got)
			}
		})
	}
}

func adminWebFixture(t *testing.T, mutations bool) (http.Handler, *identity.AuthService, *administration.Service, identity.User) {
	t.Helper()
	manager := dbtest.OpenMariaDB(t)
	auth, err := identity.NewAuthService(manager.Control(), make([]byte, 32))
	if err != nil {
		t.Fatalf("create auth service: %v", err)
	}
	service, err := administration.NewService(manager.Control(), auth, manager)
	if err != nil {
		t.Fatalf("create administration service: %v", err)
	}
	operator, err := auth.Register(context.Background(), identity.RegistrationInput{
		Email: "operator-web@example.com", DisplayName: "Operator Web", Password: "correct horse battery staple",
	})
	if err != nil {
		t.Fatalf("register operator: %v", err)
	}
	if _, err := manager.Control().Exec(`UPDATE users SET email_verified_at = ? WHERE id = ?`,
		time.Now().UTC().Format(time.RFC3339Nano), operator.ID); err != nil {
		t.Fatalf("verify operator: %v", err)
	}
	operator.EmailVerifiedAt.Valid = true
	return NewServer(Dependencies{Service: service, PublicBaseURL: "http://app.example.com", MutationsEnabled: mutations}), auth, service, operator
}

func enableAdminMFA(t *testing.T, auth *identity.AuthService, operator identity.User) string {
	t.Helper()
	enrollment, err := auth.BeginMFAEnrollment(context.Background(), operator.ID, "correct horse battery staple")
	if err != nil {
		t.Fatalf("begin operator MFA: %v", err)
	}
	code, err := totp.GenerateCode(enrollment.Secret, time.Now())
	if err != nil {
		t.Fatalf("generate operator MFA code: %v", err)
	}
	recoveryCodes, err := auth.ConfirmMFAEnrollment(context.Background(), operator.ID, code)
	if err != nil {
		t.Fatalf("confirm operator MFA: %v", err)
	}
	return recoveryCodes[0]
}

func adminRequest(t *testing.T, server http.Handler, method, target string, form url.Values, cookies []*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var body *strings.Reader
	if form == nil {
		body = strings.NewReader("")
	} else {
		body = strings.NewReader(form.Encode())
	}
	request := httptest.NewRequest(method, "http://admin.example.com"+target, body)
	request.Host = "admin.example.com"
	request.RemoteAddr = "192.0.2.10:12345"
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

func findCookie(t *testing.T, response *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	t.Fatalf("cookie %q not found", name)
	return nil
}

func TestAdminAssignsUserPlanFromUserPage(t *testing.T) {
	_, auth, service, operator := adminWebFixture(t, true)
	if _, err := service.GrantSuperuser(context.Background(), operator.ID, "", "Initial operator", "test"); err != nil {
		t.Fatalf("grant operator: %v", err)
	}
	server := NewServer(Dependencies{Service: service, SecureCookies: false, MutationsEnabled: true})
	recoveryCode := enableAdminMFA(t, auth, operator)
	loginPage := adminRequest(t, server, http.MethodGet, "/admin/login", nil, nil)
	csrfCookie := findCookie(t, loginPage, "joeffl_admin_csrf")
	login := adminRequest(t, server, http.MethodPost, "/admin/login", url.Values{
		"csrf_token": {csrfCookie.Value}, "email": {operator.Email}, "password": {"correct horse battery staple"},
		"mfa_code": {recoveryCode}, "return_to": {"/admin"},
	}, []*http.Cookie{csrfCookie})
	adminCookie := findCookie(t, login, adminSessionCookie)
	target, err := auth.Register(context.Background(), identity.RegistrationInput{
		Email: "plan-web@example.com", DisplayName: "Plan Web", Password: "correct horse battery staple",
	})
	if err != nil {
		t.Fatalf("register target: %v", err)
	}
	page := adminRequest(t, server, http.MethodGet, "/admin/users/"+target.ID, nil, []*http.Cookie{adminCookie, csrfCookie})
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `action="/admin/users/`+target.ID+`/plan"`) ||
		!strings.Contains(page.Body.String(), `name="plan_version" value="0"`) {
		t.Fatalf("user page missing plan form: %d", page.Code)
	}
	updated := adminRequest(t, server, http.MethodPost, "/admin/users/"+target.ID+"/plan", url.Values{
		"csrf_token": {csrfCookie.Value}, "confirm": {"yes"}, "reason": {"Annual plan purchase"},
		"plan": {"collector_plus"}, "plan_status": {"active"}, "plan_version": {"0"},
	}, []*http.Cookie{adminCookie, csrfCookie})
	if updated.Code != http.StatusSeeOther {
		t.Fatalf("plan update status=%d body=%s", updated.Code, updated.Body.String())
	}
	detail, err := service.User(context.Background(), administration.Actor{UserID: operator.ID, Role: administration.RoleSuperuser}, target.ID)
	if err != nil || detail.Plan != "collector_plus" || detail.PlanVersion != 1 {
		t.Fatalf("stored plan=%q version=%d error=%v", detail.Plan, detail.PlanVersion, err)
	}
}
