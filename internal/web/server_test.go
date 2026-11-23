package web

import (
	"bytes"
	"context"
	"errors"
	"html"
	"image/png"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHealth(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	response := httptest.NewRecorder()

	testServer(nil).ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d", http.StatusOK, response.Code)
	}
	if response.Body.String() != "ok\n" {
		t.Fatalf("expected health response, got %q", response.Body.String())
	}
}

func TestSecurityHeadersScopeOAuthCallbackToConsent(t *testing.T) {
	const callback = "https://claude.ai/api/mcp/auth_callback"
	tests := []struct {
		name        string
		method      string
		path        string
		redirectURI string
		formAction  string
	}{
		{"consent page", http.MethodGet, "/oauth/authorize", callback, "form-action 'self' " + callback},
		{"consent submission", http.MethodPost, "/oauth/authorize", callback, "form-action 'self' " + callback},
		{"untrusted query callback", http.MethodGet, "/oauth/authorize?redirect_uri=https://attacker.example/callback", callback, "form-action 'self' " + callback},
		{"callback query excluded", http.MethodGet, "/oauth/authorize", callback + "?tenant=pilot%3Bscript-src%3D%2A", "form-action 'self' " + callback},
		{"callback semicolon encoded", http.MethodGet, "/oauth/authorize", callback + ";pilot", "form-action 'self' " + callback + "%3Bpilot"},
		{"local development callback", http.MethodGet, "/oauth/authorize", "http://127.0.0.1:8765/callback", "form-action 'self' http://127.0.0.1:8765/callback"},
		{"login page", http.MethodGet, "/login", callback, "form-action 'self'"},
		{"login submission", http.MethodPost, "/login", callback, "form-action 'self'"},
		{"token endpoint", http.MethodPost, "/oauth/token", callback, "form-action 'self'"},
		{"other consent method", http.MethodDelete, "/oauth/authorize", callback, "form-action 'self'"},
		{"consent trailing slash", http.MethodGet, "/oauth/authorize/", callback, "form-action 'self'"},
		{"home page", http.MethodGet, "/", callback, "form-action 'self'"},
		{"MCP disabled", http.MethodGet, "/oauth/authorize", "", "form-action 'self'"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler := securityHeaders(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
				if strings.Split(test.path, "?")[0] == "/oauth/authorize" && (test.method == http.MethodGet || test.method == http.MethodPost) && test.redirectURI != "" {
					setMCPConsentPolicy(response, test.redirectURI)
				}
				response.WriteHeader(http.StatusNoContent)
			}))
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(test.method, test.path, nil))
			policy := response.Header().Get("Content-Security-Policy")
			directives := strings.Split(policy, "; ")
			if got := directives[len(directives)-1]; got != test.formAction {
				t.Errorf("form-action = %q, want %q", got, test.formAction)
			}
			for _, directive := range []string{
				"default-src 'self'", "script-src 'self' https://gc.zgo.at",
				"frame-ancestors 'none'", "base-uri 'self'",
			} {
				if !strings.Contains(policy, directive+";") {
					t.Errorf("policy missing unchanged directive %q: %s", directive, policy)
				}
			}
			if response.Header().Get("X-Frame-Options") != "DENY" {
				t.Error("frame protection changed")
			}
		})
	}
}

func TestWelcomePage(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	response := httptest.NewRecorder()

	testServer(nil).ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d", http.StatusOK, response.Code)
	}
	for _, content := range []string{"JoeLog", "Personal firearm collections", "family and close friends", "Explore the full JoeLog demo", "free Starter plan", "Personal collection", "50 records", "Family collection", "70 records", "Sign up free to explore", "fictional and reset periodically", "Data encryption", "Privacy", "Role-based access", "Logical tenant isolation", "Provenance with a purpose", "Insurance readiness", "Estate continuity", "ATF-informed recordkeeping", "Built with regulated-record discipline", "not currently an ATF-compliant electronic recordkeeping system", "Annual plans", "Starter features", "Collector features", "Collector+ features", "$0", "$24", "$108", "Regulated FFL recordkeeping will be priced separately"} {
		if !strings.Contains(response.Body.String(), content) {
			t.Fatalf("expected welcome page to contain %q", content)
		}
	}
	if !strings.Contains(response.Body.String(), `href="/preview"`) {
		t.Error("expected a link to the product preview")
	}
	if !strings.Contains(response.Body.String(), `href="/register">Sign up free to explore</a>`) {
		t.Error("expected the demo signup CTA to link to registration")
	}
	for _, content := range []string{
		`href="#mcp"`, `id="mcp"`, `aria-labelledby="mcp-heading"`,
		"Native MCP integration", "Model Context Protocol (MCP)", "native headless interface",
		"Build a connected collection", "Controlled rollout with compatible clients", `href="/help/mcp"`,
		"Legal attestations and account-security ceremonies stay human-controlled",
	} {
		if !strings.Contains(response.Body.String(), content) {
			t.Errorf("expected MCP feature section to contain %q", content)
		}
	}
	if strings.Index(response.Body.String(), `id="mcp"`) > strings.Index(response.Body.String(), `id="demo-heading"`) {
		t.Error("expected prominent MCP feature section before the demo section")
	}
	for _, href := range []string{`href="/privacy"`, `href="/terms"`, `href="/security"`, `href="/technology"`} {
		if count := strings.Count(response.Body.String(), href); count != 1 {
			t.Errorf("expected welcome page to contain %s once, got %d", href, count)
		}
	}
}

func TestPreviewPage(t *testing.T) {
	response := httptest.NewRecorder()
	testServer(nil).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/preview", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("expected preview page, got %d", response.Code)
	}
	for _, content := range []string{"Product preview", "fictional demo data", "overview", "inventory", "record", "locations"} {
		if !strings.Contains(response.Body.String(), content) {
			t.Errorf("preview page missing %q", content)
		}
	}
	for _, screen := range []string{"overview", "inventory", "record", "locations"} {
		for _, device := range []string{"desktop", "mobile"} {
			asset := "/static/images/preview/" + screen + "-" + device + ".png"
			if !strings.Contains(response.Body.String(), asset) {
				t.Errorf("preview page missing %s", asset)
			}
			imageResponse := httptest.NewRecorder()
			testServer(nil).ServeHTTP(imageResponse, httptest.NewRequest(http.MethodGet, asset, nil))
			if imageResponse.Code != http.StatusOK {
				t.Errorf("preview image %s returned %d", asset, imageResponse.Code)
				continue
			}
			config, err := png.DecodeConfig(bytes.NewReader(imageResponse.Body.Bytes()))
			if err != nil {
				t.Errorf("decode preview image %s: %v", asset, err)
				continue
			}
			width, height := 1440, 900
			if device == "mobile" {
				width, height = 390, 844
			}
			if config.Width != width || config.Height != height {
				t.Errorf("preview image %s: expected %dx%d, got %dx%d", asset, width, height, config.Width, config.Height)
			}
		}
	}
}

func TestTemplateFooterContract(t *testing.T) {
	files, err := fs.Glob(content, "templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		if name == "templates/legal_footer.html" {
			continue
		}
		t.Run(name, func(t *testing.T) {
			source, err := content.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			documents := strings.Count(strings.ToLower(string(source)), "<!doctype html>")
			footerCalls := strings.Count(string(source), `{{template "legal-footer" .}}`) + strings.Count(string(source), `{{template "legal-links" .}}`)
			if footerCalls != documents {
				t.Errorf("expected %d shared footer invocation(s), got %d", documents, footerCalls)
			}
		})
	}
}

func TestPublicPolicyPages(t *testing.T) {
	pages := []struct {
		path     string
		title    string
		date     string
		revision string
	}{
		{path: "/privacy", title: "Privacy Policy", date: "Last updated: September 5, 2026", revision: "Revision: 2026-09-05"},
		{path: "/terms", title: "Terms & Conditions", date: "Last updated: September 5, 2026", revision: "Revision: 2026-09-05"},
		{path: "/security", title: "Security & Responsible Disclosure", date: "Last reviewed: September 5, 2026"},
		{path: "/technology", title: "Technology Overview", date: "Last reviewed: September 5, 2026"},
	}
	footerLinks := []string{`href="/privacy"`, `href="/terms"`, `href="/security"`, `href="/technology"`}
	securityHeaders := map[string]string{
		"Content-Security-Policy": "default-src 'self'",
		"Referrer-Policy":         "strict-origin-when-cross-origin",
		"X-Content-Type-Options":  "nosniff",
		"X-Frame-Options":         "DENY",
	}

	for _, page := range pages {
		t.Run(page.path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, page.path, nil)
			response := httptest.NewRecorder()

			testServer(nil).ServeHTTP(response, request)

			if response.Code != http.StatusOK {
				t.Fatalf("expected status %d, got %d", http.StatusOK, response.Code)
			}
			if contentType := response.Header().Get("Content-Type"); contentType != "text/html; charset=utf-8" {
				t.Errorf("expected UTF-8 HTML content type, got %q", contentType)
			}
			body := response.Body.String()
			escapedTitle := html.EscapeString(page.title)
			for _, content := range []string{"<title>" + escapedTitle + "</title>", "<h1"} {
				if !strings.Contains(body, content) {
					t.Errorf("expected page to contain %q", content)
				}
			}
			if !strings.Contains(body, ">"+escapedTitle+"</h1>") {
				t.Errorf("expected H1 %q", page.title)
			}
			if !strings.Contains(body, page.date) {
				t.Errorf("expected page to contain %q", page.date)
			}
			if page.revision != "" && !strings.Contains(body, page.revision) {
				t.Errorf("expected page to contain %q", page.revision)
			}
			for _, link := range footerLinks {
				if count := strings.Count(body, link); count != 1 {
					t.Errorf("expected footer link %s once, got %d", link, count)
				}
			}
			if !strings.Contains(body, `mailto:aubergine@joelog.com`) {
				t.Error("expected page to contain the JoeLog contact address")
			}
			for header, expected := range securityHeaders {
				if actual := response.Header().Get(header); !strings.Contains(actual, expected) {
					t.Errorf("expected %s to contain %q, got %q", header, expected, actual)
				}
			}
		})
	}
}

func TestUnknownPublicPath(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/not-a-public-page", nil)
	response := httptest.NewRecorder()

	testServer(nil).ServeHTTP(response, request)

	if response.Code != http.StatusNotFound {
		t.Fatalf("expected status %d, got %d", http.StatusNotFound, response.Code)
	}
}

func TestDashboardIncludesHTMXStats(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/app", nil)
	response := httptest.NewRecorder()

	testServer(nil).ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d", http.StatusOK, response.Code)
	}
	if !strings.Contains(response.Body.String(), `hx-get="/app/dashboard/stats"`) {
		t.Fatal("expected dashboard to include the HTMX stats endpoint")
	}
	if strings.Contains(response.Body.String(), "Forms 4473") {
		t.Fatal("expected dashboard to hide Forms 4473 navigation")
	}
}

func TestDashboardStatsPartial(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/app/dashboard/stats", nil)
	response := httptest.NewRecorder()

	testServer(nil).ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d", http.StatusOK, response.Code)
	}
	if strings.Contains(response.Body.String(), "<!doctype html>") {
		t.Fatal("expected an HTML partial, got a full page")
	}
	if !strings.Contains(response.Body.String(), "On hand") {
		t.Fatal("expected statistics markup")
	}
}

func TestHealthReportsDependencyFailure(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	response := httptest.NewRecorder()

	testServer(stubHealthChecker{err: errors.New("database unavailable")}).ServeHTTP(response, request)

	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected status %d, got %d", http.StatusServiceUnavailable, response.Code)
	}
}

func TestResponseIncludesGeneratedRequestID(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	request.Header.Set("X-Request-ID", "untrusted-client-value")
	response := httptest.NewRecorder()

	testServer(nil).ServeHTTP(response, request)

	requestID := response.Header().Get("X-Request-ID")
	if len(requestID) != 32 {
		t.Fatalf("expected generated 32-character request ID, got %q", requestID)
	}
	if requestID == "untrusted-client-value" {
		t.Fatal("expected client request ID to be replaced")
	}
}

type stubHealthChecker struct {
	err error
}

func (checker stubHealthChecker) Health(context.Context) error {
	return checker.err
}

func testServer(healthChecker HealthChecker) http.Handler {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return NewServer(Dependencies{HealthChecker: healthChecker, Logger: logger})
}
