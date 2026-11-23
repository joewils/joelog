package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDashboardMCPHelpNavigation(t *testing.T) {
	server := testServer(nil)
	response := httptest.NewRecorder()
	server.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/app", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("dashboard status=%d", response.Code)
	}
	_, section, found := strings.Cut(response.Body.String(), `aria-labelledby="mcp-navigation-title"`)
	if !found {
		t.Fatal("dashboard missing MCP sidebar section")
	}
	section, _, found = strings.Cut(section, "</section>")
	if !found || !strings.Contains(section, `aria-label="MCP help"`) ||
		!strings.Contains(section, `id="mcp-navigation-title"`) {
		t.Fatal("MCP sidebar section missing accessible labels")
	}
	for _, link := range []struct{ path, label string }{
		{"/help/mcp", "Connection overview"},
		{"/help/mcp/vscode", "VS Code / Copilot"},
		{"/help/mcp/chatgpt", "ChatGPT"},
		{"/help/mcp/gemini", "Gemini"},
		{"/help/mcp/claude", "Claude"},
	} {
		t.Run(link.label, func(t *testing.T) {
			if strings.Count(section, `href="`+link.path+`">`+link.label+`</a>`) != 1 {
				t.Fatalf("MCP sidebar missing unique guide link %q", link.path)
			}
			destination := httptest.NewRecorder()
			server.ServeHTTP(destination, httptest.NewRequest(http.MethodGet, link.path, nil))
			if destination.Code != http.StatusOK {
				t.Fatalf("sidebar guide %s status=%d with MCP disabled", link.path, destination.Code)
			}
		})
	}
}

func TestMCPHelpPagesArePublicAndHonestAboutAvailability(t *testing.T) {
	for _, page := range []string{"", "/vscode", "/chatgpt", "/gemini", "/claude"} {
		t.Run(page, func(t *testing.T) {
			response := httptest.NewRecorder()
			testServer(nil).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/help/mcp"+page, nil))
			if response.Code != http.StatusOK {
				t.Fatalf("help status=%d", response.Code)
			}
			for _, expected := range []string{
				"endpoint is disabled", "real-client acceptance",
				`href="/help/mcp`, `class="mcp-help-content`,
				`bg-stone-100`, `aria-label="MCP connection guides"`,
			} {
				if !strings.Contains(response.Body.String(), expected) {
					t.Errorf("help page missing %q", expected)
				}
			}
			if response.Header().Get("Content-Security-Policy") != defaultSecurityPolicy {
				t.Fatal("public help relaxed CSP")
			}
			if strings.Contains(response.Body.String(), `.md#`) || strings.Contains(response.Body.String(), `.md"`) {
				t.Fatal("published help contains repository-relative Markdown links")
			}
		})
	}
}
