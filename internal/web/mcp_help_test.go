package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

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
