package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestMCPBrowserLayoutsAndAccessibility(t *testing.T) {
	if os.Getenv("MCP_BROWSER_TEST") != "1" {
		t.Skip("set MCP_BROWSER_TEST=1 with the npm development dependencies and Chromium installed")
	}
	fixture := authenticatedTestServerWithMCP(t, false, true, true).(authenticatedBrowserServer)
	session, csrf := registerBrowserUser(t, fixture, "mcp-browser@example.test", "Browser Fixture")
	createBrowserOrganization(t, fixture, session, csrf, "Browser "+strings.Repeat("collection ", 10), "mcp-browser")
	callback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if _, err := w.Write([]byte("<!doctype html><title>Test callback</title><p>Returned</p>")); err != nil {
			t.Errorf("write OAuth callback: %v", err)
		}
	}))
	defer callback.Close()
	redirectURI := callback.URL + "/oauth/callback"
	body, err := json.Marshal(map[string]any{
		"client_name":                strings.Repeat("C", 160),
		"redirect_uris":              []string{redirectURI},
		"token_endpoint_auth_method": "none",
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/oauth/register", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	fixture.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("browser fixture registration: %d", response.Code)
	}
	var client struct {
		ID string `json:"client_id"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &client); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(strings.Repeat("v", 43)))
	query := url.Values{
		"client_id": {client.ID}, "redirect_uri": {redirectURI},
		"response_type": {"code"}, "scope": {"identity:read inventory:read"}, "state": {"browser-state"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(digest[:])},
		"code_challenge_method": {"S256"}, "resource": {"http://example.com/mcp"},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Host = "example.com"
		fixture.ServeHTTP(w, r)
	}))
	defer server.Close()
	config, err := json.Marshal(map[string]any{
		"baseURL": server.URL, "redirectURI": redirectURI, "authorization": "/oauth/authorize?" + query.Encode(),
		"cookies": []map[string]string{
			{"name": session.Name, "value": session.Value, "url": server.URL},
			{"name": csrf.Name, "value": csrf.Value, "url": server.URL},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, "node", "../../scripts/mcp-accessibility.mjs")
	command.Stdin = bytes.NewReader(config)
	command.Cancel = func() error { return command.Process.Signal(os.Interrupt) }
	command.WaitDelay = 5 * time.Second
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("MCP browser checks: %v\n%s", err, output)
	} else {
		t.Log(string(output))
	}
}
