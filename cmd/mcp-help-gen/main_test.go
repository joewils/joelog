package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateReviewedMCPGuides(t *testing.T) {
	output := filepath.Join(t.TempDir(), "mcp_help.html")
	if err := generate("../../docs/mcp-clients", output, false); err != nil {
		t.Fatal(err)
	}
	if err := generate("../../docs/mcp-clients", output, true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		`mcp_help_content_hub`, `mcp_help_content_vscode`, `mcp_help_content_chatgpt`,
		`mcp_help_content_gemini`, `mcp_help_content_claude`,
		`href="/help/mcp#disconnect-and-verify"`, `id="before-connecting"`,
		`href="/account/connections"`, `mcpServers`, `Consumer Gemini`,
		`class="mcp-help-table" role="region"`, `tabindex="0"`, `<pre tabindex="0"`,
	} {
		if !strings.Contains(string(data), expected) {
			t.Errorf("generated guide missing %q", expected)
		}
	}
	if err := os.WriteFile(output, []byte("stale"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := generate("../../docs/mcp-clients", output, true); err == nil {
		t.Fatal("stale generated help was not detected")
	}
}
