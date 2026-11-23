package web

//go:generate go run ../../cmd/mcp-help-gen -docs ../../docs/mcp-clients -out templates/mcp_help_content.html

import (
	"html/template"
	"net/http"
)

type mcpHelpPageData struct {
	Title      string
	Client     string
	MCPEnabled bool
	DCREnabled bool
}

func registerMCPHelp(mux *http.ServeMux, templates *template.Template, mcpEnabled, dcrEnabled bool) {
	pages := []struct{ path, client, title string }{
		{"/help/mcp", "", "Connect an AI client"},
		{"/help/mcp/vscode", "vscode", "Connect VS Code / GitHub Copilot"},
		{"/help/mcp/chatgpt", "chatgpt", "Connect ChatGPT"},
		{"/help/mcp/gemini", "gemini", "Connect the consumer Gemini app"},
		{"/help/mcp/claude", "claude", "Connect Claude Desktop or web"},
	}
	for _, page := range pages {
		data := mcpHelpPageData{Title: page.title, Client: page.client, MCPEnabled: mcpEnabled, DCREnabled: mcpEnabled && dcrEnabled}
		mux.HandleFunc("GET "+page.path, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			if err := templates.ExecuteTemplate(w, "mcp_help", data); err != nil {
				http.Error(w, "unable to render connection help", http.StatusInternalServerError)
			}
		})
	}
}
