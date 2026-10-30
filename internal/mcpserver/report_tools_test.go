package mcpserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/joewils/joeffl/internal/auditlog"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestSDKReportAndAuditWorkflows(t *testing.T) {
	f := newArtifactFixture(t)
	ctx := context.Background()
	scopes := []string{"identity:read", "reports:read", "reports:write", "audits:read", "audits:write"}
	grant, err := f.api.dependencies.OAuth.CreateGrant(ctx, f.info.UserID, scopes, []string{f.orgID})
	if err != nil {
		t.Fatal(err)
	}
	token := issueCollectionTestToken(t, f.api.dependencies.OAuth, f.info.UserID, grant.ID, "http://127.0.0.1:8765/callback")
	handler, err := New(f.api.dependencies)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	defer server.Close()
	httpClient := &http.Client{Transport: mcpTestTransport{token: token}}
	client := mcp.NewClient(&mcp.Implementation{Name: "workflow-test", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: server.URL + "/mcp", HTTPClient: httpClient}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	call := func(name string, args any, wantOK bool) toolEnvelope {
		t.Helper()
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(result.StructuredContent)
		if err != nil {
			t.Fatal(err)
		}
		var envelope toolEnvelope
		if err := json.Unmarshal(raw, &envelope); err != nil {
			t.Fatal(err)
		}
		if envelope.OK != wantOK || result.IsError == wantOK {
			t.Fatalf("%s: unexpected result: %s; content=%+v", name, raw, result.Content)
		}
		return envelope
	}
	access := call("current_access", map[string]any{}, true).Data.(map[string]any)
	if access["email_verified"] != true || access["mfa_enabled"] != false {
		t.Fatalf("safe account status: %#v", access)
	}
	request := mutationInput[reportActionInput]{OrganizationID: f.orgID, IdempotencyKey: "report-1",
		Input: reportActionInput{BookID: f.bookID, Kind: "collection_inventory", Format: "csv"}}
	queued := call("report_request", request, true).Data.(map[string]any)
	id := queued["id"].(string)
	var actor, recordedGrant, recordedClient, correlation string
	if err := f.manager.Control().QueryRow(`SELECT actor_user_id,
		JSON_UNQUOTE(JSON_EXTRACT(payload, '$._delegation.grant_id')),
		JSON_UNQUOTE(JSON_EXTRACT(payload, '$._delegation.client_id')),
		JSON_UNQUOTE(JSON_EXTRACT(payload, '$._delegation.request_id'))
		FROM audit_events WHERE organization_id = ? AND action = 'report.requested' AND subject_id = ?`,
		f.orgID, id).Scan(&actor, &recordedGrant, &recordedClient, &correlation); err != nil {
		t.Fatal(err)
	}
	if actor != f.info.UserID || recordedGrant != grant.ID || recordedClient != f.api.dependencies.OAuth.ClientID() || correlation == "" {
		t.Fatal("delegation replaced the user identity or lost audit correlation")
	}
	if replay := call("report_request", request, true).Data.(map[string]any); replay["id"] != id {
		t.Fatal("report retry created another job")
	}
	request.Input.Format = "pdf"
	if conflict := call("report_request", request, false); conflict.Error.Code != "idempotency_conflict" {
		t.Fatalf("changed report input reused receipt: %#v", conflict)
	}
	report := reportReadInput{OrganizationID: f.orgID, ReportID: id}
	if generated := call("report_generate", report, true).Data.(map[string]any); generated["status"] != "completed" {
		t.Fatalf("report not completed: %#v", generated)
	}
	call("report_generate", report, true)
	report.Length = 256 << 10
	download := call("report_download", report, true).Data.(map[string]any)
	content, err := base64.StdEncoding.DecodeString(download["base64"].(string))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(content)
	if download["sha256"] != hex.EncodeToString(digest[:]) || download["eof"] != true {
		t.Fatal("chunk integrity or completion mismatch")
	}
	response, err := httpClient.Get(server.URL + "/mcp/reports/" + f.orgID + "/" + id)
	if err != nil {
		t.Fatal(err)
	}
	binary, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK || !bytes.Equal(binary, content) {
		t.Fatalf("binary report differs: status=%d err=%v", response.StatusCode, err)
	}
	audit := mutationInput[reportActionInput]{OrganizationID: f.orgID, IdempotencyKey: "audit-1", Input: reportActionInput{BookID: f.bookID, Name: "Physical count"}}
	created := call("audit_create", audit, true).Data.(map[string]any)
	auditID := created["id"].(string)
	audit.Input = reportActionInput{AuditID: auditID, FirearmID: f.firearmID}
	for _, operation := range []string{"audit_item_not_located", "audit_item_reset", "audit_item_found"} {
		audit.IdempotencyKey = operation
		call(operation, audit, true)
	}
	audit.Input, audit.IdempotencyKey = reportActionInput{AuditID: auditID}, "complete-1"
	if denied := call("audit_complete", audit, false); denied.Error.Code != "confirmation_required" {
		t.Fatalf("unconfirmed audit completion: %#v", denied)
	}
	// Sparse confirmation input must match the typed mutation's default fields.
	prepared := call("prepare_confirmation", map[string]any{"organization_id": f.orgID, "operation": "audit_complete",
		"input": map[string]any{"audit_id": auditID}}, true).Data.(map[string]any)
	audit.Confirmation = prepared["confirmation"].(string)
	completed := call("audit_complete", audit, true).Data.(map[string]any)
	if completed["status"] != "completed" || completed["found_count"] != float64(1) {
		t.Fatalf("incorrect audit completion: %#v", completed)
	}
	call("audit_complete", audit, true)
	audit.IdempotencyKey = "complete-again"
	call("audit_complete", audit, false)
	audit.Input, audit.IdempotencyKey = reportActionInput{AuditID: auditID, FirearmID: f.firearmID}, "frozen"
	call("audit_item_reset", audit, false)
	if _, err := auditlog.Verify(ctx, f.manager.Control(), f.orgID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.manager.Control().Exec(`UPDATE organization_subscriptions SET plan = 'starter' WHERE organization_id = ?`, f.orgID); err != nil {
		t.Fatal(err)
	}
	call("report_download", report, true) // Starter retains CSV collection reports.
	call("audit_detail", collectionReadInput{OrganizationID: f.orgID, AuditID: auditID}, true)
	audit.Input, audit.IdempotencyKey = reportActionInput{BookID: f.bookID, Name: "After downgrade"}, "downgraded"
	call("audit_create", audit, true) // Physical audits remain available on Starter.
	request.IdempotencyKey = "downgraded-report"
	call("report_request", request, false)
	if err := f.api.dependencies.OAuth.RevokeGrant(ctx, f.info.UserID, grant.ID); err != nil {
		t.Fatal(err)
	}
	response, err = httpClient.Get(server.URL + "/mcp/reports/" + f.orgID + "/" + id)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked bearer downloaded report: %d", response.StatusCode)
	}
}
