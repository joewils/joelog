package mcpserver

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/forms4473"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func testFormResponses() forms4473.Responses {
	answers := make(map[string]string)
	for _, q := range forms4473.CurrentDefinition.Questions {
		answers[q.ID] = "no"
	}
	answers["21.a"] = "yes"
	return forms4473.Responses{SectionB: forms4473.Transferee{FullName: "Sensitive Example", Address: "100 Main Street",
		City: "Austin", State: "TX", PostalCode: "78701", County: "Travis", ResidenceInCity: "yes", BirthDate: "1990-01-02",
		BirthPlace: "Texas", Sex: "non-binary", Height: "5 ft 8 in", Weight: "160 lb", Citizenship: "United States",
		SocialSecurity: "111-22-3333", Ethnicity: "Not Hispanic or Latino", Race: "Declined"}, Eligibility: answers,
		SectionD: forms4473.TransferorReview{TransferDate: "2026-10-01", TransactionType: "sale"}}
}

func TestSensitiveFormDraftWorkflowAndHandoff(t *testing.T) {
	f := newArtifactFixture(t)
	ctx := f.ctx
	input := formToolInput{OrganizationID: f.orgID, Responses: testFormResponses(), Firearms: []formFirearmInput{{FirearmID: f.firearmID}}, IdempotencyKey: "create-1"}
	// Participation in an enclosing receipt transaction must also roll back domain
	// records and immutable audit events; post-write reads must see the same tx.
	errRollback := errors.New("exercise rollback")
	err := platformdb.WithTransaction(ctx, f.manager.Control(), func(txctx context.Context, _ *sql.Tx) error {
		service, err := f.api.formService(txctx, f.orgID)
		if err != nil {
			return err
		}
		_, err = service.CreateDraft(txctx, forms4473.DraftInput{Responses: input.Responses, Firearms: []forms4473.FirearmSelection{{FirearmID: f.firearmID}}}, platformdb.Page{Number: 1, Size: 1})
		if err != nil {
			return err
		}
		return errRollback
	})
	if !errors.Is(err, errRollback) {
		t.Fatalf("rollback participation: %v", err)
	}
	var count int
	if err := f.manager.Control().QueryRow(`SELECT COUNT(*) FROM form_4473_records WHERE organization_id = ?`, f.orgID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("rollback count=%d err=%v", count, err)
	}
	created := f.api.formTool(ctx, "forms4473_create", input)
	if !created.OK {
		t.Fatalf("create draft: %#v", created)
	}
	id := created.Data.(map[string]any)["id"].(string)
	if _, ok := created.Data.(map[string]any)["responses"]; ok {
		t.Fatal("decrypted responses must not enter mutation receipts")
	}
	var receipts string
	if err := f.manager.Control().QueryRow(`SELECT CAST(result_json AS CHAR) FROM mcp_mutation_receipts WHERE organization_id = ? AND operation = 'forms4473_create'`, f.orgID).Scan(&receipts); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(receipts, "Sensitive Example") || strings.Contains(receipts, "111-22-3333") {
		t.Fatal("sensitive responses persisted unencrypted in mutation receipt")
	}
	replayed := f.api.formTool(ctx, "forms4473_create", input)
	if !replayed.OK || replayed.Data.(map[string]any)["id"] != id {
		t.Fatalf("idempotent create: %#v", replayed)
	}
	input.FormID, input.IdempotencyKey, input.ExpectedVersion = id, "save-1", 1
	input.Responses.SectionB.Address = "200 Main Street"
	if saved := f.api.formTool(ctx, "forms4473_save", input); !saved.OK {
		t.Fatalf("save: %#v", saved)
	}
	stale := input
	stale.IdempotencyKey = "save-stale"
	if result := f.api.formTool(ctx, "forms4473_save", stale); result.OK || result.Error.Code != "stale_version" {
		t.Fatalf("stale draft overwrote current version: %#v", result)
	}
	input.ExpectedVersion = 2
	read := f.api.formTool(ctx, "forms4473_get", formToolInput{OrganizationID: f.orgID, FormID: id, PageSize: 1})
	if !read.OK || read.Data.(map[string]any)["responses"].(forms4473.Responses).SectionB.Address != "200 Main Street" {
		t.Fatalf("read: %#v", read)
	}
	definition := f.api.formTool(ctx, "forms4473_definition", formToolInput{OrganizationID: f.orgID})
	if !definition.OK || definition.Data.(map[string]any)["approval_status"] != "draft" {
		t.Fatalf("definition: %#v", definition)
	}
	list := f.api.formTool(ctx, "forms4473_list", formToolInput{OrganizationID: f.orgID, PageSize: 1})
	if !list.OK || len(list.Data.(map[string]any)["items"].([]map[string]any)) != 1 {
		t.Fatalf("list: %#v", list)
	}
	for _, operation := range []string{"forms4473_handoff", "forms4473_correct"} {
		result := f.api.formTool(ctx, operation, formToolInput{OrganizationID: f.orgID, FormID: id})
		if !result.OK || result.Data.(map[string]any)["human_action_required"] != true {
			t.Fatalf("human boundary %s: %#v", operation, result)
		}
	}
	var signatures int
	if err := f.manager.Control().QueryRow(`SELECT COUNT(*) FROM form_4473_signatures WHERE organization_id = ? AND form_id = ?`, f.orgID, id).Scan(&signatures); err != nil || signatures != 0 {
		t.Fatalf("agent signed signatures=%d err=%v", signatures, err)
	}
	input.IdempotencyKey, input.NICS = "nics-premature", formNICSInput{Status: "proceed", TransactionNumber: "NICS-test", ContactedAt: "2026-10-01", ResponseAt: "2026-10-01"}
	if result := f.api.formTool(ctx, "forms4473_record_nics", input); result.OK {
		t.Fatal("NICS bypassed human transferee certification")
	}
	// Simulate the separately authenticated human website ceremony.
	service, err := f.api.formService(ctx, f.orgID)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.CertifyTransferee(ctx, id, input.Responses.SectionB.FullName); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"nics-1", "nics-2"} {
		input.IdempotencyKey = key
		if result := f.api.formTool(ctx, "forms4473_record_nics", input); !result.OK {
			t.Fatalf("record NICS: %#v", result)
		}
	}
	first, err := service.Get(ctx, id, platformdb.Page{Number: 1, Size: 1})
	if err != nil || len(first.NICSChecks) != 1 || len(first.Signatures) != 1 {
		t.Fatalf("bounded children: %#v err=%v", first, err)
	}
	second, err := service.Get(ctx, id, platformdb.Page{Number: 2, Size: 1})
	if err != nil || len(second.NICSChecks) != 1 || first.NICSChecks[0].ID == second.NICSChecks[0].ID {
		t.Fatalf("children next page: %#v err=%v", second, err)
	}
	upload := prepareArtifact(t, f, []byte("%PDF-1.7\nprivate supporting record"))
	upload.ContentBase64 = base64.StdEncoding.EncodeToString([]byte("%PDF-1.7\nprivate supporting record"))
	if result := f.api.artifactTool(ctx, "documents_upload_chunk", upload); !result.OK {
		t.Fatal("stage supporting document")
	}
	document := f.api.artifactTool(ctx, "documents_commit_upload", upload)
	if !document.OK {
		t.Fatalf("supporting upload: %#v", document)
	}
	input.DocumentID, input.IdempotencyKey = document.Data.(documentDTO).ID, "link-1"
	available := f.api.formTool(ctx, "forms4473_available_documents", formToolInput{OrganizationID: f.orgID, FormID: id, PageSize: 1})
	if !available.OK || len(available.Data.(map[string]any)["items"].([]map[string]any)) != 1 {
		t.Fatalf("available: %#v", available)
	}
	if result := f.api.formTool(ctx, "forms4473_link_document", input); !result.OK {
		t.Fatalf("link: %#v", result)
	}
	if result := f.api.formTool(ctx, "forms4473_void", formToolInput{OrganizationID: f.orgID, FormID: id, ExpectedVersion: 2, Reason: "Cancelled by customer", IdempotencyKey: "void-1"}); result.OK || result.Error.Code != "confirmation_required" {
		t.Fatalf("void lacked confirmation: %#v", result)
	}
	payload, _ := json.Marshal(map[string]any{"organization_id": f.orgID, "form_id": id, "reason": "Cancelled by customer", "expected_version": 2})
	confirmation := confirmationInput{OrganizationID: f.orgID, Operation: "forms4473_void", Input: payload}
	args, _ := json.Marshal(confirmation)
	_, prepared, err := f.api.prepareConfirmation(ctx, &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Arguments: args}}, confirmation)
	if err != nil || !prepared.OK {
		t.Fatalf("prepare void: %#v err=%v", prepared, err)
	}
	token := prepared.Data.(map[string]any)["confirmation"].(string)
	if result := f.api.formTool(ctx, "forms4473_void", formToolInput{OrganizationID: f.orgID, FormID: id, ExpectedVersion: 2, Reason: "Cancelled by customer", IdempotencyKey: "void-1", ConfirmationToken: token}); !result.OK {
		t.Fatalf("confirmed void: %#v", result)
	}
}

func TestFormSensitiveScopeRoleAndFeatureGates(t *testing.T) {
	f := newArtifactFixture(t)
	scopeless := *f.info
	scopeless.Scopes = []string{"inventory:read"}
	if result := f.api.formTool(artifactContext(&scopeless), "forms4473_list", formToolInput{OrganizationID: f.orgID}); result.OK {
		t.Fatal("form read without sensitive consent")
	}
	if result := f.api.formTool(f.ctx, "forms4473_get", formToolInput{OrganizationID: uuid.NewString(), FormID: uuid.NewString()}); result.OK {
		t.Fatal("cross-organization form access")
	}
	if _, err := f.manager.Control().Exec(`UPDATE memberships SET role = 'guest' WHERE organization_id = ? AND user_id = ?`, f.orgID, f.info.UserID); err != nil {
		t.Fatal(err)
	}
	if result := f.api.formTool(f.ctx, "forms4473_list", formToolInput{OrganizationID: f.orgID}); result.OK {
		t.Fatal("guest accessed sensitive forms")
	}
	f.api.dependencies.FormsEnabled = false
	if _, err := f.api.formService(f.ctx, f.orgID); err == nil {
		t.Fatal("disabled sensitive forms available")
	}
}

func TestFormToolRegistrationAndProtocolErrors(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		api := &Server{dependencies: Dependencies{FormsEnabled: enabled, MutationsEnabled: true, Form4473Key: bytes.Repeat([]byte{1}, 32)}}
		server := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "1"}, nil)
		api.registerFormTools(server)
		serverTransport, clientTransport := mcp.NewInMemoryTransports()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		serverSession, err := server.Connect(ctx, serverTransport, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer serverSession.Close()
		client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1"}, nil)
		session, err := client.Connect(ctx, clientTransport, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer session.Close()
		tools, err := session.ListTools(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !enabled && len(tools.Tools) != 0 {
			t.Fatal("disabled forms advertised")
		}
		for _, tool := range tools.Tools {
			if strings.Contains(tool.Name, "certify") || strings.Contains(tool.Name, "finalize") {
				t.Fatalf("autonomous legal attestation exposed: %s", tool.Name)
			}
		}
		if enabled {
			result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "forms4473_list", Arguments: map[string]any{"organization_id": uuid.NewString()}})
			if err != nil || !result.IsError {
				t.Fatalf("denial did not set MCP IsError: %#v err=%v", result, err)
			}
		}
	}
}
