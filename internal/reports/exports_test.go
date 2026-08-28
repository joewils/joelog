package reports

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/joewils/joeffl/internal/inventory"
	"github.com/joewils/joeffl/internal/organizations"
)

func TestBoundBookTextFormatsMatchGoldenFixtures(t *testing.T) {
	export := goldenBoundBookExport()
	tests := []struct {
		format string
		file   string
	}{
		{"csv", "bound_book_v1.csv"}, {"json", "bound_book_v1.json"},
		{"xml", "bound_book_v1.xml"}, {"atf_ascii", "bound_book_v1.txt"},
	}
	for _, test := range tests {
		t.Run(test.format, func(t *testing.T) {
			content, _, _, err := encodeBoundBook(test.format, export)
			if err != nil {
				t.Fatalf("encode %s: %v", test.format, err)
			}
			golden, err := os.ReadFile(filepath.Join("testdata", test.file))
			if err != nil {
				t.Fatalf("read golden fixture: %v", err)
			}
			golden = append(bytes.TrimSuffix(golden, []byte{'\n'}), '\n')
			if !bytes.HasSuffix(content, []byte{'\n'}) || !bytes.Equal(content, golden) {
				t.Fatalf("%s export differs from golden\n--- got ---\n%s\n--- want ---\n%s", test.format, content, golden)
			}
		})
	}
}

func TestQueuedExportsReconcileWithCurrentRecordsAndLockArtifacts(t *testing.T) {
	fixture := newReportsFixture(t, 2)
	inventoryService, _ := inventory.NewService(fixture.store, reportsOwnerID, organizations.RoleOwner)
	corrected, err := inventoryService.Correct(context.Background(), inventory.CorrectionInput{
		RecordID: fixture.records[0].ID, Reason: "Corrected model for export fixture",
		SerialNumber: fixture.records[0].SerialNumber, Manufacturer: fixture.records[0].Manufacturer,
		Model: "Mark IV Target", Caliber: fixture.records[0].Caliber, FirearmType: fixture.records[0].FirearmType,
		AcquisitionDate: fixture.records[0].AcquisitionDate, AcquisitionContactID: fixture.contact.ID,
	})
	if err != nil {
		t.Fatalf("correct exported record: %v", err)
	}
	if _, err := inventoryService.Dispose(context.Background(), inventory.DispositionInput{
		RecordID: fixture.records[1].ID, DispositionDate: "2026-08-27", DispositionContactID: fixture.contact.ID,
	}); err != nil {
		t.Fatalf("dispose exported record: %v", err)
	}

	formats := []string{"csv", "json", "xml", "atf_ascii", "pdf"}
	for _, format := range formats {
		t.Run(format, func(t *testing.T) {
			run, err := fixture.service.RequestBoundBookReport(context.Background(), fixture.book.ID, format)
			if err != nil {
				t.Fatalf("request %s report: %v", format, err)
			}
			artifact, err := fixture.service.ProcessReport(context.Background(), run.ID)
			if err != nil {
				t.Fatalf("process %s report: %v", format, err)
			}
			if artifact.RowCount != 2 || artifact.FormatVersion != BoundBookFormatVersion || len(artifact.Content) == 0 {
				t.Fatalf("unexpected %s artifact: %#v", format, artifact.ReportRun)
			}
			digest := sha256.Sum256(artifact.Content)
			if !bytes.Equal(digest[:], artifact.SHA256) {
				t.Fatalf("stored %s digest does not match content", format)
			}
			assertExportReconciles(t, format, artifact.Content, corrected.ID)
			if _, err := fixture.store.DB().Exec(`
				UPDATE report_runs
				SET filename = 'mutated'
				WHERE organization_id = ? AND id = ?
			`, fixture.store.OrganizationID(), run.ID); err == nil {
				t.Fatal("expected MariaDB to reject completed artifact mutation")
			}
			var jobStatus string
			if err := fixture.store.DB().QueryRow(`
				SELECT status
				FROM jobs
				WHERE organization_id = ? AND id = ?
			`, fixture.store.OrganizationID(), run.ID).Scan(&jobStatus); err != nil || jobStatus != "completed" {
				t.Fatalf("expected completed report job, status=%q error=%v", jobStatus, err)
			}
		})
	}

	labels, err := fixture.service.RequestBarcodeLabels(context.Background(), fixture.book.ID)
	if err != nil {
		t.Fatalf("request barcode labels: %v", err)
	}
	labelArtifact, err := fixture.service.ProcessReport(context.Background(), labels.ID)
	if err != nil {
		t.Fatalf("process barcode labels: %v", err)
	}
	if !bytes.HasPrefix(labelArtifact.Content, []byte("%PDF")) || labelArtifact.RowCount != 2 {
		t.Fatalf("expected two-record barcode PDF, got %d bytes and %d rows", len(labelArtifact.Content), labelArtifact.RowCount)
	}
}

func TestStarterCanRequestOnlyCSVCollectionInventory(t *testing.T) {
	fixture := newReportsFixture(t, 1)
	if _, err := fixture.manager.Control().Exec(`UPDATE organization_subscriptions SET plan = 'starter' WHERE organization_id = ?`, fixture.store.OrganizationID()); err != nil {
		t.Fatalf("set Starter plan: %v", err)
	}
	if _, err := fixture.service.RequestCollectionInventoryReport(context.Background(), fixture.book.ID, "csv", false); err != nil {
		t.Fatalf("request Starter CSV inventory: %v", err)
	}
	if _, err := fixture.service.RequestCollectionInventoryReport(context.Background(), fixture.book.ID, "pdf", false); !errors.Is(err, ErrPlanUnavailable) {
		t.Fatalf("request Starter PDF error=%v, want plan denial", err)
	}
	if _, err := fixture.service.RequestBoundBookReport(context.Background(), fixture.book.ID, "csv"); !errors.Is(err, ErrPlanUnavailable) {
		t.Fatalf("request Starter bound book error=%v, want plan denial", err)
	}
}

func TestCollectionInventoryExportRequiresExplicitLocationOptIn(t *testing.T) {
	fixture := newReportsFixture(t, 1)
	inventoryService, err := inventory.NewService(fixture.store, reportsOwnerID, organizations.RoleOwner)
	if err != nil {
		t.Fatalf("create inventory service: %v", err)
	}
	location, err := inventoryService.CreateLocation(context.Background(), inventory.LocationInput{
		Name: "Home Vault", Kind: inventory.LocationPremises,
		AddressLine1: "45 Private Lane", City: "Austin", StateCode: "TX", PostalCode: "78701", CountryCode: "US",
	})
	if err != nil {
		t.Fatalf("create collection location: %v", err)
	}
	if _, err := inventoryService.ChangePossession(context.Background(), inventory.ChangePossessionInput{
		RecordID: fixture.records[0].ID, ExpectedVersion: 1,
		Status: inventory.PossessionStored, LocationID: location.ID,
	}); err != nil {
		t.Fatalf("store collection record: %v", err)
	}

	privateRun, err := fixture.service.RequestCollectionInventoryReport(context.Background(), fixture.book.ID, "csv", false)
	if err != nil {
		t.Fatalf("request private collection report: %v", err)
	}
	privateArtifact, err := fixture.service.ProcessReport(context.Background(), privateRun.ID)
	if err != nil {
		t.Fatalf("process private collection report: %v", err)
	}
	privateContent := string(privateArtifact.Content)
	if privateArtifact.FormatVersion != CollectionInventoryFormatVersion || privateArtifact.RowCount != 1 {
		t.Fatalf("unexpected private collection artifact: %#v", privateArtifact.ReportRun)
	}
	if strings.Contains(privateContent, "location_path") || strings.Contains(privateContent, "Home Vault") || strings.Contains(privateContent, "45 Private Lane") {
		t.Fatalf("default collection report disclosed location details: %s", privateContent)
	}

	locationRun, err := fixture.service.RequestCollectionInventoryReport(context.Background(), fixture.book.ID, "csv", true)
	if err != nil {
		t.Fatalf("request collection report with locations: %v", err)
	}
	locationArtifact, err := fixture.service.ProcessReport(context.Background(), locationRun.ID)
	if err != nil {
		t.Fatalf("process collection report with locations: %v", err)
	}
	locationContent := string(locationArtifact.Content)
	if !strings.Contains(locationContent, "location_path") || !strings.Contains(locationContent, "Home Vault") {
		t.Fatalf("opted-in collection report omitted location: %s", locationContent)
	}
	if strings.Contains(locationContent, "45 Private Lane") {
		t.Fatalf("collection report disclosed a location address: %s", locationContent)
	}
}

func assertExportReconciles(t *testing.T, format string, content []byte, correctedID string) {
	t.Helper()
	switch format {
	case "json":
		var export BoundBookExport
		if err := json.Unmarshal(content, &export); err != nil || len(export.Records) != 2 || export.Records[0].RecordID != correctedID || export.Records[0].Model != "Mark IV Target" || export.Records[0].CurrentVersion != 2 {
			t.Fatalf("JSON did not reconcile: export=%#v error=%v", export, err)
		}
	case "xml":
		var export BoundBookExport
		if err := xml.Unmarshal(content, &export); err != nil || len(export.Records) != 2 || export.Records[0].RecordID != correctedID {
			t.Fatalf("XML did not reconcile: export=%#v error=%v", export, err)
		}
	case "csv", "atf_ascii":
		text := string(content)
		if !strings.Contains(text, correctedID) || !strings.Contains(text, "Mark IV Target") || !strings.Contains(text, "disposed") {
			t.Fatalf("%s did not reconcile with current records: %s", format, text)
		}
	case "pdf":
		if !bytes.HasPrefix(content, []byte("%PDF")) || !bytes.Contains(content, []byte("Mark IV Target")) {
			t.Fatal("PDF did not contain expected current record")
		}
	}
}

func goldenBoundBookExport() BoundBookExport {
	return BoundBookExport{
		FormatVersion: BoundBookFormatVersion, BookID: "book-1", BookName: "Test Book",
		LicenseName: "Test License", LicenseNumber: "1-23-TEST",
		Records: []BoundBookRow{{
			RecordID: "record-1", RecordNumber: 7, CurrentVersion: 2, Status: "disposed",
			SerialNumber: "SN-001", Manufacturer: "Ruger", Model: "Mark IV", Caliber: ".22 LR", FirearmType: "Pistol",
			AcquisitionDate: "2026-08-01", AcquisitionContact: "Acme Transfers", AcquisitionFFL: "1-23-ACME",
			DispositionDate: "2026-08-20", DispositionContact: "Buyer Name",
		}},
	}
}
