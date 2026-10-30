package reports

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/joewils/joeffl/internal/organizations"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
)

func TestReportRecoveryPreservesCompletedArtifactsAndReclaimsAbandonedJobs(t *testing.T) {
	fixture := newReportsFixture(t, 2)
	ctx := context.Background()
	run, err := fixture.service.RequestBoundBookReport(ctx, fixture.book.ID, "csv")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.claimReport(ctx, run.ID); err != nil {
		t.Fatal(err)
	}
	if err := fixture.service.RetryReport(ctx, run.ID); err == nil {
		t.Fatal("live report job was reclaimed")
	}
	stale := time.Now().Add(-11 * time.Minute).UTC().Format(time.RFC3339Nano)
	if _, err := fixture.store.DB().Exec(`UPDATE report_runs SET started_at = ? WHERE organization_id = ? AND id = ?`,
		stale, reportsOrganizationID, run.ID); err != nil {
		t.Fatal(err)
	}
	if err := fixture.service.RetryReport(ctx, run.ID); err != nil {
		t.Fatal(err)
	}
	artifact, err := fixture.service.ProcessReport(ctx, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.service.RetryReport(ctx, run.ID); err != nil {
		t.Fatal(err)
	}
	again, err := fixture.service.ReportArtifactByID(ctx, run.ID)
	if err != nil || string(again.Content) != string(artifact.Content) {
		t.Fatalf("completed artifact changed: %v", err)
	}
	otherService, err := NewService(fixture.store, reportsInspectorID, organizations.RoleGuest)
	if err != nil {
		t.Fatal(err)
	}
	if err := otherService.RetryReport(ctx, run.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("guest recovered report: %v", err)
	}
}

func TestFailedReportRecoveryAndBoundedAuditRedaction(t *testing.T) {
	fixture := newReportsFixture(t, 3)
	ctx := context.Background()
	run, err := fixture.service.RequestBoundBookReport(ctx, fixture.book.ID, "csv")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.claimReport(ctx, run.ID); err != nil {
		t.Fatal(err)
	}
	if err := fixture.service.failReport(ctx, run.ID, errors.New("generation interrupted")); err != nil {
		t.Fatal(err)
	}
	if err := fixture.service.RetryReport(ctx, run.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.ProcessReport(ctx, run.ID); err != nil {
		t.Fatal(err)
	}
	audit, err := fixture.service.CreateInventoryAudit(ctx, "Page audit", fixture.book.ID)
	if err != nil {
		t.Fatal(err)
	}
	guest, err := NewService(fixture.store, reportsInspectorID, organizations.RoleGuest)
	if err != nil {
		t.Fatal(err)
	}
	page, err := guest.InventoryAuditByID(ctx, audit.ID, platformdb.Page{Number: 1, Size: 1})
	if err != nil || len(page.Items) != 1 || page.TotalCount != 3 {
		t.Fatalf("audit page incorrect: %#v %v", page, err)
	}
	if page.Items[0].ExpectedLocationPath != "" || page.Items[0].ExpectedPossessionStatus != "" {
		t.Fatal("guest audit page exposed location/possession data")
	}
}
