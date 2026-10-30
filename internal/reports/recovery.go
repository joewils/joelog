package reports

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

var ErrReportRunning = errors.New("report is currently running; retry after its lease expires")

// RetryReport recovers failed or abandoned jobs without changing completed artifacts.
func (service *Service) RetryReport(ctx context.Context, reportID string) error {
	if !service.canManageReports() {
		return ErrForbidden
	}
	if _, err := canonicalUUID(reportID, "report ID"); err != nil {
		return err
	}
	tx, commit, rollback, err := service.beginTx(ctx)
	if err != nil {
		return fmt.Errorf("begin report recovery: %w", err)
	}
	defer rollback()
	var status, started string
	if err := tx.QueryRowContext(ctx, `SELECT status, COALESCE(started_at, '')
		FROM report_runs WHERE organization_id = ? AND id = ? FOR UPDATE`,
		service.store.OrganizationID(), reportID).Scan(&status, &started); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrReportNotFound
		}
		return fmt.Errorf("load report recovery state: %w", err)
	}
	if status == "pending" || status == "completed" {
		return nil
	}
	if status == "running" {
		at, err := time.Parse(time.RFC3339Nano, started)
		if err != nil || service.now().Sub(at) < 10*time.Minute {
			return ErrReportRunning
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE report_runs SET status = 'pending', started_at = NULL, completed_at = NULL, last_error = NULL
		WHERE organization_id = ? AND id = ? AND status IN ('failed', 'running')`,
		service.store.OrganizationID(), reportID); err != nil {
		return fmt.Errorf("recover report state: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE jobs SET status = 'pending', locked_at = NULL, completed_at = NULL,
		last_error = NULL, updated_at = ? WHERE organization_id = ? AND id = ? AND status IN ('failed', 'running')`,
		service.now().UTC().Format(time.RFC3339Nano), service.store.OrganizationID(), reportID); err != nil {
		return fmt.Errorf("recover report job: %w", err)
	}
	if err := service.appendAudit(ctx, tx, "report.retried", "report", reportID, map[string]string{"previous_status": status}); err != nil {
		return err
	}
	return commit()
}
