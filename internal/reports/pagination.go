package reports

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	platformdb "github.com/joewils/joeffl/internal/platform/database"
)

type AuditMetadata struct {
	ID, ActorUserID, Action, SubjectType, SubjectID, OccurredAt string
}

func (service *Service) AuditMetadataPage(ctx context.Context, page platformdb.Page) ([]AuditMetadata, error) {
	if !service.canManageReports() {
		return nil, ErrForbidden
	}
	query, err := platformdb.PageQuery(`SELECT id, actor_user_id, action, subject_type, subject_id, occurred_at
		FROM audit_events WHERE organization_id = ? ORDER BY occurred_at DESC, id DESC`, page)
	if err != nil {
		return nil, err
	}
	rows, err := service.store.DB().QueryContext(ctx, query, service.store.OrganizationID())
	if err != nil {
		return nil, fmt.Errorf("page audit metadata: %w", err)
	}
	defer rows.Close()
	items := make([]AuditMetadata, 0)
	for rows.Next() {
		var item AuditMetadata
		if err := rows.Scan(&item.ID, &item.ActorUserID, &item.Action, &item.SubjectType, &item.SubjectID, &item.OccurredAt); err != nil {
			return nil, fmt.Errorf("scan audit metadata: %w", err)
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (service *Service) ReportStatus(ctx context.Context, reportID string) (ReportRun, error) {
	if !service.canManageReports() {
		return ReportRun{}, ErrForbidden
	}
	if _, err := canonicalUUID(reportID, "report ID"); err != nil {
		return ReportRun{}, err
	}
	var run ReportRun
	err := scanReportRun(service.store.DB().QueryRowContext(ctx, `
		SELECT reports.id, reports.report_kind, reports.format, reports.format_version,
		       reports.book_id, books.display_name, reports.status, reports.requested_at,
		       COALESCE(reports.completed_at, ''), COALESCE(reports.row_count, 0),
		       COALESCE(reports.filename, ''), COALESCE(reports.last_error, '')
		FROM report_runs reports JOIN bound_books books
		  ON books.organization_id = reports.organization_id AND books.id = reports.book_id
		WHERE reports.organization_id = ? AND reports.id = ?`,
		service.store.OrganizationID(), reportID), &run)
	if errors.Is(err, sql.ErrNoRows) {
		return ReportRun{}, ErrReportNotFound
	}
	if err != nil {
		return ReportRun{}, fmt.Errorf("load report status: %w", err)
	}
	return run, nil
}
