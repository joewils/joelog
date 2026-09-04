package entitlements

import (
	"context"
	"database/sql"
	"fmt"
)

type Usage struct {
	LifetimeFirearmCount  int64
	DocumentBytes         int64
	ReservedDocumentBytes int64
}

type UsageDriftError struct {
	Stored Usage
	Actual Usage
}

func (err *UsageDriftError) Error() string {
	return fmt.Sprintf("organization usage drift: stored=%+v actual=%+v", err.Stored, err.Actual)
}

func CheckUsage(ctx context.Context, db *sql.DB, organizationID string) error {
	var stored, actual Usage
	err := db.QueryRowContext(ctx, `
		SELECT counters.lifetime_firearm_count,
		       counters.document_bytes,
		       counters.reserved_document_bytes,
		       (SELECT COUNT(*) FROM firearm_records WHERE organization_id = counters.organization_id),
		       (SELECT COALESCE(SUM(byte_size), 0) FROM documents WHERE organization_id = counters.organization_id AND deleted_at IS NULL),
		       (SELECT COALESCE(SUM(byte_size), 0) FROM document_storage_reservations WHERE organization_id = counters.organization_id)
		FROM organization_usage counters
		WHERE counters.organization_id = ?
	`, organizationID).Scan(
		&stored.LifetimeFirearmCount, &stored.DocumentBytes, &stored.ReservedDocumentBytes,
		&actual.LifetimeFirearmCount, &actual.DocumentBytes, &actual.ReservedDocumentBytes,
	)
	if err != nil {
		return fmt.Errorf("check organization usage: %w", err)
	}
	if stored != actual {
		return &UsageDriftError{Stored: stored, Actual: actual}
	}
	return nil
}
