package reports

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/auditlog"
	"github.com/joewils/joeffl/internal/organizations"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
)

var (
	ErrForbidden         = errors.New("reports access denied")
	ErrAuditNotFound     = errors.New("inventory audit not found")
	ErrAuditClosed       = errors.New("inventory audit is completed")
	ErrAuditItemNotFound = errors.New("inventory audit item not found")
	ErrReportNotFound    = errors.New("report not found")
	ErrPlanUnavailable   = errors.New("report requires a Collector plan")
	ErrGrantNotFound     = errors.New("inspector grant not found")
	ErrNoActiveGrant     = errors.New("no active inspector grant")
)

type Service struct {
	store   *platformdb.TenantStore
	actorID string
	role    organizations.Role
	now     func() time.Time
}

func NewService(store *platformdb.TenantStore, actorID string, role organizations.Role) (*Service, error) {
	if store == nil {
		return nil, errors.New("tenant store must not be nil")
	}
	parsedActorID, err := uuid.Parse(actorID)
	if err != nil || parsedActorID.String() != actorID {
		return nil, errors.New("actor ID must be a canonical UUID")
	}
	switch role {
	case organizations.RoleOwner, organizations.RoleAdmin, organizations.RoleCollaborator,
		organizations.RoleGuest, organizations.RoleInspector:
	default:
		return nil, errors.New("actor role is invalid")
	}
	return &Service{store: store, actorID: actorID, role: role, now: time.Now}, nil
}

func (service *Service) canManageReports() bool {
	return service.role == organizations.RoleOwner || service.role == organizations.RoleAdmin
}

func (service *Service) beginTx(ctx context.Context) (*sql.Tx, func() error, func() error, error) {
	return platformdb.BeginTransaction(ctx, service.store.DB(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
}

func (service *Service) appendAudit(ctx context.Context, tx *sql.Tx, action, subjectType, subjectID string, payload any) error {
	return auditlog.Append(ctx, tx, auditlog.Entry{
		OrganizationID: service.store.OrganizationID(), ActorUserID: service.actorID, Action: action, SubjectType: subjectType,
		SubjectID: subjectID, Payload: payload, OccurredAt: service.now(),
	})
}

func canonicalUUID(value, field string) (string, error) {
	parsed, err := uuid.Parse(value)
	if err != nil || parsed.String() != value {
		return "", errors.New(field + " must be a canonical UUID")
	}
	return value, nil
}
