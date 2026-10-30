package organizations

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/entitlements"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
)

var (
	ErrForbidden         = errors.New("organization access denied")
	ErrInvitationExists  = errors.New("a pending invitation already exists")
	ErrInvalidInvitation = errors.New("invitation is invalid or expired")
	ErrMemberNotFound    = errors.New("organization member not found")
)

type InviteInput struct {
	ActorUserID    string
	OrganizationID string
	Email          string
	Role           Role
}

type Invitation struct {
	ID             string
	OrganizationID string
	Email          string
	Role           Role
	Token          string
	ExpiresAt      time.Time
}

type Membership struct {
	OrganizationID string
	UserID         string
	Role           Role
}

type Member struct {
	UserID      string
	Email       string
	DisplayName string
	Role        Role
}

type PendingInvitation struct {
	ID        string
	Email     string
	Role      Role
	ExpiresAt string
}

type Team struct {
	OrganizationID   string
	OrganizationName string
	Members          []Member
	Invitations      []PendingInvitation
}

type collaborationOptions struct {
	invitationTTL time.Duration
	random        io.Reader
	now           func() time.Time
}

type CollaborationService struct {
	db            *sql.DB
	invitationTTL time.Duration
	random        io.Reader
	now           func() time.Time
}

var ErrPlanUnavailable = errors.New("collaboration requires a Collector Plus plan")

func NewCollaborationService(db *sql.DB) *CollaborationService {
	return newCollaborationService(db, collaborationOptions{
		invitationTTL: 7 * 24 * time.Hour,
		random:        rand.Reader,
		now:           time.Now,
	})
}

func newCollaborationService(db *sql.DB, options collaborationOptions) *CollaborationService {
	return &CollaborationService{
		db:            db,
		invitationTTL: options.invitationTTL,
		random:        options.random,
		now:           options.now,
	}
}

func (service *CollaborationService) Invite(ctx context.Context, input InviteInput) (Invitation, error) {
	if err := validateUserID(input.ActorUserID); err != nil {
		return Invitation{}, err
	}
	if err := validateOrganizationID(input.OrganizationID); err != nil {
		return Invitation{}, err
	}
	if !validInviteRole(input.Role) {
		return Invitation{}, errors.New("invitation role is invalid")
	}
	email, err := normalizeInviteEmail(input.Email)
	if err != nil {
		return Invitation{}, err
	}

	tx, commit, rollback, err := platformdb.BeginTransaction(ctx, service.db, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Invitation{}, fmt.Errorf("begin invitation transaction: %w", err)
	}
	defer rollback()
	actorRole, err := membershipRoleForUpdate(ctx, tx, input.OrganizationID, input.ActorUserID)
	if err != nil || !actorRole.CanManageMembers() {
		return Invitation{}, ErrForbidden
	}
	plan, err := entitlements.LoadForUpdate(ctx, tx, input.OrganizationID, service.now())
	if err != nil {
		return Invitation{}, err
	}
	if !plan.CanCollaborate {
		return Invitation{}, ErrPlanUnavailable
	}

	var existingMember int
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM memberships m
			JOIN users u ON u.id = m.user_id
			WHERE m.organization_id = ? AND u.email = ?
		)
	`, input.OrganizationID, email).Scan(&existingMember); err != nil {
		return Invitation{}, fmt.Errorf("check existing member: %w", err)
	}
	if existingMember == 1 {
		return Invitation{}, errors.New("user is already an organization member")
	}
	now := service.now().UTC()
	if _, err := tx.ExecContext(ctx, `
		UPDATE invitations
		SET revoked_at = ?
		WHERE organization_id = ?
		  AND email = ?
		  AND accepted_at IS NULL
		  AND revoked_at IS NULL
		  AND expires_at <= ?
	`, formatDatabaseTime(now), input.OrganizationID, email, formatDatabaseTime(now)); err != nil {
		return Invitation{}, fmt.Errorf("expire previous invitations: %w", err)
	}

	rawToken := make([]byte, 32)
	if _, err := io.ReadFull(service.random, rawToken); err != nil {
		return Invitation{}, fmt.Errorf("generate invitation token: %w", err)
	}
	digest := sha256.Sum256(rawToken)
	id, err := uuid.NewV7()
	if err != nil {
		return Invitation{}, fmt.Errorf("generate invitation ID: %w", err)
	}
	expiresAt := now.Add(service.invitationTTL)
	invitation := Invitation{
		ID:             id.String(),
		OrganizationID: input.OrganizationID,
		Email:          email,
		Role:           input.Role,
		Token:          base64.RawURLEncoding.EncodeToString(rawToken),
		ExpiresAt:      expiresAt,
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO invitations (id, organization_id, email, role, token_digest, invited_by_user_id, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, invitation.ID, invitation.OrganizationID, invitation.Email, invitation.Role, digest[:], input.ActorUserID, formatDatabaseTime(expiresAt), formatDatabaseTime(now)); err != nil {
		if isDuplicateKey(err) {
			return Invitation{}, ErrInvitationExists
		}
		return Invitation{}, fmt.Errorf("create invitation: %w", err)
	}
	if err := commit(); err != nil {
		return Invitation{}, fmt.Errorf("commit invitation: %w", err)
	}
	return invitation, nil
}

func (service *CollaborationService) Accept(ctx context.Context, token, userID string) (Membership, error) {
	return service.accept(ctx, token, userID, "")
}

func (service *CollaborationService) AcceptForOrganization(ctx context.Context, token, userID, organizationID string) (Membership, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return Membership{}, err
	}
	return service.accept(ctx, token, userID, organizationID)
}

func (service *CollaborationService) accept(ctx context.Context, token, userID, expectedOrganizationID string) (Membership, error) {
	if err := validateUserID(userID); err != nil {
		return Membership{}, err
	}
	digest, err := invitationDigest(token)
	if err != nil {
		return Membership{}, ErrInvalidInvitation
	}

	tx, commit, rollback, err := platformdb.BeginTransaction(ctx, service.db, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Membership{}, fmt.Errorf("begin invitation acceptance: %w", err)
	}
	defer rollback()

	now := service.now().UTC()
	rows, err := tx.QueryContext(ctx, `
		SELECT id, organization_id, email, role,
		       accepted_at IS NULL AND revoked_at IS NULL AND expires_at > ?
		FROM invitations
		WHERE token_digest = ?
		ORDER BY organization_id, id
		LIMIT 2
		FOR UPDATE
	`, formatDatabaseTime(now), digest)
	if err != nil {
		return Membership{}, fmt.Errorf("load invitation: %w", err)
	}
	type invitationMatch struct {
		id             string
		organizationID string
		email          string
		role           Role
		active         int
	}
	var matches []invitationMatch
	for rows.Next() {
		var match invitationMatch
		if err := rows.Scan(&match.id, &match.organizationID, &match.email, &match.role, &match.active); err != nil {
			rows.Close()
			return Membership{}, fmt.Errorf("scan invitation: %w", err)
		}
		matches = append(matches, match)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return Membership{}, fmt.Errorf("iterate invitations: %w", err)
	}
	if err := rows.Close(); err != nil {
		return Membership{}, fmt.Errorf("close invitations: %w", err)
	}
	if len(matches) != 1 || matches[0].active != 1 {
		return Membership{}, ErrInvalidInvitation
	}
	match := matches[0]
	if expectedOrganizationID != "" && match.organizationID != expectedOrganizationID {
		return Membership{}, ErrInvalidInvitation
	}

	var userEmail string
	if err := tx.QueryRowContext(ctx, `SELECT email FROM users WHERE id = ?`, userID).Scan(&userEmail); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Membership{}, ErrInvalidInvitation
		}
		return Membership{}, fmt.Errorf("load invited user: %w", err)
	}
	if !strings.EqualFold(userEmail, match.email) {
		return Membership{}, ErrInvalidInvitation
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO memberships (organization_id, user_id, role, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?)
	`, match.organizationID, userID, match.role, formatDatabaseTime(now), formatDatabaseTime(now)); err != nil {
		return Membership{}, ErrInvalidInvitation
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE invitations
		SET accepted_at = ?
		WHERE organization_id = ? AND id = ? AND accepted_at IS NULL AND revoked_at IS NULL
	`, formatDatabaseTime(now), match.organizationID, match.id)
	if err != nil {
		return Membership{}, fmt.Errorf("accept invitation: %w", err)
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil || rowsAffected != 1 {
		return Membership{}, ErrInvalidInvitation
	}
	if err := commit(); err != nil {
		return Membership{}, fmt.Errorf("commit invitation acceptance: %w", err)
	}
	return Membership{OrganizationID: match.organizationID, UserID: userID, Role: match.role}, nil
}

func (service *CollaborationService) RevokeInvitation(ctx context.Context, actorUserID, organizationID, invitationID string) error {
	if err := validateUserID(actorUserID); err != nil {
		return err
	}
	if err := validateOrganizationID(organizationID); err != nil {
		return err
	}
	if _, err := uuid.Parse(invitationID); err != nil {
		return errors.New("invitation ID must be a UUID")
	}

	tx, commit, rollback, err := platformdb.BeginTransaction(ctx, service.db, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin invitation revocation: %w", err)
	}
	defer rollback()
	actorRole, err := membershipRoleForUpdate(ctx, tx, organizationID, actorUserID)
	if err != nil || !actorRole.CanManageMembers() {
		return ErrForbidden
	}
	var lockedInvitationID string
	err = tx.QueryRowContext(ctx, `
		SELECT id FROM invitations
		WHERE organization_id = ? AND id = ? AND accepted_at IS NULL AND revoked_at IS NULL
		FOR UPDATE
	`, organizationID, invitationID).Scan(&lockedInvitationID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrInvalidInvitation
	}
	if err != nil {
		return fmt.Errorf("lock invitation: %w", err)
	}
	result, err := tx.ExecContext(ctx, `
		UPDATE invitations
		SET revoked_at = ?
		WHERE id = ? AND organization_id = ? AND accepted_at IS NULL AND revoked_at IS NULL
	`, formatDatabaseTime(service.now()), invitationID, organizationID)
	if err != nil {
		return fmt.Errorf("revoke invitation: %w", err)
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil || rowsAffected != 1 {
		return ErrInvalidInvitation
	}
	return commit()
}

func (service *CollaborationService) RemoveMember(ctx context.Context, actorUserID, organizationID, memberUserID string) error {
	if err := validateUserID(actorUserID); err != nil {
		return err
	}
	if err := validateUserID(memberUserID); err != nil {
		return err
	}
	if err := validateOrganizationID(organizationID); err != nil {
		return err
	}

	tx, commit, rollback, err := platformdb.BeginTransaction(ctx, service.db, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin member removal: %w", err)
	}
	defer rollback()
	actorRole, err := membershipRoleForUpdate(ctx, tx, organizationID, actorUserID)
	if err != nil || !actorRole.CanManageMembers() {
		return ErrForbidden
	}
	targetRole, err := membershipRoleForUpdate(ctx, tx, organizationID, memberUserID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrMemberNotFound
	}
	if err != nil {
		return fmt.Errorf("load target membership: %w", err)
	}
	if !actorRole.CanRemove(targetRole) {
		return ErrForbidden
	}
	result, err := tx.ExecContext(ctx, `DELETE FROM memberships WHERE organization_id = ? AND user_id = ?`, organizationID, memberUserID)
	if err != nil {
		return fmt.Errorf("remove member: %w", err)
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil || rowsAffected != 1 {
		return ErrMemberNotFound
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE user_id = ?
	`, service.now().UTC().Unix(), memberUserID); err != nil {
		return fmt.Errorf("revoke removed member sessions: %w", err)
	}
	if err := commit(); err != nil {
		return fmt.Errorf("commit member removal: %w", err)
	}
	return nil
}

func (service *CollaborationService) Team(ctx context.Context, actorUserID, organizationID string, pages ...platformdb.Page) (Team, error) {
	if err := validateUserID(actorUserID); err != nil {
		return Team{}, err
	}
	if err := validateOrganizationID(organizationID); err != nil {
		return Team{}, err
	}

	tx, err := service.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
	if err != nil {
		return Team{}, fmt.Errorf("begin team query: %w", err)
	}
	defer tx.Rollback()
	actorRole, err := membershipRole(ctx, tx, organizationID, actorUserID)
	if err != nil || !actorRole.CanManageMembers() {
		return Team{}, ErrForbidden
	}

	team := Team{OrganizationID: organizationID}
	if err := tx.QueryRowContext(ctx, `SELECT display_name FROM organizations WHERE id = ? AND status = 'active'`, organizationID).Scan(&team.OrganizationName); err != nil {
		return Team{}, fmt.Errorf("load team organization: %w", err)
	}
	// Demo auto-shared members are hidden from everyone but themselves.
	memberQuery, err := platformdb.PageQuery(`
		SELECT u.id, u.email, u.display_name, m.role
		FROM memberships m
		JOIN users u ON u.id = m.user_id
		WHERE m.organization_id = ? AND (m.auto_shared = 0 OR m.user_id = ?)
		ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 WHEN 'collaborator' THEN 2 ELSE 3 END,
		         u.display_name COLLATE utf8mb4_unicode_ci, u.id
	`, pages...)
	if err != nil {
		return Team{}, err
	}
	members, err := tx.QueryContext(ctx, memberQuery, organizationID, actorUserID)
	if err != nil {
		return Team{}, fmt.Errorf("list team members: %w", err)
	}
	for members.Next() {
		var member Member
		if err := members.Scan(&member.UserID, &member.Email, &member.DisplayName, &member.Role); err != nil {
			members.Close()
			return Team{}, fmt.Errorf("scan team member: %w", err)
		}
		team.Members = append(team.Members, member)
	}
	if err := members.Err(); err != nil {
		members.Close()
		return Team{}, fmt.Errorf("iterate team members: %w", err)
	}
	if err := members.Close(); err != nil {
		return Team{}, fmt.Errorf("close team members: %w", err)
	}

	invitationQuery, err := platformdb.PageQuery(`
		SELECT id, email, role, expires_at
		FROM invitations
		WHERE organization_id = ?
		  AND accepted_at IS NULL
		  AND revoked_at IS NULL
		  AND expires_at > ?
		ORDER BY email, id
	`, pages...)
	if err != nil {
		return Team{}, err
	}
	invitations, err := tx.QueryContext(ctx, invitationQuery, organizationID, formatDatabaseTime(service.now()))
	if err != nil {
		return Team{}, fmt.Errorf("list pending invitations: %w", err)
	}
	for invitations.Next() {
		var invitation PendingInvitation
		if err := invitations.Scan(&invitation.ID, &invitation.Email, &invitation.Role, &invitation.ExpiresAt); err != nil {
			invitations.Close()
			return Team{}, fmt.Errorf("scan pending invitation: %w", err)
		}
		team.Invitations = append(team.Invitations, invitation)
	}
	if err := invitations.Err(); err != nil {
		invitations.Close()
		return Team{}, fmt.Errorf("iterate pending invitations: %w", err)
	}
	if err := invitations.Close(); err != nil {
		return Team{}, fmt.Errorf("close pending invitations: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Team{}, fmt.Errorf("complete team query: %w", err)
	}
	return team, nil
}

func membershipRole(ctx context.Context, query interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, organizationID, userID string) (Role, error) {
	var role Role
	err := query.QueryRowContext(ctx, `
		SELECT m.role
		FROM memberships m
		JOIN organizations o ON o.id = m.organization_id
		WHERE m.organization_id = ? AND m.user_id = ? AND o.status = 'active'
	`, organizationID, userID).Scan(&role)
	return role, err
}

func membershipRoleForUpdate(ctx context.Context, tx *sql.Tx, organizationID, userID string) (Role, error) {
	var role Role
	err := tx.QueryRowContext(ctx, `
		SELECT m.role
		FROM memberships m
		JOIN organizations o ON o.id = m.organization_id
		WHERE m.organization_id = ? AND m.user_id = ? AND o.status = 'active'
		FOR UPDATE
	`, organizationID, userID).Scan(&role)
	return role, err
}

func isDuplicateKey(err error) bool {
	var mysqlError *mysql.MySQLError
	return errors.As(err, &mysqlError) && mysqlError.Number == 1062
}

func invitationDigest(token string) ([]byte, error) {
	rawToken, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(rawToken) != 32 {
		return nil, ErrInvalidInvitation
	}
	digest := sha256.Sum256(rawToken)
	return digest[:], nil
}

func normalizeInviteEmail(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 254 {
		return "", errors.New("invitation email is invalid")
	}
	address, err := mail.ParseAddress(value)
	if err != nil || !strings.EqualFold(address.Address, value) {
		return "", errors.New("invitation email is invalid")
	}
	return strings.ToLower(address.Address), nil
}

func validateOrganizationID(value string) error {
	parsed, err := uuid.Parse(value)
	if err != nil || parsed.String() != value {
		return errors.New("organization ID must be a canonical UUID")
	}
	return nil
}
