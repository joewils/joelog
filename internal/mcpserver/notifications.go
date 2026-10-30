package mcpserver

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/joewils/joeffl/internal/organizations"
	platformdb "github.com/joewils/joeffl/internal/platform/database"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type invitationNotification struct {
	Recipient string `json:"recipient"`
	URL       string `json:"url"`
}

func (s *Server) notificationCipher() (cipher.AEAD, error) {
	if len(s.dependencies.Form4473Key) != 32 {
		return nil, errors.New("invitation notifications require a persistent 32-byte encryption key")
	}
	material := append([]byte("joelog:mcp:invitation-outbox:v1\x00"), s.dependencies.Form4473Key...)
	key := sha256.Sum256(material)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (s *Server) enqueueInvitation(ctx context.Context, invitation organizations.Invitation) error {
	if s.dependencies.Mailer == nil || s.dependencies.DB == nil {
		return errors.New("invitation email delivery is unavailable")
	}
	base := strings.TrimRight(s.dependencies.PublicBaseURL, "/")
	if base == "" {
		base = s.dependencies.OAuth.Issuer()
	}
	parsed, err := url.Parse(base)
	if err != nil || parsed.Host == "" || parsed.Scheme != "https" && parsed.Scheme != "http" {
		return errors.New("invitation public base URL is invalid")
	}
	aead, err := s.notificationCipher()
	if err != nil {
		return err
	}
	payload, err := json.Marshal(invitationNotification{
		Recipient: invitation.Email, URL: base + "/invitations/" + invitation.Token,
	})
	if err != nil {
		return err
	}
	id := uuid.NewString()
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	encrypted := aead.Seal(nonce, nonce, payload, []byte(id))
	tx, commit, rollback, err := platformdb.BeginTransaction(ctx, s.dependencies.DB, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer rollback()
	_, err = tx.ExecContext(ctx, `
		INSERT INTO mcp_notification_outbox
		    (id, organization_id, invitation_id, encrypted_payload, available_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, id, invitation.OrganizationID, invitation.ID, encrypted, time.Now().Unix(), invitation.ExpiresAt.Unix())
	if err != nil {
		return err
	}
	return commit()
}

// RunNotificationOutbox retries durable invitation delivery until cancellation.
// Mailer.Send must not log message bodies (they contain invitation capabilities).
// SMTP cannot guarantee exactly-once delivery across a crash after acceptance;
// any repeated email contains the same single-use invitation, never a new one.
func (s *Server) RunNotificationOutbox(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		for range 25 {
			processed, err := s.deliverNotification(ctx)
			if err != nil {
				if ctx.Err() == nil {
					s.notificationWarning(ctx, "Invitation notification worker failed", "error_type", fmt.Sprintf("%T", err))
				}
				break
			}
			if !processed {
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) deliverNotification(ctx context.Context) (bool, error) {
	if s.dependencies.DB == nil || s.dependencies.Mailer == nil {
		return false, errors.New("invitation email delivery is unavailable")
	}
	aead, err := s.notificationCipher()
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	processed := false
	err = platformdb.WithTransaction(ctx, s.dependencies.DB, func(ctx context.Context, tx *sql.Tx) error {
		var id, orgID, invitationID string
		var encrypted []byte
		var attempts int
		var expires int64
		err := tx.QueryRowContext(ctx, `
			SELECT id, organization_id, invitation_id, encrypted_payload, attempts, expires_at
			FROM mcp_notification_outbox
			WHERE state = 'pending' AND available_at <= ?
			ORDER BY available_at, id LIMIT 1 FOR UPDATE SKIP LOCKED
		`, time.Now().Unix()).Scan(&id, &orgID, &invitationID, &encrypted, &attempts, &expires)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		processed = true
		var activeID string
		activeErr := tx.QueryRowContext(ctx, `
			SELECT i.id FROM invitations i JOIN organizations o ON o.id = i.organization_id
			WHERE i.organization_id = ? AND i.id = ? AND i.accepted_at IS NULL
			    AND i.revoked_at IS NULL AND o.status = 'active'
			FOR UPDATE
		`, orgID, invitationID).Scan(&activeID)
		if activeErr != nil && !errors.Is(activeErr, sql.ErrNoRows) {
			return activeErr
		}
		if expires <= time.Now().Unix() || errors.Is(activeErr, sql.ErrNoRows) {
			_, err := tx.ExecContext(ctx, `UPDATE mcp_notification_outbox SET state = 'cancelled', encrypted_payload = NULL WHERE id = ?`, id)
			return err
		}
		var notification invitationNotification
		var decodeErr error
		if len(encrypted) < aead.NonceSize() {
			decodeErr = errors.New("invalid encrypted notification")
		} else {
			var plaintext []byte
			plaintext, decodeErr = aead.Open(nil, encrypted[:aead.NonceSize()], encrypted[aead.NonceSize():], []byte(id))
			if decodeErr == nil {
				decodeErr = json.Unmarshal(plaintext, &notification)
			}
		}
		if decodeErr != nil {
			s.notificationWarning(ctx, "Invitation notification decryption failed",
				"notification_id", id, "organization_id", orgID, "attempt", attempts+1,
				"error_type", fmt.Sprintf("%T", decodeErr))
			_, err := tx.ExecContext(ctx, `
				UPDATE mcp_notification_outbox SET attempts = attempts + 1, available_at = ? WHERE id = ?
			`, time.Now().Add(time.Hour).Unix(), id)
			return err
		}
		sendCtx, cancelSend := context.WithTimeout(ctx, 20*time.Second)
		sendErr := s.dependencies.Mailer.Send(sendCtx, notification.Recipient, "JoeLog collection invitation",
			fmt.Sprintf("You have been invited to a JoeLog collection.\n\nReview and accept your invitation:\n%s\n\nThis link is single-use and expires in seven days.", notification.URL))
		cancelSend()
		if sendErr != nil {
			s.notificationWarning(ctx, "Invitation notification delivery failed",
				"notification_id", id, "organization_id", orgID, "attempt", attempts+1,
				"error_type", fmt.Sprintf("%T", sendErr))
			delay := time.Minute * time.Duration(1<<min(attempts, 8))
			_, err := tx.ExecContext(ctx, `
				UPDATE mcp_notification_outbox SET attempts = attempts + 1, available_at = ? WHERE id = ?
			`, time.Now().Add(delay).Unix(), id)
			return err
		}
		_, err = tx.ExecContext(ctx, `
			UPDATE mcp_notification_outbox
			SET state = 'delivered', encrypted_payload = NULL, delivered_at = ?, attempts = attempts + 1 WHERE id = ?
		`, time.Now().Unix(), id)
		return err
	})
	return processed, err
}

func (s *Server) notificationWarning(ctx context.Context, message string, attrs ...any) {
	logger := s.dependencies.Logger
	if logger == nil {
		logger = slog.Default()
	}
	logger.WarnContext(ctx, message, attrs...)
}

type notificationStatusInput struct {
	OrganizationID string `json:"organization_id"`
	InvitationID   string `json:"invitation_id"`
}

type notificationStatusDTO struct {
	InvitationID string `json:"invitation_id"`
	Status       string `json:"status"`
	Attempts     int    `json:"attempts"`
	NextAttempt  *int64 `json:"next_attempt_at,omitempty"`
	ExpiresAt    int64  `json:"expires_at"`
	DeliveredAt  *int64 `json:"delivered_at,omitempty"`
}

func (s *Server) notificationStatus(ctx context.Context, req *mcp.CallToolRequest, input notificationStatusInput) (*mcp.CallToolResult, toolEnvelope, error) {
	if err := rejectUnknown(req, "organization_id", "invitation_id"); err != nil {
		return nil, toolEnvelope{}, err
	}
	_, org, err := s.resolveOrganization(ctx, input.OrganizationID, "team:read")
	if err != nil {
		return nil, failedFor(err), nil
	}
	if !organizations.Role(org.Role).CanManageMembers() {
		return nil, failed("forbidden", "Only collection owners and administrators can view notification delivery status.", false), nil
	}
	id, err := uuid.Parse(input.InvitationID)
	if err != nil || id.String() != input.InvitationID {
		return nil, failed("validation_failed", "The invitation ID must be a canonical UUID.", false), nil
	}
	store, err := s.dependencies.Tenants.OpenTenant(ctx, org.ID)
	if err != nil {
		return nil, failed("temporarily_unavailable", "The collection is temporarily unavailable.", true), nil
	}
	defer store.Close()
	result := notificationStatusDTO{InvitationID: input.InvitationID}
	var availableAt, expiresAt int64
	var delivered sql.NullInt64
	var active bool
	err = store.DB().QueryRowContext(ctx, `
		SELECT n.state, n.attempts, n.available_at, n.expires_at, n.delivered_at,
		       i.accepted_at IS NULL AND i.revoked_at IS NULL
		FROM mcp_notification_outbox n
		JOIN invitations i ON i.organization_id = n.organization_id AND i.id = n.invitation_id
		WHERE n.organization_id = ? AND n.invitation_id = ?
	`, org.ID, input.InvitationID).Scan(&result.Status, &result.Attempts, &availableAt, &expiresAt, &delivered, &active)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, failed("not_found", "No delivery notification is available for this invitation.", false), nil
	}
	if err != nil {
		return nil, failed("temporarily_unavailable", "Notification status is temporarily unavailable.", true), nil
	}
	result.ExpiresAt = expiresAt
	if delivered.Valid {
		result.DeliveredAt = &delivered.Int64
	}
	if result.Status == "pending" {
		switch {
		case !active || expiresAt <= time.Now().Unix():
			result.Status = "cancelled"
		case result.Attempts > 0:
			result.Status = "retry_pending"
			result.NextAttempt = &availableAt
		default:
			result.NextAttempt = &availableAt
		}
	}
	return nil, toolEnvelope{OK: true, Data: result}, nil
}
