package mcpserver

import (
	"context"
	"database/sql"

	"github.com/joewils/joeffl/internal/delegation"
)

func newTestOAuthServer(db *sql.DB, issuer, resource, id, name, redirect string) (*delegation.OAuthServer, error) {
	if err := delegation.ImportLegacyClient(context.Background(), db, id, name, redirect); err != nil {
		return nil, err
	}
	return delegation.NewOAuthServer(db, issuer, resource, id, name, redirect)
}
