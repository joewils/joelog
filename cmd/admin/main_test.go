package main

import (
	"context"
	"strings"
	"testing"
)

func TestSuperuserCommandsRequireExplicitConfirmationAndReason(t *testing.T) {
	for _, arguments := range [][]string{
		{"grant-superuser", "00000000-0000-0000-0000-000000000000"},
		{"grant-superuser", "00000000-0000-0000-0000-000000000000", "reason"},
		{"revoke-superuser", "00000000-0000-0000-0000-000000000000", "--confirm"},
		{"revoke-mcp-grants"},
		{"revoke-mcp-grants", "--confirm"},
		{"revoke-mcp-grants", "missing-confirmation", "Restore drill"},
		{"import-mcp-client"},
		{"import-mcp-client", "--confirm"},
		{"disable-mcp-client", "client-id", "--confirm"},
		{"disable-mcp-client", "--confirm", "Reason"},
		{"cleanup-mcp-clients"},
		{"cleanup-mcp-clients", "--confirm"},
	} {
		err := run(context.Background(), arguments)
		if err == nil || !strings.HasPrefix(err.Error(), "usage:") {
			t.Fatalf("arguments %v: expected usage error, got %v", arguments, err)
		}
	}
}
