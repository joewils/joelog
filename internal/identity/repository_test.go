package identity

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	platformdb "github.com/joewils/joeffl/internal/platform/database"
)

func TestCreateAndFindUserNormalizesIdentity(t *testing.T) {
	repository := testRepository(t)

	created, err := repository.CreateUser(context.Background(), CreateUserInput{
		Email:       "  OWNER@Example.COM ",
		DisplayName: "  Morgan Owner  ",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if created.Email != "owner@example.com" {
		t.Fatalf("expected normalized email, got %q", created.Email)
	}
	if created.DisplayName != "Morgan Owner" {
		t.Fatalf("expected trimmed display name, got %q", created.DisplayName)
	}

	found, err := repository.UserByEmail(context.Background(), "Owner@Example.com")
	if err != nil {
		t.Fatalf("find user: %v", err)
	}
	if found.ID != created.ID {
		t.Fatalf("expected user %q, got %q", created.ID, found.ID)
	}
}

func TestCreateUserRejectsInvalidInput(t *testing.T) {
	repository := testRepository(t)
	if _, err := repository.CreateUser(context.Background(), CreateUserInput{Email: "not-an-email", DisplayName: "Owner"}); err == nil {
		t.Fatal("expected invalid email to be rejected")
	}
	if _, err := repository.CreateUser(context.Background(), CreateUserInput{Email: "owner@example.com", DisplayName: "  "}); err == nil {
		t.Fatal("expected empty display name to be rejected")
	}
}

func testRepository(t *testing.T) *Repository {
	t.Helper()
	manager, err := platformdb.Open(context.Background(), platformdb.Options{
		DataDir:          filepath.Join(t.TempDir(), "data"),
		MaxTenantHandles: 1,
		BusyTimeout:      time.Second,
	})
	if err != nil {
		t.Fatalf("open database manager: %v", err)
	}
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Errorf("close database manager: %v", err)
		}
	})
	return NewRepository(manager.Control())
}
