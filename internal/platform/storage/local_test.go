package storage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

const testOrganizationID = "018f47f0-7b5a-7c36-a9a1-ec295b719310"
const testDocumentID = "018f47f0-7b5a-7c36-a9a1-ec295b719311"

func TestLocalStoreRoundTripAndKeyIsolation(t *testing.T) {
	root := filepath.Join(t.TempDir(), "objects")
	store, err := NewLocalStore(root)
	if err != nil {
		t.Fatalf("create local store: %v", err)
	}
	key := testOrganizationID + "/" + testDocumentID
	if err := store.Put(context.Background(), key, []byte("private attachment")); err != nil {
		t.Fatalf("put object: %v", err)
	}
	content, err := store.Get(context.Background(), key)
	if err != nil || string(content) != "private attachment" {
		t.Fatalf("get object: content=%q error=%v", content, err)
	}
	info, err := os.Stat(filepath.Join(root, testOrganizationID, testDocumentID))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected private object permissions, mode=%v error=%v", info.Mode().Perm(), err)
	}
	for _, invalid := range []string{"../escape", testDocumentID, testOrganizationID + "/../escape", "UPPERCASE/" + testDocumentID} {
		if err := store.Put(context.Background(), invalid, []byte("denied")); err == nil {
			t.Fatalf("expected invalid key %q to be rejected", invalid)
		}
	}
	if err := store.Delete(context.Background(), key); err != nil {
		t.Fatalf("delete object: %v", err)
	}
	if _, err := store.Get(context.Background(), key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected deleted object to be absent, got %v", err)
	}
}

func TestLocalStoreRejectsTenantDirectorySymlink(t *testing.T) {
	root := filepath.Join(t.TempDir(), "objects")
	store, err := NewLocalStore(root)
	if err != nil {
		t.Fatalf("create local store: %v", err)
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, testOrganizationID)); err != nil {
		t.Fatalf("create tenant symlink: %v", err)
	}
	err = store.Put(context.Background(), testOrganizationID+"/"+testDocumentID, []byte("denied"))
	if err == nil {
		t.Fatal("expected tenant directory symlink rejection")
	}
}
