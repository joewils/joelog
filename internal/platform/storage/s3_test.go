package storage

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestS3StoreValidatesConfigurationAndKeysBeforeNetworkAccess(t *testing.T) {
	for _, options := range []S3Options{
		{},
		{Endpoint: "https://s3.example.com", Bucket: "documents", AccessKey: "access", SecretKey: "secret", Secure: true},
		{Endpoint: "s3.example.com", Bucket: "", AccessKey: "access", SecretKey: "secret", Secure: true},
		{Endpoint: "s3.example.com", Bucket: "documents", AccessKey: "", SecretKey: "secret", Secure: true},
	} {
		if _, err := NewS3Store(options); err == nil {
			t.Fatalf("expected invalid S3 options %#v", options)
		}
	}
	store, err := NewS3Store(S3Options{Endpoint: "s3.example.com", Bucket: "documents", AccessKey: "access", SecretKey: "secret", Secure: true})
	if err != nil {
		t.Fatalf("create S3 store: %v", err)
	}
	if err := store.Put(context.Background(), "../escape", []byte("denied")); err == nil {
		t.Fatal("expected invalid S3 object key rejection before network access")
	}
}

func TestS3StorePrivateEncryptedObjectLifecycle(t *testing.T) {
	const organizationID = "018f47f0-7b5a-7c36-a9a1-ec295b719410"
	const objectID = "018f47f0-7b5a-7c36-a9a1-ec295b719411"
	const bucket = "documents"
	keyPath := "/" + bucket + "/" + organizationID + "/" + objectID
	content := []byte("private document")
	stored := false
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") == "" {
			t.Error("expected signed S3 request")
		}
		switch {
		case request.Method == http.MethodGet && strings.TrimSuffix(request.URL.Path, "/") == "/"+bucket && request.URL.Query().Has("location"):
			response.Header().Set("Content-Type", "application/xml")
			_, _ = io.WriteString(response, `<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></LocationConstraint>`)
		case request.Method == http.MethodHead && strings.TrimSuffix(request.URL.Path, "/") == "/"+bucket:
			response.WriteHeader(http.StatusOK)
		case request.Method == http.MethodPut && request.URL.Path == keyPath:
			if request.Header.Get("X-Amz-Server-Side-Encryption") != "AES256" {
				t.Errorf("expected SSE-S3 upload, got %q", request.Header.Get("X-Amz-Server-Side-Encryption"))
			}
			if request.Header.Get("Cache-Control") != "private, no-store" || request.Header.Get("Content-Md5") == "" {
				t.Errorf("expected private cache and content integrity headers: %#v", request.Header)
			}
			body, _ := io.ReadAll(request.Body)
			if !strings.Contains(string(body), string(content)) {
				t.Errorf("unexpected uploaded content %q", body)
			}
			stored = true
			response.Header().Set("ETag", `"test-etag"`)
			response.WriteHeader(http.StatusOK)
		case request.Method == http.MethodHead && request.URL.Path == keyPath && stored:
			response.Header().Set("Content-Length", "16")
			response.Header().Set("ETag", `"test-etag"`)
			response.Header().Set("Last-Modified", "Wed, 27 Aug 2026 19:00:00 GMT")
			response.WriteHeader(http.StatusOK)
		case request.Method == http.MethodGet && request.URL.Path == keyPath && stored:
			response.Header().Set("Content-Length", "16")
			response.Header().Set("ETag", `"test-etag"`)
			response.Header().Set("Last-Modified", "Wed, 27 Aug 2026 19:00:00 GMT")
			_, _ = response.Write(content)
		case request.Method == http.MethodDelete && request.URL.Path == keyPath:
			stored = false
			response.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected S3 request: %s host=%s path=%s", request.Method, request.Host, request.URL.Path)
			http.Error(response, "unexpected S3 request", http.StatusNotFound)
		}
	}))
	defer server.Close()

	store, err := NewS3Store(S3Options{
		Endpoint: strings.TrimPrefix(server.URL, "http://"), Bucket: bucket,
		AccessKey: "access", SecretKey: "secret", Secure: false,
	})
	if err != nil {
		t.Fatalf("create S3 store: %v", err)
	}
	ctx := context.Background()
	if err := store.Check(ctx); err != nil {
		t.Fatalf("check S3 bucket: %v", err)
	}
	key := organizationID + "/" + objectID
	if err := store.Put(ctx, key, content); err != nil {
		t.Fatalf("put S3 object: %v", err)
	}
	loaded, err := store.Get(ctx, key)
	if err != nil || string(loaded) != string(content) {
		t.Fatalf("get S3 object: content=%q error=%v", loaded, err)
	}
	if err := store.Delete(ctx, key); err != nil {
		t.Fatalf("delete S3 object: %v", err)
	}
}
