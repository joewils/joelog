package storage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/minio/minio-go/v7/pkg/encrypt"
)

const maxStoredObjectBytes = 10 << 20

type S3Options struct {
	Endpoint  string
	Bucket    string
	AccessKey string
	SecretKey string
	Secure    bool
}

type S3Store struct {
	client *minio.Client
	bucket string
}

func NewS3Store(options S3Options) (*S3Store, error) {
	options.Endpoint = strings.TrimSpace(options.Endpoint)
	options.Bucket = strings.TrimSpace(options.Bucket)
	if options.Endpoint == "" || strings.Contains(options.Endpoint, "://") || strings.ContainsAny(options.Endpoint, "/?#") {
		return nil, errors.New("S3 endpoint must be a host with optional port and no scheme")
	}
	if options.Bucket == "" || len(options.Bucket) > 63 || strings.ContainsAny(options.Bucket, "/\\") {
		return nil, errors.New("S3 bucket is invalid")
	}
	if options.AccessKey == "" || options.SecretKey == "" {
		return nil, errors.New("S3 access and secret keys are required")
	}
	client, err := minio.New(options.Endpoint, &minio.Options{
		Creds: credentials.NewStaticV4(options.AccessKey, options.SecretKey, ""), Secure: options.Secure,
	})
	if err != nil {
		return nil, fmt.Errorf("create S3 client: %w", err)
	}
	return &S3Store{client: client, bucket: options.Bucket}, nil
}

func (store *S3Store) Check(ctx context.Context) error {
	exists, err := store.client.BucketExists(ctx, store.bucket)
	if err != nil {
		return fmt.Errorf("check S3 document bucket: %w", err)
	}
	if !exists {
		return errors.New("S3 document bucket does not exist")
	}
	return nil
}

func (store *S3Store) Put(ctx context.Context, key string, content []byte) error {
	if err := validateObjectKey(key); err != nil {
		return err
	}
	if len(content) == 0 || len(content) > maxStoredObjectBytes {
		return errors.New("stored object size is invalid")
	}
	_, err := store.client.PutObject(ctx, store.bucket, key, bytes.NewReader(content), int64(len(content)), minio.PutObjectOptions{
		ContentType: "application/octet-stream", CacheControl: "private, no-store",
		ServerSideEncryption: encrypt.NewSSE(), SendContentMd5: true, DisableMultipart: true,
	})
	if err != nil {
		return fmt.Errorf("put S3 object: %w", err)
	}
	return nil
}

func (store *S3Store) Get(ctx context.Context, key string) ([]byte, error) {
	if err := validateObjectKey(key); err != nil {
		return nil, err
	}
	info, err := store.client.StatObject(ctx, store.bucket, key, minio.StatObjectOptions{})
	if err != nil {
		return nil, normalizeS3Error(err)
	}
	if info.Size < 1 || info.Size > maxStoredObjectBytes {
		return nil, errors.New("stored S3 object size is invalid")
	}
	object, err := store.client.GetObject(ctx, store.bucket, key, minio.GetObjectOptions{})
	if err != nil {
		return nil, normalizeS3Error(err)
	}
	defer object.Close()
	content, err := io.ReadAll(io.LimitReader(object, maxStoredObjectBytes+1))
	if err != nil {
		return nil, normalizeS3Error(err)
	}
	if int64(len(content)) != info.Size {
		return nil, errors.New("stored S3 object length changed during download")
	}
	return content, nil
}

func (store *S3Store) Delete(ctx context.Context, key string) error {
	if err := validateObjectKey(key); err != nil {
		return err
	}
	if err := store.client.RemoveObject(ctx, store.bucket, key, minio.RemoveObjectOptions{}); err != nil {
		return normalizeS3Error(err)
	}
	return nil
}

func validateObjectKey(key string) error {
	parts := strings.Split(key, "/")
	if len(parts) != 2 || !canonicalUUID(parts[0]) || !canonicalUUID(parts[1]) {
		return errors.New("object key must contain canonical tenant and object UUIDs")
	}
	return nil
}

func normalizeS3Error(err error) error {
	response := minio.ToErrorResponse(err)
	if response.Code == "NoSuchKey" || response.Code == "NoSuchObject" || response.StatusCode == 404 {
		return ErrNotFound
	}
	return fmt.Errorf("access S3 object: %w", err)
}
