package database

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/minio/minio-go/v7/pkg/encrypt"
)

type BackupReplicator interface {
	Replicate(context.Context, string) error
}

type S3BackupOptions struct {
	Endpoint  string
	Bucket    string
	AccessKey string
	SecretKey string
	Secure    bool
}

type S3BackupReplicator struct {
	client *minio.Client
	bucket string
}

func NewS3BackupReplicator(options S3BackupOptions) (*S3BackupReplicator, error) {
	options.Endpoint = strings.TrimSpace(options.Endpoint)
	options.Bucket = strings.TrimSpace(options.Bucket)
	if options.Endpoint == "" || strings.Contains(options.Endpoint, "://") || strings.ContainsAny(options.Endpoint, "/?#") {
		return nil, errors.New("backup S3 endpoint must be a host with optional port and no scheme")
	}
	if options.Bucket == "" || len(options.Bucket) > 63 || strings.ContainsAny(options.Bucket, "/\\") {
		return nil, errors.New("backup S3 bucket is invalid")
	}
	if options.AccessKey == "" || options.SecretKey == "" {
		return nil, errors.New("backup S3 access and secret keys are required")
	}
	client, err := minio.New(options.Endpoint, &minio.Options{
		Creds: credentials.NewStaticV4(options.AccessKey, options.SecretKey, ""), Secure: options.Secure,
	})
	if err != nil {
		return nil, fmt.Errorf("create backup S3 client: %w", err)
	}
	return &S3BackupReplicator{client: client, bucket: options.Bucket}, nil
}

func (replicator *S3BackupReplicator) Check(ctx context.Context) error {
	exists, err := replicator.client.BucketExists(ctx, replicator.bucket)
	if err != nil {
		return fmt.Errorf("check S3 backup bucket: %w", err)
	}
	if !exists {
		return errors.New("S3 backup bucket does not exist")
	}
	return nil
}

func (replicator *S3BackupReplicator) Replicate(ctx context.Context, backupDirectory string) error {
	manifest, err := VerifyBackup(ctx, backupDirectory)
	if err != nil {
		return fmt.Errorf("verify backup before replication: %w", err)
	}
	root, err := filepath.Abs(backupDirectory)
	if err != nil {
		return fmt.Errorf("resolve backup for replication: %w", err)
	}
	prefix := "database-backups/" + filepath.Base(root) + "/"
	for _, backupFile := range manifest.Files {
		path, err := safeManifestPath(root, backupFile)
		if err != nil {
			return err
		}
		if err := replicator.upload(ctx, prefix+backupFile.Path, path, "application/vnd.sqlite3"); err != nil {
			return err
		}
	}
	if err := replicator.upload(ctx, prefix+"manifest.json", filepath.Join(root, "manifest.json"), "application/json"); err != nil {
		return err
	}
	return nil
}

func (replicator *S3BackupReplicator) upload(ctx context.Context, key, path, contentType string) error {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("replicated backup file %s is not regular", filepath.Base(path))
	}
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open backup file for replication: %w", err)
	}
	defer file.Close()
	_, err = replicator.client.PutObject(ctx, replicator.bucket, key, file, info.Size(), minio.PutObjectOptions{
		ContentType: contentType, CacheControl: "private, no-store",
		ServerSideEncryption: encrypt.NewSSE(), SendContentMd5: true,
	})
	if err != nil {
		return fmt.Errorf("replicate backup file %s: %w", filepath.Base(path), err)
	}
	return nil
}
