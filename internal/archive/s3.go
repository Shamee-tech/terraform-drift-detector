package archive

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/driftctl/driftctl/internal/model"
)

// ReportArchiver stores scan reports outside the scanner's local database.
type ReportArchiver interface {
	Archive(ctx context.Context, report *model.DriftReport) error
}

// S3Archiver uploads JSON scan reports to an S3 bucket.
type S3Archiver struct {
	client *s3.Client
	bucket string
	prefix string
}

// NewS3Archiver creates an S3 report archiver using the AWS default
// credential chain (including ECS task roles).
func NewS3Archiver(
	ctx context.Context,
	bucket string,
	prefix string,
	region string,
) (*S3Archiver, error) {
	if strings.TrimSpace(bucket) == "" {
		return nil, fmt.Errorf("S3 report bucket is required")
	}
	if strings.TrimSpace(region) == "" {
		return nil, fmt.Errorf("S3 report region is required")
	}

	cfg, err := config.LoadDefaultConfig(ctx,
		config.WithRegion(region),
	)
	if err != nil {
		return nil, fmt.Errorf("load AWS configuration: %w", err)
	}

	return &S3Archiver{
		client: s3.NewFromConfig(cfg),
		bucket: bucket,
		prefix: strings.Trim(prefix, "/"),
	}, nil
}

// Archive saves one report as a JSON object in S3.
func (a *S3Archiver) Archive(
	ctx context.Context,
	report *model.DriftReport,
) error {
	if report == nil {
		return fmt.Errorf("cannot archive a nil report")
	}
	if strings.TrimSpace(report.ScanID) == "" {
		return fmt.Errorf("scan report ID is required")
	}

	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("encode scan report: %w", err)
	}

	workspace := strings.TrimSpace(report.Workspace)
	if workspace == "" {
		workspace = "adhoc"
	}

	key := path.Join(
		a.prefix,
		workspace,
		report.ScanID+".json",
	)

	_, err = a.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(a.bucket),
		Key:         aws.String(key),
		Body:        bytes.NewReader(data),
		ContentType: aws.String("application/json"),
	})
	if err != nil {
		return fmt.Errorf("upload scan report to s3://%s/%s: %w",
			a.bucket, key, err)
	}

	return nil
}
