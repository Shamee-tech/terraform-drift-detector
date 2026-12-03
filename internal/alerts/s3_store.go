package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
)

// S3StateStore persists notification history in an S3 object.
type S3StateStore struct {
	client *s3.Client
	bucket string
	key    string
}

// NewS3StateStore creates an S3-backed notification state store.
func NewS3StateStore(
	ctx context.Context,
	region string,
	bucket string,
	key string,
) (*S3StateStore, error) {
	if strings.TrimSpace(region) == "" {
		return nil, fmt.Errorf("S3 region is required")
	}
	if strings.TrimSpace(bucket) == "" {
		return nil, fmt.Errorf("S3 bucket is required")
	}
	if strings.TrimSpace(key) == "" {
		return nil, fmt.Errorf("S3 state object key is required")
	}

	cfg, err := awsconfig.LoadDefaultConfig(
		ctx,
		awsconfig.WithRegion(region),
	)
	if err != nil {
		return nil, fmt.Errorf("load AWS configuration: %w", err)
	}

	return &S3StateStore{
		client: s3.NewFromConfig(cfg),
		bucket: bucket,
		key:    key,
	}, nil
}

// Load retrieves notification history from S3.
// A missing object means this is the first run.
func (s *S3StateStore) Load(
	ctx context.Context,
) (*NotificationState, error) {
	result, err := s.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: &s.bucket,
		Key:    &s.key,
	})
	if err != nil {
		var apiErr smithy.APIError
		if errors.As(err, &apiErr) &&
			(apiErr.ErrorCode() == "NoSuchKey" ||
				apiErr.ErrorCode() == "NotFound") {
			return NewNotificationState(), nil
		}

		return nil, fmt.Errorf("read notification state from S3: %w", err)
	}
	defer result.Body.Close()

	data, err := io.ReadAll(result.Body)
	if err != nil {
		return nil, fmt.Errorf("read notification state body: %w", err)
	}

	var state NotificationState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("decode notification state: %w", err)
	}

	if state.Version != StateVersion {
		return nil, fmt.Errorf(
			"unsupported notification state version %d",
			state.Version,
		)
	}

	if state.Findings == nil {
		state.Findings = make(map[string]FindingRecord)
	}

	return &state, nil
}

// Save writes notification history to S3.
func (s *S3StateStore) Save(
	ctx context.Context,
	state *NotificationState,
) error {
	if state == nil {
		return fmt.Errorf("notification state cannot be nil")
	}

	if state.Findings == nil {
		state.Findings = make(map[string]FindingRecord)
	}

	state.Version = StateVersion
	state.LastUpdated = time.Now().UTC()

	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("encode notification state: %w", err)
	}

	_, err = s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      &s.bucket,
		Key:         &s.key,
		Body:        bytes.NewReader(data),
		ContentType: stringPointer("application/json"),
	})
	if err != nil {
		return fmt.Errorf("save notification state to S3: %w", err)
	}

	return nil
}

func stringPointer(value string) *string {
	return &value
}
