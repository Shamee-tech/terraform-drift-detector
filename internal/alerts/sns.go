package alerts

import (
	"context"
	"fmt"
	"strings"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sns"
)

// SNSNotifier publishes drift alert messages to an SNS topic.
type SNSNotifier struct {
	client   *sns.Client
	topicARN string
}

// NewSNSNotifier creates an SNS notifier using the ECS task's IAM role.
func NewSNSNotifier(
	ctx context.Context,
	region string,
	topicARN string,
) (*SNSNotifier, error) {
	if strings.TrimSpace(region) == "" {
		return nil, fmt.Errorf("SNS region is required")
	}

	if strings.TrimSpace(topicARN) == "" {
		return nil, fmt.Errorf("SNS topic ARN is required")
	}

	cfg, err := awsconfig.LoadDefaultConfig(
		ctx,
		awsconfig.WithRegion(region),
	)
	if err != nil {
		return nil, fmt.Errorf("load AWS configuration for SNS: %w", err)
	}

	return &SNSNotifier{
		client:   sns.NewFromConfig(cfg),
		topicARN: topicARN,
	}, nil
}

// Send publishes an email notification through the configured SNS topic.
func (n *SNSNotifier) Send(
	ctx context.Context,
	subject string,
	message string,
) error {
	if strings.TrimSpace(subject) == "" {
		return fmt.Errorf("SNS email subject cannot be empty")
	}

	if strings.TrimSpace(message) == "" {
		return fmt.Errorf("SNS email message cannot be empty")
	}

	if len(subject) > 100 {
		subject = subject[:100]
	}

	_, err := n.client.Publish(ctx, &sns.PublishInput{
		TopicArn: &n.topicARN,
		Subject:  &subject,
		Message:  &message,
	})
	if err != nil {
		return fmt.Errorf("publish SNS notification: %w", err)
	}

	return nil
}
