package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
)

// Attribution contains the CloudTrail details associated with a drift finding.
type Attribution struct {
	Found      bool      `json:"found"`
	Username   string    `json:"username,omitempty"`
	SourceIP   string    `json:"source_ip,omitempty"`
	EventName  string    `json:"event_name,omitempty"`
	EventTime  time.Time `json:"event_time,omitempty"`
	EventID    string    `json:"event_id,omitempty"`
	ActorType  string    `json:"actor_type,omitempty"`
	LookupNote string    `json:"lookup_note,omitempty"`
}

// CloudTrailLookup searches CloudTrail management events.
type CloudTrailLookup struct {
	client *cloudtrail.Client
}

// NewCloudTrailLookup creates a CloudTrail lookup client.
func NewCloudTrailLookup(
	ctx context.Context,
	region string,
) (*CloudTrailLookup, error) {
	if strings.TrimSpace(region) == "" {
		return nil, fmt.Errorf("CloudTrail region is required")
	}

	cfg, err := awsconfig.LoadDefaultConfig(
		ctx,
		awsconfig.WithRegion(region),
	)
	if err != nil {
		return nil, fmt.Errorf("load AWS configuration for CloudTrail: %w", err)
	}

	return &CloudTrailLookup{
		client: cloudtrail.NewFromConfig(cfg),
	}, nil
}

// FindLatest searches for the most recent matching CloudTrail event.
// It only reports attribution when the event can be matched to the resource.
func (c *CloudTrailLookup) FindLatest(
	ctx context.Context,
	resourceID string,
	eventNames []string,
	lookback time.Duration,
) (Attribution, error) {
	if strings.TrimSpace(resourceID) == "" {
		return Attribution{LookupNote: "Resource ID is unavailable"}, nil
	}
	if lookback <= 0 {
		lookback = time.Hour
	}
	if len(eventNames) == 0 {
		return Attribution{LookupNote: "No relevant CloudTrail event names configured"}, nil
	}

	endTime := time.Now().UTC()
	startTime := endTime.Add(-lookback)

	var latest Attribution

	for _, eventName := range eventNames {
		if err := ctx.Err(); err != nil {
			return latest, err
		}

		var nextToken *string

		for {
			input := &cloudtrail.LookupEventsInput{
				LookupAttributes: []types.LookupAttribute{
					{
						AttributeKey:   types.LookupAttributeKeyEventName,
						AttributeValue: aws.String(eventName),
					},
				},
				StartTime:  aws.Time(startTime),
				EndTime:    aws.Time(endTime),
				MaxResults: aws.Int32(50),
				NextToken:  nextToken,
			}

			result, err := c.client.LookupEvents(ctx, input)
			if err != nil {
				return latest, fmt.Errorf(
					"lookup CloudTrail event %s: %w",
					eventName,
					err,
				)
			}

			for _, event := range result.Events {
				if event.CloudTrailEvent == nil {
					continue
				}

				matched, details := matchCloudTrailResource(
					*event.CloudTrailEvent,
					resourceID,
				)
				if !matched {
					continue
				}

				candidate := Attribution{
					Found:     true,
					Username:  aws.ToString(event.Username),
					EventName: aws.ToString(event.EventName),
					EventID:   aws.ToString(event.EventId),
				}

				if event.EventTime != nil {
					candidate.EventTime = *event.EventTime
				}

				candidate.SourceIP = details.SourceIP
				candidate.ActorType = details.ActorType

				if !latest.Found || candidate.EventTime.After(latest.EventTime) {
					latest = candidate
				}
			}

			if result.NextToken == nil || *result.NextToken == "" {
				break
			}
			nextToken = result.NextToken
		}
	}

	if !latest.Found {
		latest.LookupNote = "No matching CloudTrail event found in the lookback window"
	}

	return latest, nil
}

type cloudTrailDetails struct {
	SourceIP  string
	ActorType string
}

func matchCloudTrailResource(
	rawEvent string,
	resourceID string,
) (bool, cloudTrailDetails) {
	var event map[string]any
	if err := json.Unmarshal([]byte(rawEvent), &event); err != nil {
		return false, cloudTrailDetails{}
	}

	details := cloudTrailDetails{}

	if value, ok := event["sourceIPAddress"].(string); ok {
		details.SourceIP = value
	}

	if identity, ok := event["userIdentity"].(map[string]any); ok {
		if value, ok := identity["type"].(string); ok {
			details.ActorType = value
		}
	}

	matched := containsResourceID(event, resourceID)
	return matched, details
}

func containsResourceID(value any, resourceID string) bool {
	switch current := value.(type) {
	case map[string]any:
		for _, child := range current {
			if containsResourceID(child, resourceID) {
				return true
			}
		}
	case []any:
		for _, child := range current {
			if containsResourceID(child, resourceID) {
				return true
			}
		}
	case string:
		return current == resourceID
	}

	return false
}
