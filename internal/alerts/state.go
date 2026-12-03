package alerts

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/driftctl/driftctl/internal/model"
)

const (
	StateVersion = 1

	StatusActive   = "active"
	StatusResolved = "resolved"
)

// NotificationState stores notification history across ECS tasks.
// This state will be persisted in S3.
type NotificationState struct {
	Version     int                      `json:"version"`
	LastUpdated time.Time                `json:"last_updated"`
	Findings    map[string]FindingRecord `json:"findings"`
}

// FindingRecord tracks the notification status of one drift finding.
type FindingRecord struct {
	Fingerprint       string    `json:"fingerprint"`
	Workspace         string    `json:"workspace"`
	ResourceID        string    `json:"resource_id"`
	ResourceType      string    `json:"resource_type"`
	ResourceName      string    `json:"resource_name,omitempty"`
	Kind              string    `json:"kind"`
	Field             string    `json:"field,omitempty"`
	Severity          string    `json:"severity"`
	Status            string    `json:"status"`
	FirstSeen         time.Time `json:"first_seen"`
	LastSeen          time.Time `json:"last_seen"`
	LastScanID        string    `json:"last_scan_id,omitempty"`
	ImmediateNotified bool      `json:"immediate_notified"`
	DigestPending     bool      `json:"digest_pending"`
	DigestSent        bool      `json:"digest_sent"`
}

// NewNotificationState creates an empty notification history.
func NewNotificationState() *NotificationState {
	return &NotificationState{
		Version:  StateVersion,
		Findings: make(map[string]FindingRecord),
	}
}

// FindingKey generates a stable fingerprint for a drift finding.
// The same unchanged finding in the same workspace produces the same key.
func FindingKey(workspace string, finding model.DriftFinding) string {
	identity := struct {
		Workspace    string          `json:"workspace"`
		ResourceID   string          `json:"resource_id"`
		ResourceType string          `json:"resource_type"`
		Kind         model.DriftKind `json:"kind"`
		Field        string          `json:"field"`
		Severity     string          `json:"severity"`
		Expected     any             `json:"expected"`
		Actual       any             `json:"actual"`
	}{
		Workspace:    workspace,
		ResourceID:   finding.ResourceID,
		ResourceType: finding.ResourceType,
		Kind:         finding.Kind,
		Field:        finding.Field,
		Severity:     finding.Severity,
		Expected:     finding.Expected,
		Actual:       finding.Actual,
	}

	data, err := json.Marshal(identity)
	if err != nil {
		// JSON encoding of supported finding values should normally succeed.
		// Return a deterministic fallback rather than an empty key.
		fallback := workspace + ":" + finding.ResourceID + ":" +
			string(finding.Kind) + ":" + finding.Field + ":" + finding.Severity
		sum := sha256.Sum256([]byte(fallback))
		return hex.EncodeToString(sum[:])
	}

	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
