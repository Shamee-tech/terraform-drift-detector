package alerts

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/driftctl/driftctl/internal/model"
)

// StateStore defines notification state persistence.
type StateStore interface {
	Load(ctx context.Context) (*NotificationState, error)
	Save(ctx context.Context, state *NotificationState) error
}

// Notifier defines the notification delivery service.
type Notifier interface {
	Send(ctx context.Context, subject, message string) error
}

// CloudTrailSearcher defines the CloudTrail lookup service.
type CloudTrailSearcher interface {
	FindLatest(
		ctx context.Context,
		resourceID string,
		eventNames []string,
		lookback time.Duration,
	) (Attribution, error)
}

// Manager coordinates drift notifications, CloudTrail attribution,
// duplicate suppression, and daily digests.
type Manager struct {
	stateStore StateStore
	notifier   Notifier
	cloudTrail CloudTrailSearcher
	lookback   time.Duration
}

// NewManager creates an alert manager.
func NewManager(
	stateStore StateStore,
	notifier Notifier,
	cloudTrail CloudTrailSearcher,
	lookback time.Duration,
) (*Manager, error) {
	if stateStore == nil {
		return nil, fmt.Errorf("notification state store is required")
	}
	if notifier == nil {
		return nil, fmt.Errorf("SNS notifier is required")
	}
	if cloudTrail == nil {
		return nil, fmt.Errorf("CloudTrail lookup is required")
	}
	if lookback <= 0 {
		lookback = 24 * time.Hour
	}

	return &Manager{
		stateStore: stateStore,
		notifier:   notifier,
		cloudTrail: cloudTrail,
		lookback:   lookback,
	}, nil
}

// ProcessScan processes a completed scan and sends immediate alerts
// for new critical, high, and warning findings.
func (m *Manager) ProcessScan(
	ctx context.Context,
	report model.DriftReport,
) error {
	workspace := report.Workspace
	if workspace == "" {
		workspace = report.WorkspaceID
	}
	if workspace == "" {
		workspace = "default"
	}

	state, err := m.stateStore.Load(ctx)
	if err != nil {
		return err
	}
	if state == nil {
		return fmt.Errorf("notification state store returned nil state")
	}
	if state.Findings == nil {
		state.Findings = make(map[string]FindingRecord)
	}

	now := time.Now().UTC()
	seen := make(map[string]bool)
	var urgentKeys []string
	var urgentFindings []model.DriftFinding

	for _, finding := range report.Findings {
		key := FindingKey(workspace, finding)
		seen[key] = true

		record, exists := state.Findings[key]

		if !exists || record.Status == StatusResolved {
			record = FindingRecord{
				Fingerprint:  key,
				Workspace:    workspace,
				ResourceID:   finding.ResourceID,
				ResourceType: finding.ResourceType,
				ResourceName: finding.ResourceName,
				Kind:         string(finding.Kind),
				Field:        finding.Field,
				Severity:     finding.Severity,
				Status:       StatusActive,
				FirstSeen:    now,
			}
		}

		record.Status = StatusActive
		record.LastSeen = now
		record.LastScanID = report.ScanID

		switch finding.Severity {
		case model.SeverityLow:
			if !record.DigestSent {
				record.DigestPending = true
			}

		case model.SeverityCritical,
			model.SeverityHigh,
			model.SeverityWarning:

			if !record.ImmediateNotified {
				urgentKeys = append(urgentKeys, key)
				urgentFindings = append(urgentFindings, finding)
			}
		}

		state.Findings[key] = record
	}

	// Resolve only findings belonging to the workspace just scanned.
	for key, record := range state.Findings {
		if record.Workspace == workspace &&
			record.Status == StatusActive &&
			!seen[key] {

			record.Status = StatusResolved
			record.DigestPending = false
			record.LastSeen = now
			state.Findings[key] = record
		}
	}

	// Persist notification state before publishing.
	if err := m.stateStore.Save(ctx, state); err != nil {
		return err
	}

	if len(urgentFindings) == 0 {
		return nil
	}

	message, err := m.buildImmediateMessage(
		ctx,
		workspace,
		report,
		urgentFindings,
	)
	if err != nil {
		return err
	}

	subject := fmt.Sprintf(
		"[Drift Detector] %d urgent finding(s) in %s",
		len(urgentFindings),
		workspace,
	)

	if err := m.notifier.Send(ctx, subject, message); err != nil {
		return err
	}

	for _, key := range urgentKeys {
		record := state.Findings[key]
		record.ImmediateNotified = true
		state.Findings[key] = record
	}

	return m.stateStore.Save(ctx, state)
}

// SendDigest sends pending low-severity findings.
// It returns false when there is nothing to send.
func (m *Manager) SendDigest(
	ctx context.Context,
	workspace string,
) (bool, error) {
	state, err := m.stateStore.Load(ctx)
	if err != nil {
		return false, err
	}
	if state == nil {
		return false, fmt.Errorf("notification state store returned nil state")
	}

	var pending []FindingRecord

	for _, record := range state.Findings {
		if record.Status != StatusActive ||
			!record.DigestPending ||
			record.DigestSent {
			continue
		}

		if workspace != "" && record.Workspace != workspace {
			continue
		}

		pending = append(pending, record)
	}

	if len(pending) == 0 {
		return false, nil
	}

	// Include CloudTrail attribution for every digest finding.
	message := m.buildDigestMessage(ctx, workspace, pending)

	subject := fmt.Sprintf(
		"[Drift Detector] Daily low-severity digest: %d finding(s)",
		len(pending),
	)

	if err := m.notifier.Send(ctx, subject, message); err != nil {
		return false, err
	}

	for _, record := range pending {
		current := state.Findings[record.Fingerprint]
		current.DigestPending = false
		current.DigestSent = true
		state.Findings[record.Fingerprint] = current
	}

	if err := m.stateStore.Save(ctx, state); err != nil {
		return false, err
	}

	return true, nil
}

func (m *Manager) buildImmediateMessage(
	ctx context.Context,
	workspace string,
	report model.DriftReport,
	findings []model.DriftFinding,
) (string, error) {
	var builder strings.Builder

	builder.WriteString("Terraform drift detected.\n\n")
	fmt.Fprintf(&builder, "Workspace: %s\n", workspace)
	fmt.Fprintf(&builder, "Scan ID: %s\n", report.ScanID)
	fmt.Fprintf(&builder, "Completed: %s\n\n",
		report.CompletedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(&builder, "Urgent findings: %d\n\n", len(findings))

	for index, finding := range findings {
		fmt.Fprintf(&builder, "Finding %d\n", index+1)
		fmt.Fprintf(&builder, "Severity: %s\n", strings.ToUpper(finding.Severity))
		fmt.Fprintf(&builder, "Resource: %s\n", finding.ResourceType)
		fmt.Fprintf(&builder, "Resource ID: %s\n", finding.ResourceID)

		if finding.ResourceName != "" {
			fmt.Fprintf(&builder, "Resource name: %s\n", finding.ResourceName)
		}

		fmt.Fprintf(&builder, "Drift type: %s\n", finding.Kind)

		if finding.Field != "" {
			fmt.Fprintf(&builder, "Changed field: %s\n", finding.Field)
		}

		fmt.Fprintf(&builder, "Expected: %v\n", finding.Expected)
		fmt.Fprintf(&builder, "Actual: %v\n", finding.Actual)

		attribution, err := m.cloudTrail.FindLatest(
			ctx,
			finding.ResourceID,
			eventNamesForFinding(finding),
			m.lookback,
		)

		writeCloudTrailAttribution(&builder, attribution, err)
		builder.WriteString("\n----------------------------------------\n\n")
	}

	builder.WriteString("Review the affected AWS resource and reconcile it with Terraform.\n")

	return builder.String(), nil
}

// buildDigestMessage includes CloudTrail attribution for each low-severity finding.
func (m *Manager) buildDigestMessage(
	ctx context.Context,
	workspace string,
	findings []FindingRecord,
) string {
	var builder strings.Builder

	builder.WriteString("Daily Terraform drift digest\n\n")

	if workspace != "" {
		fmt.Fprintf(&builder, "Workspace: %s\n", workspace)
	}

	fmt.Fprintf(&builder, "Low-severity findings: %d\n\n", len(findings))

	for index, finding := range findings {
		fmt.Fprintf(&builder, "Finding %d\n", index+1)
		fmt.Fprintf(&builder, "Resource: %s\n", finding.ResourceType)
		fmt.Fprintf(&builder, "Resource ID: %s\n", finding.ResourceID)

		if finding.ResourceName != "" {
			fmt.Fprintf(&builder, "Resource name: %s\n", finding.ResourceName)
		}

		fmt.Fprintf(&builder, "Drift type: %s\n", finding.Kind)

		if finding.Field != "" {
			fmt.Fprintf(&builder, "Changed field: %s\n", finding.Field)
		}

		fmt.Fprintf(&builder, "First detected: %s\n",
			finding.FirstSeen.UTC().Format(time.RFC3339))
		fmt.Fprintf(&builder, "Last detected: %s\n",
			finding.LastSeen.UTC().Format(time.RFC3339))

		attribution, err := m.cloudTrail.FindLatest(
			ctx,
			finding.ResourceID,
			eventNamesForRecord(finding),
			m.lookback,
		)

		writeCloudTrailAttribution(&builder, attribution, err)
		builder.WriteString("\n----------------------------------------\n\n")
	}

	builder.WriteString("Review these findings and reconcile them with Terraform.")

	return builder.String()
}

// writeCloudTrailAttribution formats both successful and unsuccessful lookups.
func writeCloudTrailAttribution(
	builder *strings.Builder,
	attribution Attribution,
	lookupErr error,
) {
	if lookupErr != nil {
		fmt.Fprintf(builder, "CloudTrail attribution: Lookup failed: %v\n", lookupErr)
		return
	}

	if !attribution.Found {
		fmt.Fprintf(builder, "CloudTrail attribution: Pending - %s\n",
			displayValue(attribution.LookupNote))
		return
	}

	builder.WriteString("CloudTrail attribution:\n")
	fmt.Fprintf(builder, "  IAM identity: %s\n", displayValue(attribution.Username))
	fmt.Fprintf(builder, "  Actor type: %s\n", displayValue(attribution.ActorType))
	fmt.Fprintf(builder, "  Source IP: %s\n", displayValue(attribution.SourceIP))
	fmt.Fprintf(builder, "  API event: %s\n", displayValue(attribution.EventName))

	eventTime := "Not available"
	if !attribution.EventTime.IsZero() {
		eventTime = attribution.EventTime.UTC().Format(time.RFC3339)
	}
	fmt.Fprintf(builder, "  Event time: %s\n", eventTime)

	fmt.Fprintf(builder, "  Event ID: %s\n", displayValue(attribution.EventID))
}

func eventNamesForFinding(finding model.DriftFinding) []string {
	switch {
	case finding.Kind == model.DriftTagsChanged:
		return []string{"CreateTags", "DeleteTags"}

	case finding.ResourceType == "aws_security_group":
		return []string{
			"ModifySecurityGroupRules",
			"AuthorizeSecurityGroupIngress",
			"RevokeSecurityGroupIngress",
			"UpdateSecurityGroupRuleDescriptionsIngress",
			"CreateSecurityGroup",
			"DeleteSecurityGroup",
		}

	case finding.ResourceType == "aws_instance" &&
		finding.Kind == model.DriftMissingInCloud:
		return []string{"TerminateInstances"}

	case finding.ResourceType == "aws_instance":
		return []string{
			"ModifyInstanceAttribute",
			"RunInstances",
			"StopInstances",
			"StartInstances",
		}

	default:
		return []string{"CreateTags", "DeleteTags"}
	}
}

// eventNamesForRecord maps the stored finding back to the relevant CloudTrail events.
func eventNamesForRecord(finding FindingRecord) []string {
	switch {
	case finding.Kind == string(model.DriftTagsChanged):
		return []string{"CreateTags", "DeleteTags"}

	case finding.ResourceType == "aws_security_group":
		return []string{
			"ModifySecurityGroupRules",
			"AuthorizeSecurityGroupIngress",
			"RevokeSecurityGroupIngress",
			"UpdateSecurityGroupRuleDescriptionsIngress",
			"CreateSecurityGroup",
			"DeleteSecurityGroup",
		}

	case finding.ResourceType == "aws_instance" &&
		finding.Kind == string(model.DriftMissingInCloud):
		return []string{"TerminateInstances"}

	case finding.ResourceType == "aws_instance":
		return []string{
			"ModifyInstanceAttribute",
			"RunInstances",
			"StopInstances",
			"StartInstances",
		}

	default:
		return []string{"CreateTags", "DeleteTags"}
	}
}

func displayValue(value string) string {
	if strings.TrimSpace(value) == "" {
		return "Not available"
	}
	return value
}
