package alerts

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/driftctl/driftctl/internal/model"
)

// fakeStateStore keeps notification state in memory.
type fakeStateStore struct {
	state *NotificationState
}

func (f *fakeStateStore) Load(
	ctx context.Context,
) (*NotificationState, error) {
	if f.state == nil {
		f.state = NewNotificationState()
	}
	return f.state, nil
}

func (f *fakeStateStore) Save(
	ctx context.Context,
	state *NotificationState,
) error {
	f.state = state
	return nil
}

// fakeNotifier records messages in memory.
type fakeNotifier struct {
	messages []string
	subjects []string
}

func (f *fakeNotifier) Send(
	ctx context.Context,
	subject string,
	message string,
) error {
	f.subjects = append(f.subjects, subject)
	f.messages = append(f.messages, message)
	return nil
}

// fakeCloudTrail simulates CloudTrail lookups without contacting AWS.
type fakeCloudTrail struct {
	calls          int
	result         Attribution
	err            error
	lastResourceID string
	lastEventNames []string
}

func (f *fakeCloudTrail) FindLatest(
	ctx context.Context,
	resourceID string,
	eventNames []string,
	lookback time.Duration,
) (Attribution, error) {
	f.calls++
	f.lastResourceID = resourceID
	f.lastEventNames = eventNames

	if f.err != nil {
		return Attribution{}, f.err
	}

	if !f.result.Found && f.result.LookupNote == "" {
		return Attribution{
			Found:      false,
			LookupNote: "Fake CloudTrail: no event found",
		}, nil
	}

	return f.result, nil
}

func newTestManager(t *testing.T) (
	*Manager,
	*fakeStateStore,
	*fakeNotifier,
	*fakeCloudTrail,
) {
	t.Helper()

	state := &fakeStateStore{
		state: NewNotificationState(),
	}

	notifier := &fakeNotifier{}
	cloudTrail := &fakeCloudTrail{}

	manager, err := NewManager(
		state,
		notifier,
		cloudTrail,
		time.Hour,
	)
	if err != nil {
		t.Fatalf("create test manager: %v", err)
	}

	return manager, state, notifier, cloudTrail
}

func urgentFinding(actual string) model.DriftFinding {
	return model.DriftFinding{
		Kind:         model.DriftAttributeChange,
		ResourceID:   "i-test123",
		ResourceType: "aws_instance",
		ResourceName: "test-instance",
		Field:        "instance_type",
		Expected:     "t3.micro",
		Actual:       actual,
		Severity:     model.SeverityHigh,
	}
}

func lowFinding() model.DriftFinding {
	return model.DriftFinding{
		Kind:         model.DriftTagsChanged,
		ResourceID:   "sg-test123",
		ResourceType: "aws_security_group",
		ResourceName: "test-security-group",
		Field:        "tags",
		Expected:     "environment=prod",
		Actual:       "environment=test",
		Severity:     model.SeverityLow,
	}
}

func testReport(
	workspace string,
	scanID string,
	findings ...model.DriftFinding,
) model.DriftReport {
	return model.DriftReport{
		ScanID:      scanID,
		Workspace:   workspace,
		StartedAt:   time.Now().UTC(),
		CompletedAt: time.Now().UTC(),
		Status:      "completed",
		Findings:    findings,
	}
}

func TestFirstUrgentFindingSendsNotification(t *testing.T) {
	ctx := context.Background()
	manager, _, notifier, cloudTrail := newTestManager(t)

	report := testReport("prod", "scan-001", urgentFinding("t3.small"))

	if err := manager.ProcessScan(ctx, report); err != nil {
		t.Fatalf("process scan: %v", err)
	}

	if len(notifier.messages) != 1 {
		t.Fatalf("expected 1 notification, got %d", len(notifier.messages))
	}

	if cloudTrail.calls != 1 {
		t.Fatalf("expected 1 fake CloudTrail lookup, got %d", cloudTrail.calls)
	}

	if notifier.subjects[0] == "" {
		t.Fatal("expected notification subject")
	}
}

func TestRepeatedFindingDoesNotSendDuplicate(t *testing.T) {
	ctx := context.Background()
	manager, _, notifier, cloudTrail := newTestManager(t)

	finding := urgentFinding("t3.small")

	first := testReport("prod", "scan-001", finding)
	second := testReport("prod", "scan-002", finding)

	if err := manager.ProcessScan(ctx, first); err != nil {
		t.Fatalf("first scan: %v", err)
	}
	if err := manager.ProcessScan(ctx, second); err != nil {
		t.Fatalf("second scan: %v", err)
	}

	if len(notifier.messages) != 1 {
		t.Fatalf("expected duplicate suppression to keep 1 notification, got %d",
			len(notifier.messages))
	}

	if cloudTrail.calls != 1 {
		t.Fatalf("expected CloudTrail lookup only once, got %d", cloudTrail.calls)
	}
}

func TestChangedFindingSendsNewNotification(t *testing.T) {
	ctx := context.Background()
	manager, _, notifier, _ := newTestManager(t)

	first := testReport("prod", "scan-001", urgentFinding("t3.small"))
	second := testReport("prod", "scan-002", urgentFinding("t3.medium"))

	if err := manager.ProcessScan(ctx, first); err != nil {
		t.Fatalf("first scan: %v", err)
	}
	if err := manager.ProcessScan(ctx, second); err != nil {
		t.Fatalf("second scan: %v", err)
	}

	if len(notifier.messages) != 2 {
		t.Fatalf("expected 2 notifications for different findings, got %d",
			len(notifier.messages))
	}
}

func TestLowFindingWaitsForDigest(t *testing.T) {
	ctx := context.Background()
	manager, _, notifier, cloudTrail := newTestManager(t)

	report := testReport("prod", "scan-001", lowFinding())

	if err := manager.ProcessScan(ctx, report); err != nil {
		t.Fatalf("process scan: %v", err)
	}

	if len(notifier.messages) != 0 {
		t.Fatalf("expected no immediate notification, got %d",
			len(notifier.messages))
	}

	sent, err := manager.SendDigest(ctx, "prod")
	if err != nil {
		t.Fatalf("send digest: %v", err)
	}

	if !sent {
		t.Fatal("expected digest to be sent")
	}

	if len(notifier.messages) != 1 {
		t.Fatalf("expected 1 digest notification, got %d",
			len(notifier.messages))
	}

	if cloudTrail.calls != 1 {
		t.Fatalf("expected 1 CloudTrail lookup for digest, got %d",
			cloudTrail.calls)
	}

	if !strings.Contains(notifier.messages[0], "CloudTrail attribution: Pending") {
		t.Fatal("expected digest to explain that CloudTrail attribution is pending")
	}
}

func TestLowSeverityDigestIncludesCloudTrailAttribution(t *testing.T) {
	ctx := context.Background()
	manager, _, notifier, cloudTrail := newTestManager(t)

	eventTime := time.Date(
		2026, 12, 4, 3, 30, 0, 0, time.UTC,
	)

	cloudTrail.result = Attribution{
		Found:     true,
		Username:  "Shameema",
		ActorType: "IAMUser",
		SourceIP:  "203.0.113.10",
		EventName: "CreateTags",
		EventTime: eventTime,
		EventID:   "event-123",
	}

	if err := manager.ProcessScan(
		ctx,
		testReport("prod", "scan-001", lowFinding()),
	); err != nil {
		t.Fatalf("process scan: %v", err)
	}

	sent, err := manager.SendDigest(ctx, "prod")
	if err != nil {
		t.Fatalf("send digest: %v", err)
	}
	if !sent {
		t.Fatal("expected digest to be sent")
	}

	if len(notifier.messages) != 1 {
		t.Fatalf("expected 1 digest email, got %d", len(notifier.messages))
	}

	message := notifier.messages[0]

	expectedContent := []string{
		"Daily Terraform drift digest",
		"CloudTrail attribution:",
		"IAM identity: Shameema",
		"Actor type: IAMUser",
		"Source IP: 203.0.113.10",
		"API event: CreateTags",
		"Event time: 2026-12-04T03:30:00Z",
		"Event ID: event-123",
	}

	for _, expected := range expectedContent {
		if !strings.Contains(message, expected) {
			t.Errorf("digest email does not contain %q", expected)
		}
	}

	if cloudTrail.calls != 1 {
		t.Fatalf("expected 1 CloudTrail lookup, got %d", cloudTrail.calls)
	}

	if cloudTrail.lastResourceID != "sg-test123" {
		t.Errorf("expected CloudTrail lookup for sg-test123, got %s",
			cloudTrail.lastResourceID)
	}

	if len(cloudTrail.lastEventNames) == 0 ||
		cloudTrail.lastEventNames[0] != "CreateTags" {
		t.Errorf("expected CreateTags as the first CloudTrail event, got %v",
			cloudTrail.lastEventNames)
	}
}

func TestDigestDoesNotSendSameFindingTwice(t *testing.T) {
	ctx := context.Background()
	manager, _, notifier, cloudTrail := newTestManager(t)

	report := testReport("prod", "scan-001", lowFinding())

	if err := manager.ProcessScan(ctx, report); err != nil {
		t.Fatalf("process scan: %v", err)
	}

	firstSent, err := manager.SendDigest(ctx, "prod")
	if err != nil {
		t.Fatalf("first digest: %v", err)
	}

	secondSent, err := manager.SendDigest(ctx, "prod")
	if err != nil {
		t.Fatalf("second digest: %v", err)
	}

	if !firstSent {
		t.Fatal("expected first digest to be sent")
	}
	if secondSent {
		t.Fatal("expected second digest not to be sent")
	}
	if len(notifier.messages) != 1 {
		t.Fatalf("expected exactly 1 notification, got %d",
			len(notifier.messages))
	}
	if cloudTrail.calls != 1 {
		t.Fatalf("expected only 1 CloudTrail lookup, got %d", cloudTrail.calls)
	}
}

func TestResolvedFindingReturningSendsNewNotification(t *testing.T) {
	ctx := context.Background()
	manager, _, notifier, _ := newTestManager(t)

	finding := urgentFinding("t3.small")

	if err := manager.ProcessScan(
		ctx,
		testReport("prod", "scan-001", finding),
	); err != nil {
		t.Fatalf("first scan: %v", err)
	}

	if err := manager.ProcessScan(
		ctx,
		testReport("prod", "scan-002"),
	); err != nil {
		t.Fatalf("resolution scan: %v", err)
	}

	if err := manager.ProcessScan(
		ctx,
		testReport("prod", "scan-003", finding),
	); err != nil {
		t.Fatalf("returning finding scan: %v", err)
	}

	if len(notifier.messages) != 2 {
		t.Fatalf("expected 2 notifications after finding returned, got %d",
			len(notifier.messages))
	}
}

func TestScanningWorkspaceDoesNotResolveOtherWorkspace(t *testing.T) {
	ctx := context.Background()
	manager, state, _, _ := newTestManager(t)

	finding := urgentFinding("t3.small")

	if err := manager.ProcessScan(
		ctx,
		testReport("dev", "scan-dev-001", finding),
	); err != nil {
		t.Fatalf("dev scan: %v", err)
	}

	devKey := FindingKey("dev", finding)

	if err := manager.ProcessScan(
		ctx,
		testReport("prod", "scan-prod-001"),
	); err != nil {
		t.Fatalf("prod scan: %v", err)
	}

	record, exists := state.state.Findings[devKey]
	if !exists {
		t.Fatal("expected dev finding to remain in state")
	}

	if record.Status != StatusActive {
		t.Fatalf("expected dev finding to remain active, got %s",
			record.Status)
	}
}

func TestNewManagerRejectsNilDependencies(t *testing.T) {
	_, err := NewManager(nil, nil, nil, time.Hour)

	if err == nil {
		t.Fatal("expected error when dependencies are nil")
	}

	if err.Error() == "" {
		t.Fatal(fmt.Sprintf("expected a useful error message"))
	}
}
