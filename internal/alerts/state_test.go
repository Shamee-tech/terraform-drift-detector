package alerts

import (
	"testing"

	"github.com/driftctl/driftctl/internal/model"
)

func TestNewNotificationState(t *testing.T) {
	state := NewNotificationState()

	if state == nil {
		t.Fatal("expected notification state, got nil")
	}

	if state.Version != StateVersion {
		t.Errorf("expected version %d, got %d", StateVersion, state.Version)
	}

	if state.Findings == nil {
		t.Fatal("expected initialized findings map")
	}

	if len(state.Findings) != 0 {
		t.Errorf("expected empty findings map, got %d entries", len(state.Findings))
	}
}

func TestFindingKeyIsStable(t *testing.T) {
	finding := model.DriftFinding{
		Kind:         model.DriftTagsChanged,
		ResourceID:   "sg-123456",
		ResourceType: "aws_security_group",
		Field:        "tags",
		Severity:     model.SeverityLow,
		Expected:     map[string]string{"environment": "prod"},
		Actual:       map[string]string{"environment": "test"},
	}

	first := FindingKey("prod", finding)
	second := FindingKey("prod", finding)

	if first != second {
		t.Fatal("same finding should produce the same fingerprint")
	}

	if first == "" {
		t.Fatal("expected a non-empty fingerprint")
	}
}

func TestFindingKeyChangesForDifferentWorkspace(t *testing.T) {
	finding := model.DriftFinding{
		Kind:         model.DriftTagsChanged,
		ResourceID:   "sg-123456",
		ResourceType: "aws_security_group",
		Field:        "tags",
		Severity:     model.SeverityLow,
		Expected:     "prod",
		Actual:       "test",
	}

	prodKey := FindingKey("prod", finding)
	devKey := FindingKey("dev", finding)

	if prodKey == devKey {
		t.Fatal("different workspaces should produce different fingerprints")
	}
}

func TestFindingKeyChangesForDifferentActualValue(t *testing.T) {
	firstFinding := model.DriftFinding{
		Kind:         model.DriftTagsChanged,
		ResourceID:   "sg-123456",
		ResourceType: "aws_security_group",
		Field:        "tags",
		Severity:     model.SeverityLow,
		Expected:     "prod",
		Actual:       "test",
	}

	secondFinding := firstFinding
	secondFinding.Actual = "staging"

	firstKey := FindingKey("prod", firstFinding)
	secondKey := FindingKey("prod", secondFinding)

	if firstKey == secondKey {
		t.Fatal("different actual values should produce different fingerprints")
	}
}
