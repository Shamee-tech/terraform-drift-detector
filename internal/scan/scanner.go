package scan

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/driftctl/driftctl/internal/drift"
	"github.com/driftctl/driftctl/internal/model"
	"github.com/driftctl/driftctl/internal/providers"
	"github.com/driftctl/driftctl/internal/state"
	"github.com/driftctl/driftctl/internal/store"
)

// ReportArchiver stores scan reports outside the local database.
type ReportArchiver interface {
	Archive(ctx context.Context, report *model.DriftReport) error
}

// Scanner orchestrates drift detection scans.
type Scanner struct {
	StateReader *state.DefaultReader
	Extractor   *state.Extractor
	Providers   *providers.Registry
	Store       store.Store
	Archiver    ReportArchiver
}

// Options configures a single scan run.
type Options struct {
	WorkspaceID   string
	WorkspaceName string
	Provider      string
	State         model.StateConfig
	Regions       []string
	Compare       model.CompareConfig
	SkipCloud     bool
}

// NewScanner creates a scanner using the supplied store.
func NewScanner(st store.Store) *Scanner {
	return &Scanner{
		StateReader: state.NewReader(),
		Providers:   providers.DefaultRegistry(),
		Store:       st,
	}
}

// Run executes a full drift scan pipeline.
func (s *Scanner) Run(
	ctx context.Context,
	opts Options,
) (*model.DriftReport, error) {
	scanID := uuid.New().String()
	started := time.Now().UTC()

	report := &model.DriftReport{
		ScanID:      scanID,
		WorkspaceID: opts.WorkspaceID,
		Workspace:   opts.WorkspaceName,
		StartedAt:   started,
		Status:      model.ScanStatusRunning,
	}

	if err := s.Store.SaveScan(ctx, report); err != nil {
		return nil, fmt.Errorf("save scan: %w", err)
	}

	extractor := state.NewExtractor(opts.Provider)

	stateData, err := s.StateReader.Read(ctx, opts.State)
	if err != nil {
		return s.failScan(ctx, report, fmt.Errorf("read state: %w", err))
	}

	expected, err := extractor.Extract(stateData)
	if err != nil {
		return s.failScan(ctx, report, fmt.Errorf("extract state: %w", err))
	}

	var actual []model.Resource
	var fetchErrors []string
	var unsupportedResources []model.Resource

	comparisonExpected := expected

	if !opts.SkipCloud {
		provider, ok := s.Providers.Get(opts.Provider)
		if !ok {
			return s.failScan(
				ctx,
				report,
				fmt.Errorf("unsupported provider: %s", opts.Provider),
			)
		}

		comparisonExpected, unsupportedResources = classifyResources(
			expected,
			provider.SupportedTypes(),
		)

		unsupportedTypes := make(map[string]bool)
		for _, resource := range unsupportedResources {
			unsupportedTypes[resource.Type] = true
		}

		for resourceType := range unsupportedTypes {
			report.UnsupportedTypes = append(
				report.UnsupportedTypes,
				resourceType,
			)
		}

		actual, err = provider.FetchResources(
			ctx,
			comparisonExpected,
			opts.Regions,
		)
		if err != nil {
			fetchErrors = append(fetchErrors, err.Error())
		}
	}

	engine := drift.NewEngine(opts.Compare)
	findings := engine.Compare(comparisonExpected, actual)

	report.CompletedAt = time.Now().UTC()
	report.Status = model.ScanStatusCompleted
	report.Summary = drift.BuildSummary(len(expected), findings)
	report.Summary.UnsupportedResources = len(unsupportedResources)
	report.Findings = findings
	report.Errors = fetchErrors

	if err := s.Store.SaveScan(ctx, report); err != nil {
		return nil, fmt.Errorf("save completed scan: %w", err)
	}

	// Archive the completed report when an archiver is configured.
	if err := s.archiveReport(ctx, report); err != nil {
		return report, err
	}

	return report, nil
}

// failScan records a failed scan and attempts to archive its report.
func (s *Scanner) failScan(
	ctx context.Context,
	report *model.DriftReport,
	scanErr error,
) (*model.DriftReport, error) {
	report.CompletedAt = time.Now().UTC()
	report.Status = model.ScanStatusFailed
	report.Errors = append(report.Errors, scanErr.Error())

	if err := s.Store.SaveScan(ctx, report); err != nil {
		scanErr = fmt.Errorf("%w; save failed scan: %v", scanErr, err)
	}

	if err := s.archiveReport(ctx, report); err != nil {
		scanErr = fmt.Errorf("%w; archive failed scan: %v", scanErr, err)
	}

	return report, scanErr
}

// archiveReport uploads a report when an archiver is configured.
func (s *Scanner) archiveReport(
	ctx context.Context,
	report *model.DriftReport,
) error {
	if s.Archiver == nil {
		return nil
	}

	if err := s.Archiver.Archive(ctx, report); err != nil {
		return fmt.Errorf("archive scan report: %w", err)
	}

	return nil
}

// classifyResources separates supported and unsupported resource types.
func classifyResources(
	expected []model.Resource,
	supportedTypes []string,
) ([]model.Resource, []model.Resource) {
	supported := make(map[string]bool, len(supportedTypes))

	for _, resourceType := range supportedTypes {
		supported[resourceType] = true
	}

	var supportedResources []model.Resource
	var unsupportedResources []model.Resource

	for _, resource := range expected {
		if supported[resource.Type] {
			supportedResources = append(supportedResources, resource)
		} else {
			unsupportedResources = append(unsupportedResources, resource)
		}
	}

	return supportedResources, unsupportedResources
}
