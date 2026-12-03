package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/driftctl/driftctl/internal/alerts"
	"github.com/driftctl/driftctl/internal/archive"
	"github.com/driftctl/driftctl/internal/config"
	"github.com/driftctl/driftctl/internal/model"
	"github.com/driftctl/driftctl/internal/output"
	"github.com/driftctl/driftctl/internal/scan"
	"github.com/driftctl/driftctl/internal/store"
)

func main() {
	if err := newRootCmd().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

func newRootCmd() *cobra.Command {
	var cfgFile string

	root := &cobra.Command{
		Use:   "driftctl",
		Short: "Terraform drift detection CLI",
	}

	root.PersistentFlags().StringVar(&cfgFile, "config", "", "path to driftctl.yaml")

	root.AddCommand(newScanCmd(&cfgFile))
	root.AddCommand(newReportCmd(&cfgFile))
	root.AddCommand(newWorkspaceCmd(&cfgFile))
	root.AddCommand(newScheduleCmd(&cfgFile))
	root.AddCommand(newDigestCmd(&cfgFile))

	return root
}

func openStore(cfgFile string) (store.Store, *config.File, error) {
	dbPath := "driftctl.db"
	var cfg *config.File

	if cfgFile != "" {
		var err error
		cfg, err = config.Load(cfgFile)
		if err != nil {
			return nil, nil, err
		}

		if cfg.Database != "" {
			dbPath = cfg.Database
		}
	}

	st, err := store.OpenSQLite(dbPath)
	if err != nil {
		return nil, nil, err
	}

	return st, cfg, nil
}

// newAlertManager initializes S3 notification state, SNS, and CloudTrail.
func newAlertManager(
	ctx context.Context,
	cfg *config.File,
	workspace string,
) (*alerts.Manager, error) {
	if cfg == nil {
		return nil, fmt.Errorf("configuration is required for alerting")
	}

	if !cfg.Alerting.Enabled {
		return nil, fmt.Errorf("alerting is disabled in the configuration")
	}

	if workspace == "" {
		return nil, fmt.Errorf("workspace is required for alerting")
	}

	bucket := cfg.ReportStorage.Bucket
	if bucket == "" {
		return nil, fmt.Errorf("report_storage.bucket is required for notification state storage")
	}

	stateRegion := cfg.ReportStorage.Region
	if stateRegion == "" {
		stateRegion = cfg.Alerting.SNS.Region
	}
	if stateRegion == "" {
		return nil, fmt.Errorf("report_storage.region or alerting.sns.region is required")
	}

	snsRegion := cfg.Alerting.SNS.Region
	if snsRegion == "" {
		snsRegion = stateRegion
	}

	cloudTrailRegion := cfg.Alerting.CloudTrail.Region
	if cloudTrailRegion == "" {
		cloudTrailRegion = stateRegion
	}

	lookback := time.Duration(cfg.Alerting.CloudTrail.LookbackMinutes) * time.Minute
	if lookback <= 0 {
		lookback = time.Hour
	}

	stateKey := fmt.Sprintf("notification-state/%s.json", workspace)

	stateStore, err := alerts.NewS3StateStore(
		ctx,
		stateRegion,
		bucket,
		stateKey,
	)
	if err != nil {
		return nil, fmt.Errorf("initialize notification state storage: %w", err)
	}

	notifier, err := alerts.NewSNSNotifier(
		ctx,
		snsRegion,
		cfg.Alerting.SNS.TopicARN,
	)
	if err != nil {
		return nil, fmt.Errorf("initialize SNS notifier: %w", err)
	}

	cloudTrail, err := alerts.NewCloudTrailLookup(
		ctx,
		cloudTrailRegion,
	)
	if err != nil {
		return nil, fmt.Errorf("initialize CloudTrail lookup: %w", err)
	}

	manager, err := alerts.NewManager(
		stateStore,
		notifier,
		cloudTrail,
		lookback,
	)
	if err != nil {
		return nil, fmt.Errorf("initialize notification manager: %w", err)
	}

	return manager, nil
}

func newScanCmd(cfgFile *string) *cobra.Command {
	var (
		workspace   string
		statePath   string
		provider    string
		regions     []string
		outputFmt   string
		skipCloud   bool
		stateBucket string
		stateKey    string
		stateRegion string
	)

	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Run a drift scan",
		RunE: func(cmd *cobra.Command, args []string) error {
			st, cfg, err := openStore(*cfgFile)
			if err != nil {
				return err
			}
			defer st.Close()

			if cfg != nil {
				for i := range cfg.Workspaces {
					if err := st.SaveWorkspace(cmd.Context(), &cfg.Workspaces[i]); err != nil {
						return err
					}
				}
			}

			scanner := scan.NewScanner(st)

			// Configure S3 report archiving when enabled.
			if cfg != nil && cfg.ReportStorage.Backend != "" {
				switch cfg.ReportStorage.Backend {
				case "s3":
					archiver, err := archive.NewS3Archiver(
						cmd.Context(),
						cfg.ReportStorage.Bucket,
						cfg.ReportStorage.Prefix,
						cfg.ReportStorage.Region,
					)
					if err != nil {
						return fmt.Errorf("initialize S3 report archiver: %w", err)
					}

					scanner.Archiver = archiver

				default:
					return fmt.Errorf(
						"unsupported report storage backend: %s",
						cfg.ReportStorage.Backend,
					)
				}
			}

			opts := scan.Options{
				Compare: model.CompareConfig{},
				Regions: regions,
			}

			if workspace != "" {
				ws, err := st.GetWorkspaceByName(cmd.Context(), workspace)
				if err != nil {
					return fmt.Errorf("workspace %q: %w", workspace, err)
				}

				opts.WorkspaceID = ws.ID
				opts.WorkspaceName = ws.Name
				opts.Provider = ws.Provider
				opts.State = ws.State
				opts.Regions = ws.Regions
				opts.Compare = ws.Compare
			} else {
				if statePath == "" && stateBucket == "" {
					return fmt.Errorf("either --workspace, --state, or --state-bucket is required")
				}

				if provider == "" {
					provider = "aws"
				}

				opts.WorkspaceName = "adhoc"
				opts.Provider = provider

				if stateBucket != "" {
					opts.State = model.StateConfig{
						Backend: "s3",
						Bucket:  stateBucket,
						Key:     stateKey,
						Region:  stateRegion,
					}
				} else {
					opts.State = model.StateConfig{
						Backend: "local",
						Path:    statePath,
					}
				}
			}

			opts.SkipCloud = skipCloud

			report, scanErr := scanner.Run(cmd.Context(), opts)
			if report == nil {
				return scanErr
			}

			if err := output.Format(os.Stdout, report, outputFmt); err != nil {
				return err
			}

			// Do not update notification state using an unsuccessful scan.
			if scanErr != nil {
				return scanErr
			}

			// Process notifications only when alerting is enabled.
			if cfg != nil && cfg.Alerting.Enabled {
				reportWorkspace := report.Workspace
				if reportWorkspace == "" {
					reportWorkspace = opts.WorkspaceName
					report.Workspace = reportWorkspace
				}

				manager, err := newAlertManager(
					cmd.Context(),
					cfg,
					reportWorkspace,
				)
				if err != nil {
					return err
				}

				if err := manager.ProcessScan(cmd.Context(), *report); err != nil {
					return fmt.Errorf("process drift notifications: %w", err)
				}
			}

			if output.HasDrift(report) {
				os.Exit(1)
			}

			return nil
		},
	}

	cmd.Flags().StringVar(&workspace, "workspace", "", "workspace name")
	cmd.Flags().StringVar(&statePath, "state", "", "path to terraform.tfstate")
	cmd.Flags().StringVar(&provider, "provider", "aws", "cloud provider")
	cmd.Flags().StringSliceVar(&regions, "region", nil, "cloud regions (repeatable)")
	cmd.Flags().StringVar(&outputFmt, "output", "table", "output format: json|table")
	cmd.Flags().BoolVar(&skipCloud, "skip-cloud", false, "skip cloud fetch (state-only, for testing)")
	cmd.Flags().StringVar(&stateBucket, "state-bucket", "", "S3 bucket for terraform state")
	cmd.Flags().StringVar(&stateKey, "state-key", "", "S3 key for terraform state")
	cmd.Flags().StringVar(&stateRegion, "state-region", "", "S3 region for terraform state")

	return cmd
}
func newDigestCmd(cfgFile *string) *cobra.Command {
	var workspace string

	cmd := &cobra.Command{
		Use:   "digest",
		Short: "Send a digest of pending low-severity drift findings",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if workspace == "" {
				return fmt.Errorf("--workspace is required")
			}

			// Load configuration directly without opening SQLite.
			cfg, err := config.Load(*cfgFile)
			if err != nil {
				return fmt.Errorf("load configuration: %w", err)
			}

			manager, err := newAlertManager(cmd.Context(), cfg, workspace)
			if err != nil {
				return err
			}

			sent, err := manager.SendDigest(cmd.Context(), workspace)
			if err != nil {
				return fmt.Errorf("send drift digest: %w", err)
			}

			if !sent {
				fmt.Printf(
					"No pending low-severity findings for workspace %q. No email sent.\n",
					workspace,
				)
				return nil
			}

			fmt.Printf(
				"Low-severity drift digest sent for workspace %q.\n",
				workspace,
			)
			return nil
		},
	}

	cmd.Flags().StringVar(&workspace, "workspace", "", "workspace name")
	_ = cmd.MarkFlagRequired("workspace")

	return cmd
}

func newReportCmd(cfgFile *string) *cobra.Command {
	var outputFmt string

	cmd := &cobra.Command{
		Use:   "report [scan-id]",
		Short: "Show a drift report",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, _, err := openStore(*cfgFile)
			if err != nil {
				return err
			}
			defer st.Close()

			report, err := st.GetScan(cmd.Context(), args[0])
			if err != nil {
				return err
			}

			return output.Format(os.Stdout, report, outputFmt)
		},
	}

	cmd.Flags().StringVar(&outputFmt, "output", "table", "output format: json|table")

	return cmd
}

func newWorkspaceCmd(cfgFile *string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "workspace",
		Short: "Manage workspaces",
	}

	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List workspaces",
		RunE: func(cmd *cobra.Command, args []string) error {
			return listWorkspaces(cmd.Context(), *cfgFile)
		},
	})

	return cmd
}

func listWorkspaces(ctx context.Context, cfgFile string) error {
	st, _, err := openStore(cfgFile)
	if err != nil {
		return err
	}
	defer st.Close()

	list, err := st.ListWorkspaces(ctx)
	if err != nil {
		return err
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")

	return enc.Encode(list)
}

func newScheduleCmd(cfgFile *string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "schedule",
		Short: "Manage scan schedules",
	}

	var cronExpr, workspace string

	create := &cobra.Command{
		Use:   "create",
		Short: "Create or update a schedule",
		RunE: func(cmd *cobra.Command, args []string) error {
			st, _, err := openStore(*cfgFile)
			if err != nil {
				return err
			}
			defer st.Close()

			ws, err := st.GetWorkspaceByName(cmd.Context(), workspace)
			if err != nil {
				return err
			}

			return st.SaveSchedule(cmd.Context(), ws.ID, cronExpr)
		},
	}

	create.Flags().StringVar(&workspace, "workspace", "", "workspace name")
	create.Flags().StringVar(&cronExpr, "cron", "", "cron expression")

	_ = create.MarkFlagRequired("workspace")
	_ = create.MarkFlagRequired("cron")

	cmd.AddCommand(create)

	return cmd
}
