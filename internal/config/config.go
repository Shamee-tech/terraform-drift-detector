package config

import (
	"fmt"
	"os"

	"github.com/driftctl/driftctl/internal/model"
	"gopkg.in/yaml.v3"
)

// File represents the driftctl configuration.
type File struct {
	Database      string              `yaml:"database"`
	API           APIConfig           `yaml:"api"`
	Workspaces    []model.Workspace   `yaml:"workspaces"`
	ReportStorage ReportStorageConfig `yaml:"report_storage"`
	Alerting      AlertingConfig      `yaml:"alerting"`
}

// ReportStorageConfig defines where scan reports are archived.
type ReportStorageConfig struct {
	Backend string `yaml:"backend"`
	Bucket  string `yaml:"bucket"`
	Prefix  string `yaml:"prefix"`
	Region  string `yaml:"region"`
}

// AlertingConfig controls drift notifications.
type AlertingConfig struct {
	Enabled    bool             `yaml:"enabled"`
	SNS        SNSConfig        `yaml:"sns"`
	CloudTrail CloudTrailConfig `yaml:"cloudtrail"`
	Digest     DigestConfig     `yaml:"digest"`
}

// SNSConfig defines the SNS notification topic.
type SNSConfig struct {
	TopicARN string `yaml:"topic_arn"`
	Region   string `yaml:"region"`
}

// CloudTrailConfig controls audit-event lookup.
type CloudTrailConfig struct {
	Region          string `yaml:"region"`
	LookbackMinutes int    `yaml:"lookback_minutes"`
}

// DigestConfig defines daily low-severity digest settings.
type DigestConfig struct {
	Time     string `yaml:"time"`
	Timezone string `yaml:"timezone"`
}

// APIConfig holds server settings.
type APIConfig struct {
	Addr   string `yaml:"addr"`
	APIKey string `yaml:"api_key"`
}

// Load reads configuration from a YAML file.
func Load(path string) (*File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}

	var cfg File
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}

	if cfg.Database == "" {
		cfg.Database = "driftctl.db"
	}
	if cfg.API.Addr == "" {
		cfg.API.Addr = ":8080"
	}

	return &cfg, nil
}
