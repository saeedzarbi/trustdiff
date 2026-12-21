package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Version           int      `yaml:"version"`
	Languages         []string `yaml:"languages"`
	Mode              string   `yaml:"mode"`
	SeverityThreshold string   `yaml:"severity_threshold"`
	Policy            struct {
		Path string `yaml:"path"`
	} `yaml:"policy"`
	SARIFInputs []string `yaml:"sarif_inputs"`
	Output      struct {
		Formats []string `yaml:"formats"`
	} `yaml:"output"`
	Agent struct {
		Enabled            bool   `yaml:"enabled"`
		BaseURL            string `yaml:"base_url"`
		Model              string `yaml:"model"`
		MaxCallsPerFinding int    `yaml:"max_calls_per_finding"`
		TimeoutSeconds     int    `yaml:"timeout_seconds"`
	} `yaml:"agent"`
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, err
	}
	if c.SeverityThreshold == "" {
		c.SeverityThreshold = "high"
	}
	if c.Mode == "" {
		c.Mode = "offline"
	}
	return &c, nil
}

func (c *Config) Validate() error {
	valid := map[string]bool{"info": true, "low": true, "medium": true, "high": true, "critical": true}
	if !valid[c.SeverityThreshold] {
		return fmt.Errorf("invalid severity_threshold %q", c.SeverityThreshold)
	}
	return nil
}
