package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDefaultPath(t *testing.T) {
	dir := filepath.Join("..", "..", "..")
	cfg, err := Load(filepath.Join(dir, ".trustdiff.yaml"))
	if err != nil {
		t.Skip(err)
	}
	if cfg.SeverityThreshold == "" {
		t.Fatal("missing threshold")
	}
}

func TestValidateThreshold(t *testing.T) {
	c := &Config{SeverityThreshold: "nope"}
	if err := c.Validate(); err == nil {
		t.Fatal("expected error")
	}
}

func TestLoadMissing(t *testing.T) {
	if _, err := Load(filepath.Join(os.TempDir(), "missing-trustdiff.yaml")); err == nil {
		t.Fatal("expected error")
	}
}
