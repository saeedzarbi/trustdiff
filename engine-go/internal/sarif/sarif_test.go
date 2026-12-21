package sarif

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIngestAndWriteRoundTrip(t *testing.T) {
	doc := `{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [{
    "tool": {"driver": {"name": "gosec", "version": "1"}},
    "results": [{
      "ruleId": "G101",
      "level": "warning",
      "message": {"text": "hardcoded credential"},
      "locations": [{"physicalLocation": {
        "artifactLocation": {"uri": "main.go"},
        "region": {"startLine": 3}
      }}]
    }]
  }]
}`
	dir := t.TempDir()
	path := filepath.Join(dir, "in.sarif")
	if err := os.WriteFile(path, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	results, err := Ingest(path)
	if err != nil || len(results) != 1 {
		t.Fatalf("ingest: %v len=%d", err, len(results))
	}
	out := NewReport("trustdiff", "0.0.1", results)
	if out.Version != "2.1.0" || len(out.Runs[0].Results) != 1 {
		t.Fatalf("%+v", out)
	}
}

func TestSeverityToLevel(t *testing.T) {
	if SeverityToLevel("high") != "error" || SeverityToLevel("low") != "note" {
		t.Fatal("unexpected level mapping")
	}
}
