package sarif

import (
	"encoding/json"
	"os"
)

// Report is a minimal SARIF 2.1.0 log for writing findings.
type Report struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

type Run struct {
	Tool    Tool     `json:"tool"`
	Results []Result `json:"results"`
}

type Tool struct {
	Driver Driver `json:"driver"`
}

type Driver struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Result struct {
	RuleID    string         `json:"ruleId"`
	Level     string         `json:"level"`
	Message   Message        `json:"message"`
	Locations []LocationWrap `json:"locations"`
}

type Message struct {
	Text string `json:"text"`
}

type LocationWrap struct {
	PhysicalLocation PhysicalLocation `json:"physicalLocation"`
}

type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           Region           `json:"region"`
}

type ArtifactLocation struct {
	URI string `json:"uri"`
}

type Region struct {
	StartLine int `json:"startLine"`
}

// Ingest reads external SARIF and returns rule IDs with locations.
func Ingest(path string) ([]Result, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rep Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, err
	}
	var out []Result
	for _, run := range rep.Runs {
		out = append(out, run.Results...)
	}
	return out, nil
}

func NewReport(toolName, toolVersion string, results []Result) Report {
	return Report{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []Run{{
			Tool:    Tool{Driver: Driver{Name: toolName, Version: toolVersion}},
			Results: results,
		}},
	}
}

func SeverityToLevel(sev string) string {
	switch sev {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}
