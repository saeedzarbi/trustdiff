package graph

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/saeedzarbi/trustdiff/engine-go/internal/gitdiff"
)

type Severity string

const SchemaVersion = "1.0"

type Scan struct {
	ToolVersion string `json:"tool_version"`
	GeneratedAt string `json:"generated_at"`
	Offline     bool   `json:"offline"`
	BaseRef     string `json:"base_ref,omitempty"`
	HeadRef     string `json:"head_ref,omitempty"`
}

type Location struct {
	Path      string `json:"path"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line,omitempty"`
	Snippet   string `json:"snippet,omitempty"`
}

type ChangedFile struct {
	Path         string `json:"path"`
	Language     string `json:"language"`
	Status       string `json:"status"`
	AddedLines   []int  `json:"added_lines,omitempty"`
	RemovedLines []int  `json:"removed_lines,omitempty"`
}

type Finding struct {
	ID            string   `json:"id"`
	RuleID        string   `json:"rule_id"`
	Category      string   `json:"category"`
	Severity      Severity `json:"severity"`
	Confidence    float64  `json:"confidence"`
	Title         string   `json:"title"`
	Description   string   `json:"description,omitempty"`
	Location      Location `json:"location"`
	Source        string   `json:"source"`
	CWE           string   `json:"cwe,omitempty"`
	TrustBoundary string   `json:"trust_boundary,omitempty"`
	Evidence      []string `json:"evidence,omitempty"`
}

type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"`
}

type Graph struct {
	SchemaVersion string        `json:"schema_version"`
	Scan          Scan          `json:"scan"`
	Files         []ChangedFile `json:"files"`
	Findings      []Finding     `json:"findings"`
	Edges         []Edge        `json:"edges,omitempty"`
}

func New(toolVersion string, offline bool) *Graph {
	return &Graph{
		SchemaVersion: SchemaVersion,
		Scan: Scan{
			ToolVersion: toolVersion,
			GeneratedAt: time.Now().UTC().Format(time.RFC3339),
			Offline:     offline,
		},
		Files:    []ChangedFile{},
		Findings: []Finding{},
		Edges:    []Edge{},
	}
}

func AddFilesFromDiff(g *Graph, files []gitdiff.FileDiff) {
	for _, f := range files {
		lang := gitdiff.DetectLanguage(f.NewPath)
		added := make([]int, 0, len(f.Adds))
		for _, a := range f.Adds {
			added = append(added, a.Line)
		}
		removed := make([]int, 0, len(f.Removes))
		for _, r := range f.Removes {
			removed = append(removed, r.Line)
		}
		g.Files = append(g.Files, ChangedFile{
			Path:         f.NewPath,
			Language:     lang,
			Status:       f.Status,
			AddedLines:   added,
			RemovedLines: removed,
		})
	}
}

func FindingID(ruleID, path string, line int) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d", ruleID, path, line)))
	return "F-" + hex.EncodeToString(h[:6])
}

func (g *Graph) AddFinding(f Finding) {
	if f.ID == "" {
		f.ID = FindingID(f.RuleID, f.Location.Path, f.Location.StartLine)
	}
	g.Findings = append(g.Findings, f)
}
