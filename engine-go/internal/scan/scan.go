package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/saeedzarbi/trustdiff/engine-go/internal/agent"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/astgo"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/config"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/gate"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/gitdiff"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/graph"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/k8s"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/policy"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/sarif"
)

// ErrPolicyExit indicates fail-closed policy errors (exit code 2).
var ErrPolicyExit = fmt.Errorf("policy evaluation failed")

type Options struct {
	ToolVersion string
	Offline     bool
	Config      *config.Config
	UseAgent    bool
	DiffPath    string
}

type Result struct {
	Graph *graph.Graph
	Gate  gate.Result
	Notes []string
}

func Run(diffPath string, opt Options) (*Result, error) {
	data, err := os.ReadFile(diffPath)
	if err != nil {
		return nil, err
	}
	files, err := gitdiff.Parse(data)
	if err != nil {
		return nil, err
	}
	g := graph.New(opt.ToolVersion, opt.Offline)
	graph.AddFilesFromDiff(g, files)

	langEnabled := map[string]bool{"go": true, "python": true, "kubernetes": true}
	if opt.Config != nil {
		langEnabled = map[string]bool{}
		for _, l := range opt.Config.Languages {
			langEnabled[l] = true
		}
	}

	for _, f := range files {
		lang := gitdiff.DetectLanguage(f.NewPath)
		if !langEnabled[lang] && lang != "other" {
			continue
		}
		switch lang {
		case "go":
			astgo.AnalyzeDiff(f, g)
		case "kubernetes":
			k8s.AnalyzeDiff(f, g)
			if err := policy.Evaluate(f, g); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrPolicyExit, err)
			}
		}
	}

	if opt.Config != nil {
		for _, p := range opt.Config.SARIFInputs {
			results, err := sarif.Ingest(p)
			if err != nil {
				return nil, err
			}
			for _, r := range results {
				line := 1
				path := "unknown"
				if len(r.Locations) > 0 {
					line = r.Locations[0].PhysicalLocation.Region.StartLine
					path = r.Locations[0].PhysicalLocation.ArtifactLocation.URI
				}
				g.AddFinding(graph.Finding{
					RuleID:     r.RuleID,
					Category:   "other",
					Severity:   graph.Severity("medium"),
					Confidence: 0.5,
					Title:      r.Message.Text,
					Location:   graph.Location{Path: path, StartLine: line},
					Source:     "sarif",
				})
			}
		}
	}

	threshold := "high"
	if opt.Config != nil {
		threshold = opt.Config.SeverityThreshold
	}

	notes := pythonSkippedNote(files, opt.UseAgent)

	if opt.UseAgent {
		res, err := runWithAgent(g, opt, threshold, diffPath)
		if err != nil {
			return nil, err
		}
		res.Notes = notes
		return res, nil
	}

	gr := gate.OfflineReview(g, threshold)
	return &Result{Graph: g, Gate: gr, Notes: notes}, nil
}

func pythonSkippedNote(files []gitdiff.FileDiff, useAgent bool) []string {
	if useAgent {
		return nil
	}
	for _, f := range files {
		if gitdiff.DetectLanguage(f.NewPath) == "python" {
			return []string{
				"Python files in this diff were not analyzed. Re-run with --agent to enable ast_py enrichment and triage.",
			}
		}
	}
	return nil
}

func runWithAgent(g *graph.Graph, opt Options, threshold, diffPath string) (*Result, error) {
	raw, err := json.Marshal(g)
	if err != nil {
		return nil, err
	}
	work := filepath.Join(os.TempDir(), "trustdiff-agent")
	agentOpt := agent.Options{
		Offline:  opt.Offline,
		DiffPath: diffPath,
	}
	if opt.Config != nil {
		agentOpt.Model = opt.Config.Agent.Model
		agentOpt.BaseURL = opt.Config.Agent.BaseURL
		agentOpt.TimeoutSeconds = opt.Config.Agent.TimeoutSeconds
	}
	merged, verdictPath, err := agent.Run(raw, work, agentOpt)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(merged, g); err != nil {
		return nil, err
	}
	av, err := agent.LoadVerdict(verdictPath)
	if err != nil {
		return nil, err
	}
	gr := gate.FromAgentVerdict(av)
	if gr.Threshold == "" {
		gr.Threshold = threshold
	}
	return &Result{Graph: g, Gate: gr, Notes: nil}, nil
}
