package scan

import (
	"os"

	"github.com/saeedzarbi/trustdiff/engine-go/internal/astgo"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/config"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/gate"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/gitdiff"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/graph"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/k8s"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/policy"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/sarif"
)

type Options struct {
	ToolVersion string
	Offline     bool
	Config      *config.Config
}

type Result struct {
	Graph *graph.Graph
	Gate  gate.Result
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
			_ = policy.Evaluate(f, g)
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
				if len(r.Locations) > 0 {
					line = r.Locations[0].PhysicalLocation.Region.StartLine
				}
				path := "unknown"
				if len(r.Locations) > 0 {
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
	gr := gate.OfflineReview(g, threshold)
	return &Result{Graph: g, Gate: gr}, nil
}
