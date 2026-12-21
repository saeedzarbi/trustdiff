package reporter

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/saeedzarbi/trustdiff/engine-go/internal/gate"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/graph"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/sarif"
)

func Markdown(g *graph.Graph, gr gate.Result, notes []string) string {
	var b strings.Builder
	b.WriteString("## trustdiff security summary\n\n")
	for _, n := range notes {
		b.WriteString("> **Note:** ")
		b.WriteString(n)
		b.WriteString("\n\n")
	}
	if gr.Failed {
		b.WriteString(fmt.Sprintf("**Gate failed** at threshold `%s`. Blocking findings: %d\n\n", gr.Threshold, len(gr.BlockingIDs)))
	} else {
		b.WriteString(fmt.Sprintf("**Gate passed** at threshold `%s`.\n\n", gr.Threshold))
	}
	if len(g.Findings) == 0 {
		b.WriteString("No findings in this diff.\n")
		return b.String()
	}
	b.WriteString("| Severity | Rule | Location | Title |\n")
	b.WriteString("|----------|------|----------|-------|\n")
	block := map[string]bool{}
	for _, id := range gr.BlockingIDs {
		block[id] = true
	}
	for _, f := range g.Findings {
		mark := ""
		if block[f.ID] {
			mark = " (blocking)"
		}
		b.WriteString(fmt.Sprintf("| %s | `%s` | `%s:%d` | %s%s |\n",
			f.Severity, f.RuleID, f.Location.Path, f.Location.StartLine, f.Title, mark))
	}
	return b.String()
}

func JSONGraph(g *graph.Graph) ([]byte, error) {
	return json.MarshalIndent(g, "", "  ")
}

func SARIF(g *graph.Graph, toolVersion string) ([]byte, error) {
	var results []sarif.Result
	for _, f := range g.Findings {
		results = append(results, sarif.Result{
			RuleID:  f.RuleID,
			Level:   sarif.SeverityToLevel(string(f.Severity)),
			Message: sarif.Message{Text: f.Title},
			Locations: []sarif.LocationWrap{{
				PhysicalLocation: sarif.PhysicalLocation{
					ArtifactLocation: sarif.ArtifactLocation{URI: f.Location.Path},
					Region:           sarif.Region{StartLine: f.Location.StartLine},
				},
			}},
		})
	}
	rep := sarif.NewReport("trustdiff", toolVersion, results)
	return json.MarshalIndent(rep, "", "  ")
}
