package policy

import (
	"context"
	"embed"
	"fmt"

	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/gitdiff"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/graph"
	"gopkg.in/yaml.v3"
)

//go:embed rules/*.rego
var rulesFS embed.FS

// Evaluate runs embedded Rego rules against parsed Kubernetes documents.
func Evaluate(f gitdiff.FileDiff, g *graph.Graph) error {
	data, err := rulesFS.ReadFile("rules/k8s_privileged.rego")
	if err != nil {
		return err
	}
	input := map[string]any{}
	if err := yaml.Unmarshal([]byte(f.PostImage), &input); err != nil {
		return nil // partial hunks are handled elsewhere
	}
	if _, ok := input["spec"]; !ok {
		return nil
	}
	query, err := rego.New(
		rego.Query("data.trustdiff.k8s.deny"),
		rego.Module("k8s_privileged.rego", string(data)),
		rego.Input(input),
	).Eval(context.Background())
	if err != nil {
		return fmt.Errorf("policy eval: %w", err)
	}
	for _, r := range query {
		for _, e := range r.Expressions {
			msgs, ok := e.Value.([]any)
			if !ok {
				continue
			}
			for _, m := range msgs {
				msg, _ := m.(string)
				g.AddFinding(graph.Finding{
					RuleID:     "policy.k8s.privileged",
					Category:   "k8s_privilege",
					Severity:   graph.Severity("critical"),
					Confidence: 0.93,
					Title:      msg,
					Location:   graph.Location{Path: f.NewPath, StartLine: 1},
					Source:     "policy",
				})
			}
		}
	}
	return nil
}
