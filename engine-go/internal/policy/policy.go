package policy

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"strings"

	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/gitdiff"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/graph"
	"gopkg.in/yaml.v3"
)

//go:embed rules/*.rego
var rulesFS embed.FS

// ErrPolicyFailure indicates fail-closed policy evaluation errors.
type ErrPolicyFailure struct {
	Msg string
}

func (e ErrPolicyFailure) Error() string { return e.Msg }

// Evaluate runs all embedded Rego rules against parsed Kubernetes documents.
func Evaluate(f gitdiff.FileDiff, g *graph.Graph) error {
	return evaluateFS(rulesFS, f, g)
}

func evaluateFS(ruleFS fs.FS, f gitdiff.FileDiff, g *graph.Graph) error {
	modules, err := loadRegoModules(ruleFS)
	if err != nil {
		return ErrPolicyFailure{Msg: err.Error()}
	}
	input := map[string]any{}
	if err := yaml.Unmarshal([]byte(f.PostImage), &input); err != nil {
		return nil
	}
	if len(input) == 0 {
		return nil
	}
	if _, ok := input["kind"].(string); !ok {
		return nil
	}
	opts := []func(*rego.Rego){
		rego.Query("data.trustdiff.k8s.deny"),
		rego.Input(input),
	}
	for name, src := range modules {
		opts = append(opts, rego.Module(name, src))
	}
	query, err := rego.New(opts...).Eval(context.Background())
	if err != nil {
		return ErrPolicyFailure{Msg: fmt.Sprintf("policy eval: %v", err)}
	}
	for _, r := range query {
		for _, e := range r.Expressions {
			msgs, ok := e.Value.([]any)
			if !ok {
				continue
			}
			for _, m := range msgs {
				msg, _ := m.(string)
				ruleID, category, title := mapPolicyMessage(msg)
				g.AddFinding(graph.Finding{
					RuleID:     ruleID,
					Category:   category,
					Severity:   graph.Severity("high"),
					Confidence: 0.9,
					Title:      title,
					Location:   graph.Location{Path: f.NewPath, StartLine: 1},
					Source:     "policy",
				})
			}
		}
	}
	return nil
}

func loadRegoModules(ruleFS fs.FS) (map[string]string, error) {
	out := map[string]string{}
	err := fs.WalkDir(ruleFS, "rules", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".rego") {
			return nil
		}
		data, err := fs.ReadFile(ruleFS, path)
		if err != nil {
			return err
		}
		out[path] = string(data)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no rego modules found")
	}
	return out, nil
}

func mapPolicyMessage(msg string) (ruleID, category, title string) {
	switch {
	case strings.Contains(strings.ToLower(msg), "privileged"):
		return "policy.k8s.privileged", "k8s_privilege", msg
	case strings.Contains(strings.ToLower(msg), "hostpath"):
		return "policy.k8s.host-path", "k8s_privilege", msg
	case strings.Contains(strings.ToLower(msg), "runasnonroot"), strings.Contains(strings.ToLower(msg), "runasuser"):
		return "policy.k8s.run-as-non-root", "k8s_privilege", msg
	case strings.Contains(strings.ToLower(msg), "capabilit"):
		return "policy.k8s.capabilities", "k8s_privilege", msg
	case strings.Contains(strings.ToLower(msg), "automount"):
		return "policy.k8s.automount-sa-token", "rbac", msg
	default:
		return "policy.k8s.generic", "k8s_privilege", msg
	}
}
