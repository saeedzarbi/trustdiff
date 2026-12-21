package k8s

import (
	"testing"

	"github.com/saeedzarbi/trustdiff/engine-go/internal/gitdiff"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/graph"
)

func TestPrivilegedAndWildcard(t *testing.T) {
	f := gitdiff.FileDiff{
		NewPath: "deploy/deployment.yaml",
		Adds: []gitdiff.LineChange{
			{Line: 12, Content: "            privileged: true"},
		},
	}
	g := graph.New("test", true)
	AnalyzeDiff(f, g)
	f2 := gitdiff.FileDiff{
		NewPath: "deploy/rbac.yaml",
		Adds: []gitdiff.LineChange{
			{Line: 8, Content: `    verbs: ["*"]`},
		},
	}
	AnalyzeDiff(f2, g)
	cats := map[string]bool{}
	for _, fi := range g.Findings {
		cats[string(fi.Category)] = true
	}
	if !cats["k8s_privilege"] || !cats["rbac"] {
		t.Fatalf("findings %+v", g.Findings)
	}
}
