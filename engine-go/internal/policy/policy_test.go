package policy

import (
	"testing"

	"github.com/saeedzarbi/trustdiff/engine-go/internal/gitdiff"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/graph"
)

func TestPrivilegedPolicy(t *testing.T) {
	yaml := `apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      containers:
        - name: app
          securityContext:
            privileged: true
`
	f := gitdiff.FileDiff{NewPath: "deploy/deployment.yaml", PostImage: yaml}
	g := graph.New("test", true)
	if err := Evaluate(f, g); err != nil {
		t.Fatal(err)
	}
	if len(g.Findings) == 0 {
		t.Fatal("expected policy finding")
	}
}
