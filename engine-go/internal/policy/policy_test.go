package policy

import (
	"testing"
	"testing/fstest"

	"github.com/saeedzarbi/trustdiff/engine-go/internal/gitdiff"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/graph"
)

func TestPrivilegedPolicy(t *testing.T) {
	runPolicyCase(t, privilegedYAML, "policy.k8s.privileged")
}

func TestHostPathPolicy(t *testing.T) {
	runPolicyCase(t, hostPathYAML, "policy.k8s.host-path")
}

func TestRunAsNonRootPolicy(t *testing.T) {
	runPolicyCase(t, runAsRootYAML, "policy.k8s.run-as-non-root")
}

func TestCapabilitiesPolicy(t *testing.T) {
	runPolicyCase(t, capsYAML, "policy.k8s.capabilities")
}

func TestAutomountTokenPolicy(t *testing.T) {
	runPolicyCase(t, automountYAML, "policy.k8s.automount-sa-token")
}

func TestInvalidPolicyFailsClosed(t *testing.T) {
	bad := fstest.MapFS{
		"rules/bad.rego": &fstest.MapFile{Data: []byte(`package trustdiff.k8s
import rego.v1
deny contains msg if {`)},
	}
	f := gitdiff.FileDiff{NewPath: "deploy/deployment.yaml", PostImage: privilegedYAML}
	g := graph.New("test", true)
	err := evaluateFS(bad, f, g)
	if err == nil {
		t.Fatal("expected fail-closed error")
	}
	if _, ok := err.(ErrPolicyFailure); !ok {
		t.Fatalf("unexpected error type: %T", err)
	}
}

func runPolicyCase(t *testing.T, yaml, wantRule string) {
	t.Helper()
	f := gitdiff.FileDiff{NewPath: "deploy/deployment.yaml", PostImage: yaml}
	g := graph.New("test", true)
	if err := Evaluate(f, g); err != nil {
		t.Fatal(err)
	}
	for _, fi := range g.Findings {
		if fi.RuleID == wantRule {
			return
		}
	}
	t.Fatalf("missing %s in %+v", wantRule, g.Findings)
}

const privilegedYAML = `apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      containers:
        - name: app
          securityContext:
            privileged: true
`

const hostPathYAML = `apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      volumes:
        - name: data
          hostPath:
            path: /var/data
      containers:
        - name: app
          image: app:latest
`

const runAsRootYAML = `apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      containers:
        - name: app
          securityContext:
            runAsUser: 0
`

const capsYAML = `apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      containers:
        - name: app
          securityContext:
            capabilities:
              add: ["SYS_ADMIN"]
`

const automountYAML = `apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      automountServiceAccountToken: true
      containers:
        - name: app
          image: app:latest
`
