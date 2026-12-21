package gate

import (
	"testing"

	"github.com/saeedzarbi/trustdiff/engine-go/internal/graph"
)

func TestOfflineReviewBlocking(t *testing.T) {
	g := graph.New("t", true)
	g.AddFinding(graph.Finding{
		ID: "F1", RuleID: "r", Category: "authz", Severity: "high", Confidence: 0.9,
		Title: "x", Location: graph.Location{Path: "a.go", StartLine: 1}, Source: "astgo",
	})
	res := OfflineReview(g, "high")
	if !res.Failed || len(res.BlockingIDs) != 1 {
		t.Fatalf("%+v", res)
	}
	if ExitCode(res) != 1 {
		t.Fatal("expected exit 1")
	}
}

func TestFromAgentVerdict(t *testing.T) {
	av := AgentVerdict{
		Threshold: "high", Failed: true, BlockingIDs: []string{"F2"},
		Verdicts: []Verdict{{FindingID: "F2", Decision: "true_positive", FinalSeverity: "high", Rationale: "ok"}},
	}
	res := FromAgentVerdict(av)
	if !res.Failed || res.BlockingIDs[0] != "F2" {
		t.Fatalf("%+v", res)
	}
}
