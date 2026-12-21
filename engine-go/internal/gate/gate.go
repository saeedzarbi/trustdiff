package gate

import (
	"github.com/saeedzarbi/trustdiff/engine-go/internal/graph"
)

var order = map[graph.Severity]int{
	"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4,
}

// Verdict is a minimal offline gate result aligned with agent_verdict.schema.json.
type Verdict struct {
	FindingID     string `json:"finding_id"`
	Decision      string `json:"decision"`
	FinalSeverity string `json:"final_severity"`
	Rationale     string `json:"rationale"`
}

type Result struct {
	Threshold   string   `json:"threshold"`
	Failed      bool     `json:"failed"`
	BlockingIDs []string `json:"blocking_ids"`
	Verdicts    []Verdict
	AgentMode   bool `json:"-"`
}

// AgentVerdict is a minimal view of Python agent output used by the Go reporter.
type AgentVerdict struct {
	Threshold   string
	Failed      bool
	BlockingIDs []string
	Verdicts    []Verdict
}

func FromAgentVerdict(av AgentVerdict) Result {
	return Result{
		Threshold:   av.Threshold,
		Failed:      av.Failed,
		BlockingIDs: av.BlockingIDs,
		Verdicts:    av.Verdicts,
		AgentMode:   true,
	}
}

// OfflineReview mirrors the Python offline reviewer for CI when agent is disabled.
func OfflineReview(g *graph.Graph, threshold string) Result {
	thr := graph.Severity(threshold)
	if _, ok := order[thr]; !ok {
		thr = "high"
	}
	var verdicts []Verdict
	var blocking []string
	for _, f := range g.Findings {
		decision := "needs_review"
		if f.Confidence >= 0.7 {
			decision = "true_positive"
		}
		v := Verdict{
			FindingID:     f.ID,
			Decision:      decision,
			FinalSeverity: string(f.Severity),
			Rationale:     "Deterministic offline decision based on engine confidence.",
		}
		verdicts = append(verdicts, v)
		if decision == "true_positive" && order[graph.Severity(v.FinalSeverity)] >= order[thr] {
			blocking = append(blocking, f.ID)
		}
	}
	return Result{
		Threshold:   string(thr),
		Failed:      len(blocking) > 0,
		BlockingIDs: blocking,
		Verdicts:    verdicts,
	}
}

func ExitCode(res Result) int {
	if res.Failed {
		return 1
	}
	return 0
}
