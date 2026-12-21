package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/saeedzarbi/trustdiff/engine-go/internal/gate"
)

// VerdictFile is the subset of agent_verdict.schema.json used by the Go gate.
type VerdictFile struct {
	Mode     string `json:"mode"`
	Model    string `json:"model,omitempty"`
	Verdicts []struct {
		FindingID     string `json:"finding_id"`
		Decision      string `json:"decision"`
		FinalSeverity string `json:"final_severity"`
		Rationale     string `json:"rationale"`
	} `json:"verdicts"`
	Gate struct {
		Threshold   string   `json:"threshold"`
		Failed      bool     `json:"failed"`
		BlockingIDs []string `json:"blocking_ids"`
	} `json:"gate"`
	Findings []json.RawMessage `json:"findings,omitempty"`
}

// Options configures agent invocation.
type Options struct {
	Offline        bool
	Model          string
	BaseURL        string
	TimeoutSeconds int
	DiffPath       string
}

// Run invokes trustdiff-agent analyze and returns merged graph JSON bytes and verdict file path.
func Run(graphJSON []byte, workDir string, opt Options) (mergedGraph []byte, verdictPath string, err error) {
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		return nil, "", err
	}
	in := filepath.Join(workDir, "finding_graph.json")
	out := filepath.Join(workDir, "agent_verdict.json")
	merged := filepath.Join(workDir, "finding_graph_merged.json")
	if err := os.WriteFile(in, graphJSON, 0o644); err != nil {
		return nil, "", err
	}
	bin, err := findAgentBinary()
	if err != nil {
		return nil, "", err
	}
	args := []string{"analyze", "--input", in, "--out", out, "--merged-out", merged, "--diff", opt.DiffPath}
	if opt.Offline {
		args = append(args, "--offline")
	}
	if opt.Model != "" {
		args = append(args, "--model", opt.Model)
	}
	if opt.BaseURL != "" {
		args = append(args, "--base-url", opt.BaseURL)
	}
	if opt.TimeoutSeconds > 0 {
		args = append(args, "--timeout", fmt.Sprintf("%d", opt.TimeoutSeconds))
	}
	cmd := exec.Command(bin, args...)
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			// Exit 1 means the severity gate failed; artifacts are still valid.
		} else {
			return nil, "", fmt.Errorf("trustdiff-agent: %w", err)
		}
	}
	mergedGraph, err = os.ReadFile(merged)
	if err != nil {
		return nil, "", err
	}
	return mergedGraph, out, nil
}

func findAgentBinary() (string, error) {
	if p := os.Getenv("TRUSTDIFF_AGENT"); p != "" {
		return p, nil
	}
	if p, err := exec.LookPath("trustdiff-agent"); err == nil {
		return p, nil
	}
	return "trustdiff-agent", nil
}

// LoadVerdict reads agent output for Go gate and reporting.
func LoadVerdict(path string) (gate.AgentVerdict, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return gate.AgentVerdict{}, err
	}
	var vf VerdictFile
	if err := json.Unmarshal(data, &vf); err != nil {
		return gate.AgentVerdict{}, err
	}
	var verdicts []gate.Verdict
	for _, v := range vf.Verdicts {
		verdicts = append(verdicts, gate.Verdict{
			FindingID:     v.FindingID,
			Decision:      v.Decision,
			FinalSeverity: v.FinalSeverity,
			Rationale:     v.Rationale,
		})
	}
	return gate.AgentVerdict{
		Threshold:   vf.Gate.Threshold,
		Failed:      vf.Gate.Failed,
		BlockingIDs: vf.Gate.BlockingIDs,
		Verdicts:    verdicts,
	}, nil
}
