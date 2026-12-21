package k8s

import (
	"strings"

	"github.com/saeedzarbi/trustdiff/engine-go/internal/gitdiff"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/graph"
	"gopkg.in/yaml.v3"
)

type doc map[string]any

// AnalyzeDiff scans added Kubernetes YAML lines for risky settings.
func AnalyzeDiff(f gitdiff.FileDiff, g *graph.Graph) {
	path := f.NewPath
	chunks := addedYAMLDocuments(f)
	for _, chunk := range chunks {
		var d doc
		if err := yaml.Unmarshal([]byte(chunk.body), &d); err != nil {
			continue
		}
		kind, _ := d["kind"].(string)
		switch kind {
		case "Deployment", "Pod":
			checkPodSpec(path, chunk.startLine, d, g)
		case "Role", "ClusterRole":
			checkRBAC(path, chunk.startLine, d, g)
		default:
			meta := strings.ToLower(path)
			if strings.Contains(meta, "deploy") {
				checkPodSpec(path, chunk.startLine, d, g)
			}
			if strings.Contains(meta, "role") {
				checkRBAC(path, chunk.startLine, d, g)
			}
		}
	}
	lineAnalyze(f, g)
}

type yamlChunk struct {
	startLine int
	body      string
}

func addedYAMLDocuments(f gitdiff.FileDiff) []yamlChunk {
	var chunks []yamlChunk
	var b strings.Builder
	start := 0
	for _, a := range f.Adds {
		if strings.TrimSpace(a.Content) == "---" {
			if b.Len() > 0 {
				chunks = append(chunks, yamlChunk{startLine: start, body: b.String()})
				b.Reset()
			}
			start = a.Line
			continue
		}
		if b.Len() == 0 {
			start = a.Line
		}
		b.WriteString(a.Content)
		b.WriteByte('\n')
	}
	if b.Len() > 0 {
		chunks = append(chunks, yamlChunk{startLine: start, body: b.String()})
	}
	// Single-document diff without --- separator.
	if len(chunks) == 0 && strings.TrimSpace(f.PostImage) != "" {
		chunks = append(chunks, yamlChunk{startLine: 1, body: f.PostImage})
	}
	return chunks
}

func checkPodSpec(path string, baseLine int, d doc, g *graph.Graph) {
	spec := nested(d, "spec", "template", "spec")
	containers, _ := spec["containers"].([]any)
	for _, c := range containers {
		cm, _ := c.(map[string]any)
		name, _ := cm["name"].(string)
		sc, _ := cm["securityContext"].(map[string]any)
		if sc != nil {
			if priv, ok := sc["privileged"].(bool); ok && priv {
				g.AddFinding(graph.Finding{
					RuleID:        "k8s.privileged-container",
					Category:      "k8s_privilege",
					Severity:      graph.Severity("critical"),
					Confidence:    0.95,
					Title:         "Privileged container enabled",
					Location:      graph.Location{Path: path, StartLine: baseLine, Snippet: name},
					Source:        "k8s",
					CWE:           "CWE-250",
					TrustBoundary: "Workloads -> node",
				})
			}
		}
	}
	if spec != nil {
		if hn, ok := spec["hostNetwork"].(bool); ok && hn {
			g.AddFinding(graph.Finding{
				RuleID:     "k8s.host-network",
				Category:   "k8s_privilege",
				Severity:   graph.Severity("high"),
				Confidence: 0.9,
				Title:      "hostNetwork enabled",
				Location:   graph.Location{Path: path, StartLine: baseLine},
				Source:     "k8s",
			})
		}
	}
}

func checkRBAC(path string, baseLine int, d doc, g *graph.Graph) {
	rules, _ := d["rules"].([]any)
	for _, r := range rules {
		rm, _ := r.(map[string]any)
		verbs, _ := rm["verbs"].([]any)
		for _, v := range verbs {
			if s, ok := v.(string); ok && s == "*" {
				g.AddFinding(graph.Finding{
					RuleID:        "k8s.rbac-wildcard-verbs",
					Category:      "rbac",
					Severity:      graph.Severity("high"),
					Confidence:    0.92,
					Title:         "RBAC rule grants wildcard verbs",
					Location:      graph.Location{Path: path, StartLine: baseLine},
					Source:        "k8s",
					CWE:           "CWE-269",
					TrustBoundary: "Workload -> Kubernetes API",
				})
			}
		}
	}
}

func nested(m doc, keys ...string) doc {
	cur := m
	for _, k := range keys {
		next, ok := cur[k].(map[string]any)
		if !ok {
			return doc{}
		}
		cur = next
	}
	return cur
}

func lineAnalyze(f gitdiff.FileDiff, g *graph.Graph) {
	path := f.NewPath
	for _, a := range f.Adds {
		t := strings.TrimSpace(a.Content)
		if strings.Contains(t, "privileged: true") {
			g.AddFinding(graph.Finding{
				RuleID:     "k8s.privileged-container",
				Category:   "k8s_privilege",
				Severity:   graph.Severity("critical"),
				Confidence: 0.95,
				Title:      "Privileged container enabled",
				Location:   graph.Location{Path: path, StartLine: a.Line, Snippet: t},
				Source:     "k8s",
			})
		}
		if strings.Contains(t, "hostPath:") {
			g.AddFinding(graph.Finding{
				RuleID:     "k8s.host-path",
				Category:   "k8s_privilege",
				Severity:   graph.Severity("high"),
				Confidence: 0.9,
				Title:      "hostPath volume mount detected",
				Location:   graph.Location{Path: path, StartLine: a.Line, Snippet: t},
				Source:     "k8s",
			})
		}
		if strings.Contains(t, "NET_ADMIN") || strings.Contains(t, "SYS_ADMIN") || strings.Contains(t, `"ALL"`) {
			g.AddFinding(graph.Finding{
				RuleID:     "k8s.dangerous-capability",
				Category:   "k8s_privilege",
				Severity:   graph.Severity("high"),
				Confidence: 0.92,
				Title:      "Dangerous Linux capability added",
				Location:   graph.Location{Path: path, StartLine: a.Line, Snippet: t},
				Source:     "k8s",
			})
		}
		if strings.Contains(t, `"*"`) || strings.Contains(t, `'*'`) {
			g.AddFinding(graph.Finding{
				RuleID:     "k8s.rbac-wildcard-verbs",
				Category:   "rbac",
				Severity:   graph.Severity("high"),
				Confidence: 0.9,
				Title:      "RBAC rule grants wildcard verbs",
				Location:   graph.Location{Path: path, StartLine: a.Line, Snippet: t},
				Source:     "k8s",
			})
		}
	}
}
