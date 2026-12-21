package astgo

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"

	"github.com/saeedzarbi/trustdiff/engine-go/internal/gitdiff"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/graph"
)

// AnalyzeDiff inspects Go file hunks for security-relevant changes.
func AnalyzeDiff(f gitdiff.FileDiff, g *graph.Graph) {
	path := f.NewPath
	for _, rm := range f.Removes {
		if isOwnershipCheck(rm.Content) {
			g.AddFinding(graph.Finding{
				RuleID:      "go.authz.missing-ownership-check",
				Category:    "authz",
				Severity:    graph.Severity("high"),
				Confidence:  0.9,
				Title:       "Authorization or ownership check removed",
				Description: "A check that compared resource ownership to the authenticated user was removed from a write path.",
				Location: graph.Location{
					Path:      path,
					StartLine: rm.Line,
					Snippet:   strings.TrimSpace(rm.Content),
				},
				Source:        "astgo",
				CWE:           "CWE-639",
				TrustBoundary: "Internet -> go-api",
				Evidence:      []string{rm.Content},
			})
		}
	}

	addedSource := joinAdded(f)
	if strings.TrimSpace(addedSource) == "" {
		return
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, addedSource, parser.ParseComments)
	if err != nil {
		// Line-oriented fallback for partial hunks.
		analyzeLines(f, g)
		return
	}
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "exec" && sel.Sel.Name == "Command" {
			line := fset.Position(call.Pos()).Line
			g.AddFinding(graph.Finding{
				RuleID:     "go.command_exec",
				Category:   "command_exec",
				Severity:   graph.Severity("high"),
				Confidence: 0.75,
				Title:      "exec.Command in changed Go code",
				Location:   graph.Location{Path: path, StartLine: line},
				Source:     "astgo",
				CWE:        "CWE-78",
			})
		}
		return true
	})
	analyzeLines(f, g)
}

func joinAdded(f gitdiff.FileDiff) string {
	var b strings.Builder
	for _, a := range f.Adds {
		b.WriteString(a.Content)
		b.WriteByte('\n')
	}
	return b.String()
}

func analyzeLines(f gitdiff.FileDiff, g *graph.Graph) {
	path := f.NewPath
	for _, a := range f.Adds {
		line := a.Content
		lower := strings.ToLower(line)
		if strings.Contains(line, "fmt.Sprintf") && (strings.Contains(lower, "select") || strings.Contains(lower, "where")) {
			g.AddFinding(graph.Finding{
				RuleID:     "go.injection.sql-concat",
				Category:   "injection",
				Severity:   graph.Severity("high"),
				Confidence: 0.85,
				Title:      "Possible SQL built with string formatting",
				Location:   graph.Location{Path: path, StartLine: a.Line, Snippet: strings.TrimSpace(line)},
				Source:     "astgo",
				CWE:        "CWE-89",
			})
		}
		if strings.Contains(line, "http.Get(") || strings.Contains(line, "http.DefaultClient.Do") {
			g.AddFinding(graph.Finding{
				RuleID:     "go.ssrf.http-client",
				Category:   "ssrf",
				Severity:   graph.Severity("medium"),
				Confidence: 0.7,
				Title:      "Outbound HTTP client call in changed code",
				Location:   graph.Location{Path: path, StartLine: a.Line, Snippet: strings.TrimSpace(line)},
				Source:     "astgo",
				CWE:        "CWE-918",
			})
		}
	}
}

func isOwnershipCheck(line string) bool {
	l := strings.TrimSpace(line)
	if l == "" {
		return false
	}
	if strings.Contains(l, "OwnerID") || strings.Contains(l, "owner_id") || strings.Contains(l, "userID") {
		if strings.Contains(l, "!=") || strings.Contains(l, "Forbidden") || strings.Contains(l, "forbidden") {
			return true
		}
	}
	return false
}
