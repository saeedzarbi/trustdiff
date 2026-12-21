package astgo

import (
	"go/parser"
	"go/token"
	"strings"

	"github.com/saeedzarbi/trustdiff/engine-go/internal/gitdiff"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/graph"
)

// AnalyzeDiff inspects Go file hunks for security-relevant changes.
func AnalyzeDiff(f gitdiff.FileDiff, g *graph.Graph) {
	path := f.NewPath
	before := joinLines(f.Removes)
	after := joinLines(f.Adds)
	combined := before + "\n" + after

	if usesMiddlewareAuthz(combined) && strings.TrimSpace(before) != "" {
		// Middleware-delegated routes should not require duplicated inline checks.
		analyzeAddedAST(path, after, g)
		return
	}

	fset := token.NewFileSet()
	beforeFile, _ := parser.ParseFile(fset, path, wrapGoFragment(before), parser.ParseComments)
	afterFile, _ := parser.ParseFile(fset, path, wrapGoFragment(after), parser.ParseComments)

	if beforeFile != nil && afterFile != nil {
		beforeGuards := collectAuthzGuards(fset, beforeFile)
		afterGuards := collectAuthzGuards(fset, afterFile)
		for handler, guards := range beforeGuards {
			remaining := afterGuards[handler]
			for _, bg := range guards {
				if !guardStillPresent(bg, remaining) {
					g.AddFinding(graph.Finding{
						RuleID:      "go.authz.missing-ownership-check",
						Category:    "authz",
						Severity:    graph.Severity("high"),
						Confidence:  0.9,
						Title:       "Authorization or ownership check removed",
						Description: "An actor/resource comparison with early deny was removed from an HTTP handler.",
						Location: graph.Location{
							Path:      path,
							StartLine: bg.line,
							Snippet:   bg.snippet,
						},
						Source:        "astgo",
						CWE:           "CWE-639",
						TrustBoundary: "Internet -> go-api",
						Evidence:      []string{bg.snippet},
					})
				}
			}
		}
	}

	analyzeAddedAST(path, after, g)
}

func guardStillPresent(bg authzGuard, remaining []authzGuard) bool {
	for _, ag := range remaining {
		if ag.fprint == bg.fprint {
			return true
		}
	}
	return false
}

func analyzeAddedAST(path, after string, g *graph.Graph) {
	if strings.TrimSpace(after) == "" {
		return
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, wrapGoFragment(after), parser.ParseComments)
	if err != nil {
		return
	}
	inspectSecurityCalls(fset, file, path, func(ruleID, category, title string, line int, snippet string) {
		g.AddFinding(graph.Finding{
			RuleID:     ruleID,
			Category:   category,
			Severity:   graph.Severity("high"),
			Confidence: 0.85,
			Title:      title,
			Location:   graph.Location{Path: path, StartLine: line, Snippet: snippet},
			Source:     "astgo",
		})
	})
}

func wrapGoFragment(src string) string {
	if strings.Contains(src, "package ") {
		return src
	}
	if strings.TrimSpace(src) == "" {
		return "package trustdiff\n"
	}
	return "package trustdiff\nimport \"net/http\"\nfunc __td_handler__(w http.ResponseWriter, r *http.Request) {\n" + src + "\n}\n"
}

func joinLines(changes []gitdiff.LineChange) string {
	var b strings.Builder
	for _, c := range changes {
		b.WriteString(c.Content)
		b.WriteByte('\n')
	}
	return b.String()
}
