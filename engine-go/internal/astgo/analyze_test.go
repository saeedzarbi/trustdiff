package astgo

import (
	"strings"
	"testing"

	"github.com/saeedzarbi/trustdiff/engine-go/internal/gitdiff"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/graph"
)

func TestIDORRemovalDetected(t *testing.T) {
	removed := []gitdiff.LineChange{
		{Line: 7, Content: "\tif listing.OwnerID != userID {"},
		{Line: 8, Content: "\t\thttp.Error(w, \"forbidden\", http.StatusForbidden)"},
		{Line: 9, Content: "\t\treturn"},
		{Line: 10, Content: "\t}"},
	}
	f := gitdiff.FileDiff{NewPath: "handlers/listing.go", Removes: removed}
	g := graph.New("test", true)
	AnalyzeDiff(f, g)
	if len(g.Findings) == 0 || g.Findings[0].RuleID != "go.authz.missing-ownership-check" {
		t.Fatalf("findings: %+v", g.Findings)
	}
}

func TestAuthorSellerCompareRenamedStillSafe(t *testing.T) {
	removed := []gitdiff.LineChange{
		{Line: 11, Content: "\tif listing.author != sellerID {"},
		{Line: 12, Content: "\t\thttp.Error(w, \"forbidden\", http.StatusForbidden)"},
		{Line: 13, Content: "\t\treturn"},
		{Line: 14, Content: "\t}"},
	}
	added := []gitdiff.LineChange{
		{Line: 11, Content: "\tif listing.author != sellerId {"},
		{Line: 12, Content: "\t\thttp.Error(w, \"forbidden\", http.StatusForbidden)"},
		{Line: 13, Content: "\t\treturn"},
		{Line: 14, Content: "\t}"},
	}
	f := gitdiff.FileDiff{NewPath: "handlers/listing.go", Removes: removed, Adds: added}
	g := graph.New("test", true)
	AnalyzeDiff(f, g)
	for _, fi := range g.Findings {
		if fi.Category == "authz" {
			t.Fatalf("unexpected authz finding: %+v", fi)
		}
	}
}

func TestMiddlewareDelegatedNoAuthzFinding(t *testing.T) {
	src := strings.Join([]string{
		"package handlers",
		"import \"net/http\"",
		"func mount(r *http.ServeMux) {",
		"\tr.Handle(\"/\", authMiddleware.RequireOwner)",
		"}",
		"func UpdateListing(w http.ResponseWriter, r *http.Request) {",
		"\t_ = r",
		"}",
	}, "\n")
	f := gitdiff.FileDiff{NewPath: "handlers/listing.go", Adds: toChanges(src)}
	g := graph.New("test", true)
	AnalyzeDiff(f, g)
	for _, fi := range g.Findings {
		if fi.Category == "authz" {
			t.Fatalf("unexpected authz finding: %+v", fi)
		}
	}
}

func TestSQLInjectionAST(t *testing.T) {
	src := "package db\nimport \"fmt\"\nfunc q(id string) {\n\t_ = fmt.Sprintf(\"SELECT * FROM t WHERE id=%s\", id)\n}\n"
	f := gitdiff.FileDiff{NewPath: "query.go", Adds: toChanges(src)}
	g := graph.New("test", true)
	AnalyzeDiff(f, g)
	found := false
	for _, fi := range g.Findings {
		if fi.RuleID == "go.injection.sql-concat" {
			found = true
		}
	}
	if !found {
		t.Fatalf("findings: %+v", g.Findings)
	}
}

func toChanges(src string) []gitdiff.LineChange {
	lines := strings.Split(strings.TrimSuffix(src, "\n"), "\n")
	out := make([]gitdiff.LineChange, 0, len(lines))
	for i, l := range lines {
		out = append(out, gitdiff.LineChange{Line: i + 1, Content: l})
	}
	return out
}
