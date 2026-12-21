package astgo

import (
	"testing"

	"github.com/saeedzarbi/trustdiff/engine-go/internal/gitdiff"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/graph"
)

func TestDetectRemovedOwnershipCheck(t *testing.T) {
	f := gitdiff.FileDiff{
		NewPath: "handlers/listing.go",
		Status:  "modified",
		Removes: []gitdiff.LineChange{
			{Line: 42, Content: "\tif listing.OwnerID != userID {"},
		},
	}
	g := graph.New("test", true)
	AnalyzeDiff(f, g)
	if len(g.Findings) != 1 || g.Findings[0].RuleID != "go.authz.missing-ownership-check" {
		t.Fatalf("findings: %+v", g.Findings)
	}
}
