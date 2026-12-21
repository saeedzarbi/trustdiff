package reporter

import (
	"strings"
	"testing"

	"github.com/saeedzarbi/trustdiff/engine-go/internal/gate"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/graph"
)

func TestMarkdownEmpty(t *testing.T) {
	g := graph.New("t", true)
	gr := gate.OfflineReview(g, "high")
	out := Markdown(g, gr, nil)
	if !strings.Contains(out, "No findings") {
		t.Fatalf("%q", out)
	}
}
