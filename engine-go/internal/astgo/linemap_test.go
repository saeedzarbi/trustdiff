package astgo

import (
	"testing"

	"github.com/saeedzarbi/trustdiff/engine-go/internal/gitdiff"
)

func TestFileLineForFragmentWrappedOffset(t *testing.T) {
	changes := []gitdiff.LineChange{
		{Line: 22, Content: "\tif listing.OwnerID != userID {"},
		{Line: 23, Content: "\t\thttp.Error(w, \"forbidden\", http.StatusForbidden)"},
	}
	// First fragment line is wrapped at parser line 4 (3-line prefix + 1).
	got := fileLineForFragment(4, 3, changes)
	if got != 22 {
		t.Fatalf("got line %d want 22", got)
	}
}