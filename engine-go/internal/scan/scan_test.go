package scan

import (
	"path/filepath"
	"testing"
)

func TestExampleDiffs(t *testing.T) {
	root := filepath.Join("..", "..", "..", "examples", "classifieds-service", "diffs")
	cases := []struct {
		file string
		want []string
	}{
		{"01_idor_missing_authz.diff", []string{"authz"}},
		{"02_k8s_privileged_rbac.diff", []string{"k8s_privilege", "rbac"}},
		{"03_benign_refactor.diff", nil},
	}
	for _, tc := range cases {
		res, err := Run(filepath.Join(root, tc.file), Options{ToolVersion: "test", Offline: true})
		if err != nil {
			t.Fatalf("%s: %v", tc.file, err)
		}
		got := map[string]bool{}
		for _, f := range res.Graph.Findings {
			got[string(f.Category)] = true
		}
		if tc.want == nil && len(res.Graph.Findings) != 0 {
			t.Fatalf("%s: expected 0 findings, got %d", tc.file, len(res.Graph.Findings))
		}
		for _, cat := range tc.want {
			if !got[cat] {
				t.Fatalf("%s: missing category %s (got %v)", tc.file, cat, got)
			}
		}
	}
}
