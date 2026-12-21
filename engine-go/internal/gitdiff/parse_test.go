package gitdiff

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseUnifiedDiff(t *testing.T) {
	data := []byte(`diff --git a/foo.go b/foo.go
index 111..222 100644
--- a/foo.go
+++ b/foo.go
@@ -1,3 +1,4 @@
 package main
+import "fmt"
 func main() {}
`)
	files, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 {
		t.Fatalf("got %d files, want 1", len(files))
	}
	f := files[0]
	if f.NewPath != "foo.go" {
		t.Fatalf("path %q", f.NewPath)
	}
	if len(f.Adds) < 1 || f.Adds[0].Content != `import "fmt"` {
		t.Fatalf("adds: %+v", f.Adds)
	}
}

func TestParseExampleDiffs(t *testing.T) {
	root := filepath.Join("..", "..", "..", "examples", "classifieds-service", "diffs")
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Skip("examples not present:", err)
	}
	for _, e := range entries {
		if filepath.Ext(e.Name()) != ".diff" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(data); err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
	}
}
