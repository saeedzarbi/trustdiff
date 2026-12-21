package gitdiff

import (
	"bufio"
	"bytes"
	"fmt"
	"path/filepath"
	"strings"
)

// LineChange is a single added or removed line in the post-image file numbering.
type LineChange struct {
	Line    int
	Content string
	Added   bool
}

// FileDiff is a parsed unified diff for one file.
type FileDiff struct {
	OldPath string
	NewPath string
	Status  string // added, modified, deleted, renamed
	Adds    []LineChange
	Removes []LineChange
	// PostImage is a best-effort reconstruction of the new file from diff hunks only.
	PostImage string
}

// Parse reads a unified diff and returns one entry per changed file.
func Parse(data []byte) ([]FileDiff, error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	const maxLine = 1024 * 1024
	scanner.Buffer(make([]byte, 0, 64*1024), maxLine)

	var files []FileDiff
	var cur *FileDiff
	newLine := 0
	oldLine := 0

	flush := func() {
		if cur != nil && (cur.NewPath != "" || cur.OldPath != "") {
			files = append(files, *cur)
		}
		cur = nil
	}

	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "diff --git ") {
			flush()
			cur = &FileDiff{Status: "modified"}
			continue
		}
		if cur == nil {
			continue
		}
		switch {
		case strings.HasPrefix(line, "new file mode"):
			cur.Status = "added"
		case strings.HasPrefix(line, "deleted file mode"):
			cur.Status = "deleted"
		case strings.HasPrefix(line, "rename from "):
			cur.OldPath = strings.TrimPrefix(line, "rename from ")
			cur.Status = "renamed"
		case strings.HasPrefix(line, "rename to "):
			cur.NewPath = strings.TrimPrefix(line, "rename to ")
		case strings.HasPrefix(line, "--- "):
			p := strings.TrimSpace(strings.TrimPrefix(line, "--- "))
			if p != "/dev/null" && strings.HasPrefix(p, "a/") {
				cur.OldPath = strings.TrimPrefix(p, "a/")
			}
		case strings.HasPrefix(line, "+++ "):
			p := strings.TrimSpace(strings.TrimPrefix(line, "+++ "))
			if p != "/dev/null" && strings.HasPrefix(p, "b/") {
				cur.NewPath = strings.TrimPrefix(p, "b/")
			}
		case strings.HasPrefix(line, "@@"):
			os, ns, err := parseHunkHeader(line)
			if err != nil {
				return nil, err
			}
			oldLine = os
			newLine = ns
			continue
		case line == `\ No newline at end of file`:
			continue
		case strings.HasPrefix(line, "+"):
			content := strings.TrimPrefix(line, "+")
			cur.Adds = append(cur.Adds, LineChange{Line: newLine, Content: content, Added: true})
			newLine++
		case strings.HasPrefix(line, "-"):
			content := strings.TrimPrefix(line, "-")
			cur.Removes = append(cur.Removes, LineChange{Line: oldLine, Content: content, Added: false})
			oldLine++
		default:
			if strings.HasPrefix(line, " ") {
				newLine++
				oldLine++
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	flush()

	for i := range files {
		if files[i].NewPath == "" && files[i].OldPath != "" {
			files[i].NewPath = files[i].OldPath
		}
		if files[i].OldPath == "" {
			files[i].OldPath = files[i].NewPath
		}
		files[i].PostImage = buildPostImage(files[i])
	}
	return files, nil
}

func buildPostImage(f FileDiff) string {
	if f.Status == "deleted" {
		return ""
	}
	var b strings.Builder
	for _, ch := range f.Adds {
		b.WriteString(ch.Content)
		b.WriteByte('\n')
	}
	return b.String()
}

// DetectLanguage maps a file path to the contract language enum.
func parseHunkHeader(line string) (oldStart, newStart int, err error) {
	// Example: @@ -40,8 +40,6 @@ func UpdateListing
	parts := strings.Fields(line)
	if len(parts) < 3 || parts[0] != "@@" {
		return 0, 0, fmt.Errorf("bad hunk header: %q", line)
	}
	parseRange := func(tok string) (start int, err error) {
		tok = strings.TrimPrefix(tok, "+")
		tok = strings.TrimPrefix(tok, "-")
		if i := strings.IndexByte(tok, ','); i >= 0 {
			tok = tok[:i]
		}
		if _, err := fmt.Sscanf(tok, "%d", &start); err != nil {
			return 0, fmt.Errorf("bad hunk header: %q", line)
		}
		if start == 0 {
			start = 1
		}
		return start, nil
	}
	oldStart, err = parseRange(parts[1])
	if err != nil {
		return 0, 0, err
	}
	newStart, err = parseRange(parts[2])
	if err != nil {
		return 0, 0, err
	}
	return oldStart, newStart, nil
}

func DetectLanguage(path string) string {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".go":
		return "go"
	case ".py":
		return "python"
	case ".yaml", ".yml":
		if strings.Contains(path, "deploy") || strings.Contains(path, "k8s") || strings.Contains(path, "kubernetes") {
			return "kubernetes"
		}
		lower := strings.ToLower(path)
		if strings.Contains(lower, "deployment") || strings.Contains(lower, "role") || strings.Contains(lower, "rbac") {
			return "kubernetes"
		}
		return "kubernetes"
	default:
		return "other"
	}
}
