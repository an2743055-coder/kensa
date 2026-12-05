// Package scan finds the files to check in a repository, runs the rules on
// them and applies `# kensa:ignore` comments.
package scan

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/an2743055-coder/kensa/internal/rules"
	"github.com/an2743055-coder/kensa/internal/workflow"
)

// File is one file to scan. Path is how findings name it (relative to the
// scan root, with forward slashes).
type File struct {
	Path string
	Data []byte
}

// Result is everything one scan found.
type Result struct {
	Findings []rules.Finding `json:"findings"`
	Files    int             `json:"files_scanned"`
	Errors   []string        `json:"errors,omitempty"` // files that could not be parsed
}

// skipDirs are never walked into when looking for trust policies.
var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true, "dist": true, "build": true, "target": true, ".terraform": true, "testdata": true}

// Collect reads the files Kensa checks under root: workflows in
// .github/workflows, and JSON/YAML files elsewhere that contain a GitHub
// OIDC trust policy. root may also be a single file.
func Collect(root string) ([]File, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		data, err := os.ReadFile(root)
		if err != nil {
			return nil, err
		}
		return []File{{Path: filepath.ToSlash(root), Data: data}}, nil
	}

	var files []File
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entries are skipped, not fatal
		}
		if d.IsDir() {
			if p != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(p))
		if ext != ".yml" && ext != ".yaml" && ext != ".json" {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if isWorkflowPath(rel) {
			data, err := os.ReadFile(p)
			if err == nil {
				files = append(files, File{Path: rel, Data: data})
			}
			return nil
		}
		if i, err := d.Info(); err != nil || i.Size() > 2<<20 {
			return nil // trust policies are small; skip big data files
		}
		data, err := os.ReadFile(p)
		if err == nil && rules.LooksLikeTrustPolicy(data) {
			files = append(files, File{Path: rel, Data: data})
		}
		return nil
	})
	return files, err
}

func isWorkflowPath(rel string) bool {
	dir, name := filepath.ToSlash(filepath.Dir(rel)), filepath.Base(rel)
	ext := strings.ToLower(filepath.Ext(name))
	return strings.HasSuffix("/"+dir, "/.github/workflows") && (ext == ".yml" || ext == ".yaml")
}

// Run checks the files. A workflow file is one under .github/workflows, or
// any YAML file that is not a trust policy (so a single file can be scanned).
// All workflows are parsed first, so rules can look across files (K1
// follows a workflow_run trigger back to the workflow that fires it).
func Run(files []File) Result {
	var res Result
	type parsed struct {
		file File
		w    *workflow.Workflow
	}
	var workflows []parsed
	for _, f := range files {
		res.Files++
		if !isWorkflowPath(f.Path) && rules.LooksLikeTrustPolicy(f.Data) {
			found, err := rules.CheckTrustPolicy(f.Path, f.Data)
			if err != nil {
				res.Errors = append(res.Errors, err.Error())
				continue
			}
			res.Findings = append(res.Findings, suppress(found, f.Data)...)
			continue
		}
		w, err := workflow.Parse(f.Path, f.Data)
		if err != nil {
			res.Errors = append(res.Errors, err.Error())
			continue
		}
		workflows = append(workflows, parsed{f, w})
	}

	all := make([]*workflow.Workflow, len(workflows))
	for i, p := range workflows {
		all[i] = p.w
	}
	repo := workflow.NewRepo(all)
	for _, p := range workflows {
		p.w.Repo = repo
		found, err := checkWorkflow(p.w)
		if err != nil {
			res.Errors = append(res.Errors, err.Error())
			continue
		}
		res.Findings = append(res.Findings, suppress(found, p.file.Data)...)
	}

	slices.SortStableFunc(res.Findings, func(a, b rules.Finding) int {
		if c := strings.Compare(a.File, b.File); c != 0 {
			return c
		}
		if a.Line != b.Line {
			return a.Line - b.Line
		}
		return strings.Compare(a.RuleID, b.RuleID)
	})
	return res
}

func checkWorkflow(w *workflow.Workflow) (out []rules.Finding, err error) {
	defer func() {
		// A rule must never take the whole scan down with it.
		if r := recover(); r != nil {
			err = errors.New(w.Path + ": internal error while checking: please report it")
		}
	}()
	for _, r := range rules.All() {
		out = append(out, r.Check(w)...)
	}
	return out, nil
}

// ignoreComment matches `kensa:ignore` with an optional list of rule IDs,
// e.g. `# kensa:ignore K5` or `# kensa:ignore K3,K5 reason text`.
var ignoreComment = regexp.MustCompile(`kensa:ignore\b((?:[\s,]+K\d+)*)`)

// suppress drops findings whose line, or the line above it, carries a
// kensa:ignore comment for their rule (or for all rules).
func suppress(found []rules.Finding, src []byte) []rules.Finding {
	var keep []rules.Finding
	for _, f := range found {
		if !ignored(f, workflow.SourceLine(src, f.Line)) && !ignored(f, workflow.SourceLine(src, f.Line-1)) {
			keep = append(keep, f)
		}
	}
	return keep
}

func ignored(f rules.Finding, line string) bool {
	m := ignoreComment.FindStringSubmatch(line)
	if m == nil {
		return false
	}
	ids := strings.FieldsFunc(m[1], func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
	return len(ids) == 0 || slices.Contains(ids, f.RuleID)
}
