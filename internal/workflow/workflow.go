// Package workflow loads GitHub Actions workflow files into a small typed
// model that keeps the line and column of every value, so that findings can
// point at the exact place in the file.
//
// It reads the YAML as nodes (gopkg.in/yaml.v3) instead of decoding into
// structs: nodes carry positions, and they let us accept every shape GitHub
// accepts (`on: push`, `on: [push, pull_request]`, `on: {push: ...}`).
package workflow

import (
	"bytes"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// Pos is a 1-based position in a file.
type Pos struct {
	Line int `json:"line"`
	Col  int `json:"col"`
}

// Value is a scalar string together with where it is in the file.
type Value struct {
	Str  string
	Pos  Pos
	node *yaml.Node
}

// Workflow is one parsed workflow file.
type Workflow struct {
	Path        string // as given to Parse, used in findings
	Source      []byte
	Name        string
	Events      []string // trigger names, e.g. "push", "pull_request_target"
	OnPos       Pos
	Permissions *Permissions // nil when the file has no top-level permissions key
	Jobs        []*Job
	Root        *yaml.Node // the document's top mapping, for rules that walk everything

	// RunSources names the workflows that trigger this one through
	// `on: workflow_run: workflows: [...]`.
	RunSources []string
	// Repo holds the other workflows of the same repository, when the scan
	// has them, so a rule can follow a workflow_run back to its trigger.
	Repo *Repo
}

// Repo indexes a repository's workflows by the names other workflows use
// for them: their `name:` and their path.
type Repo struct {
	byName map[string]*Workflow
}

// NewRepo indexes workflows.
func NewRepo(ws []*Workflow) *Repo {
	r := &Repo{byName: map[string]*Workflow{}}
	for _, w := range ws {
		r.byName[w.Path] = w
		if w.Name != "" {
			r.byName[w.Name] = w
		}
	}
	return r
}

// Lookup finds a workflow by the name a workflow_run trigger uses.
func (r *Repo) Lookup(name string) (*Workflow, bool) {
	if r == nil {
		return nil, false
	}
	w, ok := r.byName[name]
	return w, ok
}

// Permissions is a `permissions:` block.
type Permissions struct {
	Pos    Pos
	All    string            // "read-all", "write-all" or "" (then Scopes applies)
	Scopes map[string]string // scope -> "read" | "write" | "none"
}

// Job is one entry under `jobs:`.
type Job struct {
	ID          string
	Pos         Pos
	If          *Value
	Permissions *Permissions
	Uses        *Value   // a reusable workflow call, `jobs.<id>.uses`
	Environment string   // `environment:`, which can require a reviewer's approval
	Needs       []string // jobs that must succeed first, `needs:`
	Steps       []*Step
}

// Job returns the job with this ID, or nil.
func (w *Workflow) Job(id string) *Job {
	for _, j := range w.Jobs {
		if j.ID == id {
			return j
		}
	}
	return nil
}

// Step is one entry under `steps:`.
type Step struct {
	Index int
	Pos   Pos
	Name  string
	ID    string
	If    *Value
	Uses  *Value
	Run   *Value
	With  map[string]Value
	Env   map[string]Value
}

// Label is how a step is named in messages: its name, else what it uses or runs.
func (s *Step) Label() string {
	switch {
	case s.Name != "":
		return s.Name
	case s.Uses != nil:
		name, _, _ := strings.Cut(s.Uses.Str, "@") // the action, without its 40-character SHA
		return name
	case s.ID != "":
		return s.ID
	}
	return fmt.Sprintf("step %d", s.Index+1)
}

// HasEvent reports whether the workflow is triggered by any of the events.
func (w *Workflow) HasEvent(events ...string) bool {
	for _, e := range w.Events {
		for _, want := range events {
			if e == want {
				return true
			}
		}
	}
	return false
}

// Parse loads a workflow from its source. It returns an error only when the
// file is not YAML or not a mapping at the top; unknown or odd keys are
// skipped, because GitHub itself is the judge of what is valid.
func Parse(path string, src []byte) (*Workflow, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	w := &Workflow{Path: path, Source: src}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return w, nil // an empty file: nothing to check
	}
	root := deref(doc.Content[0])
	if root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: top level is not a mapping", path)
	}
	w.Root = root

	for k, v := range pairs(root) {
		switch k.Value {
		case "name":
			w.Name = scalar(v)
		case "on", "true": // `on` can come back as "true" from YAML 1.1 style tools
			w.OnPos = pos(k)
			w.Events = events(v)
			w.RunSources = runSources(v)
		case "permissions":
			w.Permissions = permissions(k, v)
		case "jobs":
			if v.Kind != yaml.MappingNode {
				continue
			}
			for jk, jv := range pairs(v) {
				w.Jobs = append(w.Jobs, job(jk, jv))
			}
		}
	}
	return w, nil
}

func runSources(on *yaml.Node) []string {
	if on.Kind != yaml.MappingNode {
		return nil
	}
	for k, v := range pairs(on) {
		if k.Value != "workflow_run" || v.Kind != yaml.MappingNode {
			continue
		}
		for wk, wv := range pairs(v) {
			if wk.Value == "workflows" {
				return events(wv) // a name or a list of names, same shapes as `on`
			}
		}
	}
	return nil
}

func events(v *yaml.Node) []string {
	switch v.Kind {
	case yaml.ScalarNode:
		return []string{v.Value}
	case yaml.SequenceNode:
		var out []string
		for _, n := range v.Content {
			if n = deref(n); n.Kind == yaml.ScalarNode {
				out = append(out, n.Value)
			}
		}
		return out
	case yaml.MappingNode:
		var out []string
		for k := range pairs(v) {
			out = append(out, k.Value)
		}
		return out
	}
	return nil
}

func permissions(k, v *yaml.Node) *Permissions {
	p := &Permissions{Pos: pos(k), Scopes: map[string]string{}}
	switch v.Kind {
	case yaml.ScalarNode:
		p.All = v.Value
	case yaml.MappingNode:
		for sk, sv := range pairs(v) {
			p.Scopes[sk.Value] = scalar(sv)
		}
	}
	return p
}

func job(k, v *yaml.Node) *Job {
	j := &Job{ID: k.Value, Pos: pos(k)}
	if v.Kind != yaml.MappingNode {
		return j
	}
	for jk, jv := range pairs(v) {
		switch jk.Value {
		case "if":
			j.If = value(jv)
		case "permissions":
			j.Permissions = permissions(jk, jv)
		case "uses":
			j.Uses = value(jv)
		case "needs":
			j.Needs = events(jv) // a job ID or a list of them, same shapes as `on`
		case "environment":
			if jv.Kind == yaml.MappingNode {
				for ek, ev := range pairs(jv) {
					if ek.Value == "name" {
						j.Environment = scalar(ev)
					}
				}
			} else {
				j.Environment = scalar(jv)
			}
		case "steps":
			if jv.Kind != yaml.SequenceNode {
				continue
			}
			for i, sn := range jv.Content {
				j.Steps = append(j.Steps, step(i, deref(sn)))
			}
		}
	}
	return j
}

func step(i int, n *yaml.Node) *Step {
	s := &Step{Index: i, Pos: pos(n), With: map[string]Value{}, Env: map[string]Value{}}
	if n.Kind != yaml.MappingNode {
		return s
	}
	for k, v := range pairs(n) {
		switch k.Value {
		case "name":
			s.Name = scalar(v)
		case "id":
			s.ID = scalar(v)
		case "if":
			s.If = value(v)
		case "uses":
			s.Uses = value(v)
		case "run":
			s.Run = value(v)
		case "with":
			mapValues(v, s.With)
		case "env":
			mapValues(v, s.Env)
		}
	}
	return s
}

func mapValues(n *yaml.Node, into map[string]Value) {
	if n.Kind != yaml.MappingNode {
		return
	}
	for k, v := range pairs(n) {
		if val := value(v); val != nil {
			into[k.Value] = *val
		}
	}
}

// pairs iterates over a mapping's keys and values, following aliases and
// merge keys (`<<: *defaults`; the merged pairs come first). A merge key that
// leads back to a mapping already being read is skipped: YAML allows such
// cycles, and following them would never end.
func pairs(m *yaml.Node) func(yield func(k, v *yaml.Node) bool) {
	return func(yield func(k, v *yaml.Node) bool) {
		pairsOf(m, map[*yaml.Node]bool{}, yield)
	}
}

func pairsOf(m *yaml.Node, seen map[*yaml.Node]bool, yield func(k, v *yaml.Node) bool) bool {
	if seen[m] {
		return true
	}
	seen[m] = true
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := deref(m.Content[i]), deref(m.Content[i+1])
		if k.Value == "<<" {
			merged := []*yaml.Node{v}
			if v.Kind == yaml.SequenceNode { // <<: [*a, *b]
				merged = v.Content
			}
			for _, mm := range merged {
				if mm = deref(mm); mm.Kind == yaml.MappingNode && !pairsOf(mm, seen, yield) {
					return false
				}
			}
			continue
		}
		if !yield(k, v) {
			return false
		}
	}
	return true
}

// deref follows YAML aliases (*name) to the node they point at.
func deref(n *yaml.Node) *yaml.Node {
	for i := 0; n.Kind == yaml.AliasNode && n.Alias != nil && i < 100; i++ {
		n = n.Alias
	}
	return n
}

func pos(n *yaml.Node) Pos { return Pos{Line: n.Line, Col: n.Column} }

func scalar(n *yaml.Node) string {
	if n.Kind == yaml.ScalarNode {
		return n.Value
	}
	return ""
}

func value(n *yaml.Node) *Value {
	if n.Kind != yaml.ScalarNode {
		return nil
	}
	return &Value{Str: n.Value, Pos: pos(n), node: n}
}

// Locate returns the position of the byte at offset within v.Str.
//
// A plain or quoted scalar sits on its own line. In a literal block
// (`run: |`) the text starts on the next line and keeps its line breaks, so
// the line is the block's line plus the line breaks before the offset. The
// column is found by searching that source line for the text, which also
// works for folded and quoted scalars when the text fits on one line.
func (w *Workflow) Locate(v Value, offset int, text string) Pos {
	if offset < 0 || offset > len(v.Str) {
		return v.Pos
	}
	line := v.Pos.Line
	if v.node != nil && (v.node.Style&(yaml.LiteralStyle|yaml.FoldedStyle)) != 0 {
		line++
		if v.node.Style&yaml.LiteralStyle != 0 {
			line += strings.Count(v.Str[:offset], "\n")
		}
	}
	col := v.Pos.Col
	if src := w.Line(line); src != "" {
		if i := strings.Index(src, text); i >= 0 {
			col = i + 1
		} else if v.node != nil && v.node.Style&yaml.FoldedStyle != 0 {
			line = v.Pos.Line // folded text moved: point at the block instead
		}
	}
	return Pos{Line: line, Col: col}
}

// Line returns the 1-based source line n without its line break.
func (w *Workflow) Line(n int) string {
	return SourceLine(w.Source, n)
}

// SourceLine returns the 1-based line n of src without its line break.
func SourceLine(src []byte, n int) string {
	if n < 1 {
		return ""
	}
	for i := 1; i < n; i++ {
		j := bytes.IndexByte(src, '\n')
		if j < 0 {
			return ""
		}
		src = src[j+1:]
	}
	if j := bytes.IndexByte(src, '\n'); j >= 0 {
		src = src[:j]
	}
	return strings.TrimSuffix(string(src), "\r")
}

// Walk calls fn for every scalar value in the document with the chain of
// mapping keys that leads to it (for `jobs.build.env.TOKEN: x`, the keys are
// jobs, build, env, TOKEN). Keys themselves are not visited.
//
// Aliases are followed, so a small file can describe a huge tree
// ("billion laughs"); the walk stops after maxWalk nodes.
func (w *Workflow) Walk(fn func(keys []string, v Value)) {
	if w.Root != nil {
		budget := maxWalk
		walk(w.Root, nil, fn, 0, &budget)
	}
}

// maxWalk bounds the nodes one Walk visits. Real workflows have a few
// thousand at most.
const maxWalk = 200_000

func walk(n *yaml.Node, keys []string, fn func([]string, Value), depth int, budget *int) {
	if depth > 64 || *budget <= 0 {
		return
	}
	*budget--
	n = deref(n)
	switch n.Kind {
	case yaml.ScalarNode:
		fn(keys, Value{Str: n.Value, Pos: pos(n), node: n})
	case yaml.SequenceNode:
		for _, c := range n.Content {
			walk(c, keys, fn, depth+1, budget)
		}
	case yaml.MappingNode:
		for k, v := range pairs(n) {
			walk(v, append(keys[:len(keys):len(keys)], k.Value), fn, depth+1, budget)
		}
	}
}
