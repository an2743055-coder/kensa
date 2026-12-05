package expr

import (
	"slices"
	"strings"
	"testing"
)

func TestFind(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"echo hi", nil},
		{"echo ${{ github.sha }}", []string{"github.sha"}},
		{"a ${{ x }} b ${{y}}", []string{"x", "y"}},
		{"${{ format('}}{0}', x) }}", []string{"format('}}{0}', x)"}}, // }} inside a string
		{"${{ 'it''s' }}", []string{"'it''s'"}},                       // escaped quote
		{"${{ never closed", nil},
		{"$${{ a }}", []string{"a"}},
	}
	for _, c := range cases {
		var got []string
		for _, e := range Find(c.in) {
			got = append(got, e.Body)
			if c.in[e.Start:e.Start+3] != "${{" || c.in[e.End-2:e.End] != "}}" {
				t.Errorf("Find(%q): bad offsets %d..%d", c.in, e.Start, e.End)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("Find(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestRefs(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"github.event.issue.title", []string{"github.event.issue.title"}},
		{"GitHub.Event.Issue.Title", []string{"github.event.issue.title"}},
		{"github.event['issue']['title']", []string{"github.event.issue.title"}},
		{"github.event.commits[0].message", []string{"github.event.commits.*.message"}},
		{"github.event.pages.*.page_name", []string{"github.event.pages.*.page_name"}},
		{"toJSON(github.event)", []string{"github.event"}},
		{"contains(github.event.pull_request.labels.*.name, 'ok') && true", []string{"github.event.pull_request.labels.*.name"}},
		{"steps.my-step.outputs.value", []string{"steps.my-step.outputs.value"}},
		{"matrix.os == 'ubuntu' || null", []string{"matrix.os"}},
		{"x[matrix.key].y", []string{"x.*.y", "matrix.key"}},
		{"'github.event.issue.title'", nil}, // a string, not a ref
		{"1.5 > 2", nil},
	}
	for _, c := range cases {
		if got := Refs(c.in); !slices.Equal(got, c.want) {
			t.Errorf("Refs(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestMatchAndCovers(t *testing.T) {
	const p = "github.event.commits.*.message"
	if !Match("github.event.commits.*.message", p) || Match("github.event.commits.*", p) {
		t.Error("Match")
	}
	for _, ref := range []string{"github", "github.event", "github.event.commits", "github.event.commits.*.message"} {
		if !Covers(ref, p) {
			t.Errorf("Covers(%q) should be true", ref)
		}
	}
	for _, ref := range []string{"github.sha", "github.event.commits.*.id", "github.event.commits.*.message.x"} {
		if Covers(ref, p) {
			t.Errorf("Covers(%q) should be false", ref)
		}
	}
}

// FuzzFind checks that any input is handled without a panic and that every
// expression found is well formed.
func FuzzFind(f *testing.F) {
	for _, s := range []string{"${{ a }}", "${{ 'x}}' }}", "${{", "}}${{}}", "${{ a['b'][0].*.c }}", "${{ f(g(h)) }}"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		last := 0
		for _, e := range Find(s) {
			if e.Start < last || e.End > len(s) || e.Start+5 > e.End {
				t.Fatalf("bad expression bounds %+v in %q", e, s)
			}
			if !strings.HasPrefix(s[e.Start:], "${{") || !strings.HasSuffix(s[:e.End], "}}") {
				t.Fatalf("expression %+v does not start with ${{ and end with }} in %q", e, s)
			}
			last = e.End
			for _, r := range Refs(e.Body) {
				if r == "" || strings.HasPrefix(r, ".") {
					t.Fatalf("bad ref %q from %q", r, e.Body)
				}
			}
		}
	})
}

func FuzzRefs(f *testing.F) {
	for _, s := range []string{"a.b", "a[", "a[b[c]]", "a.*.b", "f(", "'", "a['", "[[]]"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_ = Refs(s)
	})
}
