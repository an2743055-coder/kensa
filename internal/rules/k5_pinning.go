package rules

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/an2743055-coder/kensa/internal/workflow"
)

// UnpinnedAction (K5) finds actions referenced by a tag or branch.
//
// A tag like @v4 is a movable pointer: whoever controls the action's
// repository can point it at new code, and every workflow using it runs that
// code on its next run. In March 2025 this happened to tj-actions/changed-files:
// its tags were moved to a commit that printed CI secrets into public logs.
// A full commit SHA cannot be moved.
type UnpinnedAction struct{}

func (UnpinnedAction) Meta() Meta {
	return Meta{
		ID:      "K5",
		Name:    "unpinned-action",
		Default: High,
		Summary: "An action is used by tag or branch instead of a commit SHA",
		Description: "Tags and branches can be moved to new code by the action's owner, or by anyone who takes over their account. " +
			"Pin third-party actions to a full 40-character commit SHA and keep the version in a comment.",
	}
}

var (
	fullSHA     = regexp.MustCompile(`^[0-9a-f]{40}$`)
	branchNames = map[string]bool{"main": true, "master": true, "dev": true, "develop": true, "trunk": true, "latest": true, "nightly": true}
)

// firstParty owners are GitHub's own; their actions are lower risk but are
// still moved by tag.
var firstParty = map[string]bool{"actions": true, "github": true}

func (r UnpinnedAction) Check(w *workflow.Workflow) []Finding {
	var out []Finding
	check := func(v *workflow.Value, where string) {
		if v == nil {
			return
		}
		if f, ok := r.checkUses(w, *v, where); ok {
			out = append(out, f)
		}
	}
	for _, j := range w.Jobs {
		check(j.Uses, fmt.Sprintf("job %q", j.ID))
		for _, s := range j.Steps {
			check(s.Uses, fmt.Sprintf("step %q", s.Label()))
		}
	}
	return out
}

func (r UnpinnedAction) checkUses(w *workflow.Workflow, v workflow.Value, where string) (Finding, bool) {
	uses := strings.TrimSpace(v.Str)
	switch {
	case uses == "" || strings.HasPrefix(uses, "./") || strings.Contains(uses, "${{"):
		return Finding{}, false // local action, or a value GitHub would reject anyway
	case strings.HasPrefix(uses, "docker://"):
		if strings.Contains(uses, "@sha256:") {
			return Finding{}, false
		}
		return finding(r.Meta(), Medium, w.Path, v.Pos,
			fmt.Sprintf("%s runs container image %s by tag", where, strings.TrimPrefix(uses, "docker://")),
			"Pin the image by digest: docker://image@sha256:<digest>."), true
	}

	name, ref, ok := strings.Cut(uses, "@")
	if !ok {
		return finding(r.Meta(), High, w.Path, v.Pos,
			fmt.Sprintf("%s uses %s with no version at all", where, uses),
			"Add @<commit SHA> to pin the action."), true
	}
	if fullSHA.MatchString(ref) {
		return Finding{}, false
	}
	owner, _, _ := strings.Cut(name, "/")
	kind := "tag"
	if branchNames[strings.ToLower(ref)] || strings.HasPrefix(ref, "release/") {
		kind = "branch"
	}

	sev, note := High, "a third-party action"
	if firstParty[strings.ToLower(owner)] {
		sev, note = Low, "GitHub's own action, so the risk is lower"
	}
	if kind == "branch" && sev < Medium {
		sev = Medium // a branch moves on every push, not only on a release
	}
	return finding(r.Meta(), sev, w.Path, v.Pos,
		fmt.Sprintf("%s uses %s by %s %q (%s)", where, name, kind, ref, note),
		fmt.Sprintf("Pin it: uses: %s@<40-char commit SHA> # %s. Dependabot and Renovate keep SHA pins up to date.", name, ref)), true
}
