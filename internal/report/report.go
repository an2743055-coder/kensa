// Package report writes scan results as text, JSON or SARIF.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"runtime/debug"
	"strings"

	"github.com/an2743055-coder/kensa/internal/rules"
	"github.com/an2743055-coder/kensa/internal/scan"
)

// Version is set at build time with -ldflags "-X .../report.Version=v1.2.3".
// Without it, `go install .../cmd/kensa@v1.2.3` still knows its version from
// the module information Go embeds in the binary.
var Version = "v0.0.0-dev"

func init() {
	if Version != "v0.0.0-dev" {
		return
	}
	if info, ok := debug.ReadBuildInfo(); ok && strings.HasPrefix(info.Main.Version, "v") {
		Version = info.Main.Version
	}
}

const infoURI = "https://github.com/an2743055-coder/kensa"

// Text writes one line per finding, then its fix, then a summary.
func Text(w io.Writer, res scan.Result, color bool) error {
	paint := func(code, s string) string {
		if !color {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}
	sevColor := map[rules.Severity]string{rules.Critical: "1;31", rules.High: "31", rules.Medium: "33", rules.Low: "36", rules.Info: "2"}

	counts := map[rules.Severity]int{}
	for _, f := range res.Findings {
		counts[f.Severity]++
		fmt.Fprintf(w, "%s:%d:%d: %s %s %s\n", f.File, f.Line, f.Col,
			paint(sevColor[f.Severity], strings.ToUpper(f.Severity.String())), paint("1", f.RuleID+" "+f.Rule), f.Message)
		if f.Fix != "" {
			fmt.Fprintf(w, "    fix: %s\n", f.Fix)
		}
	}
	for _, e := range res.Errors {
		fmt.Fprintf(w, "error: %s\n", e)
	}
	var parts []string
	for s := rules.Critical; s >= rules.Info; s-- {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}
	summary := "no findings"
	if len(parts) > 0 {
		summary = strings.Join(parts, ", ")
	}
	_, err := fmt.Fprintf(w, "\nkensa: %d file(s) scanned, %s\n", res.Files, summary)
	return err
}

// JSON writes the result as one JSON object.
func JSON(w io.Writer, res scan.Result) error {
	if res.Findings == nil {
		res.Findings = []rules.Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Tool    string `json:"tool"`
		Version string `json:"version"`
		scan.Result
	}{"kensa", Version, res})
}

// SARIF writes SARIF 2.1.0, the format GitHub code scanning reads. Each
// finding becomes an alert in the repository's Security tab, and on pull
// requests an annotation on the changed line.
func SARIF(w io.Writer, res scan.Result) error {
	type msg struct {
		Text string `json:"text"`
	}
	type rule struct {
		ID               string            `json:"id"`
		Name             string            `json:"name"`
		ShortDescription msg               `json:"shortDescription"`
		FullDescription  msg               `json:"fullDescription"`
		HelpURI          string            `json:"helpUri"`
		Help             msg               `json:"help"`
		DefaultConfig    map[string]string `json:"defaultConfiguration"`
		Properties       map[string]any    `json:"properties"`
	}
	type region struct {
		StartLine   int `json:"startLine"`
		StartColumn int `json:"startColumn,omitempty"`
	}
	type location struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI       string `json:"uri"`
				URIBaseID string `json:"uriBaseId"`
			} `json:"artifactLocation"`
			Region region `json:"region"`
		} `json:"physicalLocation"`
	}
	type result struct {
		RuleID     string         `json:"ruleId"`
		RuleIndex  int            `json:"ruleIndex"`
		Level      string         `json:"level"`
		Message    msg            `json:"message"`
		Locations  []location     `json:"locations"`
		Properties map[string]any `json:"properties"`
	}

	metas := rules.Metas()
	index := map[string]int{}
	var sarifRules []rule
	for i, m := range metas {
		index[m.ID] = i
		sarifRules = append(sarifRules, rule{
			ID: m.ID, Name: m.Name,
			ShortDescription: msg{m.Summary}, FullDescription: msg{m.Description},
			HelpURI:       infoURI + "/blob/main/docs/RULES.md#" + strings.ToLower(m.ID),
			Help:          msg{m.Description},
			DefaultConfig: map[string]string{"level": level(m.Default)},
			Properties: map[string]any{
				"security-severity": securitySeverity(m.Default),
				"tags":              []string{"security", "github-actions"},
			},
		})
	}

	results := []result{}
	for _, f := range res.Findings {
		var loc location
		loc.PhysicalLocation.ArtifactLocation.URI = f.File
		loc.PhysicalLocation.ArtifactLocation.URIBaseID = "%SRCROOT%"
		loc.PhysicalLocation.Region = region{StartLine: max(f.Line, 1), StartColumn: f.Col}
		text := f.Message
		if f.Fix != "" {
			text += "\n\nFix: " + f.Fix
		}
		results = append(results, result{
			RuleID: f.RuleID, RuleIndex: index[f.RuleID], Level: level(f.Severity),
			Message: msg{text}, Locations: []location{loc},
			// Severity can differ from the rule's default (K5 is low for
			// GitHub's own actions), so it is set per result too.
			Properties: map[string]any{"security-severity": securitySeverity(f.Severity), "severity": f.Severity.String()},
		})
	}

	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name": "kensa", "informationUri": infoURI, "semanticVersion": strings.TrimPrefix(Version, "v"), "rules": sarifRules,
			}},
			"results": results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func level(s rules.Severity) string {
	switch {
	case s >= rules.High:
		return "error"
	case s == rules.Medium:
		return "warning"
	}
	return "note"
}

// securitySeverity is the 0-10 score GitHub uses to label alerts
// (9.0+ critical, 7.0+ high, 4.0+ medium, else low).
func securitySeverity(s rules.Severity) string {
	return map[rules.Severity]string{rules.Critical: "9.5", rules.High: "8.0", rules.Medium: "5.5", rules.Low: "3.0", rules.Info: "1.0"}[s]
}
