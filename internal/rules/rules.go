// Package rules holds Kensa's checks and the types they share.
//
// A workflow rule looks at one parsed workflow and returns findings. The
// trust-policy rule (K2) looks at JSON files instead. Each rule is small and
// knows nothing about output formats or files on disk.
package rules

import (
	"fmt"
	"strings"

	"github.com/an2743055-coder/kensa/internal/workflow"
)

// Severity orders findings. Higher is worse.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = []string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s >= 0 && int(s) < len(severityNames) {
		return severityNames[s]
	}
	return fmt.Sprintf("severity(%d)", int(s))
}

// MarshalText makes severities print as words in JSON.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// ParseSeverity reads a severity name. "none" gives a value above Critical,
// so that nothing reaches it (used by --fail-on none).
func ParseSeverity(name string) (Severity, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "none" {
		return Critical + 1, nil
	}
	for i, n := range severityNames {
		if n == name {
			return Severity(i), nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q (want info, low, medium, high, critical or none)", name)
}

// Finding is one problem at one place.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	Rule     string   `json:"rule"`
	Severity Severity `json:"severity"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Col      int      `json:"col"`
	Message  string   `json:"message"`
	Fix      string   `json:"fix,omitempty"`
}

// Meta describes a rule for listings and SARIF.
type Meta struct {
	ID          string
	Name        string
	Default     Severity // the usual severity; a finding may differ
	Summary     string
	Description string
}

// WorkflowRule checks one workflow file.
type WorkflowRule interface {
	Meta() Meta
	Check(w *workflow.Workflow) []Finding
}

// All returns the workflow rules in ID order. K2 is separate: see CheckTrustPolicy.
func All() []WorkflowRule {
	return []WorkflowRule{
		DangerousCheckout{},
		ScriptInjection{},
		HardcodedSecret{},
		UnpinnedAction{},
		ExcessivePermissions{},
	}
}

// Metas lists every rule, K2 included, in ID order.
func Metas() []Meta {
	var out []Meta
	for _, r := range All() {
		out = append(out, r.Meta())
	}
	out = append(out[:1:1], append([]Meta{oidcMeta}, out[1:]...)...)
	return out
}

// finding builds a Finding from a rule's metadata.
func finding(m Meta, sev Severity, file string, p workflow.Pos, msg, fix string) Finding {
	return Finding{RuleID: m.ID, Rule: m.Name, Severity: sev, File: file, Line: p.Line, Col: p.Col, Message: msg, Fix: fix}
}
