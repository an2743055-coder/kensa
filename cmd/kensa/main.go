// Command kensa scans GitHub Actions workflows (and AWS OIDC trust policies)
// for security problems.
//
//	kensa scan [flags] [path]      scan a repository checkout (default ".")
//	kensa scan -repo owner/name    scan a repository on GitHub without cloning
//	kensa rules                    list the checks
//	kensa version
//
// Exit codes: 0 no findings at or above -fail-on, 1 findings at or above
// it, 2 the scan itself failed.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/an2743055-coder/kensa/internal/remote"
	"github.com/an2743055-coder/kensa/internal/report"
	"github.com/an2743055-coder/kensa/internal/rules"
	"github.com/an2743055-coder/kensa/internal/scan"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "scan":
		return scanCmd(args[1:], stdout, stderr)
	case "rules":
		for _, m := range rules.Metas() {
			fmt.Fprintf(stdout, "%-3s %-22s %-8s %s\n", m.ID, m.Name, m.Default, m.Summary)
		}
		return 0
	case "version", "-version", "--version":
		fmt.Fprintln(stdout, "kensa", report.Version)
		return 0
	case "help", "-h", "-help", "--help":
		usage(stdout)
		return 0
	}
	// `kensa .` and `kensa -format sarif` work as `kensa scan ...`.
	return scanCmd(args, stdout, stderr)
}

func usage(w io.Writer) {
	fmt.Fprint(w, `kensa finds security problems in GitHub Actions workflows.

usage:
  kensa scan [flags] [path]     scan a checkout (default: current directory)
  kensa scan -repo owner/name   scan a GitHub repository without cloning it
  kensa rules                   list the checks
  kensa version

run "kensa scan -h" for the flags.
`)
}

func scanCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "output format: text, json or sarif")
	output := fs.String("o", "", "write the report to this file instead of standard output")
	failOn := fs.String("fail-on", "high", "exit 1 if a finding is at least this severe: critical, high, medium, low, info or none")
	minSev := fs.String("min-severity", "info", "leave out findings below this severity")
	repo := fs.String("repo", "", "scan this GitHub repository (owner/name) through the API instead of a local path")
	noColor := fs.Bool("no-color", false, "plain text output without colors")
	if err := fs.Parse(reorder(args)); err != nil {
		return 2
	}
	if fs.NArg() > 1 {
		fmt.Fprintln(stderr, "kensa: give at most one path")
		return 2
	}
	threshold, err := rules.ParseSeverity(*failOn)
	if err != nil {
		fmt.Fprintln(stderr, "kensa: -fail-on:", err)
		return 2
	}
	minimum, err := rules.ParseSeverity(*minSev)
	if err != nil {
		fmt.Fprintln(stderr, "kensa: -min-severity:", err)
		return 2
	}

	var files []scan.File
	if *repo != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		files, err = remote.Workflows(ctx, *repo)
	} else {
		root := "."
		if fs.NArg() == 1 {
			root = fs.Arg(0)
		}
		files, err = scan.Collect(root)
	}
	if err != nil {
		fmt.Fprintln(stderr, "kensa:", err)
		return 2
	}

	res := scan.Run(files)
	kept := res.Findings[:0]
	for _, f := range res.Findings {
		if f.Severity >= minimum {
			kept = append(kept, f)
		}
	}
	res.Findings = kept

	out := stdout
	if *output != "" {
		f, err := os.Create(*output)
		if err != nil {
			fmt.Fprintln(stderr, "kensa:", err)
			return 2
		}
		defer f.Close()
		out = f
	}
	switch strings.ToLower(*format) {
	case "text":
		err = report.Text(out, res, !*noColor && *output == "" && isTerminal(stdout))
	case "json":
		err = report.JSON(out, res)
	case "sarif":
		err = report.SARIF(out, res)
	default:
		fmt.Fprintf(stderr, "kensa: unknown -format %q (want text, json or sarif)\n", *format)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "kensa:", err)
		return 2
	}
	if *output != "" && *format != "text" {
		// Keep a short summary on screen when the report goes to a file.
		fmt.Fprintf(stderr, "kensa: %d finding(s) in %d file(s), report written to %s\n", len(res.Findings), res.Files, *output)
	}
	for _, f := range res.Findings {
		if f.Severity >= threshold {
			return 1
		}
	}
	return 0
}

// reorder moves flags before the path, so `kensa scan . -format json`
// works as well as `kensa scan -format json .` (the flag package stops at
// the first argument that is not a flag).
func reorder(args []string) []string {
	takesValue := map[string]bool{"format": true, "o": true, "fail-on": true, "min-severity": true, "repo": true}
	var flags, rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			rest = append(rest, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if !strings.Contains(name, "=") && takesValue[name] && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		rest = append(rest, a)
	}
	return append(flags, rest...)
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0 && os.Getenv("NO_COLOR") == ""
}
