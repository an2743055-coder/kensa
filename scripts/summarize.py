"""Totals per rule from a scan-top.sh run, as a Markdown table.

    python scripts/summarize.py OUT_DIR

Prints only totals: no repository is named, so the table can be published
while problems are reported privately to their owners.
"""
import collections
import json
import pathlib
import sys

SEVERITIES = ["critical", "high", "medium", "low", "info"]
RULES = ["K1", "K2", "K3", "K4", "K5", "K6"]


def main(out_dir: str) -> None:
    reports = sorted(pathlib.Path(out_dir).glob("*.json"))
    repos = with_workflows = files = 0
    by_rule = collections.defaultdict(collections.Counter)  # rule -> severity -> count
    repos_hit = collections.defaultdict(set)  # rule -> repos with at least one finding
    errors = 0
    for path in reports:
        data = json.loads(path.read_text(encoding="utf-8"))
        repos += 1
        files += data.get("files_scanned", 0)
        errors += len(data.get("errors") or [])
        if data.get("files_scanned", 0):
            with_workflows += 1
        for f in data["findings"]:
            by_rule[f["rule_id"]][f["severity"]] += 1
            repos_hit[f["rule_id"]].add(path.stem)

    print(f"{repos} repositories scanned, {with_workflows} with workflows, "
          f"{files} workflow files, {errors} file(s) that did not parse.\n")
    print("| Rule | Findings | " + " | ".join(SEVERITIES) + " | Repos affected |")
    print("|---|---|" + "---|" * len(SEVERITIES) + "---|")
    for rule in RULES:
        counts = by_rule[rule]
        total = sum(counts.values())
        cells = " | ".join(str(counts[s]) if counts[s] else "" for s in SEVERITIES)
        share = f"{len(repos_hit[rule])} of {with_workflows}" if with_workflows else "-"
        print(f"| {rule} | {total} | {cells} | {share} |")


if __name__ == "__main__":
    main(sys.argv[1])
