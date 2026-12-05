#!/usr/bin/env bash
# Scans the workflows of GitHub's most-starred repositories with kensa and
# saves one JSON report per repository.
#
#   scripts/scan-top.sh OUT_DIR [COUNT]
#
# Needs: gh (signed in, for the search and the token) and bin/kensa.
# Results name real repositories. Keep them out of this repository and
# publish only totals per rule; report real problems privately to the owners.
set -euo pipefail

out=${1:?usage: scan-top.sh OUT_DIR [COUNT]}
count=${2:-100}
kensa=${KENSA:-bin/kensa}
mkdir -p "$out"

export GITHUB_TOKEN=${GITHUB_TOKEN:-$(gh auth token)}

# The search API returns 100 results per page. An existing repos.txt is
# reused, so a second run (after a fix) scans exactly the same repositories.
if [ ! -s "$out/repos.txt" ]; then
  page=1
  while [ "$(wc -l < "$out/repos.txt" 2>/dev/null || echo 0)" -lt "$count" ]; do
    gh api "search/repositories?q=stars:>10000&sort=stars&order=desc&per_page=100&page=$page"       --jq '.items[] | select(.archived | not) | .full_name' >> "$out/repos.txt"
    page=$((page + 1))
  done
  head -n "$count" "$out/repos.txt" > "$out/repos.tmp" && mv "$out/repos.tmp" "$out/repos.txt"
fi

# Scan 6 repositories at a time. A repository already scanned is skipped,
# so the script can be run again after a failure.
scan_one() {
  repo=$1
  file="$out/$(echo "$repo" | tr '/' '_').json"
  [ -s "$file" ] && return 0
  if "$kensa" scan -repo "$repo" -format json -fail-on none > "$file.tmp" 2> "$file.err"; then
    mv "$file.tmp" "$file"
  else
    echo "$repo: $(cat "$file.err")" >> "$out/errors.log"
    rm -f "$file.tmp"
  fi
  rm -f "$file.err"
  echo "$repo"
}
export -f scan_one
export out kensa
xargs -P 6 -I{} bash -c 'scan_one "$1"' _ {} < "$out/repos.txt"
