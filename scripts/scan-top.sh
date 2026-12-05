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

# The search API returns 100 results per page.
: > "$out/repos.txt"
page=1
while [ "$(wc -l < "$out/repos.txt")" -lt "$count" ]; do
  gh api "search/repositories?q=stars:>10000&sort=stars&order=desc&per_page=100&page=$page" \
    --jq '.items[] | select(.archived | not) | .full_name' >> "$out/repos.txt"
  page=$((page + 1))
done
head -n "$count" "$out/repos.txt" > "$out/repos.tmp" && mv "$out/repos.tmp" "$out/repos.txt"

n=0
while read -r repo; do
  n=$((n + 1))
  file="$out/$(echo "$repo" | tr '/' '__').json"
  if [ -s "$file" ]; then continue; fi # already scanned: resume after a failure
  set +e
  "$kensa" scan -repo "$repo" -format json -fail-on none > "$file.tmp" 2> "$out/errors.log.tmp"
  code=$?
  set -e
  if [ $code -eq 0 ]; then
    mv "$file.tmp" "$file"
  else
    echo "$repo: $(cat "$out/errors.log.tmp")" >> "$out/errors.log"
    rm -f "$file.tmp"
  fi
  printf '%3d/%d %s\n' "$n" "$count" "$repo"
done < "$out/repos.txt"
rm -f "$out/errors.log.tmp"
