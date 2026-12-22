#!/usr/bin/env bash
# File the drafts in this directory upstream, using your own GitHub login (gh CLI).
#
#   ./file.sh                      dry run: print what would be filed, where, as what
#   ./file.sh --go                 file everything not yet in filed.log
#   ./file.sh --go --repo RustCrypto/signatures
#   ./file.sh --go --private-only  (or --public-only)
#
# private-*.md  -> private vulnerability report (repository security advisory form)
# public-*.md   -> ordinary public issue
# Each successful filing is appended to filed.log so a re-run never files twice.
set -euo pipefail
cd "$(dirname "$0")"
GO=0; ONLY=""; KIND=""
while [ $# -gt 0 ]; do
  case "$1" in
    --go) GO=1 ;;
    --repo) ONLY="$2"; shift ;;
    --public-only) KIND=public ;;
    --private-only) KIND=private ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
if [ "$GO" -eq 1 ]; then
  command -v gh >/dev/null || { echo "the gh CLI is required" >&2; exit 1; }
  gh auth status >/dev/null 2>&1 || echo "warning: gh auth status reports no login; run 'gh auth login' if filing fails" >&2
fi
LOG=filed.log
if [ "$GO" -eq 1 ]; then touch "$LOG"; fi
for f in private-*.md public-*.md; do
  kind=${f%%-*}
  if [ -n "$KIND" ] && [ "$kind" != "$KIND" ]; then continue; fi
  repo=$(sed -n 's/^target repository: //p' "$f")
  if [ -n "$ONLY" ] && [ "$repo" != "$ONLY" ]; then continue; fi
  sev=$(sed -n 's/^suggested severity: //p' "$f" | tr '[:upper:]' '[:lower:]' | grep -oE 'critical|high|medium|low' | head -1 || true)
  sev=${sev:-medium}
  title=$(grep -m1 '^# ' "$f" | sed 's/^# //')
  body=$(awk 'f { print } /^# / { f = 1 }' "$f")
  if [ -f "$LOG" ] && grep -q "^$f " "$LOG"; then echo "skip (already filed): $f"; continue; fi
  printf '== [%s, %s] %s\n   %s\n' "$kind" "$sev" "$repo" "$title"
  if [ "$GO" -eq 1 ]; then
    if [ "$kind" = private ]; then
      url=$(gh api -X POST "repos/$repo/security-advisories/reports" \
              -f summary="$title" -f description="$body" -f severity="$sev" --jq .html_url)
    else
      url=$(gh issue create --repo "$repo" --title "$title" --body "$body")
    fi
    echo "$f $url" >> "$LOG"
    echo "   -> $url"
  fi
done
if [ "$GO" -eq 0 ]; then echo; echo "dry run only; add --go to file"; fi
