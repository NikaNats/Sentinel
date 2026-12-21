#!/usr/bin/env bash
# Reads changed paths (one per line) on stdin and prints "false" only when no
# build, test, package or release gate consumes any of them. Anything
# unrecognised, or an empty list, prints "true" so the full pipeline runs.
set -euo pipefail

code=false
seen=false
while IFS= read -r path || [[ -n "$path" ]]; do
  [[ -n "$path" ]] || continue
  seen=true
  # In these patterns * also matches "/".
  case "$path" in
    docs/assets/brand/icon.png) code=true ;; # packed into every NuGet package
    AGENTS.md | CHANGELOG.md | README.md | SECURITY.md | LICENSE) ;;
    CODE_OF_CONDUCT.md | CONTRIBUTING.md | SUPPORT.md | GOVERNANCE.md | ROADMAP.md) ;;
    .github/ISSUE_TEMPLATE/* | .github/PULL_REQUEST_TEMPLATE.md) ;;
    docs/*.md | docs/archive/* | docs/diagrams/* | samples/*.md) ;;
    docs/assets/brand/* | .specify/*) ;;
    .claude/* | .codex/* | .agents/* | .github/agents/* | .github/prompts/*) ;;
    *) code=true ;;
  esac
done
[[ "$seen" == true ]] || code=true
echo "$code"
