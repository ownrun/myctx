#!/usr/bin/env bash
set -euo pipefail

base=$(git rev-parse --verify --end-of-options "${BASE_SHA:-origin/main}^{tree}")
rule="$(dirname "$0")/functional-iteration.yml"

# Report only the start so editing a loop body doesn't flag its existing header.
# Let reviewdog decide the exit status after filtering to added lines.
git ls-files -z -- '*.rs' |
  xargs -0 ast-grep scan --rule "$rule" --warning --json=stream -- |
  jq -c '(.range.start | {line: (.line + 1), column: (.column + 1)}) as $pos | {
    message, location: {path: .file, range: {start: $pos}},
    original_output: "\(.file):\($pos.line):\($pos.column): \(.ruleId): \(.message)"
  }' |
  reviewdog -reporter=local -f=rdjsonl -filter-mode=added -fail-level=any \
    -diff="git -c core.quotePath=false diff --no-color --no-ext-diff --find-renames $base --"
