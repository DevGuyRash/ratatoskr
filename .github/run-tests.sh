#!/usr/bin/env bash
# Runs one entry of the workflow's `tests` on Linux, Windows or macOS.
# Accepts ci PART or cargo test arguments with optional NAME=value settings. Keeps $RUNNER_TEMP/output.log.
set -euo pipefail
read -ra words <<< "$TESTS"
# Keep the array nonempty under nounset, including in the Bash shipped with macOS.
settings=(env)
while [[ "${words[0]:-}" =~ ^[A-Z][A-Z0-9_]*= ]]; do settings+=("${words[0]}"); words=("${words[@]:1}"); done
status=0
if [[ "${words[0]:-}" == ci ]]; then
  cargo xtask "${words[@]}" 2>&1 | tee "$RUNNER_TEMP/output.log"
  exit
fi
"${settings[@]}" cargo test --locked --no-fail-fast "${words[@]}" 2>&1 | tee "$RUNNER_TEMP/output.log" || status=$?
# A misspelled name runs nothing, and Cargo calls that a success.
ran="$(awk '/^test result:/ { sum += $4 + $6 } END { print sum + 0 }' "$RUNNER_TEMP/output.log")"
echo "$ran tests ran; cargo ended with $status" | tee -a "$GITHUB_STEP_SUMMARY"
(( ran > 0 )) || { echo 'no test ran' >&2; exit 1; }
exit "$status"
