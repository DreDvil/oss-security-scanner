#!/usr/bin/env bash
# Offline adapter checks for Semgrep's optional second pass.
set -euo pipefail
SCRIPT_DIR=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=lib/scanners/common.sh
. "$SCRIPT_DIR/lib/scanners/common.sh"
# shellcheck source=lib/scanners/semgrep.sh
. "$SCRIPT_DIR/lib/scanners/semgrep.sh"
WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/oss-diff.XXXXXXXX")
trap 'rm -rf "$WORK_DIR"' EXIT
SEMGREP_IMAGE=semgrep-test
CFG_SEMGREP_EXCLUDES=('generated files')
BASELINE_COMMIT=1234567890123456789012345678901234567890
empty='{"results":[],"errors":[],"paths":{"scanned":["/src/main.py"]}}'
hit='{"results":[{"check_id":"test.log","path":"/src/main.py","start":{"line":2},"extra":{"severity":"WARNING"}}],"errors":[],"paths":{"scanned":["/src/main.py"]}}'
log_info() { :; }
log_warn() { :; }
log_section() { :; }

# Intercept the container call before it can reach Docker. Check that the
# baseline run gets precisely the same rules, options and paths as the winner.
timeout() {
  local arg config=auto mode=full
  for arg in "$@"; do
    case "$arg" in
      --baseline-commit="$BASELINE_COMMIT") mode='diff' ;;
      --config=p/default) config=default ;;
    esac
  done
  printf '%s\n' "$@" | sed -n '/^--config=/,$p' > "$LOG_DIR/$mode-$config.args"
  case "$mode-$config" in
    diff-*) printf '%s\n' "$diff_output" ;;
    full-auto) printf '%s\n' "$auto_output" ;;
    full-default) printf '%s\n' "$default_output" ;;
  esac
}

scan_case() {
  RAW_DIR="$WORK_DIR/$1/raw" LOG_DIR="$WORK_DIR/$1/logs"
  mkdir -p "$RAW_DIR" "$LOG_DIR"
  run_semgrep
  [[ "$SEMGREP_STATUS" == pass ]]
}

auto_output=$empty default_output=$hit diff_output=$hit
scan_case use_default
cmp "$LOG_DIR/full-default.args" "$LOG_DIR/diff-default.args"
grep -qx 'generated files' "$LOG_DIR/diff-default.args"
jq -e --arg base "$BASELINE_COMMIT" '.baseline_commit == $base and (.results|length)==1' \
  "$RAW_DIR/semgrep_diff.json" >/dev/null

default_output='{' diff_output='{"results":[],"errors":[],"paths":{"scanned":[]}}'
scan_case failed_fallback
cmp "$LOG_DIR/full-auto.args" "$LOG_DIR/diff-auto.args"
[[ -z "$SEMGREP_DIFF_REASON" && -s "$RAW_DIR/semgrep_diff.json" ]]

auto_output=$hit diff_output='{"results":[],"errors":[{"type":"PartialParsing"}],"paths":{"scanned":[]}}'
scan_case incomplete_diff
[[ "$SEMGREP_DIFF_REASON" == diff_failed && ! -e "$RAW_DIR/semgrep_diff.json" ]]
[[ -s "$LOG_DIR/semgrep_diff.json" ]]
jq -e '.results[0].start.line==2' "$RAW_DIR/semgrep.json" >/dev/null

auto_output='{"results":[],"errors":[{"type":"PartialParsing","level":"warn","path":"main.py"}],"paths":{"scanned":["main.py"]}}'
scan_case incomplete_full
[[ "$SEMGREP_DIFF_REASON" == full_incomplete && ! -f "$LOG_DIR/diff-auto.args" ]]
echo 'Semgrep comparison adapter: 4 cases passed'
