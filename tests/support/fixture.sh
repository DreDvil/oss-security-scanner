#!/usr/bin/env bash
# Common offline harness. Copy only runtime files and never load the user's .env.
set -euo pipefail

project=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
sandbox=$(mktemp -d "${TMPDIR:-/tmp}/oss-integration.XXXXXXXX")
trap 'rm -rf "$sandbox"' EXIT
mkdir "$sandbox/project" "$sandbox/home"
cp "$project/check.sh" "$sandbox/project/"
cp -R "$project"/{lib,report,docker} "$sandbox/project/"
mock_bin="$project/tests/support/bin"
for cmd in git docker timeout; do
  [[ -x "$mock_bin/$cmd" ]] || { echo "Missing stub $cmd" >&2; exit 2; }
done

# Used by both suites.
# shellcheck disable=SC2034
target=https://github.com/demo/project
commit=1234567890123456789012345678901234567890
checks=0

fixture() {
  case_dir="$sandbox/$1"
  data="$case_dir/inputs"
  trace="$case_dir/trace"
  out="$case_dir/stdout"
  err="$case_dir/stderr"
  mkdir -p "$data/source"
  echo "$commit" > "$data/commit"
  echo fixture-image-v1 > "$data/image-id"
  echo '{"Results":[]}' > "$data/trivy.json"
  echo '{"artifacts":[{"name":"demo","version":"1"}]}' > "$data/syft.json"
  echo '{"matches":[]}' > "$data/grype.json"
  echo '{"results":[],"errors":[]}' > "$data/semgrep.json"
  echo '[]' > "$data/hadolint.json"
}

fail() {
  echo "FAIL (${case_dir##*/}): $*" >&2
  for f in "$trace" "$out" "$err"; do
    if [[ -s "$f" ]]; then
      printf '%s\n' "--- ${f##*/} ---" >&2
      tail -c 1500 "$f" >&2
    fi
  done
  exit 1
}

check() {
  local name=$1
  shift
  "$@" >/dev/null || fail "$name"
  checks=$((checks + 1))
  printf '  PASS: %s\n' "$name"
}

# Use exactly the Bash version running the test suite, including macOS 3.2.
run_cli() {
  local expected=$1 rc=0
  shift
  : > "$trace"
  (
    cd "$case_dir" || exit 99
    env -i HOME="$sandbox/home" PATH="$mock_bin:$PATH" \
      FIXTURE="$data" TRACE="$trace" ${test_lang:+"LANG_REPORT=$test_lang"} \
      "$BASH" "$sandbox/project/check.sh" "$@" </dev/null > "$out" 2> "$err"
  ) || rc=$?
  [[ $rc -eq $expected ]] || fail "exit $rc (expected $expected) for $*"
  report=$(find "$case_dir" -type f -name report.json | sort | tail -1)
}

check_report() {
  [[ -s "$report" ]] || fail "Missing report.json"
  check "$1" jq -e "$2" "$report"
}

check_html() {
  local html="${report%/*}/report.html"
  [[ -s "$html" ]] || fail "Missing report.html"
  grep -Fq '<html data-theme="dark">' "$html" || fail 'Atlas must start in dark mode before scripts run'
  if grep -Eq '^__(STYLES|APP_JS|SCAN_DATA|LANG_DICT)__$' "$html"; then
    fail 'Unresolved report template placeholders'
  fi
  sed -En '/^<script .*id="scan-(data|lang)">$/,/^<\/script>$/ {
    /^<script /d
    /^<\/script>$/d
    p
  }' "$html" > "$case_dir/embedded.json"
  check 'HTML embeds the exact report.json and matching locale' jq -es --slurpfile model "$report" \
    'length == 2 and .[0] == $model[0] and .[1].lang == $model[0].language' "$case_dir/embedded.json"
}

finish() {
  printf '\nResults: %s passed, 0 failed\n' "$checks"
}
