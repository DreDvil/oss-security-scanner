#!/usr/bin/env bash
# Full CLI, scanner and report policy with no network or credentials.
set -euo pipefail
# shellcheck source=tests/support/fixture.sh
. "$(dirname "$0")/support/fixture.sh"

sg=(--no-trivy --no-grype --no-sbom --no-vt --no-hadolint)
base=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
setup_policy_fixture() {
  fixture "$1"
  echo "$base" > "$data/base"
  cat > "$data/semgrep.json" <<'JSON'
{"paths":{"scanned":["/src/main.py"]},"results":[
  {"check_id":"service.audit.demo","path":"/src/main.py","start":{"line":1,"col":1},"extra":{"severity":"ERROR","metadata":{"subcategory":["audit","vuln"],"confidence":"HIGH"}}},
  {"check_id":"service.check","path":"/src/main.py","start":{"line":4,"col":3},"extra":{"severity":"WARNING"}},
  {"check_id":"service.check","path":"/src/main.py","start":{"line":6,"col":3},"extra":{"severity":"WARNING"}},
  {"check_id":"policy.notice","path":"/src/main.py","start":{"line":9,"col":1},"extra":{"severity":"ERROR","metadata":{"subcategory":["audit"],"likelihood":"LOW"}}},
  {"check_id":"demo.audit.rule","path":"/src/main.py","start":{"line":10,"col":1},"extra":{"severity":"WARNING"}}
],"errors":[]}
JSON
  jq '.results=[.results[1],.results[3]]' "$data/semgrep.json" > "$data/semgrep_diff.json"
  cat > "$data/policy.json" <<'JSON'
{"repository":"demo/project","semgrep_exceptions":[
  {"rule":"service.check","path":"main.py","line":4,"owner":"Platform","reason":"Local example </script>","expires":"2099-12-01"},
  {"rule":"service.check","path":"main.py","line":6,"owner":"Developer","reason":"Temporary fixture","expires":"2000-01-01"},
  {"rule":"service.check","path":"other.py","line":4,"owner":"Developer","reason":"No match","expires":"2099-12-01"}
]}
JSON
}

setup_policy_fixture diff
run_cli 0 "$target" "${sg[@]}" --baseline main --fail-on-new high --output-format json --cache
check_report 'full security verdict stays independent of new findings and audit' '
  .coverage.status=="complete" and .verdict.status=="fail" and .verdict.score==5 and .verdict.total==3
  and (.scanners.semgrep | .count==3 and .audit.count==2 and .findings[0].confidence=="HIGH"
    and .audit.findings[0].likelihood=="LOW" and .baseline.available and .baseline.new_count==1
    and .baseline.audit_count==1 and .baseline.highest_severity=="medium"
    and [.findings[].locations[] | select(.is_new) | .line]==[4])'
check 'baseline runs are not cached' test ! -f "${report%/*}/logs/cache.json"
check 'CI counts include separate recommendations and baseline totals' jq -e '
  .scanners.semgrep | .findings==3 and .audit.count==2 and .baseline.new_count==1' "$out"
check 'diff evidence contains the resolved merge base' jq -e --arg sha "$base" '
  .baseline_commit==$sha and (.results|length)==2' "${report%/*}/raw/semgrep_diff.json"
check_html
run_cli 1 "$target" "${sg[@]}" --baseline main --fail-on-new medium
run_cli 1 "$target" "${sg[@]}" --baseline-commit "$base" --fail-on high
run_cli 2 "$target" --fail-on-new high
run_cli 2 "$target" --baseline main --no-semgrep
run_cli 2 "$target" --baseline 'bad:ref'

setup_policy_fixture exceptions
run_cli 0 "$target" "${sg[@]}" --no-repo-config --baseline 'HEAD^' --fail-on-new low \
  --semgrep-exceptions "$data/policy.json" --lang ru
check_report 'a managed exception covers exactly one line, ignores expired or unused entries, and respects CI' '
  .scanners.semgrep.count==2 and .scanners.semgrep.baseline.new_count==0
  and .scanners.semgrep.baseline.audit_count==1 and .scanners.semgrep.baseline.highest_severity==null
  and [.scanners.semgrep.exceptions[].status]==["active","expired","unused"]
  and [.scanners.semgrep.exceptions[].matches]==[1,0,0] and (.suppressed|length)==1
  and .suppressed[0].detail=="main.py:4" and .suppressed[0].owner=="Platform"
  and [.scanners.semgrep.findings[].locations[].line]==[1,6]'
check 'all original locations remain in the evidence' jq -e '(.results|length)==5' "${report%/*}/raw/semgrep.json"
check_html
if grep -Fq 'Local example </script>' "${report%/*}/report.html"; then fail 'Unsafe exception reason'; fi
for bad in '.repository="other/project"' '.semgrep_exceptions[0].expires="2029-02-29"' \
    '.semgrep_exceptions[0].line=0' '.semgrep_exceptions[0].path="../x"' \
    '.semgrep_exceptions[0].reason=" "' 'del(.semgrep_exceptions[0].owner)' \
    '.semgrep_exceptions += [.semgrep_exceptions[0]]'; do
  jq "$bad" "$data/policy.json" > "$data/invalid.json"
  run_cli 2 "$target" "${sg[@]}" --semgrep-exceptions "$data/invalid.json"
  check "invalid exception rejected before clone ($bad)" test ! -s "$trace"
done

setup_policy_fixture audit_only
jq '.results=.results[3:]' "$data/semgrep.json" > "$data/audit"
mv "$data/audit" "$data/semgrep.json"
run_cli 0 "$target" "${sg[@]}" --fail-on low
check_report 'audit-only findings are visible and non-blocking' '
  .scanners.semgrep.status=="pass" and .verdict.status=="pass" and .verdict.score==0 and
  .verdict.total==0 and .scanners.semgrep.audit.count==2 and .scanners.semgrep.baseline==null'

setup_policy_fixture missing_base
touch "$data/fetch.error"
run_cli 2 "$target" "${sg[@]}" --baseline missing --fail-on-new high
check_report 'an unavailable Git baseline never yields a clean diff' '
  .coverage.status=="partial" and .scanners.semgrep.count==3 and
  (.scanners.semgrep.baseline|.available==false and .reason=="baseline_unavailable" and .new_count==null)'
setup_policy_fixture foreign_diff
sed 's/"line": 4/"line": 400/' "$data/semgrep_diff.json" > "$data/foreign"
mv "$data/foreign" "$data/semgrep_diff.json"
run_cli 2 "$target" "${sg[@]}" --baseline main
check_report 'a diff outside the full evidence cannot satisfy a gate' '
  .coverage.status=="partial" and .scanners.semgrep.baseline.reason=="diff_inconsistent"
  and all(.scanners.semgrep.findings[].locations[];has("is_new")|not)'
setup_policy_fixture failed_diff
echo 124 > "$data/semgrep_diff.exit"
run_cli 2 "$target" "${sg[@]}" --baseline main
check_report 'a timeout preserves the full report without publishing partial diff output' '
  .coverage.status=="partial" and .scanners.semgrep.baseline.reason=="diff_failed" and
  .scanners.semgrep.count==3 and (.artifacts|index("semgrep_diff.json")==null)'

setup_policy_fixture compare_context
jq '[.results[]|{check_id,path,start,context_id:("v1:"+("a"*64))}]' "$data/semgrep.json" > "$data/contexts.json"
run_cli 0 "$target" "${sg[@]}"
prior=$report
jq '.scanners.semgrep.findings[].locations[].line += 1' "$prior" |
  jq --slurpfile previous "$prior" -f "$project/lib/compare.jq" > "$case_dir/line-shift"
check 'moved positions and duplicate snippets remain persistent' jq -e '
  .diff.semgrep | .available and .new==[] and .closed==[] and (.persistent|length)==3' "$case_dir/line-shift"
finish
