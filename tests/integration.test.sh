#!/usr/bin/env bash
# End-to-end CLI/JSON checks with local fixtures instead of network or containers.
set -euo pipefail
# shellcheck source=tests/support/fixture.sh
. "$(dirname "$0")/support/fixture.sh"

trivy_only=(--no-vt --no-hadolint --no-grype --no-sbom --no-semgrep)
critical='{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2099-0001","PkgName":"demo","InstalledVersion":"1","Severity":"CRITICAL"}]}]}'
grype_hit='{"matches":[{"artifact":{"name":"demo","version":"1"},"vulnerability":{"id":"CVE-2099-0001","severity":"Critical"}}]}'

fixture cli
run_cli 0 --help
check 'help works without a target URL' grep -q -- '--output-format' "$out"
run_cli 0 --version
check 'scanner version' grep -Fxq 'OSS Assessment 2.0.0' "$out"
run_cli 0 --doctor
run_cli 2 "$target" --vt-upload --vt-lookup-only --vt-key fixture-only
run_cli 2 "$target" --vt-upload --no-vt --vt-key fixture-only
run_cli 2 "$target" --vt-upload --vt-key fixture-only --artifact "$data/commit"
run_cli 2 --local "$data/source" --vt-upload
run_cli 2 "$target" --unknown
run_cli 2 "$target" --lang invalid
run_cli 2 "$target" --semgrep-min-severity invalid
check 'invalid flags create no report' test -z "$report"

fixture skipped
run_cli 2 "$target" "${trivy_only[@]}" --no-trivy
check_report 'zero requested checks cannot result in PASS' '
  .coverage.status == "failed" and .coverage.completed == 0
  and .verdict.status == "inconclusive" and .verdict.score == null'

# The scanner copy lives outside the checkout. All settings below are synthetic.
echo 'LANG_REPORT=ru' > "$sandbox/project/.env"
fixture language_default
run_cli 0 "$target" "${trivy_only[@]}"
check_report 'project default language is honored' '.language == "ru"'
fixture language_env
test_lang=en run_cli 0 "$target" "${trivy_only[@]}"
check_report 'environment overrides project defaults' '.language == "en"'
fixture language_cli
test_lang=en run_cli 0 "$target" "${trivy_only[@]}" --lang ru
check_report 'explicit language overrides the environment' '.language == "ru"'
mv "$sandbox/project/.env" "$sandbox/used-settings"

fixture quick
run_cli 0 "$target" --profile quick --output-dir 'custom reports'
check_report 'quick profile runs without Grype or Syft' '
  .scanners.trivy.status == "pass" and .scanners.grype.status == "skipped"
  and .scanners.syft.status == "skipped"'
[[ "$report" == "$case_dir/custom reports/"* ]] || fail 'Ignored --output-dir'

fixture first
run_cli 0 "$target" --output-format json
check_report 'first run creates a complete report' '
  .schema_version == "2" and .coverage.status == "complete" and
  .verdict.status == "pass" and .verdict.score == 0 and
  .scanners.semgrep.status == "pass" and .scanners.virustotal.status == "skipped"'
check 'the report identifies the exact commit' jq -e --arg sha "$commit" '.target.commit == $sha' "$report"
check 'Semgrep ran without any extra excludes' grep -qx semgrep "$trace"
if grep -Eq '^(image|build)$' "$trace"; then fail 'Unnecessary VT image preparation'; fi
check 'stdout is a single JSON summary consistent with the report' jq -es --slurpfile model "$report" '
  length == 1 and (.[0] | .verdict == ($model[0].verdict.status | ascii_upcase)
    and .risk_score == $model[0].verdict.score and .coverage == $model[0].coverage
    and (.report_path | endswith("/report.html")))' "$out"
check_html

fixture clone
touch "$data/clone.error"
run_cli 2 "$target" --cache "${trivy_only[@]}" --output-format json
check_report 'clone failure cannot produce PASS or a zero risk score' '
  .coverage.status == "failed" and .verdict.status == "error" and .verdict.score == null'
check 'JSON mode is usable on failure' jq -es 'length == 1 and .[0].verdict == "ERROR"' "$out"
check_html
mv "$data/clone.error" "$data/clone.recovered"
run_cli 0 "$target" --cache "${trivy_only[@]}"
check 'a failed clone does not poison the cache' grep -qx clone "$trace"

fixture cache
run_cli 0 "$target" --cache "${trivy_only[@]}"
saved=$report
cp "$saved" "$data/original.json"
run_cli 0 "$target" --cache "${trivy_only[@]}"
if grep -Eq '^(trivy|clone)$' "$trace"; then fail 'Unexpected rescan on cache hit'; fi
check 'cache hits preserve the original report' cmp "$saved" "$data/original.json"
echo fixture-image-v2 > "$data/image-id"
run_cli 0 "$target" --cache "${trivy_only[@]}"
check 'a changed image causes a cache miss' grep -qx trivy "$trace"
echo abcdefabcdefabcdefabcdefabcdefabcdefabcd > "$data/commit"
run_cli 0 "$target" --cache "${trivy_only[@]}"
check 'a different commit causes a cache miss' grep -qx trivy "$trace"
run_cli 0 "$target" --cache --no-vt
check 'a different scanner selection causes a cache miss' grep -qx semgrep "$trace"
run_cli 0 "$target" --no-vt
check 'non-interactive runs scan afresh by default' grep -qx semgrep "$trace"

fixture cache_integrity
run_cli 0 "$target" --cache "${trivy_only[@]}"
meta="${report%/*}/logs/cache.json"
jq '.finished -= 86401' "$meta" > "$data/expired"
mv "$data/expired" "$meta"
run_cli 0 "$target" --cache "${trivy_only[@]}"
check 'expired reports are not reused' grep -qx clone "$trace"
mv "${report%/*}/raw/trivy_fs.json" "$data/removed-result"
run_cli 0 "$target" --cache "${trivy_only[@]}"
check 'a missing download invalidates the cached report' grep -qx clone "$trace"

vt_only=(--no-trivy --no-grype --no-sbom --no-hadolint --no-semgrep --vt-key fixture-only)
fixture vt
cat > "$data/vt.json" <<'VT'
  meaningful_name: "sample.tar.gz"
  size: 321
  last_analysis_stats:
    malicious: 1
    undetected: 5
    confirmed-timeout: 2
    timeout: 1
VT
run_cli 1 "$target" "${vt_only[@]}" --fail-on critical --output-format json
check_report 'VirusTotal metadata and engine counts are reported from the same response' '
  .scanners.virustotal.engines == 9 and .scanners.virustotal.evaluated == 6 and
  .scanners.virustotal.name == "sample.tar.gz" and
  .verdict.score == 30 and .verdict.status == "fail" and .verdict.counts.critical == 1'
check 'CI retains the VirusTotal total' jq -e '.scanners.virustotal.total == 9' "$out"
if grep -Fq 'fixture-only' "$out" "$err" "$report" "${report%/*}/report.html"; then fail 'Key appeared in output'; fi

fixture vt_timeout
printf 'last_analysis_stats:\n  malicious: 0\n  timeout: 1\n' > "$data/vt.json"
run_cli 2 "$target" "${vt_only[@]}"
check_report 'a timeout without an evaluated VirusTotal result cannot pass' '
  .scanners.virustotal.status == "error" and .scanners.virustotal.evaluated == 0
  and .verdict.status == "error" and .coverage.failed == ["virustotal"]'

for format in plain quoted; do
  fixture "vt_miss_$format"
  : > "$data/vt.miss"
  if [[ "$format" == quoted ]]; then echo "'" > "$data/vt.miss"; fi
  run_cli 2 "$target" "${vt_only[@]}"
  check_report "an unknown $format hash is inconclusive in lookup-only mode" '
    .scanners.virustotal.status == "inconclusive" and .scanners.virustotal.reason == "hash_not_found"
    and .coverage.completed == 0 and .verdict.status == "inconclusive"'
  check "lookup-only makes one VT call and no upload ($format)" test "$(grep -cx vt "$trace")" -eq 1
done

fixture vt_upload
: > "$data/vt.retry"
: > "$data/vt.miss"
printf 'last_analysis_stats:\n  malicious: 0\n  undetected: 59\n  type-unsupported: 7\n' > "$data/vt.json"
run_cli 0 "$target" "${vt_only[@]}" --vt-upload
check_report 'transient VT network error followed by a confirmed miss, upload and successful lookup' '
  .scanners.virustotal | .status == "pass" and .engines == 66 and .evaluated == 59
    and .upload_attempted and (.archive_sha256 | test("^[a-f0-9]{64}$"))'
check 'only the read request is retried' test "$(grep -cx vt "$trace")" -eq 4
check 'the archive is sent once' test "$(grep -cx upload "$trace")" -eq 1
check_html

fixture vt_wait
: > "$data/vt.miss"
printf '  last_analysis_stats:\n    malicious: 0\n    undetected: 61\n' > "$data/vt.wait"
run_cli 0 "$target" "${vt_only[@]}" --vt-upload
check_report 'use the completed upload analysis even if follow-up reads are unavailable' '
  .scanners.virustotal | .status == "pass" and .upload_attempted and .evaluated == 61'
check 'successful --wait uses one lookup and one submission' test "$(grep -cx vt "$trace")" -eq 2

vt_previous=${report%/*}
fixture vt_pending
touch "$data/vt.miss" "$data/vt.wait-timeout"
printf '  last_analysis_stats: \n    malicious: 0\n    undetected: 0\n' > "$data/vt.json"
run_cli 2 "$target" "${vt_only[@]}" --vt-upload --lang ru --compare "$vt_previous"
check_report 'a pending result keeps valid historical evidence' '
  .diff.virustotal.previous_available and .diff.virustotal.available==false'
check_report 'a submitted archive without classifications is pending after the wait limit' '
  .scanners.virustotal.reason == "vt_pending" and .scanners.virustotal.status == "inconclusive"
    and .scanners.virustotal.upload_attempted and .coverage.completed == 0
    and .verdict.score == null and (.artifacts | index("virustotal.txt") != null)'
check 'one read after the wait timeout, no second submission' test "$(grep -cx vt "$trace")" -eq 3
check 'do not resubmit pending archives' test "$(grep -cx upload "$trace")" -eq 1
check_html
pending_dir=${report%/*}
printf 'VT_API_KEY=fixture-only\n' > "$sandbox/project/.env"
cp "$report" "$data/pending.json"
cp "$pending_dir/report.html" "$data/pending.html"
run_cli 2 --refresh-vt "$pending_dir"
check 'a queued result preserves the JSON' cmp "$report" "$data/pending.json"
check 'a queued result preserves the HTML' cmp "$pending_dir/report.html" "$data/pending.html"
echo '  last_analysis_stats:
    malicious: 1
    undetected: 59' > "$data/vt.json"
run_cli 0 --refresh-vt "$pending_dir"
check 'refresh uses one read without cloning or submitting' test "$(grep -vx image "$trace")" = vt
check_report 'refresh restores a comparable pair of results' '
  .diff.virustotal | .available and .previous==0 and .current==1'
check_report 'refresh updates both the VT record and verdict' '
  .scanners.virustotal.upload_attempted and .scanners.virustotal.evaluated == 60
  and .coverage.completed == 1 and .verdict.status == "fail" and .verdict.score == 30
  and .language == "ru"'
check_html
run_cli 2 --refresh-vt "$pending_dir"
check 'completed report is left alone' test ! -s "$trace"
rm "$sandbox/project/.env"

fixture vt_identity
printf '  sha256: %064d\n  last_analysis_stats:\n    malicious: 0\n    undetected: 60\n' 0 > "$data/vt.json"
run_cli 2 "$target" "${vt_only[@]}"
check_report 'rejected mismatching VT results do not affect the verdict' '
  .scanners.virustotal.reason == "vt_identity" and .scanners.virustotal.status == "error"
  and .verdict.score == null and (.artifacts | index("virustotal.txt") == null)'

fixture vt_tls
touch "$data/vt.tls"
run_cli 2 "$target" "${vt_only[@]}"
check_report 'TLS failures are classified without attempting submission' '
  .scanners.virustotal | .status == "error" and .reason == "vt_tls" and .upload_attempted == false'
check 'a certificate validation error is not retried' test "$(grep -cx vt "$trace")" -eq 1
if grep -RFq 'fixture-only' "${report%/*}"; then fail 'Sensitive VT diagnostics in report directory'; fi

fixture vt_lookup_timeout
echo 124 > "$data/vt.exit"
run_cli 2 "$target" "${vt_only[@]}"
check_report 'connection timeouts produce an explicit error and never trigger an upload' '
  .scanners.virustotal | .status == "error" and .reason == "vt_timeout"
    and .upload_attempted == false and .engines == 0'
check 'lookup retries are bounded' test "$(grep -cx vt "$trace")" -eq 3

fixture trivy_empty
echo '{"SchemaVersion":2,"ArtifactType":"filesystem","ArtifactName":"/target","ReportID":"demo"}' > "$data/trivy.json"
run_cli 0 "$target" "${trivy_only[@]}"
check_report 'Trivy omits Results on an empty filesystem scan' '
  .scanners.trivy.status == "pass" and .verdict.total == 0'
echo '{}' > "$data/trivy.json"
run_cli 2 "$target" "${trivy_only[@]}" --output-dir incomplete
check 'An empty object is not a Trivy report' jq -e '.scanners.trivy.status == "error"' "$case_dir"/incomplete/*/report.json

fixture trivy_error
echo '{' > "$data/trivy.json"
run_cli 2 "$target" "${trivy_only[@]}"
check_report 'truncated Trivy output is an error even when the process exits successfully' '
  .scanners.trivy.status == "error" and .scanners.dependencies.status == "error"
  and .coverage.status == "failed" and .verdict.status == "error"'

fixture trivy_config
cat > "$data/trivy.json" <<'JSON'
{"Results":[
  {"Class":"config","Target":"Dockerfile","Misconfigurations":[{"ID":"EXAMPLE-1","Severity":"CRITICAL","Status":"FAIL"}]},
  {"Class":"secret","Target":"file.txt","Secrets":[{"RuleID":"example","StartLine":7,"Severity":"HIGH","Match":"FIXTURE_RAW_MATCH"}]}
]}
JSON
run_cli 0 "$target" "${trivy_only[@]}"
check_report 'misconfigurations and secret locations are preserved' '
  (.scanners.dependencies.misconfigurations | length) == 1
  and .scanners.dependencies.secrets[0].line == 7 and .verdict.status == "fail"'
if grep -RFq 'FIXTURE_RAW_MATCH' "$out" "$err" "${report%/*}"; then
  fail 'Raw secret matched the output'
fi

fixture hadolint_error
touch "$data/source/Dockerfile"
echo 125 > "$data/hadolint.exit"
: > "$data/hadolint.json"
run_cli 2 "$target" --no-vt --no-semgrep --no-trivy --no-grype --no-sbom
check_report 'a failed Hadolint container does not pass as an empty result' '
  .scanners.hadolint.status == "error" and .verdict.status == "error"'

fixture hadolint_finding
touch "$data/source/Dockerfile"
echo 1 > "$data/hadolint.exit"
echo '[{"code":"DL3000","level":"error","file":"/src/Dockerfile","line":2,"message":"example"}]' > "$data/hadolint.json"
run_cli 0 "$target" --no-vt --no-semgrep --no-trivy --no-grype --no-sbom
check_report 'Hadolint exit 1 with a finding is a completed scan' '
  .coverage.status == "complete" and .verdict.status == "fail"
  and .verdict.counts.high == 1 and .verdict.highest_severity == "high"
  and .scanners.hadolint.findings[0].rule == "DL3000"'

fixture hadolint_unrated
touch "$data/source/Dockerfile"
echo '[{"code":"DL1","level":"info"},{"code":"DL2","level":"style"}]' > "$data/hadolint.json"
run_cli 0 "$target" --no-vt --no-semgrep --no-trivy --no-grype --no-sbom
check_report 'Hadolint info and style count as unrated findings' '
  .scanners.hadolint.total == 2 and .verdict.total == 2 and .verdict.unrated == 2
  and .verdict.score == 0 and .verdict.highest_severity == null'

fixture semgrep_error
echo '{"errors":[{"message":"rules missing"}],"results":[]}' > "$data/semgrep.json"
run_cli 2 "$target" --no-vt --no-trivy --no-grype --no-sbom --no-hadolint
check_report 'Semgrep errors without usable findings never count as a clean scan' '
  .scanners.semgrep.status == "error" and .verdict.status == "error"'

fixture semgrep_empty
echo '{"results":[],"paths":{"scanned":[]}}' > "$data/semgrep.json"
run_cli 2 "$target" --profile quick
check_report 'an explicit empty Semgrep target list marks coverage partial' '
  .scanners.semgrep.files_scanned == 0 and .scanners.semgrep.reason == "no_targets"
  and .scanners.semgrep.status == "inconclusive" and .coverage.status == "partial"
  and .verdict.status == "inconclusive"'

fixture semgrep_partial
echo '{"results":[{"check_id":"demo.keep","path":"one.yml","start":{"line":1},"extra":{"severity":"WARNING"}}],
  "errors":[{"level":"warn","type":["PartialParsing",[]],"path":"/src/one.yml"},
            {"level":"warn","type":"PartialParsing","path":"/src/one.yml"}]}' > "$data/semgrep.json"
run_cli 2 "$target" --profile quick
check_report 'Semgrep parser warnings preserve findings and explain partial coverage' '
  .coverage.status == "partial" and .scanners.semgrep.count == 1
  and .scanners.semgrep.parse_warnings == 2 and
  .scanners.semgrep.diagnostics == [{kind:"PartialParsing",file:"one.yml",count:2}]'

fixture semgrep_workflow
mkdir -p "$data/source/.git"
echo '[]' > "$data/gitleaks.json"
cat > "$data/semgrep.json" <<'JSON'
{"paths":{"scanned":["/src/.github/workflows/ci.yml","/src/action.yml"]},
 "results":[{"check_id":"keep.original","path":"/src/action.yml","start":{"line":3},"extra":{"severity":"WARNING"}}],
 "errors":[{"level":"warn","type":["PartialParsing",[]],"path":"/src/.github/workflows/ci.yml",
   "message":"When parsing a snippet as Bash for metavariable-pattern in rule 'yaml.github-actions.security.curl-eval.curl-eval', `${{ env.NAME }}` was unexpected"}]}
JSON
cat > "$data/semgrep_retry.json" <<'JSON'
{"paths":{"scanned":["/src/.github/workflows/ci.yml"]},"errors":[],
 "workflow_retry":{"resolved_warnings":1,"files":[{"path":".github/workflows/ci.yml","lines":[7],
 "rules":["yaml.github-actions.security.curl-eval.curl-eval"]}]},
 "results":[{"check_id":"unrelated.retry","path":"/src/.github/workflows/ci.yml","start":{"line":1},"extra":{"severity":"WARNING"}},
 {"check_id":"yaml.github-actions.security.curl-eval.curl-eval","path":"/src/.github/workflows/ci.yml",
 "start":{"line":7},"extra":{"severity":"ERROR"}}]}
JSON
run_cli 0 "$target" --profile devsecops --no-vt
check_report 'a verified workflow retry adds only findings from affected rules and preserves original paths' '
  .coverage.status == "complete" and .scanners.semgrep.files_scanned == 2 and
  .scanners.semgrep.parse_warnings == 0 and .scanners.semgrep.workflow_retry.resolved_warnings == 1 and
  ([.scanners.semgrep.findings[].check_id] | sort) == ["keep.original","yaml.github-actions.security.curl-eval.curl-eval"] and
  (.artifacts | contains(["semgrep_original.json","semgrep_retry.json"]))'
check_html

run_cli 0 "$target" --profile quick --output-dir scoped
check 'product hides workflow retry evidence while retaining original diagnostics locally' jq -e '
  .scanners.semgrep.workflow_retry == null and .scanners.semgrep.count == 0 and
  (.artifacts | index("semgrep_retry.json") == null and index("semgrep_original.json") == null)
' "$case_dir"/scoped/*/report.json
check 'raw workflow evidence remains intact' jq -e '.workflow_retry.resolved_warnings==1' "$case_dir"/scoped/*/raw/semgrep.json

# Failed retry of a scan without findings must not fall through to a clean ruleset.
jq '.results=[]' "$data/semgrep.json" > "$data/empty"
mv "$data/empty" "$data/semgrep.json"
echo 1 > "$data/semgrep_retry.exit"
run_cli 2 "$target" --profile quick --output-dir unavailable
check_report 'a failed workflow recheck keeps the diagnostic even without findings' '
  .coverage.status == "partial" and .scanners.semgrep.parse_warnings == 1
  and .scanners.semgrep.workflow_retry == null and (.artifacts | index("semgrep_retry.json") == null)'
check 'parser warnings do not trigger a replacement scan under p/default' test "$(grep -cx semgrep "$trace")" = 1

fixture semgrep_mixed_warnings
cat > "$data/semgrep.json" <<'JSON'
{"results":[],"paths":{"scanned":["/src/.github/workflows/ci.yml"]},"errors":[
  {"level":"warn","type":"PartialParsing","path":"/src/.github/workflows/ci.yml",
   "message":"When parsing a snippet as Bash for metavariable-pattern"},
  {"level":"warn","type":"Timeout","path":"/src/.github/workflows/ci.yml"}]}
JSON
run_cli 2 "$target" --profile quick
check_report 'unrelated errors are retained and prevent a workflow retry' '
  .coverage.status == "partial" and .scanners.semgrep.errors == 2 and
  .scanners.semgrep.parse_warnings == 1 and .scanners.semgrep.workflow_retry == null'
check 'mixed errors keep the first scan' test "$(grep -c '^semgrep' "$trace")" = 1

fixture semgrep_severity
cat > "$data/semgrep.json" <<'JSON'
{"paths":{"scanned":["one.yml","two.yml"]},"results":[
  {"check_id":"demo.latest-tag","path":"one.yml","start":{"line":1},"extra":{"severity":"WARNING"}},
  {"check_id":"demo.latest-tag","path":"one.yml","start":{"line":2},"extra":{"severity":"ERROR"}},
  {"check_id":"demo.second","path":"one.yml","start":{"line":3},"extra":{"severity":"WARNING"}},
  {"check_id":"demo.second","path":"one.yml","start":{"line":3},"extra":{"severity":"CRITICAL"}},
  {"check_id":"demo.third","path":"one.yml","start":{"line":3},"extra":{"severity":"WARNING"}},
  {"check_id":"demo.audit.rule","path":"one.yml","start":{"line":4},"extra":{"severity":"ERROR"}}
],"errors":[]}
JSON
run_cli 1 "$target" --no-vt --no-trivy --no-grype --no-sbom --no-hadolint --fail-on critical
check_report 'Semgrep keeps mixed severities, matches audit segments and prefers critical for duplicate locations' '
  .verdict.status == "fail" and .verdict.highest_severity == "critical" and
  .verdict.counts == {critical:1,high:1,medium:2,low:0} and .scanners.semgrep.count == 4'
check_report 'distinct rules survive at the same location and target counts include files without findings' '
  .scanners.semgrep.files_scanned == 2 and
  ([.scanners.semgrep.findings[] | select(.locations[0].line == 3) | .check_id] | sort) == ["demo.second","demo.third"]'
run_cli 0 "$target" --no-vt --no-trivy --no-grype --no-sbom --no-hadolint --semgrep-min-severity high --output-dir filtered
check 'Semgrep severity threshold applies to the counts and score too' jq -e '
  .verdict.counts.medium == 0 and .verdict.score == 23 and .scanners.semgrep.count == 2' "$case_dir"/filtered/*/report.json

fixture grype
echo "$grype_hit" > "$data/grype.json"
run_cli 0 "$target" --no-vt --no-trivy --no-semgrep --no-hadolint
check_report 'Grype findings and SBOM survive --no-trivy' '
  .scanners.trivy.status == "skipped" and .scanners.dependencies.sbom_present and
  .scanners.dependencies.vulns[0].id == "CVE-2099-0001" and .scanners.dependencies.status == "fail"
  and .verdict.status == "fail" and .verdict.score == 20'
check_html

fixture partial
echo "$grype_hit" > "$data/grype.json"
echo 124 > "$data/trivy.exit"
run_cli 2 "$target" --no-vt --no-hadolint --no-semgrep
check_report 'partial scans retain Grype findings and mark a timed-out Trivy as failed' '
  .coverage.status == "partial" and (.coverage.failed | index("trivy") != null)
  and .verdict.status == "fail" and (.scanners.dependencies.vulns | length) == 1'

fixture combined
echo "$grype_hit" > "$data/grype.json"
run_cli 1 "$target" --no-vt --fail-on high --output-format json
check_report 'Grype-only finding sets the combined verdict despite a clean Trivy' '
  .scanners.trivy.status == "pass" and .scanners.grype.status == "fail" and
  .scanners.dependencies.status == "fail" and .verdict.status == "fail"'
check 'policy failure still produces JSON' jq -es 'length == 1 and .[0].verdict == "FAIL" and .[0].risk_score == 20' "$out"

fixture prior
echo "$critical" > "$data/trivy.json"
run_cli 0 "$target" "${trivy_only[@]}"
check_report 'a critical finding fails the verdict without failing the default CLI' '.verdict.status == "fail"'
baseline=${report%/*}
fixture compare
run_cli 0 "$target" "${trivy_only[@]}" --compare "$baseline"
check_report '--compare records the resolved CVE' '.diff.cve.available and (.diff.cve.closed | length) == 1'
check_html

fixture legacy
cp "$baseline/raw/vulns_merged.json" "$data/"
run_cli 0 "$target" "${trivy_only[@]}" --compare "$data"
check_report 'a legacy flat report contributes only the available evidence' '
  .diff.cve.available and (.diff.cve.closed | length) == 1 and (.diff.semgrep.available | not)'

fixture compare_failed
echo 2 > "$data/trivy.exit"
: > "$data/trivy.json"
run_cli 2 "$target" "${trivy_only[@]}" --compare "$baseline"
check_report 'missing evidence cannot resolve a prior CVE' '
  .diff.cve.available == false and .diff.cve.closed == []'

fixture compare_invalid
mkdir "$sandbox/invalid"
echo '{' > "$sandbox/invalid/report.json"
echo "$critical" > "$data/trivy.json"
run_cli 0 "$target" "${trivy_only[@]}" --compare "$sandbox/invalid"
check_report 'a damaged baseline disables comparison without losing current findings' '
  .verdict.status == "fail" and .coverage.status == "complete"
  and (.scanners.dependencies.vulns | length) == 1
  and (.diff | type == "object" and all(.[]; .available == false))'

fixture cve_case
cat > "$data/trivy.json" <<'JSON'
{"Results":[{"Vulnerabilities":[
  {"VulnerabilityID":"CVE-2099-0001","PkgName":"demo","Severity":"CRITICAL"},
  {"VulnerabilityID":"cve-2099-0002","PkgName":"demo","Severity":"HIGH"}
]}]}
JSON
echo '{"cve_ignore":["cve-2099-0001","CVE-2099-0002"]}' > "$data/source/.scanner-config"
run_cli 0 "$target" "${trivy_only[@]}"
check_report 'CVE ignores are case insensitive in both directions and retain the original identifiers' '
  (.suppressed | map(.id) | sort) == ["CVE-2099-0001","cve-2099-0002"] and
  .scanners.dependencies.vulns == [] and .scanners.trivy.status == "pass"
  and .verdict.total == 0 and .verdict.status == "pass"'

fixture suppression
echo "$critical" > "$data/trivy.json"
echo '{"cve_ignore":["CVE-2099-0001"],"semgrep_rule_ignores":["demo.hidden"]}' > "$data/source/.scanner-config"
cat > "$data/semgrep.json" <<'JSON'
{"results":[
  {"check_id":"demo.hidden","path":"a.py","start":{"line":1,"col":1},"extra":{"message":"hidden","severity":"ERROR"}},
  {"check_id":"demo.shown","path":"a.py","start":{"line":1,"col":1},"extra":{"message":"literal </script> & <tag>","severity":"WARNING"}}
],"errors":[]}
JSON
run_cli 0 "$target" --no-vt --no-grype --no-sbom --no-hadolint --lang ru
check_report 'excluded findings are listed but do not influence counts, verdict or risk' '
  (.suppressed | map(.id) | sort) == ["CVE-2099-0001","demo.hidden"] and
  .scanners.dependencies.vulns == [] and .scanners.dependencies.sources.merged == 0 and
  .scanners.dependencies.status == "pass" and (.scanners.semgrep.findings | length) == 1 and
  .verdict.status == "warn" and .verdict.score == 1'
check_html
if grep -Fq 'literal </script>' "${report%/*}/report.html"; then fail 'Unescaped JSON in HTML'; fi
run_cli 0 "$target" --no-vt --no-grype --no-sbom --no-hadolint --no-repo-config --output-dir unfiltered
check 'ignoring the repository config restores both findings' jq -e '
  .suppressed == [] and (.scanners.dependencies.vulns | length) == 1 and
  (.scanners.semgrep.findings | length) == 2 and .verdict.status == "fail"' "$case_dir"/unfiltered/*/report.json

fixture large
jq -n '{Results: [{Vulnerabilities: [range(6000) |
  {VulnerabilityID:("EXAMPLE-" + tostring), PkgName:"demo-package",
   InstalledVersion:"1.0", Severity:"HIGH", Title:"Synthetic dependency record"}]}]}' > "$data/trivy.json"
run_cli 0 "$target" "${trivy_only[@]}"
check_report 'all 6,000 findings survive both JSON assembly stages' '
  (.scanners.dependencies.vulns | length) == 6000 and .verdict.score == 100
  and .verdict.status == "fail" and .verdict.risk.trigger == "score_fail"
  and .scanners.dependencies.sources.merged == 6000'
check 'the raw merge still contains all 6,000 entries' jq -e 'length == 6000' "${report%/*}/raw/vulns_merged.json"
check_html
finish
