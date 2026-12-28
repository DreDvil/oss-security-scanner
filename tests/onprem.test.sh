#!/usr/bin/env bash
# Full CLI, no Docker daemon, Git server or external service.
set -euo pipefail
# shellcheck source=tests/support/fixture.sh
. "$(dirname "$0")/support/fixture.sh"
mkdir "$sandbox/rules"
echo 'rules: []' > "$sandbox/rules/local.yml"
echo 'VT_API_KEY=fixture-should-never-be-read-by-vt' > "$sandbox/project/.env"
local_fixture() {
  fixture "$1"
  touch "$data/offline"
  for tool in actionlint shellcheck zizmor gitleaks; do echo '[]' > "$data/$tool.json"; done
  mkdir -p "$data/source/.git" "$data/source/.github/workflows"
  touch "$data/source/Dockerfile" "$data/source/example.sh" "$data/source/.github/workflows/ci.yml"
  args=(--local "$data/source" --offline --rules-dir "$sandbox/rules" --strict-policy
    --repo-url https://gitlab.example.invalid/engineering/infra/demo --output-format json)
  echo '{"results":[],"errors":[],"paths":{"scanned":["/src/main.py"]}}' > "$data/semgrep.json"
}

local_fixture offline
echo '{"semgrep_rule_ignores":["policy.check"]}' > "$data/source/.scanner-config"
run_cli 0 "${args[@]}" --cache
check_report 'GitLab subgroup, local rules, no external lookups' '
  .target.name=="engineering/infra/demo" and .target.provider=="gitlab" and
  .policy.strict and (.policy.repo_config|not) and .environment.offline and
  (.environment.rules.digest|length)==64 and .environment.databases.grype.status=="fresh" and
  .coverage.status=="complete" and .coverage.completed==5 and .coverage.requested==5 and
  .scanners.virustotal.reason=="offline" and .scanners.virustotal.status=="skipped"'
check 'Semgrep is restricted to the local config' grep -q -- '--config=/rules --metrics=off --disable-version-check --no-rewrite-rule-ids' "$data/docker-options"
check 'OSS excludes workflow directories from Semgrep input' grep -Fq -- '--exclude .github/workflows/**' "$data/docker-options"
check 'inline suppressions disabled by strict policy' grep -q -- '--disable-nosem' "$data/docker-options"
check 'Trivy runs without network updates' grep -q -- '--offline-scan --skip-db-update --skip-java-db-update --skip-check-update' "$data/docker-options"
check 'Grype uses a read-only database' grep -q -- 'grype-db-cache:/grype-db:ro' "$data/docker-options"
if grep -Eq '^(ls-remote|vt|upload|fetch)$' "$trace"; then fail 'unexpected remote activity'; fi
check 'fresh reports only for local scans' test ! -f "${report%/*}/logs/cache.json"
check_html
check 'verifier accepts offline evidence' python3 -B "$project/tests/check_report.py" "${report%/*}"
old=${report%/*}

local_fixture extended
echo '{"artifacts":[{"name":"new-package","type":"npm","version":"2"}]}' > "$data/syft.json"
echo '[]' > "$data/actionlint.json"
echo '[{"code":2086,"level":"warning","file":"/src/example.sh","line":3,"message":"Quote"}]' > "$data/shellcheck.json"
echo '{"SchemaVersion":2,"ArtifactType":"filesystem","Results":[]}' > "$data/licenses.json"
echo '{"SchemaVersion":2,"ArtifactType":"container_image","Metadata":{"ImageID":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"Results":[]}' > "$data/image.json"
printf 'Scanned files: 3\nInfected files: 0\n' > "$data/antivirus.json"
echo 'synthetic image' > "$data/archive"
echo '[{"RuleID":"demo","File":"main.py","StartLine":9,"Commit":"1234567890123456789012345678901234567890","Secret":"PRIVATE_TEXT"}]' > "$data/gitleaks.json"
echo '{"Results":[{"Target":"main.py","Secrets":[{"RuleID":"demo","StartLine":9,"Severity":"HIGH","Match":"PRIVATE_TEXT"}]}]}' > "$data/trivy.json"
echo '[{"ident":"unpinned-uses","desc":"Pin","determinations":{"severity":"Medium"},"locations":[{"symbolic":{"kind":"Primary","key":{"Local":{"verbatim_path":"/src/.github/workflows/ci.yml"}}},"concrete":{"location":{"start_point":{"row":2}}}}]}]' > "$data/zizmor.json"
echo '{"results":[{"check_id":"security.github-actions-mutable-action-tag","path":"/src/.github/workflows/ci.yml","start":{"line":3,"col":1},"extra":{"severity":"WARNING"}}],"errors":[],"paths":{"scanned":["/src/.github/workflows/ci.yml"]}}' > "$data/semgrep.json"
run_cli 1 "${args[@]}" --profile devsecops --extra licenses,antivirus --image-archive "$data/archive" --compare "$old" --fail-on low
check_report 'seven extra checks, stable scoring and explicit overlap evidence' '
  .coverage.completed==12 and .coverage.status=="complete" and
  .scanners.gitleaks.duplicates[0].also_reported_by=="trivy" and .scanners.gitleaks.count==0 and
  .scanners.zizmor.duplicates[0].also_reported_by=="semgrep" and .scanners.zizmor.count==0 and
  .scanners.shellcheck.count==1 and .verdict.total==2 and .verdict.score==25 and
  .assessment.ci.total==1 and .assessment.ci.by_scanner.semgrep==1 and
  .assessment.decision=="BLOCK" and .assessment.license.decision=="CLEAR" and
  (.scanners.image.archive_sha256 | length)==64 and .diff.sbom.available and
  (.diff.sbom.new|length)==1 and (.diff.sbom.closed|length)==1'
if grep -RFq 'PRIVATE_TEXT' "${report%/*}"; then fail 'secret leaked'; fi
check 'verifier accepts extended evidence' python3 -B "$project/tests/check_report.py" "${report%/*}"
check_html

local_fixture stronger_overlap
echo '[{"ident":"unpinned-uses","desc":"Pin","determinations":{"severity":"High"},"locations":[{"symbolic":{"kind":"Primary","key":{"Local":{"verbatim_path":"/src/.github/workflows/ci.yml"}}},"concrete":{"location":{"start_point":{"row":2}}}}]}]' > "$data/zizmor.json"
echo '{"results":[{"check_id":"security.github-actions-mutable-action-tag","path":"/src/.github/workflows/ci.yml","start":{"line":3,"col":1},"extra":{"severity":"WARNING"}}],"errors":[],"paths":{"scanned":["/src/.github/workflows/ci.yml"]}}' > "$data/semgrep.json"
run_cli 0 "${args[@]}" --profile devsecops --fail-on high
check_report 'different workflow ratings count once in CI and never trigger the product gate' '
  .policy.overlap=="strongest-v1" and .scanners.semgrep.counts.medium==1 and
  .scanners.zizmor.duplicates[0].primary_severity=="medium" and .scanners.zizmor.duplicates[0].severity=="high" and
  .scanners.zizmor.count==0 and .verdict.counts.high==0 and .verdict.counts.medium==0 and
  .assessment.ci=={total:1,highest_severity:"high",by_scanner:{semgrep:1}} and
  .verdict.total==0 and .verdict.score==0 and .verdict.highest_severity==null'
check 'verified cross-engine disagreement' python3 -B "$project/tests/check_report.py" "${report%/*}"

local_fixture priority
echo '{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2099-1111","Severity":"CRITICAL","PkgName":"foo","InstalledVersion":"8"}]}]}' > "$data/trivy.json"
cat > "$data/grype.json" <<'JSON'
{"matches":[
 {"artifact":{"type":"github-action","name":"foo","version":"v8"},"vulnerability":{"id":"GHSA-1","severity":"High","risk":4.3,
 "epss":[{"cve":"CVE-2099-1111","epss":0.012,"percentile":0.65,"date":"2026-01-02"},{"cve":"CVE-2099-3333","epss":0.95}],
 "knownExploited":[{"cve":"CVE-2099-1111"}],"fix":{"versions":["8.3.1"]}},"relatedVulnerabilities":[{"id":"CVE-2099-1111"}]},
 {"artifact":{"name":"bar","version":"1"},"vulnerability":{"id":"CVE-2099-2222","severity":"Low","epss":[{"epss":0.5}]}},
 {"artifact":{"name":"empty","version":"1"},"vulnerability":{"id":"CVE-2099-4444","severity":"Medium","epss":[{"epss":5}]}}
]}
JSON
run_cli 0 "${args[@]}" --profile devsecops --compare "$old"
check_report 'high-priority evidence survives merge, missing and malformed fields stay unknown' '
  .scanners.dependencies.vulns | length==3 and all(.[]; .is_new) and
  (.[0] | .source=="Trivy + Grype" and .epss==0.012 and .epss_percentile==0.65 and .risk==4.3 and
    .kev and .version_uncertain and .fixed=="8.3.1" and .priority=="urgent") and
  (.[1] | .epss==null and .kev==null and .priority=="medium") and .[2].priority=="urgent"'
check 'priorities agree with the merged artifact' python3 -B "$project/tests/check_report.py" "${report%/*}"

local_fixture expired
echo '{"built":"2020-01-01T00:00:00Z","UpdatedAt":"2020-01-01T00:00:00Z","valid":true}' > "$data/db.json"
run_cli 2 "${args[@]}"
check_report 'expired data prevents a clean result' '
  .coverage.status=="partial" and .environment.databases.trivy.status=="expired" and
  .environment.databases.grype.status=="expired" and .verdict.status=="inconclusive"'

local_fixture no_fallback
echo '{"results":[],"errors":[],"skipped_rules":[{}]}' > "$data/semgrep.json"
run_cli 2 "${args[@]}"
check_report 'skipped rules make the Semgrep scan incomplete' '.scanners.semgrep.status=="error"'
check 'there is no remote ruleset fallback' test "$(grep -cx semgrep "$trace")" = 1

local_fixture strict
touch "$data/source/.semgrepignore"
run_cli 2 "${args[@]}"
check_report 'untrusted ignores cause an explicit error' '.scanners.semgrep.reason=="untrusted_ignore"'

local_fixture directory
rmdir "$data/source/.git"
run_cli 0 "${args[@]}"
check_report 'plain local snapshot has no invented revision' '.target.commit==null and .coverage.status=="complete"'
run_cli 2 "$target" --offline
run_cli 2 --local "$data/source" --offline
run_cli 2 "${args[@]}" --vt-lookup-only
run_cli 2 "${args[@]}" --repo-url https://user:pass@git.invalid/org/demo
run_cli 2 "${args[@]}" --baseline HEAD^
run_cli 2 "${args[@]}" --extra unknown
run_cli 2 "${args[@]}" --extra image
run_cli 2 "${args[@]}" --image-archive "$data/trivy.json" --image-sha256 "$(printf '%064d' 0)"
check 'invalid configurations stop before any scanner' test ! -s "$trace"
finish
