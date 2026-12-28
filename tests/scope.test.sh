#!/usr/bin/env bash
# Native evidence is immutable. Product scoring and pipeline summaries use
# different projections of the same findings, including mixed rule groups.
set -euo pipefail
# shellcheck source=tests/support/fixture.sh
. "$(dirname "$0")/support/fixture.sh"

fixture scope
mkdir -p "$data/source/.github/workflows" "$data/source/.git" "$data/source/ci"
touch "$data/source/.github/workflows/test.yml" "$data/source/ci/Dockerfile" "$data/source/ci/check.sh"
echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa > "$data/base"
cat > "$data/semgrep.json" <<'JSON'
{"paths":{"scanned":["/src/main.py","/src/.github/workflows/test.yml"]},"results":[
  {"check_id":"service.check","path":"/src/.github/workflows/test.yml","start":{"line":3,"col":1},"extra":{"severity":"WARNING"}},
  {"check_id":"service.check","path":"/src/main.py","start":{"line":4,"col":3},"extra":{"severity":"WARNING"}},
  {"check_id":"security.github-actions-mutable-action-tag","path":"/src/.github/workflows/test.yml","start":{"line":8,"col":1},"extra":{"severity":"WARNING"}},
  {"check_id":"security.gitlab-ci.unpinned","path":"/src/other.yml","start":{"line":9,"col":1},"extra":{"severity":"ERROR"}},
  {"check_id":"security.audit.note","path":"/src/.github/workflows/test.yml","start":{"line":10,"col":1},"extra":{"severity":"ERROR"}}
],"errors":[]}
JSON
jq '.results |= [.[] | select(.path != "/src/main.py")]' "$data/semgrep.json" > "$data/semgrep_diff.json"
cat > "$data/grype.json" <<'JSON'
{"matches":[
 {"artifact":{"type":"github-action","name":"a/b","version":"v1.2.3"},"vulnerability":{"id":"GHSA-01","severity":"Critical"}},
 {"artifact":{"name":"mixed","version":"1","locations":[{"path":"/ci/a"},{"path":"/app/a"}]},"vulnerability":{"id":"GHSA-02","severity":"Low"}},
 {"artifact":{"name":"dev","version":"1","locations":[{"path":"/.circleci/foo"},{"accessPath":"/ci/a"}]},"vulnerability":{"id":"GHSA-03","severity":"High"}},
 {"artifact":{"name":"shared","version":"1","locations":[{"path":"/ci/a"}]},"vulnerability":{"id":"GHSA-04","severity":"Low"}}
]}
JSON
cat > "$data/trivy.json" <<'JSON'
{"Results":[
 {"Target":"package.json","Vulnerabilities":[{"PkgName":"shared","InstalledVersion":"1","VulnerabilityID":"GHSA-04","Severity":"LOW"}]},
 {"Target":".gitlab-ci.yml","Secrets":[{"RuleID":"demo","StartLine":1,"Severity":"HIGH"}],"Misconfigurations":[{"ID":"rule","Severity":"HIGH"}]},
 {"Target":".github/actions/setup/package-lock.json","Vulnerabilities":[{"PkgName":"test","VulnerabilityID":"GHSA-05","Severity":"HIGH"}]}
]}
JSON
echo '[{"code":"DL1234","file":"/src/ci/Dockerfile","level":"error","line":2}]' > "$data/hadolint.json"
echo '[{"kind":"warning","message":"old","filepath":"src/.github/workflows/test.yml","line":2}]' > "$data/actionlint.json"
echo '[{"ident":"unpinned-uses","desc":"Pin","determinations":{"severity":"High"},"locations":[{"symbolic":{"kind":"Primary","key":{"Local":{"verbatim_path":"/src/.github/workflows/test.yml"}}},"concrete":{"location":{"start_point":{"row":7}}}}]}]' > "$data/zizmor.json"
echo '[{"code":2086,"level":"warning","file":"/src/ci/check.sh","line":3,"message":"Quote"}]' > "$data/shellcheck.json"
echo '[{"RuleID":"demo","File":"Jenkinsfile","StartLine":9,"Commit":"1234567890123456789012345678901234567890"}]' > "$data/gitleaks.json"
echo '{"SchemaVersion":2,"ArtifactType":"filesystem","Results":[{"Target":"LICENSE","Licenses":[{"Name":"demo","Severity":"HIGH"}]}]}' > "$data/licenses.json"
run_cli 0 "$target" --profile devsecops --no-vt --baseline main --fail-on high --fail-on-new low \
  --extra actionlint,zizmor,shellcheck,gitleaks,licenses
check_report 'product gates in devsecops ignore new CI hits, pipeline secrets and license ratings' '
  .policy.profile=="devsecops" and .assessment.ci.total==12 and
  .assessment.license.decision=="REVIEW" and .assessment.applicability.advisories==2 and
  .verdict.status=="warn" and .verdict.score==2 and .verdict.total==3 and
  .verdict.highest_severity=="medium" and .verdict.risk.components.semgrep==1 and
  .verdict.risk.components.dependencies==1'
check_report 'native evidence keeps all rows with positive CI annotations only on excluded rows' '
  ([.scanners.dependencies.vulns[] | select(.ci_only) | .id] | sort)==["GHSA-01","GHSA-03","GHSA-05"] and
  (.scanners.semgrep.findings[] | select(.check_id=="service.check") | .count==2 and
    ([.locations[] | select(.ci_only) | .line]==[3])) and
  .scanners.semgrep.audit.findings[0].locations[0].ci_only and
  .scanners.gitleaks.findings[0].ci_only and .scanners.hadolint.findings[0].ci_only and
  .scanners.shellcheck.findings[0].ci_only and .scanners.dependencies.secrets[0].ci_only and
  .scanners.dependencies.misconfigurations[0].ci_only'
check 'CI summary counts each overlapping finding once and excludes audit and licenses' jq -e -L "$project/lib" '
  include "scope"; .scanners | (ci_summary == {total:12,by_scanner:{dependencies:5,semgrep:3,
    hadolint:1,actionlint:1,shellcheck:1,gitleaks:1},highest_severity:"critical"}) and
  (.zizmor.duplicates|length==1)' "$report"
check 'product projection recalculates status, severity, mixed locations and native diff' jq -e -L "$project/lib" '
  include "scope"; .scanners | product_scanners |
  . == product_scanners and
  .dependencies.status=="pass" and .dependencies.counts.low==2 and
  .dependencies.sources=={merged:2,trivy:1,grype:2,both:1} and
  .semgrep.count==1 and .semgrep.counts.medium==1 and .semgrep.status=="warn" and
  .semgrep.findings[0].locations[0].path=="main.py" and
  .semgrep.baseline.new_count==0 and .semgrep.baseline.audit_count==0 and
  .semgrep.baseline.highest_severity==null and .hadolint.status=="pass" and
  .zizmor.duplicates==[] and .licenses.count==0 and .gitleaks.count==0 and .actionlint.count==0' "$report"
check 'pipeline errors stay visible and ordinary product names stay in scope' jq -ne -L "$project/lib" '
  include "scope";
  ({zizmor:{status:"error",findings:[]}} | product_scanners | .zizmor.status=="error") and
  (["src/ci/runner.go","app/jenkinsfile.txt","lib/action.yml","doc/github-actions.md"] | all(.[];ci_path|not)) and
  (["/src/.github/workflows/ci.yml","./.gitlab-ci.yml","ci\\test.sh","bitbucket-pipelines.yml","azure-pipelines.yaml"] | all(.[];ci_path))'
check 'verifier accepts mixed scope' python3 -B "$project/tests/check_report.py" "${report%/*}"
check_html

# CI and product evidence can refer to the same package version and ID.
# A CI-only critical rating must never promote the product's low rating.
jq '.matches[3].vulnerability.severity="Critical"' "$data/grype.json" > "$data/strong"
mv "$data/strong" "$data/grype.json"
run_cli 0 "$target" --no-vt --baseline main --fail-on high --fail-on-new low \
  --extra actionlint,zizmor,shellcheck,gitleaks,licenses --output-dir product
report=$(find "$case_dir/product" -name report.json)
check_report 'default output excludes pipeline jobs, paths and secrets before source attribution' '
  .policy.view=="product-v1" and .policy.profile=="oss-assessment" and
  (.assessment|has("ci")|not) and (.scanners | has("actionlint") or has("zizmor") | not) and
  .scanners.semgrep.count==1 and .scanners.semgrep.baseline.new_count==0 and
  .scanners.semgrep.findings[0].locations[0].path=="main.py" and
  .scanners.semgrep.audit.count==0 and .scanners.gitleaks.count==0 and
  .scanners.trivy.secrets==0 and .scanners.trivy.status=="pass" and
  .scanners.grype.status=="pass" and .scanners.grype.critical==0 and
  .scanners.dependencies.sources=={merged:2,trivy:1,grype:1,both:0} and
  .scanners.dependencies.deduplication=={key:["id","package","version"],compared:true,overlap:0,unique:2} and
  any(.scanners.dependencies.vulns[]; .id=="GHSA-04" and .severity=="low" and .source=="Trivy") and
  .assessment.license.decision=="REVIEW" and .verdict.score==2 and .verdict.total==3'
if grep -Eq 'actionlint|zizmor' "$trace"; then fail 'pipeline tools started in product profile'; fi
check 'product evidence can be verified against native mixed inputs' python3 -B "$project/tests/check_report.py" "${report%/*}"
check_html

fixture standalone
mkdir -p "$data/source/.git"
echo '[]' > "$data/gitleaks.json"
mkdir -p "$data/source/github-action"
touch "$data/source/github-action/Dockerfile" "$data/source/helper.sh"
echo sample > "$data/release"
cat > "$data/syft.json" <<'JSON'
{"artifacts":[
  {"name":"CI","type":"github-action"},
  {"name":"CI package","locations":[{"path":"/github-actions/package-lock.json"}]},
  {"name":"shared","locations":[{"path":"/.github/workflows/test.yml"},{"path":"/src/app/release"}]}]}
JSON
cat > "$data/trivy.json" <<'JSON'
{"Results":[{"Target":"github-action/package.json","Packages":[{"Name":"CI"}]},
            {"Target":"release","Packages":[{"Name":"product"}]}]}
JSON
echo '[{"code":"DL1234","file":"/src/github-action/Dockerfile","level":"error","line":2}]' > "$data/hadolint.json"
echo '[{"code":2086,"level":"warning","file":"/src/helper.sh","line":3,"message":"Quote"},
       {"code":2087,"level":"warning","file":"/src/github-actions/task.sh","line":4,"message":"CI"}]' > "$data/shellcheck.json"
echo '[]' > "$data/actionlint.json"
echo '[]' > "$data/zizmor.json"
run_cli 0 "$target" --profile devsecops --no-vt --artifact "$data/release" --extra shellcheck --fail-on low
check_report 'product inventory ignores workflow-only packages and retains shared dependencies' '
  .scanners.syft.packages==3 and .scanners.syft.product_packages==1 and
  .scanners.trivy.packages==2 and .scanners.trivy.product_packages==1'
check_report 'binary assessment separates source-only helper scripts, workflow scripts and product' '
  .scanners.hadolint.findings[0].ci_only and
  .assessment.ci.by_scanner=={hadolint:1,shellcheck:1} and .assessment.ci.total==2 and
  (.scanners.shellcheck | .development_count==1 and .findings[0].dev_only and
    .findings[1].ci_only and (.findings[1].dev_only|not)) and
  .verdict.score==0 and .verdict.total==0 and .verdict.status=="pass"'
check 'verifier accepts standalone binary scope' python3 -B "$project/tests/check_report.py" "${report%/*}"
run_cli 0 "$target" --no-vt --artifact "$data/release" --extra shellcheck --fail-on low --output-dir product
check 'standalone product shows the inventory, its consumer, and the independent Trivy input' jq -e '
  .scanners.shellcheck==null and .assessment.ci==null and .scanners.hadolint.total==0 and
  .scanners.syft.role=="inventory" and .scanners.syft.result=="generated" and
  .scanners.syft.consumers==["grype"] and .scanners.grype.input=="syft-sbom" and
  .scanners.trivy.input=="artifact" and .scanners.dependencies.target=={kind:"artifact",name:"release"} and
  .verdict.score==0' "$case_dir"/product/*/report.json
if grep -q shellcheck "$trace"; then fail 'source scripts checked for binary'; fi
cp "$data/release" "$data/release.sh"
run_cli 1 "$target" --no-vt --artifact "$data/release.sh" --extra shellcheck --fail-on low --output-dir scripts
check 'shell releases keep non-pipeline script diagnostics in scope' jq -e '
  .scanners.shellcheck.development_count==0 and .verdict.total==1 and
  .verdict.risk.components.shellcheck==0.5 and .verdict.highest_severity=="low"' "$case_dir"/scripts/*/report.json
finish
