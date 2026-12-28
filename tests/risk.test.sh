#!/usr/bin/env bash
# Exercise the scoring policy from the CLI through the saved and embedded model.
set -euo pipefail
# shellcheck source=tests/support/fixture.sh
. "$(dirname "$0")/support/fixture.sh"
opts=(--no-vt --no-hadolint --no-grype --no-sbom --no-semgrep)

fixture grouped
echo demo > "$data/archive"
cat > "$data/image.json" <<'JSON'
{"SchemaVersion":2,"ArtifactType":"container_image","Results":[
 {"Target":"os","Packages":[{"Name":"one"},{"Name":"two"}],"Vulnerabilities":[
   {"PkgName":"one","VulnerabilityID":" cve-2099-0001 ","Severity":"LOW","InstalledVersion":"1"},
   {"PkgName":"two","VulnerabilityID":"CVE-2099-0001","Severity":"HIGH","InstalledVersion":"2","FixedVersion":"3"},
   {"PkgName":"two","VulnerabilityID":"GHSA-xyz","Severity":"MEDIUM","InstalledVersion":"2"}]},
 {"Target":"vendor","Vulnerabilities":[
   {"PkgName":"two","VulnerabilityID":"CVE-2099-0001","Severity":"UNKNOWN","InstalledVersion":"4"}]}]}
JSON
run_cli 1 "$target" "${opts[@]}" --no-trivy --image-archive "$data/archive" --fail-on high --output-format json
check_report 'one score per image ID, maximum severity across packages and targets' '
  .verdict.total==2 and .verdict.score==7 and .verdict.risk.components.image==7 and
  .verdict.status=="warn" and .verdict.risk.trigger=="scanner_warn" and
  (.scanners.image | .count==2 and .advisories==2 and .occurrence_count==4 and
   .counts.high==1 and .counts.medium==1 and .counts.low==0 and
   .findings[0].id=="CVE-2099-0001" and .findings[0].severity=="high" and
   (.findings[0].occurrences | length==3 and any(.[]; .message=="two 2 → 3") and
       any(.[]; .severity=="info" and .path=="vendor")) and .findings[1].id=="GHSA-XYZ")'
check 'CI score and advisory counts use the same policy' jq -e '
  .risk_policy=="risk-v2" and .risk_score==7 and .risk.trigger=="scanner_warn" and
  .scanners.image.findings==2 and .scanners.image.occurrence_count==4' "$out"
check 'rescoring grouped evidence leaves all rows and points intact' jq -e -L "$project/lib" '
  include "verdict"; . == decide(.language)' "$report"
check_html

# Only verified, attributable binary findings can be shared across targets.
# Preserve the complete scanner evidence even when its contribution changes.
check 'same bytes and path, mixed groups, other copies and stronger image ratings' jq -e -L "$project/lib" '
  include "verdict";
  def dep($id; $source): {id:$id,pkg:"stdlib",version:"go1.24.3",severity:"high",source:$source};
  def img($id; $severity): {id:$id,pkg:"stdlib",version:"v1.24.3",type:"gobinary",severity:$severity,path:"usr/bin/tool",message:"stdlib v1.24.3"};
  ("a"*64) as $sha |
  .environment.release |= (.artifact_sha256=$sha | .image_file={sha256:$sha,path:"/usr/bin/tool"}) |
  .scanners.dependencies.vulns=[dep("one";"Trivy + Grype"),dep("two";"Trivy"),dep("three";"Grype")] |
  .scanners.image.findings=[img("one";"high"),img("two";"high"),
    (img("two";"low") | .path="usr/bin/other"),img("three";"medium")] |
  decide(.language) as $r |
  ($r.verdict.risk.image_overlap=={matched_occurrences:2,excluded_advisories:1,additional_advisories:2}) and
  ($r.verdict.total==5 and $r.verdict.risk.components.image==2.5 and $r.verdict.risk.components.dependencies==15) and
  ($r.scanners.image | .count==3 and .occurrence_count==4 and .counts.high==2) and
  ($r | refresh_decision == .) and
  ((.environment.release.image_file.sha256="b"*64 | decide(.language)) |
    .verdict.total==6 and .verdict.risk.image_overlap==null and .verdict.risk.components.image==12) and
  ((del(.environment.release.artifact_sha256,.environment.release.image_file.sha256) | decide(.language)) |
    .verdict.risk.image_overlap==null and .verdict.total==6) and
  ((.scanners.image.findings[0].version="v1.24.4" | decide(.language)) |
    .verdict.risk.image_overlap.excluded_advisories==0 and .verdict.total==6) and
  ((.scanners.image.findings[0].severity="critical" | decide(.language)) |
    .verdict.risk.image_overlap.excluded_advisories==0 and .verdict.risk.components.image==22.5)
' "$report"

# LOW rows have a half-point each and do not trigger a scanner-level warning.
boundary() {
  local n=$1 expected=$2 status=$3 trigger=$4
  fixture "low$n"
  jq -n --argjson n "$n" '{Results:[{Vulnerabilities:[range($n) |
    {VulnerabilityID:("EXAMPLE-"+tostring),PkgName:"demo",InstalledVersion:"1",Severity:"LOW"}]}]}' > "$data/trivy.json"
  run_cli 0 "$target" "${opts[@]}" --fail-on critical
  check "$n LOW findings yield $expected and $status" jq -e --argjson n "$n" --argjson score "$expected" \
    --arg status "$status" --arg trigger "$trigger" '
    .verdict | .total==$n and .risk.points==($n*0.5) and .score==$score and
    .status==$status and .risk.trigger==$trigger' "$report"
}
boundary 39 19 pass complete
boundary 40 20 warn score_warn
boundary 139 69 warn score_warn
boundary 140 70 fail score_fail
boundary 201 100 fail score_fail
finish
