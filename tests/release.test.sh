#!/usr/bin/env bash
# Exercises the CLI contract, including re-evaluation after a VT refresh.
# shellcheck source=tests/support/fixture.sh
. "$(dirname "$0")/support/fixture.sh"
opts=(--no-vt --no-hadolint --no-grype --no-sbom --no-semgrep)
fixture release_vex
echo release > "$data/tool"
sha=$(python3 -IB "$project/lib/bundle.py" sha256 "$data/tool")
echo image > "$data/docker.tar"
img=$(python3 -IB "$project/lib/bundle.py" sha256 "$data/docker.tar")
cat > "$data/trivy.json" <<'JSON'
{"Results":[{"Target":"tool","Packages":[{"Name":"demo"}],"Vulnerabilities":[
 {"VulnerabilityID":"CVE-2099-1111","PkgName":"demo","InstalledVersion":"v1.2.3","Severity":"CRITICAL","FixedVersion":"1.10.1, 1.9.4"},
 {"VulnerabilityID":"CVE-2099-2222","PkgName":"demo","InstalledVersion":"v1.2.3","Severity":"HIGH","FixedVersion":"1.10.0"}]}]}
JSON
cat > "$data/image.json" <<'JSON'
{"SchemaVersion":2,"ArtifactType":"container_image","Results":[
 {"Target":"os","Packages":[{"Name":"demo"}],"Vulnerabilities":[
   {"PkgName":"demo","VulnerabilityID":"CVE-2099-1111","Severity":"HIGH","InstalledVersion":"1.2.3"}]}]}
JSON
cat > "$data/vex.json" <<JSON
{"@context":"https://openvex.dev/ns/v0.2.0","@id":"urn:test:demo","version":1,"author":"team","timestamp":"2024-01-01T10:00:00Z",
 "statements":[
 {"vulnerability":{"name":"cve-2099-1111"},"products":[{"hashes":{"sha-256":"$sha"}}],
  "status":"not_affected","impact_statement":"Feature is disabled"},
 {"vulnerability":{"name":"CVE-2099-2222"},"products":[{"@id":"urn:sha256:$sha"}],"status":"fixed"},
 {"vulnerability":{"name":"CVE-2099-3333"},"products":[{"@id":"urn:sha256:$img"}],"status":"under_investigation"}]}
JSON
opts+=(--artifact "$data/tool" --artifact-sha256 "$sha" --image-archive "$data/docker.tar" --image-sha256 "$img"
       --expected-commit "$commit" --vex "$data/vex.json")
run_cli 0 "$target" "${opts[@]}" --output-format json
check_report 'VEX scope is bound to the binary and does not silence the image or block evidence' '
  .generator.version=="2.0.0" and .assessment.vex.matched==2 and .assessment.vex.unmatched==1
  and .assessment.applicability.unconfirmed==1 and .assessment.applicability.advisories==2
  and .assessment.decision=="BLOCK" and .verdict.risk.points==30
  and .assessment.deliveries.artifact.points==25 and .assessment.deliveries.image.points==5
  and .assessment.deliveries.image.decision=="REVIEW" and .assessment.preferred==null'
check_report 'suggest a stable component version using numeric ordering' '
  .assessment.upgrades[0] | .installed=="v1.2.3" and .candidate=="1.10.0" and .advisories==2'
check 'repeated calculations retain the evidence' jq -e -L "$project/lib" '
  include "verdict"; . == refresh_decision and . == decide(.language)' "$report"
check 'validate release output' python3 -IB "$project/tests/check_report.py" "${report%/*}"
check_html
past="$sandbox/history"
mkdir -p "$past"/{ok,other,partial,broken}
jq '.target.date="2024-01-01T00:00:00Z"' "$report" > "$past/ok/report.json"
jq '.target.url="https://github.com/demo/other" | .target.date="2024-01-02T00:00:00Z"' "$report" > "$past/other/report.json"
jq '.coverage.status="partial" | .target.date="2024-01-03T00:00:00Z"' "$report" > "$past/partial/report.json"
echo '?' > "$past/broken/report.json"
run_cli 0 "$target" "${opts[@]}" --history "$past" --output-format json
check 'history isolates comparable completed runs and keeps only metrics' jq -e '
  (.history | length)==1 and .history[0].date=="2024-01-01T00:00:00Z" and
  .history[0].points==30 and (.history[0]|keys|length)==7' "$out"
echo '{}' > "$data/policy.json"
run_cli 1 "$target" "${opts[@]}" --trust-policy "$data/policy.json" --output-format json
check 'invalid signature policy cannot silently pass' jq -e '
  .assessment.trust.status=="failed" and .decision=="BLOCK"' "$out"
check 'validate a failed publisher policy' python3 -IB "$project/tests/check_report.py" "${report%/*}"
jq '.statements[0].products[0]={ "@id":"pkg:generic/tool" }' "$data/vex.json" > "$data/wrong.json"
run_cli 2 "$target" "${opts[@]}" --vex "$data/wrong.json"
check 'unscoped VEX is rejected before scanner work' grep -q 'Invalid OpenVEX policy' "$err"
printf '\nResults: %s passed, 0 failed\n' "$checks"
