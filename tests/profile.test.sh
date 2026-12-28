#!/usr/bin/env bash
# shellcheck source=tests/support/fixture.sh
. "$(dirname "$0")/support/fixture.sh"
for profile in oss-assessment supply-chain devsecops; do
  fixture "$profile"
  mkdir -p "$data/source/.git" "$data/source/.github/workflows"
  touch "$data/source/.github/workflows/build.yml" "$data/source/run.sh"
  echo '{"results":[],"errors":[],"paths":{"scanned":["/src/main.py"]}}' > "$data/semgrep.json"
  echo '{"SchemaVersion":2,"ArtifactType":"filesystem","Results":[]}' > "$data/licenses.json"
  echo '[{"kind":"policy","filepath":"/src/.github/workflows/build.yml","line":2,"message":"Review workflow"}]' > "$data/actionlint.json"
  for tool in zizmor shellcheck gitleaks; do echo '[]' > "$data/$tool.json"; done
  run_cli 0 "$target" --profile "$profile" --no-vt --expected-commit "$commit" --fail-on low --output-format json
  check 'profile selected independently of the risk calculation' jq -e --arg p "$profile" '
    .profile==$p and .risk_score==0 and .verdict=="PASS" and
    .assessment.provenance.source_verified and .decision=="REVIEW" and
    (if $p=="oss-assessment" then .scanners.actionlint==null and (.assessment | has("ci") | not)
     else .scanners.actionlint.status=="warn" and .assessment.ci.total==1 and
      (if $p=="supply-chain" then .scanners.licenses.status=="pass"
       else .scanners.shellcheck.status=="pass" end) end)' "$out"
  check_html
done
fixture all_binary
mkdir -p "$data/source/.git" "$data/source/.github/workflows"
touch "$data/source/.github/workflows/build.yml" "$data/source/helper.sh"
echo '{"SchemaVersion":2,"ArtifactType":"filesystem","Results":[]}' > "$data/licenses.json"
echo '[]' > "$data/gitleaks.json"
printf 'Scanned files: 1\nInfected files: 0\n' > "$data/antivirus.json"
echo 'sample' > "$data/package"
run_cli 0 "$target" --artifact "$data/package" --all --no-vt
if grep -Eq 'actionlint|zizmor|shellcheck' "$trace"; then fail 'wrong --all profile'; fi
check_report 'all binary checks run without pipeline and development adapters' '
  .scanners.licenses.status=="pass" and .scanners.antivirus.status=="pass" and
  .scanners.gitleaks.status=="pass" and .scanners.shellcheck==null and
  .scanners.zizmor==null and .scanners.actionlint==null and .policy.view=="product-v1"'
check 'CLI labels inventory and comparison' grep -Fq 'syft  [SBOM GENERATED]' "$out"
check 'CLI exposes actual overlap' grep -Fq 'Trivy 0 + Grype 0 - shared 0 = 0' "$out"
fixture hash
echo 'release binary' > "$data/binary"
sha=$(python3 -I "$project/lib/bundle.py" sha256 "$data/binary")
touch "$data/vt.miss"
run_cli 2 "$target" --artifact "$data/binary" --artifact-sha256 "$sha" --vt-key fixture-only
check 'unknown releases only use the binary digest' test "$(cat "$data/vt.sha256")" = "$sha"
check 'a release lookup miss never uploads files' test ! -f "$data/vt.uploaded"
check_report 'an incomplete lookup still records identity' '
  .assessment.provenance.artifact_verified and .scanners.virustotal.reason=="hash_not_found"
  and (.scanners.virustotal.upload_attempted|not) and .assessment.decision=="REVIEW"'
fixture mismatch
run_cli 2 "$target" --expected-commit 0000000000000000000000000000000000000000
check 'a different commit stops before any scanner' test "$(cat "$trace")" = clone
check_report 'provenance failure produces REVIEW' '.error=="provenance" and .assessment.decision=="REVIEW"'
echo untrusted > "$data/binary"
run_cli 2 "$target" --artifact "$data/binary" --artifact-sha256 "$sha"
check 'artifact mismatch stops before cloning' test ! -s "$trace"
run_cli 2 "$target" --artifact-sha256 "$sha"
run_cli 2 "$target" --image-file /usr/bin/test
run_cli 2 "$target" --profile invalid
run_cli 2 "$target" --all --profile quick
check 'invalid profile and artifact flags stop before cloning' test ! -s "$trace"
finish
