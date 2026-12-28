#!/usr/bin/env bash
# Execute the actual adapters, normalization, diagnostics and report model.
set -euo pipefail
# shellcheck source=tests/support/fixture.sh
. "$(dirname "$0")/support/fixture.sh"

args=("$target" --no-vt --no-hadolint --no-semgrep)

fixture catalog
touch "$data/source/package.json"
echo '{"artifacts":[{"name":"a"},{"name":"b"}]}' > "$data/syft.json"
echo '{"Results":[{"Packages":[{"Name":"a"},{"Name":"b"},{"Name":"c"}]}]}' > "$data/trivy.json"
jq -n '{matches:[],descriptor:{db:{status:{built:((now - 8*86400) | todateiso8601)}}}}' > "$data/grype.json"
run_cli 0 "${args[@]}"
check 'Grype consumes the generated SBOM' grep -qx 'grype sbom' "$trace"
check_report 'Trivy reports all three packages' '.scanners.trivy.packages == 3'
check_report 'Grype counts cataloged packages even without vulnerability matches' '
  .scanners.grype.packages == 2 and .scanners.grype.package_source == "sbom_catalog"'
check_report 'Grype DB build date is reflected in the model' '.scanners.grype.db_age_days == 8'
check_report 'cataloged packages do not trigger the zero-package warning' '
  .scanners.dependencies.status == "pass" and .scanners.dependencies.warning == null'

fixture proxy
cat > "$data/grype.json" <<'JSON'
{"matches":[
  {"artifact":{"name":"lodash","version":"4.17.20"},"vulnerability":{"id":"CVE-A","severity":"High"}},
  {"artifact":{"name":"express","version":"4.18.0"},"vulnerability":{"id":"CVE-B","severity":"High"}},
  {"artifact":{"name":"lodash","version":"4.17.20"},"vulnerability":{"id":"CVE-C","severity":"High"}}
]}
JSON
run_cli 0 "${args[@]}" --no-sbom
check 'explicit --no-sbom selects directory mode' grep -qx 'grype dir' "$trace"
check_report 'directory mode counts distinct matched packages' '
  .scanners.grype.packages == 2 and .scanners.grype.package_source == "match_proxy"'
check_report 'missing DB date is unknown' '.scanners.grype | has("db_age_days") and .db_age_days == null'
check_report 'no SBOM link in directory mode' '.scanners.dependencies.sbom_present == false'

fixture proxy_empty
touch "$data/source/package.json"
run_cli 0 "${args[@]}" --no-sbom
check_report 'zero Grype matches do not imply an empty catalog in directory mode' '
  .scanners.grype.manifests and .scanners.grype.package_source == "match_proxy"
  and .scanners.grype.packages == 0 and .scanners.dependencies.warning == null
  and .coverage.status == "complete" and .verdict.status == "pass"'

fixture empty
touch "$data/source/package.json"
echo '{"artifacts":[]}' > "$data/syft.json"
run_cli 2 "${args[@]}"
check 'a valid empty inventory is still handed to Grype' grep -qx 'grype sbom' "$trace"
check_report 'a manifest with no cataloged packages is inconclusive throughout the report' '
  .verdict.status == "inconclusive" and .scanners.dependencies.status == "inconclusive"
  and .scanners.dependencies.warning == "manifests-present-zero-packages"'

fixture no_manifest
echo '{"artifacts":[]}' > "$data/syft.json"
run_cli 0 "${args[@]}"
check_report 'no manifest and no packages does not trigger a warning' '
  .scanners.dependencies.status == "pass" and .scanners.dependencies.warning == null'

fixture trivy_packages
touch "$data/source/package.json"
echo '{"artifacts":[]}' > "$data/syft.json"
echo '{"Results":[{"Packages":[{"Name":"a"}]}]}' > "$data/trivy.json"
run_cli 0 "${args[@]}"
check_report 'Trivy coverage prevents a spurious zero-package warning' '
  .scanners.dependencies.status == "pass" and .scanners.dependencies.warning == null'

for failure in malformed exit_failure; do
  fixture "$failure"
  if [[ "$failure" == malformed ]]; then
    echo '{' > "$data/syft.json"
  else
    echo 2 > "$data/syft.exit"
  fi
  echo '{"matches":[{"artifact":{"name":"demo","version":"1"},"vulnerability":{"id":"CVE-2099-0010","severity":"Critical"}}]}' > "$data/grype.json"
  run_cli 2 "${args[@]}"
  check "Syft $failure with a nonempty file falls back to directory mode" grep -qx 'grype dir' "$trace"
  check_report "Syft $failure retains Grype findings and hides rejected SBOM" '
    .coverage.status == "partial" and .scanners.syft.status == "error"
    and .scanners.dependencies.sbom_present == false
    and .scanners.dependencies.vulns[0].id == "CVE-2099-0010"'
done
finish
