#!/usr/bin/env bash
# Install this driver with the scanner, outside the project being assessed.
set -euo pipefail
umask 077
scanner=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
checkout=$(pwd -P)
stop() { printf 'Atlas CI: %s\n' "$*" >&2; exit 2; }

[[ -e .git ]] || stop 'A prepared Git checkout is required'
[[ -n "${ATLAS_BUNDLE:-}" && "${ATLAS_BUNDLE}" == /* ]] || stop 'Set ATLAS_BUNDLE to an absolute path'
[[ "${BUNDLE_EXPECTED_SHA256:-}" =~ ^[a-f0-9]{64}$ ]] || stop 'Set the trusted BUNDLE_EXPECTED_SHA256'
[[ "${ATLAS_EXPECTED_COMMIT:-}" =~ ^[a-f0-9]{40}([a-f0-9]{24})?$ ]] || stop 'Set ATLAS_EXPECTED_COMMIT'
[[ ! -e atlas-output && ! -L atlas-output ]] || stop 'Use a clean checkout without atlas-output'
tmp=$(mktemp -d /tmp/atlas-ci.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
args=(--local "$checkout" --offline --bundle "$ATLAS_BUNDLE" --strict-policy --no-vt --force
  --expected-commit "$ATLAS_EXPECTED_COMMIT" --profile "${ATLAS_PROFILE:-oss-assessment}"
  --extra 'shellcheck,gitleaks,licenses' --lang "${LANG_REPORT:-ru}"
  --output-dir "$tmp" --output-format json)
if [[ -n "${ATLAS_PROJECT_URL:-}" ]]; then
  args+=(--repo-url "$ATLAS_PROJECT_URL" --provider "${ATLAS_PROVIDER:-gitlab}")
fi
if [[ -n "${ATLAS_BASELINE:-}" ]]; then
  args+=(--baseline "$ATLAS_BASELINE" --fail-on-new high)
else
  args+=(--fail-on high)
fi
if [[ -n "${ATLAS_EXCEPTIONS:-}" ]]; then args+=(--semgrep-exceptions "$ATLAS_EXCEPTIONS"); fi
if [[ -n "${ATLAS_PREVIOUS:-}" ]]; then args+=(--compare "$ATLAS_PREVIOUS"); fi
if [[ -n "${CLAMAV_DB:-}" ]]; then args+=(--extra antivirus); fi
if [[ -n "${ATLAS_ARTIFACT:-}" ]]; then
  [[ -n "${ATLAS_ARTIFACT_SHA256:-}" ]] || stop 'Set the trusted ATLAS_ARTIFACT_SHA256'
  args+=(--artifact "$ATLAS_ARTIFACT" --artifact-sha256 "$ATLAS_ARTIFACT_SHA256")
fi
if [[ -n "${ATLAS_THREAT_DATA:-}" ]]; then args+=(--threat-data "$ATLAS_THREAT_DATA"); fi
if [[ -n "${ATLAS_IMAGE_FILE:-}" ]]; then args+=(--image-file "$ATLAS_IMAGE_FILE"); fi
if [[ -n "${ATLAS_IMAGE_ARCHIVE:-}" ]]; then
  [[ -n "${ATLAS_IMAGE_SHA256:-}" ]] || stop 'Set the trusted ATLAS_IMAGE_SHA256'
  args+=(--image-archive "$ATLAS_IMAGE_ARCHIVE" --image-sha256 "$ATLAS_IMAGE_SHA256")
fi
code=0
"$scanner/check.sh" "${args[@]}" > "$tmp/summary.json" || code=$?
runs=("$tmp"/*/report.json)
[[ ${#runs[@]} == 1 && -s "${runs[0]}" ]] || stop 'No unique report was produced'
run=${runs[0]%/*}
python3 -I -B "$scanner/tests/check_report.py" "$run" || stop 'Report verification failed'
jq -e --arg sha "$ATLAS_EXPECTED_COMMIT" '.target.commit == $sha and .environment.offline == true' \
   "$run/report.json" >/dev/null || stop 'The scan did not cover the expected offline revision'
# Retain evidence even when a threshold or an incomplete check fails the job.
# No logs, credentials, temporary files, or previous workspace content.
mkdir atlas-output atlas-output/raw
cp "$run/report.html" "$run/report.json" atlas-output/
while IFS= read -r name; do
  cp "$run/raw/$name" atlas-output/raw/
done < <(jq -r '.artifacts[]' "$run/report.json")
python3 -I -B "$scanner/tests/check_report.py" atlas-output || stop 'Artifact verification failed'
jq -c -L "$scanner/lib" 'include "scope";
  {commit:.target.commit,profile:.policy.profile,decision:.assessment.decision,coverage,
   verdict:.verdict.status,score:.verdict.score,
   new_security:(.scanners | product_scanners).semgrep.baseline.new_count} +
  (if .assessment.ci then {excluded_ci:.assessment.ci.total} else {} end)' atlas-output/report.json
exit "$code"
