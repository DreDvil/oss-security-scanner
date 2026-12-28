#!/usr/bin/env bash
# Synthetic scanner responses only. This suite is fully offline, without Docker.
set -euo pipefail
SCRIPT_DIR=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=lib/scanners/extra.sh
. "$SCRIPT_DIR/lib/scanners/extra.sh"
WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/oss-extra.XXXXXXXX")
trap 'rm -rf "$WORK_DIR"' EXIT
OFFLINE=false RAW_DIR=$WORK_DIR/raw LOG_DIR=$WORK_DIR/log src=$WORK_DIR/source
mkdir -p "$src" "$RAW_DIR" "$LOG_DIR"
ACTIONLINT_IMAGE=actionlint ZIZMOR_IMAGE=zizmor SHELLCHECK_IMAGE=shellcheck
TRIVY_IMAGE=trivy TRIVY_DB=offline-db GITLEAKS_IMAGE=gitleaks CLAMAV_IMAGE=clamav
IMAGE_ARCHIVE="$WORK_DIR/sample image.tar"
log_info() { printf '%s\n' "$*" >> "$LOG_DIR/summary"; }
run_container() {
  printf '%s\n' "$@" >> "$WORK_DIR/args"
  printf '%s\n' 'PRIVATE_TEXT' "$warning" >&2
  if [[ " $* " == *' --log-opts='* && "$warning" != no_commit_summary ]]; then echo 'INF 3 commits scanned.' >&2; fi
  printf '%s\n' "$reply"
  return "$code"
}
scan() {
  local name=$1 expected=$2
  reply=$3 code=${4:-0} warning=${5:-}
  : > "$WORK_DIR/args"
  rm -f "$RAW_DIR/$name.json"
  run_extra "$name"
  if [[ "$EXTRA_STATUS:$EXTRA_REASON" != "$expected" ]]; then
    echo "$name got $EXTRA_STATUS:$EXTRA_REASON, expected $expected" >&2
    exit 1
  fi
  if grep -rq PRIVATE_TEXT "$RAW_DIR" "$LOG_DIR"; then echo 'Private content escaped'; exit 1; fi
  if [[ "$EXTRA_STATUS" != pass ]]; then [[ ! -e "$RAW_DIR/$name.json" ]]; fi
}
arg() { grep -Fxq -- "$1" "$WORK_DIR/args"; }
check() { jq -e "$2" "$RAW_DIR/$1.json" >/dev/null; }

# No eligible files or history must never appear as a successful clean scan.
ln -s never-follow "$src/linked.sh"
for scanner in actionlint zizmor shellcheck; do
  scan "$scanner" skipped:no_targets '[]'
  [[ ! -s "$WORK_DIR/args" ]]
done
scan gitleaks error:no_history '[]'
mkdir -p "$src/.git" "$src/.github/workflows"
echo shallow > "$src/.git/shallow"
scan gitleaks error:shallow_history '[]'
rm "$src/.git/shallow"
scan gitleaks pass: '[{"File":"config.test","StartLine":5,"Commit":"abcdef1234567890abcdef1234567890abcdef12","RuleID":"synthetic","Secret":"PRIVATE_TEXT","Match":"PRIVATE_TEXT","Message":"PRIVATE_TEXT"}]'
arg --redact=100
arg '--log-opts=--full-history -m HEAD'
check gitleaks '.commits == 3'
arg --ignore-gitleaks-allow
arg "$src:/src:ro"
arg --network
arg none
check gitleaks '.findings[0] | .severity=="high" and .id=="synthetic" and (.commit|length)==40 and .line==5'
scan gitleaks error:invalid_output '[{"File":"abc","Secret":"PRIVATE_TEXT"}]'
scan gitleaks error:command_failed '[]' 1
scan gitleaks error:invalid_output '[]' 0 no_commit_summary

touch "$src/.github/workflows/ci file.yml"
scan actionlint pass: '[{"kind":"syntax-check","message":"Unexpected key","filepath":"src/.github/workflows/ci file.yml","line":2,"snippet":"PRIVATE_TEXT"}]' 1
arg '/src/.github/workflows/ci file.yml'
check actionlint '.findings[0] | .path==".github/workflows/ci file.yml" and .severity=="medium"'
scan actionlint error:invalid_output '[]' 1
scan actionlint error:invalid_output $'[]\n[]'
scan actionlint error:timeout '[]' 124
scan zizmor pass: '[{"ident":"demo","desc":"Check permissions","determinations":{"severity":"Medium"},"locations":[{"symbolic":{"kind":"Related"}},{"symbolic":{"kind":"Primary","key":{"Local":{"verbatim_path":"/src/action.yml"}}},"concrete":{"location":{"start_point":{"row":2}},"feature":"PRIVATE_TEXT"}}]}]'
arg --offline
arg --strict-collection
check zizmor '.findings[0] | .path=="action.yml" and .severity=="medium" and .line==3'

# Force a second invocation and check that all batches contribute to the output.
printf '#!/usr/bin/env bash\n' > "$src/executable"
chmod +x "$src/executable"
for ((i=1; i<=32; i++)); do touch "$src/--name $i.sh"; done
scan shellcheck pass: '[{"code":2086,"level":"info","file":"/src/script.sh","line":2,"message":"Quote","fix":"PRIVATE_TEXT"}]' 1
arg /src/executable
arg '/src/--name 1.sh'
if arg /src/linked.sh; then exit 1; fi
check shellcheck '.files_scanned==33 and (.findings|length)==2 and all(.findings[]; .id=="SC2086" and .severity=="info")'
scan shellcheck error:invalid_output '["PRIVATE_TEXT"]'

scan licenses pass: '{"SchemaVersion":2,"ArtifactType":"repository","Results":[{"Target":"Loose File License(s)","Licenses":[{"Name":"MIT","Category":"notice","Severity":"LOW","FilePath":"LICENSE","Text":"PRIVATE_TEXT"}]}]}'
arg --license-full
check licenses '.findings[0] | .id=="MIT" and .severity=="info" and .path=="LICENSE"'
scan image error:missing_archive '{}'
echo 'synthetic tar placeholder' > "$IMAGE_ARCHIVE"
OFFLINE=true
scan image pass: '{"SchemaVersion":2,"ArtifactType":"container_image","Results":[{"Target":"test","Vulnerabilities":[{"VulnerabilityID":"synthetic","PkgName":"demo","InstalledVersion":"1","FixedVersion":"2","Severity":"HIGH"}]}]}'
arg "$IMAGE_ARCHIVE:/image.tar:ro"
arg "$TRIVY_DB:/root/.cache/trivy:ro"
arg --skip-db-update
arg --skip-java-db-update
arg --input
arg --list-all-pkgs
check image '.findings[0] | .severity=="high" and (.message | contains("demo 1"))'
scan image error:invalid_output '{"SchemaVersion":2,"ArtifactType":"repository","Results":[]}'
scan image error:invalid_output '{"SchemaVersion":2,"ArtifactType":"container_image","Results":[{"Target":"bad","Vulnerabilities":{}}]}'
scan image pass: '{"SchemaVersion":2,"ReportID":"demo","ArtifactName":"/image.tar","ArtifactType":"container_image"}'
check image '.findings==[] and .packages==0'
scan image error:invalid_output '{"SchemaVersion":2,"ArtifactType":"container_image","Metadata":{"OS":{"Family":"alpine"}},"Results":[]}'
scan image pass: '{"SchemaVersion":2,"ArtifactType":"container_image","Metadata":{"ImageID":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","OS":{"Family":"alpine"}},"Results":[{"Target":"demo","Packages":[{"Name":"liba"}]}]}'
check image '.packages==1 and .advisories==0 and (.image_id | startswith("sha256:"))'

CLAMAV_DB=offline-signatures
scan antivirus pass: $'/src/demo file: Synthetic.Signature FOUND\nScanned files: 3\nInfected files: 1' 1
arg "type=volume,source=$CLAMAV_DB,target=/var/lib/clamav,readonly,volume-nocopy"
arg clamscan
check antivirus '.files_scanned==3 and (.findings[0] | .severity=="critical" and .path=="demo file")'
scan antivirus error:invalid_output 'Infected files: 1' 1
scan antivirus error:invalid_output 'Infected files: 0' 1
CLAMAV_DB="$WORK_DIR/mirror"
scan antivirus error:invalid_output 'Infected files: 0' 0
scan antivirus error:invalid_output $'Scanned files: 0\nInfected files: 0' 0
scan antivirus pass:stale_database $'Scanned files: 2\nInfected files: 0' 0 'The virus database is older than 7 days!'
arg "$CLAMAV_DB:/var/lib/clamav:ro"
scan antivirus error:command_failed 'Infected files: 0' 2
[[ -z "$(find "$WORK_DIR" -type d -name 'extra-*' -print)" ]]
echo 'Optional local scanners: seven adapters passed'
