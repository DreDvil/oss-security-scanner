#!/usr/bin/env bash
# OSS Security Scanner — Bash 3.2+, jq, git, Docker and timeout.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SCANNER_VERSION=$(<"$SCRIPT_DIR/lib/VERSION")
if [[ ${1:-} == --version ]]; then
  printf 'OSS Assessment %s\n' "$SCANNER_VERSION"
  exit 0
fi
# shellcheck source=lib/images.sh
. "$SCRIPT_DIR/lib/images.sh"
# shellcheck source=lib/bundle.sh
. "$SCRIPT_DIR/lib/bundle.sh"

LOCAL_SOURCE='' PROVIDER=github OFFLINE=false STRICT_POLICY=false
BUNDLE_PATH='' BUNDLE_ID='' SEMGREP_RULES_DIR='' RULES_DIGEST=''
EXTRA_TOOLS='' IMAGE_ARCHIVE='' IMAGE_SHA256='' CLAMAV_DB=${CLAMAV_DB:-}
PROFILE=oss-assessment EXPECTED_COMMIT='' EXPECTED_IMAGE_SHA256=''
ARTIFACT='' EXPECTED_ARTIFACT_SHA256='' ARTIFACT_SHA256='' ARTIFACT_NAME=''
COMMIT_DATE='' SOURCE_ARCHIVE_SHA256=''
THREAT_DATA='' IMAGE_FILE='' IMAGE_MEMBER=null
DB_META='{}'
RUN_SEMGREP=true RUN_TRIVY=true RUN_VT=true RUN_HADOLINT=true RUN_GRYPE=true RUN_SBOM=true
SEMGREP_MIN_SEV=medium SEMGREP_CLI=false REPO_CONFIG=true VT_LOOKUP_ONLY=true VT_UPLOAD=false
VEX_FILE='' TRUST_POLICY='' HISTORY_DIR=''
CFG_SEMGREP_EXCLUDES=()
BASELINE_REF='' BASELINE_COMMIT='' FAIL_ON_NEW='' SEMGREP_EXCEPTIONS=''
TARGET_REF='' COMPARE_DIR='' OUTPUT_FORMAT='' FAIL_ON=''
REPORTS_ROOT="$PWD/reports" REPORT_DIR='' WORK_DIR='' LOG_DIR='' COMMIT=''
ALLOW_CACHE=false FORCE_SCAN=false CACHE_HIT=false OPEN_REPORT=false
STAGE=setup

log_info()    { printf '[INFO] %s\n' "$*"; }
log_warn()    { printf '[WARN] %s\n' "$*" >&2; }
log_error()   { printf '[ERROR] %s\n' "$*" >&2; }
log_section() { printf '\n%s\n' "$*"; }

# shellcheck source=lib/cli.sh
. "$SCRIPT_DIR/lib/cli.sh"
# shellcheck source=lib/cache.sh
. "$SCRIPT_DIR/lib/cache.sh"
# shellcheck source=lib/runner.sh
. "$SCRIPT_DIR/lib/runner.sh"
# shellcheck source=lib/report.sh
. "$SCRIPT_DIR/lib/report.sh"
# shellcheck source=lib/release.sh
. "$SCRIPT_DIR/lib/release.sh"
for module in common semgrep trivy syft grype virustotal hadolint extra; do
  # shellcheck disable=SC1090
  . "$SCRIPT_DIR/lib/scanners/$module.sh"
done

on_exit() {
  local rc=$? i
  trap - EXIT INT TERM
  set +e
  for ((i=0; i<${#PIDS[@]}; i++)); do
    if [[ -n "${PIDS[i]}" ]]; then kill "${PIDS[i]}" 2>/dev/null; fi
  done
  if [[ "$STAGE" != 'done' ]]; then
    log_error "Scan failed during $STAGE"
    if [[ "$CACHE_HIT" == false && -n "$LOG_DIR" && -d "$LOG_DIR" ]]; then
      if [[ ! -s "$REPORT_DIR/report.json" ]]; then write_failure_report "$STAGE"; fi
      if [[ ! -s "$REPORT_DIR/report.html" ]]; then render_html; fi
      present_report
    fi
    if [[ "$rc" != 130 && "$rc" != 143 ]]; then rc=2; fi
  fi
  if [[ -n "$WORK_DIR" && -d "$WORK_DIR" ]]; then rm -rf "$WORK_DIR"; fi
  exit "$rc"
}

main() {
  if [[ "${1:-}" == --refresh-vt ]]; then
    [[ $# == 2 && -d "$2" ]] || die 'Usage: ./check.sh --refresh-vt REPORT_DIRECTORY'
    load_defaults
    [[ -n "$VT_API_KEY" ]] || die 'Set VT_API_KEY to retrieve the analysis'
    check_deps
    refresh_vt_report "$2"
    return
  fi
  parse_args "$@"
  if [[ "$OUTPUT_FORMAT" == json ]]; then
    # Reserve the original stdout exclusively for the final JSON document.
    exec 3>&1
    exec 1>&2
  fi
  check_deps
  SCAN_DATE=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
  trap on_exit EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  umask 077
  prepare_directories
  SCA_DIR=$WORK_DIR/source
  configure_bundle "$BUNDLE_PATH" || die 'Offline bundle verification failed'
  if [[ -n "$SEMGREP_RULES_DIR" ]]; then
    RULES_DIGEST=$(rules_digest "$SEMGREP_RULES_DIR") || die 'Cannot validate rules directory'
  fi
  if [[ -n "$IMAGE_ARCHIVE" ]]; then
    # Bind the checksum and the Trivy observation to the same immutable copy.
    cp "$IMAGE_ARCHIVE" "$WORK_DIR/image.tar"
    IMAGE_ARCHIVE=$WORK_DIR/image.tar
    local actual
    actual=$(_bundle_files sha256 "$IMAGE_ARCHIVE")
    [[ -z "$IMAGE_SHA256" || "$IMAGE_SHA256" == "$actual" ]] || die 'Image archive SHA-256 mismatch'
    EXPECTED_IMAGE_SHA256=$IMAGE_SHA256
    IMAGE_SHA256=$actual
  fi
  if [[ -n "$ARTIFACT" ]]; then
    # A private copy binds the local catalog, antivirus and hash lookup to
    # the exact same bytes. Never execute, unpack or submit the supplied file.
    mkdir "$WORK_DIR/product"
    # SCA_DIR is consumed by the Syft, Trivy and Grype adapters.
    # shellcheck disable=SC2034
    SCA_DIR=$WORK_DIR/product
    ARTIFACT_NAME=${ARTIFACT##*/}
    cp "$ARTIFACT" "$WORK_DIR/product/$ARTIFACT_NAME"
    # The Trivy rootfs binary cataloger ignores files without the executable
    # bit. Change only the isolated copy. No release code is invoked.
    chmod 500 "$WORK_DIR/product/$ARTIFACT_NAME"
    ARTIFACT_SHA256=$(_bundle_files sha256 "$WORK_DIR/product/$ARTIFACT_NAME")
    [[ -z "$EXPECTED_ARTIFACT_SHA256" || "$EXPECTED_ARTIFACT_SHA256" == "$ARTIFACT_SHA256" ]] || die 'Release artifact SHA-256 mismatch'
    if [[ -n "$IMAGE_FILE" ]]; then
      IMAGE_MEMBER=$(timeout 120 python3 -I "$SCRIPT_DIR/lib/image-file.py" "$IMAGE_ARCHIVE" "$IMAGE_FILE") ||
        die 'Cannot identify the selected file in the supplied image'
    fi
  fi
  load_semgrep_exceptions
  if [[ "$ALLOW_CACHE" == true || -t 0 || "$OFFLINE" == true ]]; then collect_databases; fi
  CACHE_KEY=$(cache_options)
  check_scan_cache
  if [[ "$CACHE_HIT" == false ]]; then
    start_report
    STAGE=clone
    clone_repo
    STAGE=provenance
    [[ -z "$EXPECTED_COMMIT" || "$COMMIT" == "$EXPECTED_COMMIT" ]] || die 'Release commit mismatch'
    if [[ -n "$COMMIT" ]]; then
      COMMIT_DATE=$(git -C "$WORK_DIR/source" log -1 --format=%ct HEAD 2>/dev/null || true)
      if [[ -n "$EXPECTED_COMMIT$VEX_FILE" || -n "$ARTIFACT" || "$PROFILE" == supply-chain ]]; then
        git -C "$WORK_DIR/source" archive --format=tar.gz --prefix=source/ HEAD > "$WORK_DIR/source-proof.tar.gz"
        SOURCE_ARCHIVE_SHA256=$(_bundle_files sha256 "$WORK_DIR/source-proof.tar.gz")
      fi
    fi
    prepare_release_inputs
    STAGE=config
    read_scanner_config
    prepare_semgrep_baseline
    if [[ "$RUN_VT" == true && "$VT_LOOKUP_ONLY" == false ]]; then
      log_info 'VirusTotal enabled. An unknown archive will be uploaded for analysis.'
    fi
    STAGE=scanners
    run_scanners
    if [[ -n "$THREAT_DATA" && -s "$RAW_DIR/image.json" ]]; then
      STAGE=image_signals
      timeout 120 python3 -I "$SCRIPT_DIR/lib/image-signals.py" "$RAW_DIR/image.json" "$THREAT_DATA" \
        > "$WORK_DIR/signals.json" || die 'Failed to read local threat snapshots'
      mv "$WORK_DIR/signals.json" "$RAW_DIR/image_signals.json"
    fi
    if [[ "$OFFLINE" == false ]]; then collect_databases; fi
    STAGE=merge
    merge_vulns
    STAGE=report
    build_report_json
    STAGE=html
    render_html
    publish_cache || log_warn 'Could not save cache metadata'
  fi
  STAGE='done'
  present_report
  local code
  code=$(report_exit_code)
  exit "$code"
}

main "$@"
