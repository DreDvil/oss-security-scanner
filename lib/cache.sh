#!/usr/bin/env bash
# Cache entries are immutable. Never execute files from a previous scan.
# Metadata is published last, after both outputs are complete.
prepare_directories() {
  mkdir -p "$REPORTS_ROOT"
  REPORTS_ROOT=$(cd "$REPORTS_ROOT" && pwd -P)
  WORK_DIR=$(mktemp -d /tmp/check_oss_XXXXXXXX)
  if [[ -n "$LOCAL_SOURCE" && ! -e "$LOCAL_SOURCE/.git" ]]; then
    case "$REPORTS_ROOT/" in "$LOCAL_SOURCE/"*) die 'Set --output-dir outside a non-Git source directory' ;; esac
    case "$(cd "$WORK_DIR" && pwd -P)/" in "$LOCAL_SOURCE/"*) die 'Cannot scan a parent of the temporary directory' ;; esac
  fi
  local name=$REPO
  if [[ -n "$TARGET_REF" ]]; then name="${name}_${TARGET_REF}"; fi
  RUN_SUFFIX=${name//[^a-zA-Z0-9._-]/_}
  RUN_SUFFIX=${RUN_SUFFIX:0:100}
}

start_report() {
  local prefix
  prefix="$REPORTS_ROOT/$(date +%Y%m%d_%H%M%S)"
  REPORT_DIR="${prefix}_$RUN_SUFFIX"
  if ! mkdir "$REPORT_DIR" 2>/dev/null; then
    # Simultaneous runs for the same repo must never share a raw/ directory.
    REPORT_DIR=$(mktemp -d "${prefix}_${RUN_SUFFIX}_XXXXXXXX")
  fi
  RAW_DIR="$REPORT_DIR/raw"
  LOG_DIR="$REPORT_DIR/logs"
  mkdir "$RAW_DIR" "$LOG_DIR"
  log_info "Report directory: $REPORT_DIR"
}

cache_options() {
  printf '%s\n' "$STRICT_POLICY|$RULES_DIGEST|$BUNDLE_ID|$(jq -cS 'map_values(del(.age_hours))' <<<"$DB_META")"
  # Any change to the checked-in config is also covered by the commit ID.
  printf '%s\n' "oss-assessment-$SCANNER_VERSION|$PROFILE|$EXPECTED_COMMIT|$TARGET|$TARGET_REF|$LANG_REPORT|$SEMGREP_CLI|$SEMGREP_MIN_SEV|$REPO_CONFIG" \
    "$RUN_SEMGREP|$RUN_TRIVY|$RUN_GRYPE|$RUN_SBOM|$RUN_HADOLINT|$RUN_VT|$VT_LOOKUP_ONLY" \
    "$SEMGREP_IMAGE|$TRIVY_IMAGE|$GRYPE_IMAGE|$SYFT_IMAGE|$HADOLINT_IMAGE|$VT_IMAGE_LOCAL"
}

local_images() {
  # Detect retagged images without contacting a registry.
  local images=()
  [[ "$RUN_TRIVY" == true ]] && images+=("$TRIVY_IMAGE")
  [[ "$RUN_GRYPE" == true ]] && images+=("$GRYPE_IMAGE")
  [[ "$RUN_SBOM" == true ]] && images+=("$SYFT_IMAGE")
  [[ "$RUN_SEMGREP" == true ]] && images+=("$SEMGREP_IMAGE")
  [[ "$RUN_HADOLINT" == true ]] && images+=("$HADOLINT_IMAGE")
  [[ "$RUN_VT" == true ]] && images+=("$VT_IMAGE_LOCAL")
  if (( ${#images[@]} )); then
    docker inspect --type=image --format '{{.Id}}' "${images[@]}" 2>/dev/null || true
  fi
}

remote_commit() {
  local ref=$TARGET_REF
  if [[ -z "$ref" ]]; then
    timeout 30 git ls-remote "$TARGET" HEAD | awk '$2 == "HEAD" {print $1}'
  else
    timeout 30 git ls-remote "$TARGET" "refs/heads/$ref" "refs/tags/$ref" "refs/tags/$ref^{}" |
      awk -v ref="$ref" '
        $2 == "refs/heads/"ref     {branch=$1}
        $2 == "refs/tags/"ref      {tag=$1}
        $2 == "refs/tags/"ref"^{}" {peeled=$1}
        END {
          if (branch && tag) exit 1
          print (branch ? branch : (peeled ? peeled : tag))
        }'
  fi
}

check_scan_cache() {
  # A branch can advance and a managed exception can expire between scans.
  [[ "$FORCE_SCAN" == false && -z "$LOCAL_SOURCE$ARTIFACT$EXTRA_TOOLS$COMPARE_DIR$BASELINE_REF$SEMGREP_EXCEPTIONS$VEX_FILE$TRUST_POLICY$HISTORY_DIR" ]] || return 0
  [[ "$ALLOW_CACHE" == true || ( -t 0 && "$OUTPUT_FORMAT" != json ) ]] || return 0
  local candidate stamp best=0 answer sha images path artifact intact dir=''
  local entries=("$REPORTS_ROOT"/*_"$RUN_SUFFIX"*/logs/cache.json)
  [[ -f "${entries[0]}" ]] || return 0
  sha=$(remote_commit) || return 0
  [[ "$sha" =~ ^[0-9a-f]{40,64}$ ]] || return 0
  images=$(local_images)
  for candidate in "${entries[@]}"; do
    stamp=$(jq -er --arg key "$CACHE_KEY" --arg commit "$sha" --arg images "$images" '
      select(.options == $key and .commit == $commit and .images == $images
        and (.finished | type == "number") and .finished <= now and .finished > now-86400)
      | .finished' "$candidate" 2>/dev/null) || continue
    [[ "$stamp" =~ ^[0-9]+$ && "$stamp" -ge "$best" ]] || continue
    path=${candidate%/logs/cache.json}
    [[ -s "$path/report.html" ]] || continue
    jq -es --arg sha "$sha" --arg repo "$REPO" '
      length == 1 and (.[0] |
      .schema_version == "2" and .coverage.status == "complete" and .diff == null and
      .target.name == $repo and .target.commit == $sha and
      (.verdict.status | IN("pass", "warn", "fail")) and (.scanners | type == "object") and
      (.artifacts | type == "array" and all(.[]; type == "string" and test("^[A-Za-z0-9._-]+$"))))
    ' "$path/report.json" >/dev/null 2>&1 || continue
    intact=true
    while IFS= read -r artifact; do
      [[ -s "$path/raw/$artifact" ]] || intact=false
    done < <(jq -r '.artifacts[]' "$path/report.json")
    [[ "$intact" == true ]] || continue
    best=$stamp
    dir=$path
  done
  [[ -n "$dir" ]] || return 0
  if [[ "$ALLOW_CACHE" != true ]]; then
    read -rp "Reuse complete report from $(basename "$dir") for ${sha:0:12}? [y/N] " answer || return 0
    [[ "$answer" == [Yy] ]] || return 0
  fi
  REPORT_DIR=$dir
  CACHE_HIT=true
  log_info "Reusing $dir (commit ${sha:0:12})"
}

publish_cache() {
  [[ -n "$COMMIT" && -z "$LOCAL_SOURCE$ARTIFACT$EXTRA_TOOLS$COMPARE_DIR$BASELINE_REF$SEMGREP_EXCEPTIONS$VEX_FILE$TRUST_POLICY$HISTORY_DIR" ]] || return 0
  jq -e '.coverage.status == "complete"' "$REPORT_DIR/report.json" >/dev/null || return 0
  CACHE_KEY=$(cache_options) || return 1
  jq -n --arg key "$CACHE_KEY" --arg sha "$COMMIT" --arg images "$(local_images)" \
    '{options:$key, commit:$sha, images:$images, finished:(now|floor)}' \
    > "$LOG_DIR/cache.tmp" && mv "$LOG_DIR/cache.tmp" "$LOG_DIR/cache.json"
}

# Read through the exact pinned images without a network or writeable mounts.
# Include only databases actually used by this scan.
collect_databases() {
  local trivy=$RUN_TRIVY
  if [[ " $EXTRA_TOOLS " == *" image "* ]]; then trivy=true; fi
  if [[ "$trivy" == true || "$RUN_GRYPE" == true ]]; then
    DB_META=$(database_metadata "$trivy" "$RUN_GRYPE")
  fi
}
