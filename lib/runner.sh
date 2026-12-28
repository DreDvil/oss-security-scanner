#!/usr/bin/env bash
# Each background task owns one result file. The parent never evaluates
# scanner output as shell code or trusts a missing worker to mean "skipped".
PIDS=()
TASKS=()

# Copy only a committed tree when Git is available. The remote URL, checkout
# credentials, local hooks and untracked files never enter the private clone.
prepare_local_source() {
  local src="$WORK_DIR/source"
  if [[ ! -e "$LOCAL_SOURCE/.git" ]]; then
    log_info 'Scanning a local directory snapshot (no Git history)'
    mkdir "$src"
    tar -C "$LOCAL_SOURCE" --exclude=.git -cf - . | tar -C "$src" -xf -
    return
  fi
  log_info 'Scanning committed HEAD of the local checkout'
  # These settings also apply to rev-parse and merge-base below, even when
  # invoked from a hook in some other project.
  unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES
  unset GIT_COMMON_DIR GIT_CONFIG GIT_CONFIG_PARAMETERS GIT_CONFIG_COUNT GIT_SHALLOW_FILE
  export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_ALLOW_PROTOCOL=file
  export GIT_NO_LAZY_FETCH=1 GIT_TERMINAL_PROMPT=0 GIT_LFS_SKIP_SMUDGE=1
  timeout 300 git -c core.hooksPath=/dev/null clone --quiet --no-local --no-recurse-submodules \
    -- "$LOCAL_SOURCE" "$src" >"$LOG_DIR/clone.log" 2>&1 || die 'Cannot copy local Git history. See logs/clone.log'
  COMMIT=$(git -C "$src" rev-parse --verify HEAD)
  # Resolve the reference in the input checkout too, as CI often provides only
  # remote-tracking refs. Import a missing object solely from that local path.
  if [[ -n "$BASELINE_REF" ]]; then
    LOCAL_BASE=$(git -C "$LOCAL_SOURCE" rev-parse \
      --verify "$BASELINE_REF^{commit}" 2>/dev/null) || LOCAL_BASE=''
    if [[ -n "$LOCAL_BASE" ]] && ! git -C "$src" cat-file -e "$LOCAL_BASE^{commit}" 2>/dev/null; then
      timeout 300 git -C "$src" fetch --quiet --no-tags origin "$LOCAL_BASE" 2>>"$LOG_DIR/clone.log" || LOCAL_BASE=''
    fi
  fi
}

clone_repo() {
  if [[ -n "$LOCAL_SOURCE" ]]; then prepare_local_source; return; fi
  local args=(clone --quiet --single-branch)
  # Git needs the common ancestor for native Semgrep diff scans.
  if [[ -z "$BASELINE_REF" && " $EXTRA_TOOLS " != *" gitleaks "* ]]; then args+=(--depth 1); fi
  if [[ -n "$TARGET_REF" ]]; then args+=(--branch "$TARGET_REF"); fi
  log_info "Cloning $TARGET (${TARGET_REF:-HEAD})"
  if ! GIT_TERMINAL_PROMPT=0 timeout 300 git "${args[@]}" "$TARGET" "$WORK_DIR/source" \
      >"$LOG_DIR/clone.log" 2>&1; then
    log_error "Clone failed. See $LOG_DIR/clone.log"
    return 1
  fi
  COMMIT=$(git -C "$WORK_DIR/source" rev-parse HEAD 2>>"$LOG_DIR/clone.log") || COMMIT=''
  if ! [[ "$COMMIT" =~ ^[0-9a-f]{40,64}$ ]]; then
    COMMIT=''
    log_warn 'Commit unavailable. This scan will not be cached.'
  fi
}

_resolve_semgrep_base() {
  local src="$WORK_DIR/source" ref=$BASELINE_REF other
  # Resolve local ancestors without fetching. Other refs are fetched explicitly
  # so a base branch outside the single-branch clone can be compared.
  if [[ -n "$LOCAL_SOURCE" ]]; then
    [[ -n "${LOCAL_BASE:-}" ]] || return 1
    other=$LOCAL_BASE
  elif [[ "$ref" =~ ^HEAD(\^|~[1-9][0-9]*)?$ ]] ||
     { [[ "$ref" =~ ^[0-9A-Fa-f]{40,64}$ ]] && git -C "$src" cat-file -e "$ref^{commit}" 2>/dev/null; }; then
    other=$(git -C "$src" rev-parse --verify "$ref^{commit}") || return 1
  else
    GIT_TERMINAL_PROMPT=0 timeout 300 git -C "$src" fetch --quiet --no-tags origin "$ref" || return 1
    other=$(git -C "$src" rev-parse --verify 'FETCH_HEAD^{commit}') || return 1
  fi
  git -C "$src" merge-base --all "$COMMIT" "$other"
}

prepare_semgrep_baseline() {
  [[ -n "$BASELINE_REF" ]] || return 0
  if [[ -z "$COMMIT" ]] ||
     ! BASELINE_COMMIT=$(_resolve_semgrep_base 2>>"$LOG_DIR/clone.log") ||
     ! [[ "$BASELINE_COMMIT" =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]]; then
    BASELINE_COMMIT=''
    log_warn 'No unique baseline commit available. Keeping the full scan.'
  else
    log_info "Semgrep baseline $BASELINE_REF → $BASELINE_COMMIT"
  fi
}

record_scanner() {
  local tool=$1 status=$2
  shift 2
  jq -n --arg tool "$tool" --arg status "$status" "$@" \
    > "$LOG_DIR/$tool.tmp"
  mv "$LOG_DIR/$tool.tmp" "$LOG_DIR/$tool.json"
}

scan_job() {
  case "$1" in
    trivy)
      run_trivy
      record_scanner trivy "$TRIVY_STATUS" --argjson packages "${TRIVY_PKG_COUNT:-0}" \
        '{trivy:{status:$status,packages:$packages}}' ;;
    grype)
      if [[ "$RUN_SBOM" == true ]]; then
        run_syft > "$LOG_DIR/syft-run.log" 2>&1
        record_scanner syft "$SYFT_STATUS" --argjson packages "${SYFT_PKG_COUNT:-0}" \
          '{syft:{status:$status,packages:$packages}}'
      fi
      if [[ "$RUN_GRYPE" == true ]]; then
        run_grype
        record_scanner grype "$GRYPE_STATUS" --argjson packages "${GRYPE_PKG_COUNT:-0}" \
          --argjson age "${GRYPE_DB_AGE_DAYS:--1}" --argjson manifests "${DEP_MANIFESTS_PRESENT:-false}" \
          --arg syft "${SYFT_STATUS:-skipped}" \
          '{grype:{status:$status,packages:$packages,manifests:$manifests,
            db_age_days:(if $age >= 0 then $age else null end),
            package_source:(if $syft=="pass" then "sbom_catalog" else "match_proxy" end)}}'
      fi ;;
    semgrep)
      run_semgrep
      record_scanner semgrep "$SEMGREP_STATUS" --arg failure "${SEMGREP_REASON:-}" --arg ref "$BASELINE_REF" --arg base "$BASELINE_COMMIT" \
        --arg reason "${SEMGREP_DIFF_REASON:-}" '
          {semgrep:({status:$status,baseline:(
            if $ref == "" then null else
              {ref:$ref,commit:(if $base == "" then null else $base end),
               reason:(if $base == "" then "baseline_unavailable" elif $reason != "" then $reason else null end)}
            end)} + (if $failure == "" then {} else {reason:$failure} end))}' ;;
    hadolint)
      run_hadolint
      record_scanner hadolint "$HADOLINT_STATUS" --argjson files "${HADOLINT_FILES:-0}" \
        '{hadolint:{status:$status,files_scanned:$files}}' ;;
    actionlint|zizmor|shellcheck|gitleaks|licenses|image|antivirus)
      EXTRA_REASON='' EXTRA_STATUS=error
      run_extra "$1"
      local evidence=/dev/null
      if [[ "$EXTRA_STATUS" == pass ]]; then evidence=$RAW_DIR/$1.json; fi
      record_scanner "$1" "$EXTRA_STATUS" --arg sha "$IMAGE_SHA256" --arg reason "$EXTRA_REASON" --slurpfile data "$evidence" '
        if $status == "pass" and
           (($data | length) != 1 or ($data[0].findings | type) != "array" or
            any($data[0].findings[]; (.severity | IN("critical","high","medium","low","info") | not)))
        then error("Invalid check result") else
          {($tool):{status:$status,reason:(if $reason=="" then null else $reason end),
                    findings:($data[0].findings // [])}} |
          if $status == "pass" then
            .[$tool] += ($data[0] | with_entries(select(.key|IN("files_scanned","commits","image_id","packages","advisories","revision"))))
          else . end |
          if $tool=="image" then .image.archive_sha256=$sha else . end
        end' ;;
    virustotal)
      run_virustotal "${2:-${ARTIFACT_SHA256:-}}"
      record_scanner virustotal "$VT_STATUS" --argjson hits "${VT_MALICIOUS:-0}" \
        --argjson engines "${VT_TOTAL:-0}" --argjson evaluated "${VT_EVALUATED:-0}" --arg reason "${VT_REASON:-}" \
        --arg sha "${VT_SHA256:-}" --argjson attempted "${VT_UPLOAD_ATTEMPTED:-false}" \
        '{virustotal:({status:$status,malicious:$hits,engines:$engines,evaluated:$evaluated,
          upload_attempted:$attempted,archive_sha256:(if $sha=="" then null else $sha end)} +
          if $reason == "" then {} else {reason:$reason} end)}' ;;
  esac
}

launch_job() {
  local job=$1
  log_info "Starting ${2:-$job}"
  scan_job "$job" > "$LOG_DIR/$job-run.log" 2>&1 &
  PIDS+=("$!")
  TASKS+=("$job")
}

ensure_result() {
  local tool=$1 enabled=$2 state=skipped
  if [[ ! -s "$LOG_DIR/$tool.json" ]]; then
    if [[ "$enabled" == true ]]; then state=error; fi
    record_scanner "$tool" "$state" '{($tool):{status:$status}}'
  fi
}

run_scanners() {
  if [[ "$RUN_TRIVY" == true ]]; then launch_job trivy; fi
  if [[ "$RUN_SBOM" == true && "$RUN_GRYPE" == true ]]; then launch_job grype 'Syft → Grype'
  elif [[ "$RUN_SBOM" == true ]]; then launch_job grype Syft
  elif [[ "$RUN_GRYPE" == true ]]; then launch_job grype
  fi
  if [[ "$RUN_SEMGREP" == true ]]; then launch_job semgrep; fi
  if [[ "$RUN_VT" == true ]]; then launch_job virustotal; fi
  if [[ "$RUN_HADOLINT" == true ]]; then launch_job hadolint; fi
  local i tool
  for tool in $EXTRA_TOOLS; do
    case "$tool" in licenses|image) continue ;; esac
    launch_job "$tool"
  done
  for ((i=0; i<${#PIDS[@]}; i++)); do
    if ! wait "${PIDS[i]}"; then
      log_warn "${TASKS[i]} stopped unexpectedly. See $LOG_DIR/${TASKS[i]}-run.log"
    fi
    PIDS[i]=''
  done
  ensure_result trivy "$RUN_TRIVY"
  ensure_result grype "$RUN_GRYPE"
  ensure_result syft "$RUN_SBOM"
  ensure_result hadolint "$RUN_HADOLINT"
  ensure_result semgrep "$RUN_SEMGREP"
  if [[ -n "$LOCAL_SOURCE" ]]; then
    local why=local_source
    if [[ "$OFFLINE" == true ]]; then why=offline; fi
    record_scanner virustotal skipped --arg reason "$why" '{virustotal:{status:$status,reason:$reason}}'
  else
    ensure_result virustotal "$RUN_VT"
  fi
  # Serialize additional Trivy processes with the main cache writer.
  for tool in $EXTRA_TOOLS; do
    case "$tool" in
      licenses|image)
        launch_job "$tool"
        if ! wait "${PIDS[i]}"; then log_warn "$tool stopped unexpectedly"; fi
        PIDS[i]=''
        i=$((i + 1)) ;;
    esac
    ensure_result "$tool" true
  done
}

# Feed files to jq rather than expanding potentially megabytes into argv.
# A normalization failure invalidates only the source that could not be read.
normalize_source() {
  local tool=$1 input=$2 out="$WORK_DIR/$1.normalized.json"
  if jq -e --arg k "$tool" '.[$k].status | IN("pass","warn","fail")' \
      "$LOG_DIR/$tool.json" >/dev/null; then
    # Drop out-of-scope observations before combining ratings or aliases.
    if jq -ce --arg profile "$PROFILE" -f "$SCRIPT_DIR/lib/scanner.$tool-normalize.jq" "$RAW_DIR/$input" \
        > "$out" 2>>"$LOG_DIR/merge.log"; then
      return 0
    fi
    log_error "$tool normalization failed. See logs/merge.log"
    record_scanner "$tool" error '{($tool):{status:$status,reason:"normalization"}}'
  fi
  printf '[]\n' > "$out"
}

merge_vulns() {
  normalize_source trivy trivy_fs.json
  normalize_source grype grype.json
  jq -se -f "$SCRIPT_DIR/lib/scanner.merge.jq" "$WORK_DIR/trivy.normalized.json" \
    "$WORK_DIR/grype.normalized.json" > "$WORK_DIR/merged.json" 2>>"$LOG_DIR/merge.log"
}
