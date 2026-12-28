#!/usr/bin/env bash
run_hadolint() {
  log_section "Hadolint — Dockerfile Analysis"
  local out="$RAW_DIR/hadolint.json" log="$LOG_DIR/hadolint.log" ec=0 counts df
  local paths=()
  # NUL delimiters keep paths with spaces and newlines intact.
  if ! find "$WORK_DIR/source" -maxdepth 6 -type f \
      \( -name Dockerfile -o -name "Dockerfile.*" -o -name "*.dockerfile" \) \
      -not -path "*/.git/*" -print0 >"$WORK_DIR/dockerfiles" 2>>"$log"; then
    HADOLINT_STATUS=error
    log_warn "Hadolint could not enumerate Dockerfiles"
    return
  fi
  while IFS= read -r -d '' df; do
    paths+=("/src${df#"$WORK_DIR/source"}")
  done <"$WORK_DIR/dockerfiles"
  HADOLINT_FILES=${#paths[@]}
  if [[ "$HADOLINT_FILES" == 0 ]]; then
    HADOLINT_STATUS=skipped_no_docker
    log_info "No Dockerfiles found — skipping"
    return
  fi
  CONTAINER_TIMEOUT=300 run_container --rm -v "$WORK_DIR/source:/src:ro" "$HADOLINT_IMAGE" \
      hadolint --format json "${paths[@]}" >"$out" 2>>"$log" || ec=$?

  # Exit 1 is legitimate only for a non-empty array of findings.
  # The quoted filter uses jq variables.
  # shellcheck disable=SC2016
  if (( ec > 1 )) || ! counts=$(_scanner_json "$out" '
      if type != "array" or ($exit_code == 1 and length == 0) then error("Invalid Hadolint response") else . end |
      reduce .[] as $row ({};
        if ($row.code | identifier) and (["error", "warning", "info", "style", "ignore"] | index($row.level)) != null
        then .[$row.level] += 1 | .total += 1
        else error("Invalid Hadolint finding") end
      ) | [.error // 0, .warning // 0, .total // 0] | @tsv
    ' --argjson exit_code "$ec" 2>>"$log"); then
    HADOLINT_STATUS=error
    _scanner_error Hadolint "$ec" "$out"
    return
  fi
  read -r HADOLINT_ERRORS HADOLINT_WARNINGS HADOLINT_TOTAL <<< "$counts"
  if (( HADOLINT_ERRORS )); then
    HADOLINT_STATUS=fail
  elif (( HADOLINT_WARNINGS )); then
    HADOLINT_STATUS=warn
  else
    HADOLINT_STATUS=pass
  fi
  log_info "Hadolint $HADOLINT_STATUS: files=$HADOLINT_FILES errors=$HADOLINT_ERRORS warnings=$HADOLINT_WARNINGS total=$HADOLINT_TOTAL"
}
