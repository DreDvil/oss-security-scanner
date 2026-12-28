#!/usr/bin/env bash
# Optional local scanners. Only normalized fields leave the private workspace.
# In particular, scanner stderr, source snippets and Git commit messages are
# never placed in the published logs, even if a command returns invalid JSON.
_extra_container() {
  local tool=$1 dir=$2 ec=0
  shift 2
  local docker_opts=(--rm)
  local jq_opts=(-esc)
  # run_container supplies network isolation and --pull never in offline mode.
  if [[ "$OFFLINE" != true && "$tool" != image ]]; then docker_opts+=(--network none); fi
  run_container "${docker_opts[@]}" "$@" > "$dir/stdout" 2> "$dir/stderr" || ec=$?
  case "$tool:$ec" in
    *:0|actionlint:1|shellcheck:1|antivirus:1) ;;
    *:124) EXTRA_REASON=timeout; return 1 ;;
    *) EXTRA_REASON=command_failed; return 1 ;;
  esac
  if [[ "$tool" == antivirus ]]; then
    jq_opts+=(-R)
    if grep -Fq 'database is older than' "$dir/stderr"; then EXTRA_REASON=stale_database; fi
  fi
  if ! jq -L "$SCRIPT_DIR/lib" --rawfile diagnostics "$dir/stderr" --argjson targets "${batch_size:-0}" \
      "${jq_opts[@]}" --arg tool "$tool" --argjson ec "$ec" -f "$SCRIPT_DIR/lib/extra.jq" \
      "$dir/stdout" >> "$dir/batches" 2> "$dir/jq-error"; then
    EXTRA_REASON=invalid_output
    return 1
  fi
}

_extra_lint_batch() {
  local tool=$1 dir=$2
  shift 2
  local batch_size=$#
  local mount=(-v "$WORK_DIR/source:/src:ro")
  case "$tool" in
    actionlint)
      _extra_container "$tool" "$dir" "${mount[@]}" "$ACTIONLINT_IMAGE" \
        -config-file /dev/null -format '{{json .}}' "$@" ;;
    zizmor)
      _extra_container "$tool" "$dir" "${mount[@]}" "$ZIZMOR_IMAGE" \
        --offline --no-progress --no-config --no-ignores --strict-collection \
        --no-exit-codes --format json-v1 "$@" ;;
    shellcheck)
      _extra_container "$tool" "$dir" "${mount[@]}" "$SHELLCHECK_IMAGE" \
        --norc --format=json --severity=info "$@" ;;
  esac
}

_extra_lint() {
  local tool=$1 dir=$2 file first
  local paths=() match=()
  # find does not follow symlinks. Absolute in-container paths prevent files
  # named like options from changing the invocation. Retain NUL separators.
  case "$tool" in
    actionlint|zizmor)
      match=(-path './.github/workflows/*.yml' -o -path './.github/workflows/*.yaml')
      if [[ "$tool" == zizmor ]]; then match+=(-o -name action.yml -o -name action.yaml); fi ;;
    shellcheck)
      match=(-name '*.sh' -o -name '*.bash' -o -name '*.ksh' -o -name '*.dash' -o -name '*.bats' -o -perm -100) ;;
  esac
  if ! (cd "$WORK_DIR/source" && find . -name .git -prune -o -type f \( "${match[@]}" \) -print0) \
      > "$dir/paths" 2> "$dir/find-error"; then return 1; fi
  while IFS= read -r -d '' file; do
    case "$file" in
      ./.github/workflows/*/*.yml|./.github/workflows/*/*.yaml)
        if [[ "$tool" != zizmor || ! "$file" =~ /action\.ya?ml$ ]]; then continue; fi ;;
    esac
    if [[ "$tool" == shellcheck && ! "$file" =~ \.(sh|bash|dash|ksh|bats)$ ]]; then
      IFS= read -r -n 160 first < "$WORK_DIR/source/$file" || :
      [[ "$first" =~ ^#!.*[/[:space:]](sh|bash|dash|ksh|bats)([[:space:]]|$) ]] || continue
    fi
    paths+=("/src/${file#./}")
    if (( ${#paths[@]} == 32 )); then
      _extra_lint_batch "$tool" "$dir" "${paths[@]}" || return 1
      paths=()
    fi
  done < "$dir/paths"
  if (( ${#paths[@]} > 0 )); then
    _extra_lint_batch "$tool" "$dir" "${paths[@]}" || return 1
  elif [[ ! -s "$dir/batches" ]]; then
    EXTRA_STATUS=skipped EXTRA_REASON=no_targets
  fi
}

_extra_scan() {
  local tool=$1 dir=$2 src="$WORK_DIR/source"
  local opts=(--quiet --format json --disable-telemetry --skip-version-check --offline-scan)
  case "$tool" in
    actionlint|zizmor|shellcheck) _extra_lint "$tool" "$dir" ;;
    gitleaks)
      if [[ ! -d "$src/.git" ]]; then EXTRA_REASON=no_history; return 1; fi
      if [[ -s "$src/.git/shallow" ]]; then EXTRA_REASON=shallow_history; return 1; fi
      # Trust the scanner's built-in rules. A target's .gitleaks.toml,
      # .gitleaksignore or inline allow comments must not disable coverage.
      _extra_container "$tool" "$dir" -v "$src:/src:ro" \
        -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=/src \
        -e GITLEAKS_CONFIG_TOML=$'[extend]\nuseDefault=true' "$GITLEAKS_IMAGE" git \
        --redact=100 --no-banner --no-color --report-format json --report-path=- \
        --exit-code 0 '--log-opts=--full-history -m HEAD' --gitleaks-ignore-path=/dev/null --ignore-gitleaks-allow /src ;;
    licenses)
      _extra_container "$tool" "$dir" -v "$src:/src:ro" "$TRIVY_IMAGE" fs "${opts[@]}" \
        --skip-db-update --skip-java-db-update --skip-check-update --scanners license --license-full /src ;;
    image)
      if [[ ! -s "${IMAGE_ARCHIVE:-}" || ! -f "$IMAGE_ARCHIVE" ]]; then
        EXTRA_REASON=missing_archive
        return 1
      fi
      local cache="$TRIVY_DB:/root/.cache/trivy"
      if [[ "$OFFLINE" == true ]]; then
        opts+=(--skip-db-update --skip-java-db-update --skip-check-update --cache-backend memory)
        cache=$cache:ro
      fi
      # Only the supplied tarball is accessible. No Docker socket or build.
      _extra_container "$tool" "$dir" -v "$IMAGE_ARCHIVE:/image.tar:ro" \
        -v "$cache" "$TRIVY_IMAGE" image "${opts[@]}" \
        --scanners vuln --list-all-pkgs --input /image.tar ;;
    antivirus)
      local av=(--platform linux/amd64 --entrypoint clamscan -v "$src:/src:ro")
      local targets=(/src)
      if [[ -n "${ARTIFACT_SHA256:-}" ]]; then
        av+=(-v "$WORK_DIR/product:/release:ro")
        targets+=(/release)
      fi
      # Never seed an operator-selected empty volume with bundled signatures.
      case "${CLAMAV_DB:-}" in
        '') ;;
        /*) av+=(-v "$CLAMAV_DB:/var/lib/clamav:ro") ;;
        *) av+=(--mount "type=volume,source=$CLAMAV_DB,target=/var/lib/clamav,readonly,volume-nocopy") ;;
      esac
      _extra_container "$tool" "$dir" "${av[@]}" "$CLAMAV_IMAGE" --recursive --infected \
        --follow-dir-symlinks=0 --follow-file-symlinks=0 '--exclude-dir=^/src/[.]git($|/)' "${targets[@]}" ;;
    *) return 1 ;;
  esac
}

run_extra() {
  local tool=$1 dir
  EXTRA_STATUS=error EXTRA_REASON=''
  if ! dir=$(mktemp -d "$WORK_DIR/extra-$tool.XXXXXXXX"); then EXTRA_REASON=command_failed; return; fi
  if _extra_scan "$tool" "$dir"; then
    if [[ "$EXTRA_STATUS" != skipped ]]; then
      if jq -se '
          if length == 0 then error("empty")
          elif length == 1 then .[0]
          else {files_scanned:(map(.files_scanned)|add),findings:(map(.findings)|add)} end
        ' "$dir/batches" \
        > "$dir/result" 2> "$dir/jq-error" && mv "$dir/result" "$RAW_DIR/$tool.json"; then
        EXTRA_STATUS=pass
      else
        EXTRA_REASON=invalid_output
      fi
    fi
  elif [[ -z "$EXTRA_REASON" ]]; then
    EXTRA_REASON=command_failed
  fi
  rm -rf "$dir"
  log_info "$tool $EXTRA_STATUS${EXTRA_REASON:+ ($EXTRA_REASON)}"
}
