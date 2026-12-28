#!/usr/bin/env bash
# ── Semgrep: auto-detect languages → select rulesets ─────────────────────────
_semgrep_configs() {
  local src="$WORK_DIR/source"

  # ── Core security (always, language-agnostic) ──
  local cfg="p/security-audit p/owasp-top-ten p/cwe-top-25 p/secrets p/trailofbits"

  # ── JavaScript / TypeScript / Node.js ──
  if [[ -f "$src/package.json" ]] || \
     find "$src" -maxdepth 4 \( -name "*.js" -o -name "*.ts" -o -name "*.jsx" -o -name "*.tsx" \) \
       -not -path "*/node_modules/*" 2>/dev/null | grep -q .; then
    cfg="$cfg p/javascript p/typescript p/nodejs p/eslint-plugin-security p/jwt"
    if [[ -f "$src/package.json" ]]; then
      grep -qE '"react"|"next"|"preact"' "$src/package.json" 2>/dev/null && cfg="$cfg p/react"
      grep -q '"express"'               "$src/package.json" 2>/dev/null && cfg="$cfg p/express"
    fi
    log_info "  → detected: JavaScript / TypeScript / Node.js" >&2
  fi

  # ── Python ──
  if [[ -f "$src/requirements.txt" ]] || [[ -f "$src/setup.py" ]] || \
     [[ -f "$src/pyproject.toml" ]] || \
     find "$src" -maxdepth 4 -name "*.py" -not -path "*/.venv/*" 2>/dev/null | grep -q .; then
    cfg="$cfg p/python"
    [[ -f "$src/manage.py" ]] && cfg="$cfg p/django" && log_info "  → detected: Django" >&2
    { [[ -f "$src/requirements.txt" ]] && grep -qi "flask" "$src/requirements.txt" 2>/dev/null; } \
      && cfg="$cfg p/flask" && log_info "  → detected: Flask" >&2
    log_info "  → detected: Python" >&2
  fi

  # ── Go ──
  if [[ -f "$src/go.mod" ]] || \
     find "$src" -maxdepth 3 -name "*.go" 2>/dev/null | grep -q .; then
    cfg="$cfg p/golang"
    log_info "  → detected: Go" >&2
  fi

  # ── Java / Kotlin ──
  if [[ -f "$src/pom.xml" ]] || [[ -f "$src/build.gradle" ]] || [[ -f "$src/build.gradle.kts" ]]; then
    cfg="$cfg p/java"
    find "$src" -maxdepth 4 -name "*.kt" 2>/dev/null | grep -q . && cfg="$cfg p/kotlin"
    log_info "  → detected: Java / Kotlin" >&2
  fi

  # ── Ruby ──
  if [[ -f "$src/Gemfile" ]] || \
     find "$src" -maxdepth 3 -name "*.rb" 2>/dev/null | grep -q .; then
    cfg="$cfg p/ruby"
    log_info "  → detected: Ruby" >&2
  fi

  # ── PHP ──
  if [[ -f "$src/composer.json" ]] || \
     find "$src" -maxdepth 3 -name "*.php" 2>/dev/null | grep -q .; then
    cfg="$cfg p/php"
    log_info "  → detected: PHP" >&2
  fi

  # ── Rust ──
  if [[ -f "$src/Cargo.toml" ]]; then
    cfg="$cfg p/rust"
    log_info "  → detected: Rust" >&2
  fi

  # ── C / C++ ──
  if find "$src" -maxdepth 4 \( -name "*.c" -o -name "*.cpp" -o -name "*.h" -o -name "*.cc" \) \
       2>/dev/null | grep -q .; then
    cfg="$cfg p/c"
    log_info "  → detected: C / C++" >&2
  fi

  # ── Terraform ──
  if find "$src" -maxdepth 5 -name "*.tf" 2>/dev/null | grep -q .; then
    cfg="$cfg p/terraform"
    log_info "  → detected: Terraform" >&2
  fi

  # ── Kubernetes manifests ──
  if [[ -n $(find "$src" -maxdepth 5 -type f \( -name "*.yaml" -o -name "*.yml" \) \
       -exec grep -l "^apiVersion:" {} + 2>/dev/null) ]]; then
    cfg="$cfg p/kubernetes"
    log_info "  → detected: Kubernetes" >&2
  fi

  echo "$cfg"
}

_semgrep_container() {
  local mounts=(--rm)
  if [[ -n "${SEMGREP_RULES_DIR:-}" ]]; then mounts+=(-v "$SEMGREP_RULES_DIR:/rules:ro"); fi
  run_container "${mounts[@]}" "$@"
}

# The original tree is read-only. Only temporary workflow copies are created
# under /src inside the second container. Reuse the same image and arguments.
_semgrep_workflow_retry() {
  local out=$1 retry="$LOG_DIR/semgrep_retry.json" log="$LOG_DIR/semgrep.log"
  shift
  log_info 'Rechecking GitHub Actions run steps with the affected Bash rules'
  printf '\nWorkflow recheck\n' >> "$log"
  _semgrep_container -v "$WORK_DIR/source:/original:ro" -v "$out:/original.json:ro" \
    -v "$SCRIPT_DIR/lib/scanners/semgrep_workflow.py:/retry.py:ro" \
    "$SEMGREP_IMAGE" python3 -I /retry.py "$@" > "$retry" 2>> "$log" || return 1
  jq -e -L "$SCRIPT_DIR/lib" --slurpfile retry "$retry" '
    include "semgrep";
    select($retry | length == 1) | merge_workflow_retry($retry[0])
  ' "$out" > "$out.tmp" 2>> "$log" || { rm -f "$out.tmp"; return 1; }
  cp "$out" "$RAW_DIR/semgrep_original.json" &&
    mv "$retry" "$RAW_DIR/semgrep_retry.json" &&
    mv "$out.tmp" "$out"
}

# A failed or truncated attempt must not overwrite an earlier valid result.
_semgrep_attempt() {
  local out=$1 log="$LOG_DIR/semgrep.log" ec=0
  shift
  local excludes=(--exclude 'Dockerfile*' --exclude '*.dockerfile' --exclude test
    --exclude tests --exclude __tests__ --exclude spec --exclude vendor
    --exclude node_modules --exclude third_party --exclude fixtures
    --exclude mocks --exclude testdata)
  # Skip dedicated workflow metadata at source. Do not ignore generic
  # directories named "ci" below application paths such as src/ci/.
  if [[ "${PROFILE:-}" == oss-assessment ]]; then
    excludes+=(--exclude '.github/workflows/**' --exclude '.github/actions/**'
      --exclude '.gitlab/ci/**' --exclude '.gitlab-ci.yml' --exclude '.circleci/**')
  fi
  # Bash 3.2 treats expansion of an empty array as unset under set -u.
  if (( ${#CFG_SEMGREP_EXCLUDES[@]} )); then
    local excl
    for excl in "${CFG_SEMGREP_EXCLUDES[@]}"; do
      excludes+=(--exclude "$excl")
    done
  fi
  if [[ "${STRICT_POLICY:-false}" == true ]]; then excludes+=(--disable-nosem); fi
  local args=("$@" --json "${excludes[@]}" /src)
  _semgrep_container -v "$WORK_DIR/source:/src:ro" "$SEMGREP_IMAGE" \
    semgrep scan "${args[@]}" >"$out" 2>>"$log" || ec=$?
  # jq variables in the filter are supplied by --argjson.
  # shellcheck disable=SC2016
  if (( ec > 1 )) || ! jq -es -L "$SCRIPT_DIR/lib" --argjson exit_code "$ec" '
      include "semgrep";
      if length != 1 then error("Expected one Semgrep response") else .[0] end |
      if (.skipped_rules // []) == [] and (.results | semgrep_results_valid) and (.errors == null or (.errors|type) == "array")
        and ((.results | length) > 0 or ($exit_code == 0 and
          ((.errors | length) == 0 or any(.errors[]; partial_parse))))
      then {
        results: (.results | semgrep_dedup),
        errors: (.errors // []),
        paths: (if (.paths.scanned|type) == "array" then {scanned:.paths.scanned} else null end)
      }
      else error("Invalid or incomplete Semgrep response") end
    ' "$out" >"$out.tmp" 2>>"$log" ||
     ! mv "$out.tmp" "$out"; then
    if [[ -f "$out.tmp" ]]; then rm "$out.tmp"; fi
    _scanner_error Semgrep "$ec" "$out"
    return 1
  fi
  if (( ec == 0 )) && jq -e -L "$SCRIPT_DIR/lib" '
      include "semgrep";
      (.errors|length) > 0 and all(.errors[]; partial_parse and
        (.path | startswith("/src/.github/workflows/")) and
        (.message | contains("as Bash for metavariable-pattern")))
    ' "$out" >/dev/null 2>>"$log"; then
    _semgrep_workflow_retry "$out" "${args[@]}" ||
      log_warn 'Workflow recheck incomplete. Retaining the original Semgrep diagnostics.'
  fi
  SEMGREP_FINDINGS=$(jq -er '.results | length' "$out" 2>>"$log") || return 1
  # Keep the effective rules and exclusions even if a later fallback fails.
  SEMGREP_SCAN_ARGS=("${args[@]}")
}

# Semgrep creates Git worktrees and resets the index to compare revisions.
# Give it a disposable clone, never write access to the shared checkout.
_semgrep_diff() {
  local log="$LOG_DIR/semgrep_diff.log" response="$LOG_DIR/semgrep_diff.json"
  local out="$RAW_DIR/semgrep_diff.json"
  log_info "Checking Semgrep findings introduced since $BASELINE_COMMIT"
  # Both scripts receive their arguments as data, outside the script text.
  # shellcheck disable=SC2016
  if ! _semgrep_container -v "$WORK_DIR/source:/original:ro" "$SEMGREP_IMAGE" \
      sh -ec '
        git clone --quiet --no-hardlinks /original /src
        cd /src
        exec semgrep scan "$@"
      ' -- "--baseline-commit=$BASELINE_COMMIT" "${SEMGREP_SCAN_ARGS[@]}" \
      >"$response" 2>>"$log" ||
     ! jq -es -L "$SCRIPT_DIR/lib" --arg base "$BASELINE_COMMIT" '
      include "semgrep";
      if length != 1 then error("Expected one Semgrep comparison") else .[0] end |
      if .errors == [] and (.skipped_rules // []) == [] and (.results | semgrep_results_valid)
        and (.paths.scanned | type == "array" and all(.[]; type == "string" and length > 0))
      then {baseline_commit:$base, results:(.results | semgrep_dedup), errors, paths:{scanned:.paths.scanned}}
      else error("Incomplete Semgrep comparison") end
    ' "$response" >"$response.tmp" 2>>"$log" ||
     ! mv "$response.tmp" "$out"; then
    return 1
  fi
  rm -f "$response"
}

run_semgrep() {
  log_section "Semgrep — Static Code Analysis"
  local out="$RAW_DIR/semgrep.json"
  local valid=false
  local -a SEMGREP_SCAN_ARGS
  # Used by scan_job even if the primary run fails before comparison.
  if [[ -n "${BASELINE_COMMIT:-}" ]]; then SEMGREP_DIFF_REASON=full_incomplete; fi

  # Both passes must apply the same policy. Reject project-side ignore
  # files in strict mode rather than modifying the tree used for comparison.
  if [[ "${STRICT_POLICY:-false}" == true ]] &&
     [[ -n "$(find "$WORK_DIR/source" -name .semgrepignore -print -quit)" ]]; then
    log_warn 'Untrusted .semgrepignore is forbidden by --strict-policy'
    # shellcheck disable=SC2034
    SEMGREP_STATUS=error SEMGREP_REASON=untrusted_ignore
    return 0
  fi
  if [[ -n "${SEMGREP_RULES_DIR:-}" ]]; then
    log_info 'Using only the supplied local Semgrep rules'
    if _semgrep_attempt "$out" --config=/rules --metrics=off --disable-version-check --no-rewrite-rule-ids; then
      valid=true
    fi
  elif [[ "${OFFLINE:-false}" != true ]]; then
    # Keep the optional p/default verification for empty but valid results.
    # Only the auto configuration requires metrics.
    log_info "Trying Semgrep auto-config"
    if _semgrep_attempt "$out" --config=auto; then
      valid=true
    else
      local cfgs c
      cfgs=$(_semgrep_configs)
      local configs=(--metrics=off)
      for c in $cfgs; do configs+=("--config=$c"); done
      log_info "Trying language rulesets: $cfgs"
      if _semgrep_attempt "$out" "${configs[@]}"; then valid=true; fi
    fi

    if [[ "$valid" != true ]] || jq -e '
        .results == [] and .errors == [] and .workflow_retry == null
      ' "$out" >/dev/null; then
      local secondary="$RAW_DIR/semgrep_default.json"
      log_info "Checking p/default"
      if _semgrep_attempt "$secondary" --config=p/default --metrics=off; then
        # The earlier result, when present, contained no findings or errors.
        mv "$secondary" "$out"
        valid=true
      fi
    fi
  fi
  if [[ "$valid" != true ]]; then
    log_warn "Semgrep produced no usable output — see logs/semgrep.log"
    SEMGREP_STATUS=error
    return 0
  fi

  # The report model applies exclusions and severity thresholds exactly once.
  SEMGREP_STATUS=pass
  log_info "Semgrep execution $SEMGREP_STATUS: $SEMGREP_FINDINGS distinct locations before filtering"
  # An empty diff is valid, but an empty or incomplete primary scan cannot
  # establish that no findings were introduced.
  if [[ -n "${BASELINE_COMMIT:-}" ]] && jq -e '
      .errors == [] and (.paths.scanned | length) > 0
    ' "$out" >/dev/null; then
    if _semgrep_diff; then
      SEMGREP_DIFF_REASON=''
    else
      SEMGREP_DIFF_REASON=diff_failed
    fi
  fi
  if [[ -n "${BASELINE_COMMIT:-}" && -n "$SEMGREP_DIFF_REASON" ]]; then
    log_warn "Semgrep comparison unavailable ($SEMGREP_DIFF_REASON). See logs/semgrep*.log."
  fi
}
