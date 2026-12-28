#!/usr/bin/env bash
run_trivy() {
  log_section "Trivy — Dependency & Secret Scan"
  mkdir "$WORK_DIR/trivy"
  local out="$WORK_DIR/trivy/trivy_fs.json" log="$LOG_DIR/trivy.log" ec=0 counts
  local db="$TRIVY_DB:/root/.cache/trivy" flags=(--quiet --disable-telemetry --skip-version-check)
  local mode=fs
  if [[ -n "${ARTIFACT_SHA256:-}" ]]; then mode=rootfs; fi
  if [[ "$OFFLINE" == true ]]; then
    db="$db:ro"
    flags+=(--offline-scan --skip-db-update --skip-java-db-update --skip-check-update)
  fi
  CONTAINER_TIMEOUT=600 run_container --rm \
    -v "${SCA_DIR:-$WORK_DIR/source}:/target:ro" \
    -v "$WORK_DIR/trivy:/reports" \
    -v "$db" \
    "$TRIVY_IMAGE" "$mode" --format json --output /reports/trivy_fs.json \
      --scanners vuln,secret,misconfig --list-all-pkgs "${flags[@]}" /target 2>>"$log" || ec=$?

  # Trivy uses its default zero exit for findings. Any other exit indicates
  # an operational error, even if a partial output file was already written.
  # The quoted filter uses jq variables.
  # shellcheck disable=SC2016
  if [[ $ec != 0 ]] || ! counts=$(_scanner_json "$out" '
      # Trivy omits Results on an empty filesystem. Only accept that form
      # with the schema and identifying fields of a real filesystem report.
      if (has("Results") | not) and .SchemaVersion == 2 and (.ArtifactType | IN("filesystem","repository"))
        and (.ArtifactName | identifier) and (.ReportID | identifier) then .Results = []
      elif (.Results | type) != "array" then error("Expected Results array") else . end |
      reduce .Results[] as $r ({};
        if ($r | type) != "object" or
           ([$r.Vulnerabilities, $r.Secrets, $r.Packages, $r.Misconfigurations] | all(optional_array) | not)
        then error("Invalid Trivy result") else . end |
        .secrets += ($r.Secrets | length) |
        .packages += ($r.Packages | length) |
        if any($r.Secrets[]?; type != "object") then error("Invalid Trivy secret") else . end |
        reduce $r.Vulnerabilities[]? as $v (.;
          if ($v.VulnerabilityID | identifier) and ($v.PkgName | identifier) and ($v.Severity | identifier)
             and (($v.InstalledVersion // "") | type == "string")
          then .vulns[$v.Severity | ascii_upcase] += 1
          else error("Invalid Trivy vulnerability") end
        ) |
        reduce $r.Misconfigurations[]? as $m (.;
          if ($m.Severity | identifier | not) then error("Invalid Trivy misconfiguration")
          elif ($m.Status // "FAIL") == "FAIL" then .configs[$m.Severity | ascii_upcase] += 1
          else . end
        )
      ) |
      [.vulns.CRITICAL, .vulns.HIGH, .vulns.MEDIUM, .vulns.LOW, .secrets, .packages,
       .configs.CRITICAL, .configs.HIGH] | map(. // 0) | @tsv
    ' 2>>"$log"); then
    TRIVY_STATUS=error
    _scanner_error Trivy "$ec" /dev/null
    return
  fi
  read -r TRIVY_CRITICAL TRIVY_HIGH TRIVY_MEDIUM TRIVY_LOW TRIVY_SECRETS TRIVY_PKG_COUNT \
    TRIVY_MISCONFIG_CRITICAL TRIVY_MISCONFIG_HIGH <<< "$counts"
  if (( TRIVY_CRITICAL || TRIVY_SECRETS || TRIVY_MISCONFIG_CRITICAL )); then
    TRIVY_STATUS=fail
  elif (( TRIVY_HIGH || TRIVY_MISCONFIG_HIGH )); then
    TRIVY_STATUS=warn
  else
    TRIVY_STATUS=pass
  fi
  # Drop snippets, commit metadata and local clone paths even in the retained
  # evidence. Only fields needed for verification and redacted triage remain.
  if ! jq 'del(.Metadata.RepoURL,.Metadata.Author,.Metadata.Committer,.Metadata.CommitMsg)
      | (.Results[]?.Secrets[]?) |= {RuleID,Category,Severity,Title,StartLine,EndLine}' \
      "$out" > "$out.tmp" || ! mv "$out.tmp" "$RAW_DIR/trivy_fs.json"; then
    rm -f "$out" "$out.tmp"
    TRIVY_STATUS=error
    return
  fi
  # Never copy secret match text into terminal output or logs.
  log_info "Trivy $TRIVY_STATUS: packages=$TRIVY_PKG_COUNT critical=$TRIVY_CRITICAL high=$TRIVY_HIGH medium=$TRIVY_MEDIUM low=$TRIVY_LOW secrets=$TRIVY_SECRETS"
}
