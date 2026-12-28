#!/usr/bin/env bash
_has_dep_manifests() {
  local src="${SCA_DIR:-$WORK_DIR/source}" manifest
  for manifest in package.json requirements.txt pyproject.toml setup.py go.mod Gemfile \
      pom.xml build.gradle build.gradle.kts composer.json Cargo.toml; do
    [[ -f "$src/$manifest" ]] && return 0
  done
  return 1
}

run_grype() {
  if [[ "$RUN_GRYPE" != true ]]; then
    GRYPE_STATUS=skipped
    return 0
  fi
  log_section "Grype — CVE Scan"
  local out="$RAW_DIR/grype.json" log="$LOG_DIR/grype.log" ec=0 counts
  local target package_source
  # The pinned image defaults to /.cache. Set the path explicitly so the
  # database actually lands on the named volume, regardless of HOME.
  local mounts=(-v "$RAW_DIR:/reports" -e GRYPE_DB_CACHE_DIR=/grype-db -e GRYPE_CHECK_FOR_APP_UPDATE=false)
  if [[ "$OFFLINE" == true ]]; then
    mounts+=(-v "$GRYPE_DB:/grype-db:ro" -e GRYPE_DB_AUTO_UPDATE=false)
  else
    mounts+=(-v "$GRYPE_DB:/grype-db")
  fi
  if [[ "$RUN_SBOM" == true && "${SYFT_STATUS:-skipped}" == pass && -s "$RAW_DIR/sbom.syft.json" ]]; then
    target=sbom:/reports/sbom.syft.json
    package_source=sbom_catalog
  else
    if [[ "$RUN_SBOM" == true ]]; then
      log_warn "Syft SBOM unavailable — Grype falling back to directory mode"
    fi
    mounts+=(-v "${SCA_DIR:-$WORK_DIR/source}:/target:ro")
    target=dir:/target
    package_source=match_proxy
  fi
  CONTAINER_TIMEOUT=600 run_container --rm "${mounts[@]}" "$GRYPE_IMAGE" "$target" \
    --output json --file /reports/grype.json --quiet 2>>"$log" || ec=$?

  # The quoted filter uses jq variables.
  # shellcheck disable=SC2016
  if [[ $ec != 0 ]] || ! counts=$(_scanner_json "$out" '
      if (.matches | type) != "array" then error("Expected matches array") else . end |
      (reduce .matches[] as $m ({};
        if ($m.vulnerability.id | identifier) and ($m.artifact.name | identifier)
           and ($m.vulnerability.severity | identifier) and (($m.artifact.version // "") | type == "string")
        then .[$m.vulnerability.severity | ascii_upcase] += 1
        else error("Invalid Grype match") end
      )) as $n |
      (if $package_source == "sbom_catalog" then $catalog_count
       else [.matches[].artifact | {name, version}] | unique | length end) as $packages |
      (try (.descriptor.db.status.built | sub("\\.[0-9]+Z$";"Z") | fromdateiso8601 |
        (now - .) / 86400 | floor) catch -1) as $age |
      [$n.CRITICAL, $n.HIGH, $n.MEDIUM, $n.LOW, $packages, $age] | map(. // 0) | @tsv
    ' --arg package_source "$package_source" --argjson catalog_count "${SYFT_PKG_COUNT:-0}" 2>>"$log"); then
    GRYPE_STATUS=error
    _scanner_error Grype "$ec" "$out"
    return
  fi
  read -r GRYPE_CRITICAL GRYPE_HIGH GRYPE_MEDIUM GRYPE_LOW GRYPE_PKG_COUNT GRYPE_DB_AGE_DAYS <<< "$counts"
  DEP_MANIFESTS_PRESENT=false
  if _has_dep_manifests; then DEP_MANIFESTS_PRESENT=true; fi
  if (( GRYPE_CRITICAL )); then
    GRYPE_STATUS=fail
  elif (( GRYPE_HIGH )); then
    GRYPE_STATUS=warn
  else
    GRYPE_STATUS=pass
  fi
  log_info "Grype $GRYPE_STATUS: critical=$GRYPE_CRITICAL high=$GRYPE_HIGH medium=$GRYPE_MEDIUM low=$GRYPE_LOW"
  log_info "Packages: $GRYPE_PKG_COUNT ($package_source), DB age: $GRYPE_DB_AGE_DAYS days, manifests: $DEP_MANIFESTS_PRESENT"
}
