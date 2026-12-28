#!/usr/bin/env bash
run_syft() {
  log_section "Syft — SBOM Generation"
  local out="$RAW_DIR/sbom.syft.json" log="$LOG_DIR/syft.log" ec=0
  CONTAINER_TIMEOUT=300 run_container --rm -e SYFT_CHECK_FOR_APP_UPDATE=false \
    -v "${SCA_DIR:-$WORK_DIR/source}:/target:ro" \
    -v "$RAW_DIR:/reports" \
    "$SYFT_IMAGE" dir:/target -o syft-json=/reports/sbom.syft.json --quiet \
    2>>"$log" || ec=$?

  # An empty array is a valid inventory. Missing or partial inventories must
  # not be advertised as available or passed into Grype.
  if [[ $ec != 0 ]] || ! SYFT_PKG_COUNT=$(_scanner_json "$out" '
      if (.artifacts | type) == "array" and all(.artifacts[]; .name | identifier)
      then .artifacts | length else error("Invalid Syft artifacts") end
    ' 2>>"$log"); then
    SYFT_PKG_COUNT=0
    SYFT_STATUS=error
    _scanner_error Syft "$ec" "$out"
    return
  fi
  SYFT_STATUS=pass
  log_info "Syft $SYFT_STATUS: cataloged $SYFT_PKG_COUNT packages"
}
