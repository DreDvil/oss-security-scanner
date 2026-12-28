#!/usr/bin/env bash
# Release evidence is supplied by the operator. Never look for policies inside
# the checkout or allow the target to turn publisher verification off.
generator_json() {
  local build=/dev/null base=''
  if [[ -s "$SCRIPT_DIR/lib/build.json" ]]; then
    build=$SCRIPT_DIR/lib/build.json
  elif [[ -e "$SCRIPT_DIR/.git" ]]; then
    base=$(git -C "$SCRIPT_DIR" rev-parse --verify HEAD 2>/dev/null || true)
  fi
  jq -cn --arg version "$SCANNER_VERSION" --arg commit "$base" --slurpfile b "$build" '
    {name:"OSS Assessment",version:$version,
     base_commit:($b[0].base_commit // (if $commit=="" then null else $commit end)),
     source_sha256:$b[0].source_sha256}'
}

prepare_release_inputs() {
  if [[ -n "$VEX_FILE" ]]; then
    python3 -IB "$SCRIPT_DIR/lib/release.py" vex "$VEX_FILE" "$SCAN_DATE" > "$WORK_DIR/vex.json" ||
      die 'Invalid OpenVEX policy'
  fi
  if [[ -n "$TRUST_POLICY" ]]; then
    local mode=''
    if [[ "$OFFLINE" == true ]]; then mode=--offline; fi
    python3 -IB "$SCRIPT_DIR/lib/trust.py" --policy "$TRUST_POLICY" \
      --artifact "$SCA_DIR/$ARTIFACT_NAME" --repo "$TARGET" --commit "$COMMIT" \
      --ref "${TARGET_REF:-HEAD}" ${mode:+"$mode"} > "$WORK_DIR/trust.json" ||
      die 'Cannot evaluate publisher evidence'
    jq -es 'length==1 and (.[0].status|IN("failed","verified","unavailable"))' \
      "$WORK_DIR/trust.json" >/dev/null || die 'Missing publisher verification result'
  fi
}

finalize_release() {
  local model=$1
  python3 -IB "$SCRIPT_DIR/lib/release.py" metadata "$model" "${HISTORY_DIR:-$REPORTS_ROOT}" "$COMPARE_DIR" \
    > "$WORK_DIR/release.json"
  jq -e -L "$SCRIPT_DIR/lib" --argjson generator "$(generator_json)" --slurpfile metadata "$WORK_DIR/release.json" '
    include "verdict";
    .generator=$generator | .history=$metadata[0].history |
    .assessment += $metadata[0].assessment | refresh_decision
  ' "$model" > "$WORK_DIR/complete.json"
  mv "$WORK_DIR/complete.json" "$model"
}
