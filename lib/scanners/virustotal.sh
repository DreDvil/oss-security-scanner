#!/usr/bin/env bash
# Only ask for file-level fields used in the report. Nested objects can
# otherwise introduce additional hashes and sizes from inside the archive.
VT_FIELDS='_id,sha256,sha1,md5,size,type_description,meaningful_name,last_analysis_date,last_analysis_stats'

_vt_matches_archive() {
  awk -v sha="$1" '
    { sub(/^[[:space:]]*-[[:space:]]+/, "") }
    $1 == "sha256:" || $1 == "_id:" {
      gsub(/["\047]/, "", $2)
      if (tolower($2) != tolower(sha)) mismatch = 1
      seen = 1
    }
    END { exit (!seen || mismatch) }
  '
}

ensure_vt_image() {
  [[ -n "${VT_API_KEY:-}" ]] || return 0
  if docker image inspect "$VT_IMAGE_LOCAL" &>/dev/null; then
    return 0
  fi
  local dockerfile="$SCRIPT_DIR/docker/Dockerfile.vt"
  log_info "Building vt-cli image"
  if [[ ! -f "$dockerfile" ]] ||
     ! docker build -t "$VT_IMAGE_LOCAL" -f "$dockerfile" "$SCRIPT_DIR/docker" >>"$LOG_DIR/vt-build.log" 2>&1 ||
     ! docker image inspect "$VT_IMAGE_LOCAL" &>/dev/null; then
    log_error "vt-cli image build failed — see logs/vt-build.log"
    VT_STATUS=error
    return 1
  fi
}

# Parse exact keys within the last_analysis_stats block. In particular,
# confirmed-timeout and timeout are different fields.
_vt_stat() {
  awk -v field="$1" '
    $1 == "last_analysis_stats:" {
      indent = index($0, $1)
      active = 1
      next
    }
    active && NF && index($0, $1) <= indent { active = 0 }
    active && $1 ~ /^(malicious|harmless|suspicious|undetected|timeout|type-unsupported|failure|confirmed-timeout):$/ {
      if ($2 !~ /^[0-9]+$/) { invalid = 1; exit }
      values[$1] = $2 + 0
    }
    END {
      if (invalid) exit 1
      if (field == "summary") {
        if (!("malicious:" in values)) exit 1
        for (key in values) total += values[key]
        evaluated = values["malicious:"] + values["harmless:"] + values["suspicious:"] + values["undetected:"]
        print values["malicious:"], total, evaluated
      } else if ((field ":") in values) print values[field ":"]
    }
  '
}

_vt_lookup() {
  # Retry only read-only requests on transient connection failures. Never
  # replay an upload or interpret a timeout as an unknown file.
  local attempt ec response log="$VT_CFG_DIR/lookup.log"
  for attempt in 1 2 3; do
    ec=0
    response=$(timeout 60 docker run --rm -v "$VT_CFG_DIR/vt.toml:/root/.vt.toml:ro" \
      "$VT_IMAGE_LOCAL" file --silent --include "$VT_FIELDS" "$1" 2>"$log") || ec=$?
    if [[ $ec != 124 ]] && ! grep -qiE 'handshake timeout|i/o timeout|connection reset|unexpected EOF|context deadline exceeded' "$log"; then
      printf '%s\n' "$response"
      return "$ec"
    fi
    if (( attempt < 3 )); then sleep "$attempt"; fi
  done
  return 124
}

run_virustotal() {
  log_section "VirusTotal — Malware Scan (vt-cli)"
  if [[ -z "${VT_API_KEY:-}" ]]; then
    VT_STATUS=skipped
    log_info "VT_API_KEY not set — skipping VirusTotal"
    return 0
  fi
  VT_STATUS=error
  VT_UPLOAD_ATTEMPTED=false
  VT_REASON=''
  VT_SHA256=''
  ensure_vt_image || return 0

  local archive="$WORK_DIR/source.tar.gz" size sha256=${1:-} vt_out counts ec=0
  if [[ -n "$sha256" ]]; then
    # A refresh has only the recorded identity, never an uploadable file.
    VT_LOOKUP_ONLY=true
  else
    # Archive only committed files. Clone metadata varies across runs and
    # may include local Git configuration. Never include it in a submission.
    if ! git -C "$WORK_DIR/source" archive --format=tar.gz --prefix=source/ HEAD \
         >"$archive" 2>>"$LOG_DIR/vt.log"; then
      log_error "Could not create source archive for VirusTotal"
      return 0
    fi
    size=$(wc -c < "$archive")
    if [[ "${VT_UPLOAD:-false}" == true && "$size" -gt 671088640 ]]; then
      log_warn "Archive exceeds VirusTotal upload limit"
      VT_STATUS=skipped_too_large
      return 0
    fi
    sha256=$(sha256sum "$archive" 2>/dev/null | awk '{print $1}' \
             || shasum -a 256 "$archive" 2>/dev/null | awk '{print $1}' \
             || openssl dgst -sha256 "$archive" 2>/dev/null | awk '{print $NF}' \
             || true)
  fi
  if [[ ! "$sha256" =~ ^[a-fA-F0-9]{64}$ ]]; then
    log_error "Could not compute the VirusTotal archive checksum"
    return 0
  fi

  VT_SHA256=$sha256
  # Keep the credential outside both the source archive and report. The
  # parent removes WORK_DIR even if this worker is interrupted.
  VT_CFG_DIR=$(mktemp -d "$WORK_DIR/vt_cfg.XXXXXXXX")
  (umask 077; printf 'apikey = "%s"\n' "$VT_API_KEY" > "$VT_CFG_DIR/vt.toml")

  # API diagnostics may contain credentials. Do not copy raw errors to logs.
  vt_out=$(_vt_lookup "$sha256") || ec=$?
  if (( ec <= 1 )) && ! grep -q 'last_analysis_stats:' <<< "$vt_out" &&
      grep -qiE "^(File ['\"]?${sha256}['\"]? not found[.]?|([Ii]tem)?NotFoundError(:.*)?|404( Not Found)?)$" \
        "$VT_CFG_DIR/lookup.log" - <<< "$vt_out"; then
    if [[ "${VT_UPLOAD:-false}" != true || "${VT_LOOKUP_ONLY:-true}" != false ]]; then
      log_warn 'Archive unknown to VirusTotal. Upload disabled.'
      VT_STATUS=inconclusive
      VT_REASON=hash_not_found
    else
      log_info "Archive absent from VirusTotal — uploading and waiting for analysis"
      ec=0
      VT_UPLOAD_ATTEMPTED=true
      # --wait returns the completed file object. Only query again when
      # the CLI did not return the analysis, never retry the submission.
      vt_out=$(timeout 300 docker run --rm \
        -v "$archive:/work/source.tar.gz:ro" \
        -v "$VT_CFG_DIR/vt.toml:/root/.vt.toml:ro" "$VT_IMAGE_LOCAL" \
        scan file --wait --silent --include "$VT_FIELDS" /work/source.tar.gz 2>/dev/null) || ec=$?
      if [[ $ec == 124 ]] || { [[ $ec == 0 ]] && ! grep -q 'last_analysis_stats:' <<< "$vt_out"; }; then
        ec=0
        vt_out=$(_vt_lookup "$sha256") || ec=$?
      fi
    fi
  fi
  # Retain only the failure category, never the API client's error text.
  if [[ $ec != 0 && "$VT_UPLOAD_ATTEMPTED" == false ]] &&
      grep -qiE 'TLS handshake timeout|tls:|x509:' "$VT_CFG_DIR/lookup.log"; then
    VT_REASON=vt_tls
  fi
  rm -f "$VT_CFG_DIR/vt.toml" "$VT_CFG_DIR/lookup.log"
  rmdir "$VT_CFG_DIR"
  VT_CFG_DIR=""
  if [[ "$VT_STATUS" == inconclusive ]]; then return 0; fi
  if [[ "$VT_REASON" == vt_tls ]]; then
    log_error "TLS connection to VirusTotal failed before upload. Check the network route and certificate trust."
    return 0
  fi
  if [[ $ec == 124 ]]; then
    VT_REASON=vt_timeout
    log_error "VirusTotal request timed out. Upload attempted: $VT_UPLOAD_ATTEMPTED"
    return 0
  fi

  if [[ $ec != 0 ]] || ! counts=$(_vt_stat summary <<< "$vt_out"); then
    log_error "VirusTotal analysis unavailable or incomplete (exit code $ec)"
    return 0
  fi
  if ! _vt_matches_archive "$sha256" <<< "$vt_out"; then
    VT_REASON=vt_identity
    log_error "VirusTotal response does not identify this archive"
    return 0
  fi
  read -r VT_MALICIOUS VT_TOTAL VT_EVALUATED <<< "$counts"
  # A registered file may have all-zero counters while analysis is queued.
  # Retain this evidence without reporting the archive as clean.
  if (( VT_TOTAL == 0 )) && ! grep -qE '^[[:space:]]*last_analysis_date:' <<< "$vt_out"; then
    VT_REASON=vt_pending
    VT_STATUS=inconclusive
    printf '%s\n' "$vt_out" > "$RAW_DIR/virustotal.txt"
    log_warn 'VirusTotal has the archive but no engine results yet'
    return 0
  fi
  if (( VT_EVALUATED == 0 )); then
    log_error "VirusTotal response contains no engine results"
    return 0
  fi
  printf '%s\n' "$vt_out" > "$RAW_DIR/virustotal.txt"
  if (( VT_MALICIOUS )); then
    VT_STATUS=fail
  else
    VT_STATUS=pass
  fi
  log_info "VirusTotal $VT_STATUS: $VT_MALICIOUS/$VT_EVALUATED engines flagged the archive"
}
