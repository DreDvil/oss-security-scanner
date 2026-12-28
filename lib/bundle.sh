#!/usr/bin/env bash
# Shared by check.sh and the maintenance command. Bundle contents are data.
_bundle_files() {
  command -v python3 >/dev/null || {
    echo 'Local policy and bundles require Python 3.8+' >&2
    return 1
  }
  python3 -I "$SCRIPT_DIR/lib/bundle.py" "$@"
}

rules_digest() {
  [[ "$1" != *:* ]] || { echo 'A rules directory cannot contain ":"' >&2; return 1; }
  _bundle_files rules "$1"
}

configure_bundle() {
  local directory=${1:-}
  TRIVY_DB='trivy-db-cache'
  GRYPE_DB='grype-db-cache'
  SEMGREP_RULES_DIR=${SEMGREP_RULES_DIR:-}
  BUNDLE_ID=''
  BUNDLE_SHA256=''
  [[ -n "$directory" ]] || return 0
  if [[ -n "$SEMGREP_RULES_DIR" ]]; then
    echo 'Choose either --bundle or --rules-dir' >&2
    return 1
  fi
  # Resolve once so an atomic promotion cannot mix revisions during one job.
  if [[ -L "$directory/current" ]]; then directory=$directory/current; fi
  directory=$(cd -P -- "$directory" && pwd -P) || return 1
  [[ "$directory" != *:* ]] || { echo 'A bundle directory cannot contain ":"' >&2; return 1; }
  # Consumed by the report builder.
  # shellcheck disable=SC2034
  BUNDLE_SHA256=$(_bundle_files verify "$directory" "${BUNDLE_EXPECTED_SHA256:-}") || return 1
  # Registry paths may differ between the maintenance and scanning networks.
  jq -e --arg trivy "${TRIVY_IMAGE##*@}" --arg grype "${GRYPE_IMAGE##*@}" \
    --arg semgrep "${SEMGREP_IMAGE##*@}" '
      (.images.trivy   | split("@") | last) == $trivy and
      (.images.grype   | split("@") | last) == $grype and
      (.images.semgrep | split("@") | last) == $semgrep
    ' "$directory/manifest.json" >/dev/null || {
    echo 'Bundle image digests differ from lib/images.sh. Rebuild the bundle or use matching images.' >&2
    return 1
  }
  # shellcheck disable=SC2034
  BUNDLE_ID=$(jq -er '.id' "$directory/manifest.json") || return 1
  TRIVY_DB=$directory/trivy
  GRYPE_DB=$directory/grype
  SEMGREP_RULES_DIR=$directory/rules
}

# Use the actual build timestamp, never a filesystem mtime or a download date.
# Even an expired Grype DB may return a useful JSON status with a nonzero exit.
_db_metadata() {
  local kind=$1 cache=$2 image=$3 data='' rc=0
  local missing='{"built_at":null,"age_hours":null,"status":"missing"}'
  local unknown='{"built_at":null,"age_hours":null,"status":"unknown"}'
  if [[ "$cache" == /* ]]; then
    [[ -d "$cache" ]] || { echo "$missing"; return; }
  elif ! docker volume inspect "$cache" >/dev/null 2>&1; then
    echo "$missing"
    return
  fi
  local args=(--rm --network none --pull=never -v "$cache:/db:ro")
  if [[ "$kind" == trivy ]]; then
    data=$(timeout 30 docker run "${args[@]}" --entrypoint sh "$image" -c \
      'test -s /db/db/trivy.db && cat /db/db/metadata.json' 2>/dev/null) || rc=$?
  else
    data=$(timeout 60 docker run "${args[@]}" -e GRYPE_DB_CACHE_DIR=/db \
      -e GRYPE_DB_AUTO_UPDATE=false -e GRYPE_CHECK_FOR_APP_UPDATE=false \
      "$image" db status -o json 2>/dev/null) || rc=$?
  fi
  if [[ -z "$data" ]]; then
    if [[ $rc == 1 ]]; then echo "$missing"; else echo "$unknown"; fi
    return
  fi
  jq -ecs --arg kind "$kind" --argjson rc "$rc" '
    if length != 1 then error("Bad metadata") else .[0] end |
    if .error == "database does not exist" then
      {built_at:null,age_hours:null,status:"missing"}
    else
    (if $kind == "grype" then .built else .UpdatedAt end) as $iso |
    ($iso | sub("\\.[0-9]+Z$";"Z") | fromdateiso8601) as $timestamp |
    (now - $timestamp) as $seconds |
    {built_at:($timestamp | todateiso8601),
     age_hours:([0, ($seconds / 3600 | floor)] | max),
     status:(if $seconds < -300 then "unknown"
             elif $seconds > 432000 then "expired"
             elif $rc != 0 or .valid == false then "unknown"
             elif $seconds > 86400 then "stale"
             else "fresh" end)} end' <<<"$data" 2>/dev/null || echo "$unknown"
}

database_metadata() {
  local trivy=null grype=null
  if [[ "${1:-true}" == true ]]; then trivy=$(_db_metadata trivy "$TRIVY_DB" "$TRIVY_IMAGE"); fi
  if [[ "${2:-true}" == true ]]; then grype=$(_db_metadata grype "$GRYPE_DB" "$GRYPE_IMAGE"); fi
  jq -cn --argjson trivy "$trivy" --argjson grype "$grype" '{trivy:$trivy, grype:$grype} | map_values(select(. != null))'
}
