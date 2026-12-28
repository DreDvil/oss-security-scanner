#!/usr/bin/env bash
# Read exactly one scanner response. Filters are fixed by the adapter.
# Scanner data goes through the file, never through an argument.
_scanner_json() {
  local file=$1 filter=$2
  shift 2
  jq -ers "$@" '
    def identifier: type == "string" and length > 0;
    def optional_array: . == null or type == "array";
    if length != 1 then error("Expected one JSON document") else .[0] end |
  '"$filter" "$file"
}

# Keep rejected output away from the report and the merge pipeline.
_scanner_error() {
  local name=$1 ec=$2 file=$3
  case "$ec" in
    0)   log_warn "$name returned an empty or invalid response" ;;
    124) log_warn "$name timed out" ;;
    *)   log_warn "$name exited with code $ec" ;;
  esac
  if [[ -f "$file" ]]; then
    mv "$file" "$LOG_DIR/${file##*/}.invalid"
  fi
}

# Every scanner uses this entry point. In offline mode even an absent image
# must fail locally. Docker's default network would allow external requests.
run_container() {
  local limit=${CONTAINER_TIMEOUT:-900}
  if [[ "${OFFLINE:-false}" == true ]]; then
    timeout "$limit" docker run --pull=never --network none "$@"
  else
    timeout "$limit" docker run "$@"
  fi
}
