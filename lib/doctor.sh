#!/usr/bin/env bash
# Readiness probes never load .env, clone a target, pull images or refresh caches.
# All shared configuration below is scoped to the run_doctor subshell.

_doctor_check() {
  local row
  row=$(jq -cn --arg id "$1" --arg status "$2" --arg detail "${3:-}" \
    '{id:$id,status:$status,detail:$detail}')
  checks+=("$row")
  if [[ "$2" == error ]]; then ready=false; fi
}

_doctor_daemon() {
  local endpoint
  # Context inspection reads CLI configuration locally. Never contact an SSH
  # or TCP daemon, even if it is the user's default Docker context.
  if [[ -n "${DOCKER_HOST:-}" && -z "${DOCKER_CONTEXT:-}" ]]; then
    endpoint=$DOCKER_HOST
  elif ! endpoint=$(timeout 10 docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null); then
    # Older clients without contexts default to the local Unix socket.
    [[ -z "${DOCKER_CONTEXT:-}" ]] || return 1
    endpoint=unix:///var/run/docker.sock
  fi
  [[ "$endpoint" == unix:///* ]] || return 1
  # Keep later probes on the same socket if the default context changes.
  unset DOCKER_CONTEXT
  export DOCKER_HOST="$endpoint"
  timeout 15 docker info >/dev/null 2>&1
}

_doctor_rules() {
  # SARIF lists loaded rules even when the target is empty. A directory with
  # only "rules: []" passes a checksum check but is unusable for assessment.
  timeout 120 docker run --rm --network none --pull=never -v "$SEMGREP_RULES_DIR:/rules:ro" \
    "$SEMGREP_IMAGE" semgrep scan --metrics=off --disable-version-check --strict \
    --config=/rules --no-rewrite-rule-ids --quiet --sarif /dev/null 2>/dev/null |
    jq -ser 'select(length == 1) | .[0].runs | select(length == 1) | .[0] |
      select(.invocations | length > 0 and all(.executionSuccessful == true and
        (.toolExecutionNotifications | length) == 0)) |
      .tool.driver.rules | select(type == "array" and all(.id | type == "string" and length > 0)) |
      length | select(. > 0)' 2>/dev/null
}

_doctor_antivirus() {
  if [[ -n "$CLAMAV_DB" ]]; then
    "$BASH" "$SCRIPT_DIR/scripts/update-clamav.sh" verify "$CLAMAV_DB"
  else
    timeout 300 docker run --rm --network none --pull=never --platform linux/amd64 \
      --user clamav --entrypoint sh "$CLAMAV_IMAGE" -ec '
        printf "%s\n" "Harmless local database check" > /tmp/probe.txt
        clamscan --fail-if-cvd-older-than=7 /tmp/probe.txt'
  fi
}

_doctor_resources() {
  local name pin state digest count hint
  local resources='semgrep trivy grype syft hadolint' unavailable=warn
  local has_semgrep=false has_grype=false has_trivy=false has_clamav=false
  if [[ "$offline" == true ]]; then unavailable=error; fi
  if [[ "$all" == true ]]; then resources="$resources shellcheck gitleaks"; fi
  if [[ "$all" == true || -n "$CLAMAV_DB" ]]; then resources="$resources clamav"; fi
  for name in $resources; do
    pin=$(printf '%s_IMAGE' "$name" | tr '[:lower:]' '[:upper:]')
    if timeout 15 docker image inspect "${!pin}" >/dev/null 2>&1; then
      _doctor_check "image.$name" pass
      case "$name" in
        semgrep) has_semgrep=true ;;
        trivy) has_trivy=true ;;
        grype) has_grype=true ;;
        clamav) has_clamav=true ;;
      esac
    else
      _doctor_check "image.$name" "$unavailable" 'pinned image unavailable locally'
    fi
  done

  if [[ "$has_clamav" == true ]]; then
    if _doctor_antivirus >/dev/null 2>&1; then
      _doctor_check database.clamav pass 'signature probe passed'
    else
      _doctor_check database.clamav error 'check signatures and amd64 support'
    fi
  elif [[ -n "$CLAMAV_DB" ]]; then
    _doctor_check database.clamav error 'could not test supplied signatures'
  fi

  if ! configure_bundle "$bundle" >/dev/null 2>&1; then
    _doctor_check bundle error 'verify manifest, files, checksum and image pins'
    return
  elif [[ -n "$bundle" ]]; then
    _doctor_check bundle pass "$BUNDLE_ID"
    if [[ -z "${BUNDLE_EXPECTED_SHA256:-}" ]]; then
      _doctor_check bundle.pin warn 'BUNDLE_EXPECTED_SHA256 not supplied'
    fi
  fi

  if [[ -z "$SEMGREP_RULES_DIR" ]]; then
    _doctor_check rules "$unavailable" 'supply --rules-dir or --bundle for offline scans'
  elif ! digest=$(rules_digest "$SEMGREP_RULES_DIR" 2>/dev/null); then
    _doctor_check rules error 'invalid local directory, YAML missing or unsafe file'
  elif [[ "$has_semgrep" == true ]] && count=$(_doctor_rules); then
    rules=$(jq -cn --arg digest "$digest" --argjson count "$count" '{digest:$digest,count:$count}')
    _doctor_check rules pass "$count rules loaded"
  else
    _doctor_check rules error 'cannot load local rules with the pinned Semgrep image'
  fi

  databases=$(database_metadata "$has_trivy" "$has_grype")
  for name in trivy grype; do
    state=$(jq -r --arg name "$name" '.[$name].status // "unknown"' <<<"$databases")
    hint=$(jq -r --arg name "$name" '.[$name] | if .age_hours == null then "" else " (\(.age_hours)h)" end' <<<"$databases")
    case "$state" in
      fresh) _doctor_check "database.$name" pass "$state$hint" ;;
      stale) _doctor_check "database.$name" warn "$state$hint" ;;
      *) _doctor_check "database.$name" "$unavailable" "$state$hint" ;;
    esac
  done
}

run_doctor() (
  local offline=false all=false bundle='' format=text ready=true cmd
  local checks=() databases='{}' rules=null
  while (( $# )); do
    case "$1" in
      --offline) offline=true ;;
      --all) all=true ;;
      --rules-dir|--bundle|--clamav-db|--output-format)
        [[ -n "${2:-}" && "$2" != -* ]] || die "$1 requires a value"
        case "$1" in
          --rules-dir) SEMGREP_RULES_DIR=$(cd -P -- "$2" 2>/dev/null && pwd -P) || SEMGREP_RULES_DIR=$2 ;;
          --bundle) bundle=$2; offline=true ;;
          --clamav-db) CLAMAV_DB=$2 ;;
          --output-format) [[ "$2" == json ]] || die 'Expected --output-format json'; format=json ;;
        esac
        shift ;;
      --help|-h)
        echo 'Usage: ./check.sh --doctor [--offline] [--all] [--rules-dir DIR | --bundle DIR] [--clamav-db DIR_OR_VOLUME] [--output-format json]'
        exit 0 ;;
      *) die 'Unknown --doctor option. Use --doctor --help' ;;
    esac
    shift
  done
  [[ -z "$bundle" || -z "$SEMGREP_RULES_DIR" ]] || die 'Choose either --bundle or --rules-dir'

  if ! command -v jq >/dev/null; then
    if [[ "$format" == json ]]; then
      printf '{"ready":false,"offline":%s,"checks":[{"id":"jq","status":"error","detail":"missing"}],"databases":{},"rules":null}\n' "$offline"
      exit 2
    fi
    die 'Missing dependency: jq'
  fi
  _doctor_check jq pass
  if ! command -v timeout >/dev/null && command -v gtimeout >/dev/null; then
    timeout() { gtimeout "$@"; }
  fi
  for cmd in docker git timeout; do
    if command -v "$cmd" >/dev/null; then _doctor_check "$cmd" pass
    else _doctor_check "$cmd" error missing; fi
  done
  if python3 -IBc 'import sys; sys.exit(sys.version_info < (3, 8))' >/dev/null 2>&1; then
    _doctor_check python3 pass
  else
    _doctor_check python3 error 'Python 3.8+ required'
  fi
  if _doctor_daemon; then
    _doctor_check daemon pass
    _doctor_resources
  else
    _doctor_check daemon error 'a running local Docker daemon is required'
  fi
  if [[ "$format" == json ]]; then
    printf '%s\n' "${checks[@]}" | jq -s --argjson ready "$ready" --argjson offline "$offline" \
      --argjson databases "$databases" --argjson rules "$rules" \
      '{ready:$ready,offline:$offline,checks:.,databases:$databases,rules:$rules}'
  else
    printf '%s\n' "${checks[@]}" | jq -r '"[\(.status)] \(.id)" + (if .detail == "" then "" else " · " + .detail end)'
    if [[ "$ready" == true ]]; then echo 'Environment ready.'; else echo 'Environment not ready.'; fi
  fi
  [[ "$ready" == true ]] || exit 2
)
