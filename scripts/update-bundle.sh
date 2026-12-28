#!/usr/bin/env bash
# Run only on a trusted maintenance node, outside the target checkout.
set -euo pipefail
umask 077
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
# shellcheck source=lib/images.sh
. "$SCRIPT_DIR/lib/images.sh"
# shellcheck source=lib/bundle.sh
. "$SCRIPT_DIR/lib/bundle.sh"

usage() {
  cat <<'HELP'
scripts/update-bundle.sh images [--extras]
scripts/update-bundle.sh fetch STORE ID RULES [--tests TESTS] [--java] [--grype-archive FILE SHA256]
scripts/update-bundle.sh pack STORE ID RULES TRIVY_CACHE GRYPE_CACHE [--tests TESTS]
scripts/update-bundle.sh verify DIRECTORY [MANIFEST_SHA256]
scripts/update-bundle.sh import STORE DIRECTORY MANIFEST_SHA256
scripts/update-bundle.sh activate STORE ID [MANIFEST_SHA256]

Only images and fetch use the network. All other commands use local directories.
See docs/updates.ru.md for mirror settings, integrity checks and rollback.
HELP
}
fail() { echo "$*" >&2; exit 2; }
need_timeout() {
  if ! command -v timeout >/dev/null; then
    command -v gtimeout >/dev/null || fail 'Install coreutils for timeout or gtimeout'
    timeout() { gtimeout "$@"; }
  fi
}
abs_directory() {
  local path
  path=$(cd -- "$1" && pwd -P) || return 1
  [[ "$path" != *:* ]] || fail 'Docker mount paths cannot contain ":"'
  printf '%s\n' "$path"
}

command_name=${1:-help}
if [[ $# -gt 0 ]]; then shift; fi
case "$command_name" in
  -h|--help|help) usage; exit 0 ;;
  images)
    [[ $# == 0 || ( $# == 1 && $1 == --extras ) ]] || fail 'Expected images [--extras]'
    need_timeout
    images=("$SEMGREP_IMAGE" "$TRIVY_IMAGE" "$GRYPE_IMAGE" "$SYFT_IMAGE" "$HADOLINT_IMAGE")
    if [[ $# == 1 ]]; then
      images+=("$ACTIONLINT_IMAGE" "$ZIZMOR_IMAGE" "$SHELLCHECK_IMAGE" "$GITLEAKS_IMAGE" "$CLAMAV_IMAGE")
    fi
    for image in "${images[@]}"; do
      if [[ "$image" == "$CLAMAV_IMAGE" ]]; then
        timeout 1800 docker pull --platform linux/amd64 "$image"
      else
        timeout 1800 docker pull "$image"
      fi
    done
    exit 0 ;;
  verify)
    [[ $# == 1 || $# == 2 ]] || fail 'Expected verify DIRECTORY [MANIFEST_SHA256]'
    _bundle_files verify "$@"; exit 0 ;;
  import)
    [[ $# == 3 ]] || fail 'Expected import STORE DIRECTORY MANIFEST_SHA256'
    _bundle_files import "$@"; exit 0 ;;
  activate)
    [[ $# == 2 || $# == 3 ]] || fail 'Expected activate STORE ID [MANIFEST_SHA256]'
    _bundle_files activate "$1" "$2" "${3:-}"; exit 0 ;;
  fetch|pack) ;;
  *) usage >&2; exit 2 ;;
esac

[[ $# -ge 3 ]] || fail 'Expected STORE ID RULES'
need_timeout
store=$1
id=$(_bundle_files id "$2")
rules=$(abs_directory "$3")
shift 3
if [[ "$command_name" == pack ]]; then
  [[ $# -ge 2 ]] || fail 'Expected TRIVY_CACHE GRYPE_CACHE'
  trivy_cache=$(abs_directory "$1")
  grype_cache=$(abs_directory "$2")
  shift 2
fi
tests='' java=false archive='' digest=''
while [[ $# -gt 0 ]]; do
  case "$1" in
    --tests) tests=$(abs_directory "${2:?Expected test directory}"); shift 2 ;;
    --java) [[ "$command_name" == fetch ]] || fail '--java requires fetch'; java=true; shift ;;
    --grype-archive)
      [[ "$command_name" == fetch && $# -ge 3 ]] || fail 'Expected fetch ... --grype-archive FILE SHA256'
      [[ -f "$2" && ! -L "$2" ]] || fail 'Expected a local Grype archive'
      archive=$(abs_directory "$(dirname "$2")")/$(basename "$2")
      [[ "$archive" != *:* ]] || fail 'Docker mount paths cannot contain ":"'
      digest=$3
      _bundle_files checksum "$archive" "$digest"
      shift 3 ;;
    *) fail "Unknown option: $1" ;;
  esac
done
mkdir -p -- "$store"
store=$(abs_directory "$store")
[[ ! -e "$store/$id" && ! -L "$store/$id" ]] || fail 'Version already exists'
stage=$(mktemp -d "$store/.stage.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
mkdir "$stage/data" "$stage/probe"
TRIVY_DB=$stage/data/trivy
GRYPE_DB=$stage/data/grype
printf 'FROM scratch\n' >"$stage/probe/Dockerfile"

# Verify the candidate rules with the same Semgrep image as the runner,
# without allowing network traffic or giving it write access to the rules.
_bundle_files copy "$rules" "$stage/data/rules"
rules_digest "$stage/data/rules" >/dev/null
isolated=(--rm --pull=never --network none)
semgrep_check() {
  timeout 600 docker run "${isolated[@]}" -v "$stage/data/rules:/rules:ro" \
    -v "$1:/src:ro" "$SEMGREP_IMAGE" semgrep scan --metrics=off --disable-version-check \
    --strict --config=/rules --no-rewrite-rule-ids --json "$2" /src
}
semgrep_check "$stage/probe" --quiet | jq -e '(.errors|length) == 0' >/dev/null
if [[ -n "$tests" ]]; then
  semgrep_check "$tests" --test | jq -e '
     (.config_with_errors|length) == 0 and (.config_missing_tests|length) == 0 and
     ([.results[].checks[]] | length > 0 and all(.passed == true))' >/dev/null ||
     fail 'Semgrep rule tests failed or are missing'
fi

if [[ "$command_name" == pack ]]; then
  # Never include unrelated scan caches or previous schema versions.
  mkdir "$TRIVY_DB" "$GRYPE_DB"
  for directory in db policy java-db; do
    if [[ "$directory" == java-db && ! -d "$trivy_cache/java-db" ]]; then continue; fi
    _bundle_files copy "$trivy_cache/$directory" "$TRIVY_DB/$directory"
  done
  _bundle_files copy "$grype_cache/6" "$GRYPE_DB/6"
else
  mkdir "$TRIVY_DB" "$GRYPE_DB"
  common=(--rm --pull=never --user "$(id -u):$(id -g)" -e HOME=/tmp)
  trivy=(docker run "${common[@]}" -v "$TRIVY_DB:/db" -v "$stage/probe:/probe:ro"
    "$TRIVY_IMAGE" fs --cache-dir /db --skip-version-check --disable-telemetry --quiet)
  timeout 3600 "${trivy[@]}" --download-db-only \
    ${TRIVY_DB_REPOSITORY:+--db-repository="$TRIVY_DB_REPOSITORY"} >&2
  if [[ "$java" == true ]]; then
    timeout 3600 "${trivy[@]}" --download-java-db-only \
      ${TRIVY_JAVA_DB_REPOSITORY:+--java-db-repository="$TRIVY_JAVA_DB_REPOSITORY"} >&2
    [[ -s "$TRIVY_DB/java-db/trivy-java.db" ]] || fail 'Trivy Java database missing'
  fi
  timeout 600 "${trivy[@]}" --scanners misconfig --skip-db-update --skip-java-db-update \
    ${TRIVY_CHECKS_BUNDLE_REPOSITORY:+--checks-bundle-repository="$TRIVY_CHECKS_BUNDLE_REPOSITORY"} /probe >/dev/null
  grype=(docker run "${common[@]}" -v "$GRYPE_DB:/db" -e GRYPE_DB_CACHE_DIR=/db
    -e GRYPE_CHECK_FOR_APP_UPDATE=false)
  if [[ -n "$archive" ]]; then
    timeout 3600 "${grype[@]}" --network none -v "$archive:/input.tar.zst:ro" \
      "$GRYPE_IMAGE" db import /input.tar.zst >&2
  else
    timeout 3600 "${grype[@]}" ${GRYPE_DB_UPDATE_URL:+-e GRYPE_DB_UPDATE_URL="$GRYPE_DB_UPDATE_URL"} \
      "$GRYPE_IMAGE" db update >&2
  fi
fi

# Fail closed on missing/incompatible DBs. Validate against a benign, fixed probe.
metadata=$(database_metadata)
jq -e 'all(.[]; .status == "fresh" or .status == "stale")' <<<"$metadata" >/dev/null ||
  fail "Cannot publish these databases: $metadata"
printf '%s\n' "$metadata" >&2
timeout 300 docker run "${isolated[@]}" -v "$TRIVY_DB:/db:ro" -v "$stage/probe:/probe:ro" \
  "$TRIVY_IMAGE" fs --cache-dir /db --scanners vuln,misconfig --offline-scan --quiet \
  --skip-db-update --skip-java-db-update --skip-check-update --skip-version-check \
  --disable-telemetry --format json /probe | jq -e '.SchemaVersion == 2' >/dev/null
pins=$(jq -cn --arg trivy "$TRIVY_IMAGE" --arg grype "$GRYPE_IMAGE" --arg semgrep "$SEMGREP_IMAGE" \
  '{trivy:$trivy, grype:$grype, semgrep:$semgrep}')
_bundle_files seal "$stage/data" "$store" "$id" "$pins"
