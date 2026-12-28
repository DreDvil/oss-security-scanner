#!/usr/bin/env bash
# Run only on a connected maintenance host. Create a new candidate on each
# update, so concurrent scans never observe a partially updated database.
set -euo pipefail
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
# shellcheck source=lib/images.sh
. "$SCRIPT_DIR/lib/images.sh"

case "${1:-}" in
  -h|--help)
    echo 'Usage: scripts/update-clamav.sh [verify VOLUME_OR_ABSOLUTE_DIRECTORY]'
    echo 'No arguments: create, refresh and test a new local volume. Print its name on success.'
    exit 0 ;;
  verify) [[ $# == 2 ]] || { echo 'Expected a volume or absolute directory' >&2; exit 2; } ;;
  *) [[ $# == 0 ]] || { echo 'Unexpected argument. See --help' >&2; exit 2; } ;;
esac
if ! command -v timeout >/dev/null; then
  command -v gtimeout >/dev/null || { echo 'Install coreutils for timeout' >&2; exit 2; }
  timeout() { gtimeout "$@"; }
fi

run=(docker run --rm --platform linux/amd64 --user clamav --entrypoint sh)
verify() {
  local db=$1
  local mount
  if [[ "$db" == /* ]]; then
    [[ -d "$db" && "$db" != *:* ]] || { echo 'Invalid signatures directory' >&2; return 2; }
    mount=(-v "$db:/var/lib/clamav:ro")
  else
    [[ "$db" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || { echo 'Invalid volume name' >&2; return 2; }
    docker volume inspect "$db" >/dev/null
    mount=(--mount "type=volume,source=$db,target=/var/lib/clamav,readonly,volume-nocopy")
  fi
  # Expand the database names in the container only.
  # shellcheck disable=SC2016
  timeout 300 "${run[@]}" --network none --pull=never "${mount[@]}" \
    "$CLAMAV_IMAGE" -ec '
      for name in main daily bytecode; do
        test -s "/var/lib/clamav/$name.cvd" || test -s "/var/lib/clamav/$name.cld"
      done
      printf "%s\n" "Harmless local database check" > /tmp/probe.txt
      clamscan --version
      clamscan --fail-if-cvd-older-than=7 /tmp/probe.txt
    '
}

if [[ $# == 2 ]]; then verify "$2"; exit 0; fi

candidate=$(docker volume create --label oss-security-scanner=clamav)
cleanup() {
  if [[ -n "$candidate" ]]; then docker volume rm "$candidate" >/dev/null || :; fi
}
trap cleanup EXIT
# A new Docker volume is seeded from this pinned image. Only the updater has
# network access. The daemon is not running, so omit the reload notification.
timeout 1800 "${run[@]}" -v "$candidate:/var/lib/clamav" "$CLAMAV_IMAGE" -ec '
  sed "/^NotifyClamd /d" /etc/clamav/freshclam.conf > /tmp/freshclam.conf
  exec freshclam --config-file=/tmp/freshclam.conf
' >&2
verify "$candidate" >&2
printf '%s\n' "$candidate"
candidate=''
