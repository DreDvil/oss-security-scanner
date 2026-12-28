#!/usr/bin/env bash
# The maintenance helper must publish a volume only after the offline probe.
set -euo pipefail
SCRIPT_DIR=$(cd "$(dirname "$0")/.." && pwd)
temp=$(mktemp -d "${TMPDIR:-/tmp}/oss-extra-av.XXXXXXXX")
trap 'rm -rf "$temp"' EXIT
export PATH="$temp:$PATH" TRACE="$temp/trace"
unset SCANNER_REGISTRY
cat > "$temp/docker" <<'STUB'
#!/usr/bin/env bash
set -eu
printf '%s\n' "$*" >> "$TRACE"
case "$1 $2" in
  'volume create') echo unique_candidate ;;
  'volume inspect') [[ "$3" == trusted || "$3" == unique_candidate ]] ;;
  'volume rm') [[ "$3" == unique_candidate ]] ;;
  'run --rm')
    case "$*" in
      *'exec freshclam'*)
        [[ "$*" == *unique_candidate:/var/lib/clamav* && "$*" != *'--network none'* ]]
        [[ "${FAILURE:-}" != refresh ]] ;;
      *'clamscan --fail-if-cvd-older-than=7'*)
        [[ "$*" == *'--network none'* && "$*" == *'--pull=never'* && "$*" == *'readonly,volume-nocopy'* ]]
        [[ "${FAILURE:-}" != verify ]] ;;
      *) exit 31 ;;
    esac ;;
  *) exit 32 ;;
esac
STUB
cat > "$temp/timeout" <<'STUB'
#!/usr/bin/env bash
shift
exec "$@"
STUB
chmod +x "$temp/docker" "$temp/timeout"
helper="$SCRIPT_DIR/scripts/update-clamav.sh"
[[ "$("$helper")" == unique_candidate ]]
grep -q 'exec freshclam' "$TRACE"
grep -q 'clamscan --fail-if-cvd-older-than=7' "$TRACE"
if grep -q '^volume rm ' "$TRACE"; then exit 1; fi

for stage in refresh verify; do
  : > "$TRACE"
  if FAILURE=$stage "$helper" > "$temp/out"; then exit 1; fi
  [[ ! -s "$temp/out" ]]
  grep -qx 'volume rm unique_candidate' "$TRACE"
done

: > "$TRACE"
"$helper" verify trusted
if "$helper" verify unknown; then exit 1; fi
if grep -Eq 'volume (create|rm)|exec freshclam' "$TRACE"; then exit 1; fi
[[ "$(grep -c '^run ' "$TRACE")" == 1 ]]
echo 'ClamAV updater: isolated verification, publication and failure handling passed'
