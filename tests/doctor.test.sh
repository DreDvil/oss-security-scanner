#!/usr/bin/env bash
# No network, credentials, Docker daemon or persistent caches.
set -euo pipefail
# shellcheck source=tests/support/fixture.sh
. "$(dirname "$0")/support/fixture.sh"
fixture doctor
mkdir "$sandbox/project/scripts" "$sandbox/rules" "$sandbox/bin"
cp "$project/scripts/update-clamav.sh" "$sandbox/project/scripts/"
cp "$mock_bin"/{git,timeout} "$sandbox/bin/"
mock_bin=$sandbox/bin
echo 'VT_API_KEY=private-credential' > "$sandbox/project/.env"
echo 'rules: []' > "$sandbox/rules/local.yml"
cat > "$mock_bin/docker" <<'STUB'
#!/usr/bin/env bash
set -eu
printf '%s\n' "$*" >> "$TRACE"
case "$1" in
  context)
    if [[ -e "$FIXTURE/remote" ]]; then echo 'ssh://private-credential@example.test'
    else echo 'unix:///var/run/docker.sock'; fi ;;
  info) exit 0 ;;
  image)
    [[ "$2" == inspect && "$3" == *@sha256:* ]] || exit 99
    if [[ "$3" == anchore/grype@* && -e "$FIXTURE/no-grype" ]]; then exit 1; fi ;;
  volume)
    [[ "$2" == inspect ]] || exit 99
    if [[ "$3" == missing ]]; then exit 1; fi ;;
  run)
    [[ " $* " == *' --network none '* && " $* " == *' --pull=never '* ]] || exit 99
    case "$*" in
      *'--sarif /dev/null')
        [[ "$*" == *':/rules:ro'* && "$*" == *'--metrics=off --disable-version-check'* ]] || exit 99
        cat "$FIXTURE/rules.json" ;;
      *'/db/db/metadata.json'*|*'db status -o json'*)
        [[ "$*" == *':/db:ro'* ]] || exit 99
        if [[ -e "$FIXTURE/bad-db" ]]; then echo 'invalid private-credential'
        else jq -cn 'now | todateiso8601 | {built:.,UpdatedAt:.,valid:true}'; fi ;;
      *'--fail-if-cvd-older-than=7'*)
        [[ "$*" == *'readonly,volume-nocopy'* || "$*" != *'--mount'* ]] || exit 99
        if [[ -e "$FIXTURE/bad-av" ]]; then echo private-credential >&2; exit 2; fi ;;
      *) exit 99 ;;
    esac ;;
  *) exit 99 ;;
esac
STUB
chmod +x "$mock_bin/docker"
echo '{"runs":[{"invocations":[{"executionSuccessful":true}],"tool":{"driver":{"rules":[{"id":"test"}]}}}]}' > "$data/rules.json"
args=(--doctor --offline --rules-dir "$sandbox/rules" --output-format json)
run_cli 0 "${args[@]}" --all --clamav-db approved
check 'offline preflight verifies OSS images, DBs, rule count and ClamAV' jq -es '
  length == 1 and (.[0] | .ready and .offline and (.rules.digest | length) == 64 and
    .rules.count == 1 and .databases.trivy.status == "fresh" and .databases.grype.status == "fresh" and
    (.checks | all(.status == "pass") and any(.id == "python3") and any(.id == "database.clamav")
      and ([.[] | select(.id | startswith("image."))] | length) == 8))' "$out"
check 'ClamAV checks an existing read-only volume' grep -q 'source=approved,target=/var/lib/clamav,readonly,volume-nocopy' "$trace"
if grep -Eq 'pull |build |vt-cli|actionlint|zizmor|private-credential' "$trace" "$out" "$err"; then fail 'unexpected tool or leaked value'; fi
check 'doctor does not generate a scan' test -z "$report"

touch "$data/no-grype"
run_cli 0 --doctor --output-format json
check 'missing local cache is a warning in online mode' jq -e '.ready and any(.checks[]; .id == "image.grype" and .status == "warn")' "$out"
run_cli 2 "${args[@]}"
check 'missing pinned image blocks offline mode' jq -e '.ready == false and any(.checks[]; .id == "image.grype" and .status == "error")' "$out"
rm "$data/no-grype"
run_cli 2 --doctor --offline --output-format json
check 'offline preflight requires rules or a bundle' jq -e 'any(.checks[]; .id == "rules" and .status == "error")' "$out"
run_cli 2 "${args[@]}" --clamav-db missing
check 'unknown signature volume is never created' jq -e 'any(.checks[]; .id == "database.clamav" and .status == "error")' "$out"
touch "$data/bad-db" "$data/bad-av"
run_cli 2 "${args[@]}" --all
check 'unreadable metadata and invalid antivirus signatures are reported together' jq -e '
  .databases.trivy.status == "unknown" and .databases.grype.status == "unknown" and
  any(.checks[]; .id == "database.clamav" and .status == "error")' "$out"
if grep -q private-credential "$out" "$err"; then fail 'diagnostics leaked'; fi
rm "$data/bad-db" "$data/bad-av"

# Seal a small fixture with the same pins as the current distribution.
unset SCANNER_REGISTRY
# shellcheck source=lib/images.sh
. "$project/lib/images.sh"
src=$sandbox/candidate
mkdir -p "$src/trivy/db" "$src/trivy/policy/content" "$src/grype/6" "$sandbox/store"
cp -R "$sandbox/rules" "$src/rules"
for file in trivy/db/trivy.db trivy/db/metadata.json trivy/policy/metadata.json \
  trivy/policy/content/probe.rego grype/6/vulnerability.db grype/6/import.json; do
  echo 'fixture' > "$src/$file"
done
pins=$(jq -cn --arg trivy "$TRIVY_IMAGE" --arg grype "$GRYPE_IMAGE" --arg semgrep "$SEMGREP_IMAGE" '{trivy:$trivy,grype:$grype,semgrep:$semgrep}')
python3 -IB "$project/lib/bundle.py" seal "$src" "$sandbox/store" v1 "$pins" >/dev/null
run_cli 0 --doctor --bundle "$sandbox/store/v1" --output-format json
check 'verified bundle enables offline checks' jq -e '.ready and .offline and any(.checks[]; .id == "bundle" and .detail == "v1")' "$out"
echo 'changed' >> "$sandbox/store/v1/trivy/db/trivy.db"
run_cli 2 --doctor --bundle "$sandbox/store/v1" --output-format json
check 'tampered bundle never falls back to local caches' jq -e '.databases == {} and any(.checks[]; .id == "bundle" and .status == "error")' "$out"
echo '{"runs":[{"invocations":[{"executionSuccessful":true}],"tool":{"driver":{"rules":[]}}}]}' > "$data/rules.json"
run_cli 2 "${args[@]}"
check 'empty local rule set cannot pass' jq -e '.rules == null and any(.checks[]; .id == "rules" and .status == "error")' "$out"
touch "$data/remote"
run_cli 2 "${args[@]}"
check 'remote contexts are refused without contacting the daemon' grep -q '^context inspect' "$trace"
if grep -v '^context inspect' "$trace" || grep -q 'private-credential' "$out" "$err"; then fail 'contacted remote context or leaked address'; fi
run_cli 2 "${args[@]}" --bundle "$sandbox/store/v1"
run_cli 2 --doctor --unexpected
check 'invalid doctor flags rejected before Docker' test ! -s "$trace"
finish
