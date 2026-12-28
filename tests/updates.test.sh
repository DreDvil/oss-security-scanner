#!/usr/bin/env bash
# No network, real caches or credentials. Exercise the updater's public commands.
set -euo pipefail
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/oss-updates.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
tmp=$PWD
mkdir bin trivy grype rules tests
export PATH="$tmp/bin:$PATH" TRACE="$tmp/trace"
unset BUNDLE_EXPECTED_SHA256 SCANNER_REGISTRY
cat >bin/timeout <<'STUB'
#!/usr/bin/env bash
shift
exec "$@"
STUB
cat >bin/docker <<'STUB'
#!/usr/bin/env bash
set -eu
printf '%s\n' "$*" >>"$TRACE"
for arg in "$@"; do
  case $arg in
    *:/db) dest=${arg%:/db} ;;
  esac
done
case "$*" in
  volume*|pull*) ;;
  *' db status -o json'*) echo "${GRYPE_META:-}" ;;
  *'/db/db/metadata.json'*) echo "${TRIVY_META:-}" ;;
  *' --test '*) echo '{"results":{"a":{"checks":{"basic":{"passed":true}}}}}' ;;
  *' semgrep scan '*) echo '{"errors":[]}' ;;
  *' --download-db-only'*) mkdir "$dest/db"; echo db >"$dest/db/trivy.db"; echo '{}' >"$dest/db/metadata.json" ;;
  *' --download-java-db-only'*) mkdir "$dest/java-db"; echo dummy >"$dest/java-db/trivy-java.db" ;;
  *' --scanners misconfig '*)
      mkdir -p "$dest/policy/content"; echo '{}' >"$dest/policy/metadata.json"
      echo dummy >"$dest/policy/content/probe.rego" ;;
  *' db import '*|*' db update'*)
      mkdir "$dest/6"; echo dummy >"$dest/6/vulnerability.db"; echo '{}' >"$dest/6/import.json" ;;
  *' fs '*) echo '{"SchemaVersion":2}' ;;
  *) exit 99 ;;
esac
STUB
chmod +x bin/*
# shellcheck source=lib/images.sh
. "$SCRIPT_DIR/lib/images.sh"
# shellcheck source=lib/bundle.sh
. "$SCRIPT_DIR/lib/bundle.sh"
update() { "$BASH" "$SCRIPT_DIR/scripts/update-bundle.sh" "$@"; }
reject() {
  if "$@" >"$tmp/stdout" 2>"$tmp/stderr"; then
    echo "Expected failure: $*" >&2
    exit 1
  fi
}
now=$(jq -nr 'now|todateiso8601')
old=$(jq -nr 'now-90000|todateiso8601')
expired=$(jq -nr 'now-435600|todateiso8601')
export TRIVY_META="{\"UpdatedAt\":\"$now\"}" GRYPE_META="{\"built\":\"$old\",\"valid\":true}"
configure_bundle ''
database_metadata | jq -e '.trivy.status=="fresh" and .grype.status=="stale"' >/dev/null
GRYPE_META="{\"built\":\"$expired\",\"valid\":false}" database_metadata false true |
  jq -e '.grype.status=="expired" and (has("trivy")|not)' >/dev/null
GRYPE_META='{"error":"database does not exist"}' TRIVY_META='invalid' database_metadata |
  jq -e '.grype.status=="missing" and .trivy.status=="unknown"' >/dev/null
echo 'PASS: fresh, stale, expired, missing, unknown database states'

mkdir -p trivy/db trivy/policy/content grype/6
echo db >trivy/db/trivy.db
echo '{}' >trivy/db/metadata.json
echo '{}' >trivy/policy/metadata.json
echo dummy >trivy/policy/content/probe.rego
echo db >grype/6/vulnerability.db
echo '{}' >grype/6/import.json
echo 'rules: []' >rules/test.yml
before=$(rules_digest rules)
echo '# revision' >>rules/test.yml
[[ "$(rules_digest rules)" != "$before" ]]
ln -s test.yml rules/alias.yml
reject rules_digest rules
rm rules/alias.yml
reject update pack store ../escape rules trivy grype
first=$(update pack store v1 rules trivy grype --tests tests)
[[ ${#first} == 64 && -d store/v1 && ! -e store/current ]]
grep -q -- '--test /src' "$TRACE"
if grep -vE '^(volume|run --rm .*--network none)' "$TRACE"; then exit 1; fi
reject update pack store v1 rules trivy grype
update activate store v1 "$first" >/dev/null
echo '# second' >>rules/test.yml
second=$(update pack store v2 rules trivy grype)
reject update activate store v2 "$first"
[[ $(readlink store/current) == v1 ]]
update activate store v2 "$second" >/dev/null
configure_bundle store
[[ "$BUNDLE_ID" == v2 && "$BUNDLE_SHA256" == "$second" ]]
[[ "$TRIVY_DB" == */store/v2/trivy && "$GRYPE_DB" == */store/v2/grype ]]
[[ "$SEMGREP_RULES_DIR" == */store/v2/rules ]]
update activate store v1 >/dev/null
[[ $(readlink store/current) == v1 && "$TRIVY_DB" == */store/v2/trivy ]]
reject update import mirror store/v1 "$second"
update import mirror store/v1 "$first" >/dev/null
update verify mirror/v1 "$first" >/dev/null
SEMGREP_RULES_DIR=''
BUNDLE_EXPECTED_SHA256="$second" reject configure_bundle mirror/v1
TRIVY_IMAGE="mirror.example.invalid/trivy@sha256:wrong" reject configure_bundle mirror/v1
TRIVY_IMAGE="mirror.example.invalid/trivy@${TRIVY_IMAGE##*@}" configure_bundle mirror/v1
SEMGREP_RULES_DIR=''
cp -R mirror/v1 'store:bad'
reject configure_bundle 'store:bad'
reject rules_digest 'store:bad/rules'
echo 'PASS: verification, import, independent opt-in activation, rollback and in-flight path stability'

echo change >>store/v2/trivy/db/trivy.db
reject update verify store/v2 "$second"
reject update activate store v2
[[ $(readlink store/current) == v1 ]]
ln -s "$tmp/rules" mirror/v1/rules/extra
reject update verify mirror/v1
TRIVY_META="{\"UpdatedAt\":\"$expired\"}" reject update pack store old rules trivy grype
[[ ! -e store/old ]]
echo 'PASS: corrupt, symlinked and expired candidates rejected before promotion'

: > "$TRACE"
SCANNER_REGISTRY='registry.example.test/security' update images --extras
[[ $(grep -c '^pull .*registry.example.test/security/' "$TRACE") == 10 ]]
grep -q '^pull --platform linux/amd64 registry.example.test/security/clamav/clamav@' "$TRACE"
TRIVY_DB_REPOSITORY=mirror/db:2 TRIVY_JAVA_DB_REPOSITORY=mirror/java:1 \
TRIVY_CHECKS_BUNDLE_REPOSITORY=mirror/checks:2 GRYPE_DB_UPDATE_URL=https://mirror.test/db \
  update fetch store v3 rules --java >/dev/null
grep -q -- '--db-repository=mirror/db:2' "$TRACE"
grep -q -- '--java-db-repository=mirror/java:1' "$TRACE"
grep -q -- '--checks-bundle-repository=mirror/checks:2' "$TRACE"
grep -q -- 'GRYPE_DB_UPDATE_URL=https://mirror.test/db' "$TRACE"
echo fixture >archive.tar.zst
archive_digest=$(python3 -c 'import hashlib; print(hashlib.sha256(open("archive.tar.zst","rb").read()).hexdigest())')
reject update fetch store invalid rules --grype-archive archive.tar.zst "$first"
update fetch store v4 rules --grype-archive archive.tar.zst "$archive_digest" >/dev/null
grep -q -- '--network none .*db import /input.tar.zst' "$TRACE"
[[ -s store/v3/trivy/java-db/trivy-java.db && ! -d store/invalid ]]
echo 'PASS: mirror, pinned image pulls, optional Java index and verified Grype archive (Docker stub)'

cd "$SCRIPT_DIR"
node <<'JS'
const fs = require('fs');
const { customManagers } = require('./renovate.json');
function matches(i, file) {
  return [...fs.readFileSync(file, 'utf8').matchAll(new RegExp(customManagers[i].matchStrings[0], 'g'))];
}
const pins = matches(0, 'lib/images.sh');
if (pins.length !== 10 || !pins.every(m => m.groups.currentDigest.startsWith('sha256:'))) throw Error('Image extraction');
if (matches(1, 'docker/Dockerfile.vt').length !== 1) throw Error('Go module extraction');
JS
echo 'PASS: Renovate matches all ten scanner images and the vt-cli Go module'
