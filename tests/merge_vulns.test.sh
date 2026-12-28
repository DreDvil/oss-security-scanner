#!/usr/bin/env bash
# tests/merge_vulns.test.sh — offline regression for scanner.merge.jq
# Usage: bash tests/merge_vulns.test.sh
# No Docker, no network. Requires: jq (in PATH)
set -euo pipefail

PASS=0; FAIL=0
LIB="$(dirname "$0")/../lib"
JQ_FILE="$LIB/scanner.merge.jq"
GRYPE_NORM_JQ="$LIB/scanner.grype-normalize.jq"

assert_eq() {
  local desc="$1" expected="$2" actual="$3"
  if [[ "$actual" == "$expected" ]]; then
    echo "  PASS: $desc"
    PASS=$(( PASS + 1 ))
  else
    echo "  FAIL: $desc — expected '$expected', got '$actual'"
    FAIL=$(( FAIL + 1 ))
  fi
}

run_merge() {
  local trivy="$1" grype="$2"
  printf '%s\n' "$trivy" "$grype" | jq -s -f "$JQ_FILE"
}

# ── Test 1: Cross-scanner collapse ──────────────────────────────────────────
t1=$(run_merge \
  '[{"id":"CVE-2023-0001","pkg":"lodash","version":"4.17.20","severity":"HIGH","found_by":"trivy","title":"T","cvss":null,"fix":""}]' \
  '[{"id":"CVE-2023-0001","pkg":"lodash","version":"4.17.20","severity":"MEDIUM","found_by":"grype","title":"G","cvss":null,"fix":""}]')
assert_eq "cross-scanner: output length == 1"  "1"    "$(echo "$t1" | jq 'length')"
assert_eq "cross-scanner: found_by == both"    "both" "$(echo "$t1" | jq -r '.[0].found_by')"

# ── Test 2: Normalization (v-prefix + case) ──────────────────────────────────
t2=$(run_merge \
  '[{"id":"CVE-2023-0002","pkg":"axios","version":"v1.0.0","severity":"HIGH","found_by":"trivy","title":"T","cvss":null,"fix":""}]' \
  '[{"id":"cve-2023-0002","pkg":"axios","version":"1.0.0","severity":"HIGH","found_by":"grype","title":"G","cvss":null,"fix":""}]')
assert_eq "normalization: v-prefix + case-fold collapses" "1"    "$(echo "$t2" | jq 'length')"
assert_eq "normalization: found_by == both"               "both" "$(echo "$t2" | jq -r '.[0].found_by')"

# ── Test 3: Same-scanner dup guard ───────────────────────────────────────────
t3=$(run_merge \
  '[{"id":"CVE-2023-0003","pkg":"react","version":"18.0.0","severity":"HIGH","found_by":"trivy","title":"T1","cvss":null,"fix":""},
    {"id":"CVE-2023-0003","pkg":"react","version":"18.0.0","severity":"LOW","found_by":"trivy","title":"T2","cvss":null,"fix":""}]' \
  '[]')
assert_eq "same-scanner dup: output length == 1"    "1"     "$(echo "$t3" | jq 'length')"
assert_eq "same-scanner dup: found_by != both"      "trivy" "$(echo "$t3" | jq -r '.[0].found_by')"

# ── Test 4: Disjoint + counts ─────────────────────────────────────────────────
t4=$(run_merge \
  '[{"id":"CVE-2023-0010","pkg":"a","version":"1.0","severity":"HIGH","found_by":"trivy","title":"T","cvss":null,"fix":""}]' \
  '[{"id":"GHSA-xxxx-yyyy-zzzz","pkg":"b","version":"2.0","severity":"LOW","found_by":"grype","title":"G","cvss":null,"fix":""}]')
assert_eq "disjoint: total merged == 2"              "2"     "$(echo "$t4" | jq 'length')"
assert_eq "disjoint: trivy-only found_by=trivy"      "trivy" "$(echo "$t4" | jq -r '.[] | select(.id=="CVE-2023-0010") | .found_by')"
assert_eq "disjoint: grype-only found_by=grype"      "grype" "$(echo "$t4" | jq -r '.[] | select(.id=="GHSA-xxxx-yyyy-zzzz") | .found_by')"

# ── Test 5: Severity pick on merge (higher wins) ──────────────────────────────
t5=$(run_merge \
  '[{"id":"CVE-2023-0020","pkg":"pkg","version":"1.0","severity":"MEDIUM","found_by":"trivy","title":"T","cvss":null,"fix":""}]' \
  '[{"id":"CVE-2023-0020","pkg":"pkg","version":"1.0","severity":"CRITICAL","found_by":"grype","title":"G","cvss":null,"fix":""}]')
assert_eq "severity pick: CRITICAL beats MEDIUM"     "CRITICAL" "$(echo "$t5" | jq -r '.[0].severity')"
assert_eq "severity pick: found_by == both"          "both"     "$(echo "$t5" | jq -r '.[0].found_by')"

# ── Test 6: cvss/fix preserved across merge when severity-winner has null (WR-01) ─
# The lower-severity scanner (trivy) carries the real cvss + fix; the
# severity-winner (grype, CRITICAL) has null cvss + empty fix. The merged
# "both" record must retain the non-null cvss and the non-empty fix.
t6=$(run_merge \
  '[{"id":"CVE-2023-0030","pkg":"pkg","version":"1.0","severity":"HIGH","found_by":"trivy","title":"T","cvss":7.5,"fix":"1.2.3"}]' \
  '[{"id":"CVE-2023-0030","pkg":"pkg","version":"1.0","severity":"CRITICAL","found_by":"grype","title":"G","cvss":null,"fix":""}]')
assert_eq "cvss preserved: winner null, other 7.5 → 7.5"  "7.5"   "$(echo "$t6" | jq -r '.[0].cvss')"
assert_eq "fix preserved: winner empty, other 1.2.3"      "1.2.3" "$(echo "$t6" | jq -r '.[0].fix')"
assert_eq "cvss/fix preserve: found_by == both"           "both"  "$(echo "$t6" | jq -r '.[0].found_by')"

# ── Test 7: null id/pkg must not crash the merge (WR-02) ──────────────────────
# A record with null id and null pkg must be canon-keyed without aborting the
# whole program. Output must remain valid JSON containing both records.
t7=$(run_merge \
  '[{"id":null,"pkg":null,"version":"1.0","severity":"HIGH","found_by":"trivy","title":"T","cvss":null,"fix":""}]' \
  '[{"id":"CVE-2023-0040","pkg":"ok","version":"2.0","severity":"LOW","found_by":"grype","title":"G","cvss":null,"fix":""}]')
assert_eq "null id/pkg: output is valid JSON array"  "array" "$(echo "$t7" | jq -r 'type')"
assert_eq "null id/pkg: merge does not drop records" "2"     "$(echo "$t7" | jq 'length')"

# ── Test 8: grype normalization — GHSA→CVE aliasing + no-Primary-cvss crash ───
# Runs the SHARED lib/scanner.grype-normalize.jq (same file check.sh loads), so
# the test can never drift from production. Guards three bugs:
#  (a) crash: when no cvss entry is type=="Primary", a drifting `.` in the cvss
#      `//` fallback raised "Cannot index array with string vulnerability" and
#      silently dropped ALL grype findings.
#  (b) aliasing: a grype GHSA finding must adopt its related CVE as the id so it
#      dedups against the same Trivy CVE; a GHSA with no CVE alias keeps GHSA.
#  (c) WR-01: only a well-formed CVE id may be adopted — a malformed alias like
#      "CVENOTREAL-1" must NOT become the canonical id.
normalize_grype() {
  jq -f "$GRYPE_NORM_JQ"
}
# grype fixture: GHSA primary + related CVE, cvss has NO Primary entry (crash
# trigger); plus a github-action GHSA with no CVE alias.
gfix='{"matches":[
  {"vulnerability":{"id":"GHSA-mf9v-mfxr-j63j","severity":"High","cvss":[{"type":"Secondary","metrics":{"baseScore":7.5}}]},
   "relatedVulnerabilities":[{"id":"CVE-2026-44432"}],
   "artifact":{"name":"urllib3","version":"2.6.3"}},
  {"vulnerability":{"id":"GHSA-cxww-7g56-2vh6","severity":"High","cvss":[]},
   "relatedVulnerabilities":[],
   "artifact":{"name":"actions/download-artifact","version":"v4"}}
]}'
t8=$(echo "$gfix" | normalize_grype)
assert_eq "grype-norm: no crash, both rows kept"          "2"               "$(echo "$t8" | jq 'length')"
assert_eq "grype-norm: GHSA with related CVE → CVE id"    "CVE-2026-44432"  "$(echo "$t8" | jq -r '.[0].id')"
assert_eq "grype-norm: cvss survives no-Primary fallback" "7.5"             "$(echo "$t8" | jq -r '.[0].cvss')"
assert_eq "grype-norm: GHSA without CVE alias keeps GHSA" "GHSA-cxww-7g56-2vh6" "$(echo "$t8" | jq -r '.[1].id')"

# ── Test 9: end-to-end — aliased grype collapses with Trivy CVE into 'both' ────
t9=$(run_merge \
  '[{"id":"CVE-2026-44432","pkg":"urllib3","version":"2.6.3","severity":"HIGH","found_by":"trivy","title":"T","cvss":7.5,"fix":"2.7.0"}]' \
  "$(echo "$gfix" | normalize_grype | jq '[.[0]]')")
assert_eq "e2e alias: trivy CVE + grype GHSA→CVE == 1 row" "1"    "$(echo "$t9" | jq 'length')"
assert_eq "e2e alias: found_by == both"                    "both" "$(echo "$t9" | jq -r '.[0].found_by')"

# ── Test 10: WR-01 — malformed CVE-prefixed alias must NOT be adopted ─────────
# `startswith("CVE")` would wrongly adopt "CVENOTREAL-1" as the canonical id and
# mis-key the record. The anchored regex keeps the GHSA primary instead.
t10=$(echo '{"matches":[
  {"vulnerability":{"id":"GHSA-aaaa-bbbb-cccc","severity":"High","cvss":[]},
   "relatedVulnerabilities":[{"id":"CVENOTREAL-1"},{"id":"GHSA-dup"}],
   "artifact":{"name":"pkgx","version":"1.0"}}
]}' | normalize_grype)
assert_eq "WR-01: malformed CVE alias rejected, keeps GHSA primary" "GHSA-aaaa-bbbb-cccc" "$(echo "$t10" | jq -r '.[0].id')"

# Both engines can repeat a component. An explicit alias, surrounding
# whitespace and case differences should not add another affected package.
trivy=$(jq -f "$LIB/scanner.trivy-normalize.jq" <<'JSON'
{"Results":[{"Target":"go.mod","Vulnerabilities":[
  {"VulnerabilityID":"  cve-2026-1234\t","PkgName":"  Libra ","InstalledVersion":"\tV1.2.3  ","Severity":"HIGH"},
  {"VulnerabilityID":"CVE-2026-1234","PkgName":"libra","InstalledVersion":"1.2.3","Severity":"MEDIUM"}
]}]}
JSON
)
grype=$(normalize_grype <<'JSON'
{"matches":[
  {"artifact":{"name":"libra","version":"1.2.3"},"vulnerability":{"id":"GHSA-aaaa-bbbb-cccc","severity":" Critical "},
   "relatedVulnerabilities":[
     {"id":"\tcve-2026-1234  ","epss":[{"cve":"CVE-2026-1234","epss":0.4}],"knownExploited":[{"cveID":"CVE-2026-1234"}]},
     {"id":"CVE-2026-9999","epss":[{"epss":0.9}]}]},
  {"artifact":{"name":"\nLIBRA\t","version":" v1.2.3 "},"vulnerability":{"id":"CVE-2026-1234","severity":"High"}}
]}
JSON
)
t11=$(run_merge "$trivy" "$grype")
assert_eq "four records yield one shared component with strongest severity" \
  '[["CVE-2026-1234","libra","1.2.3","both","CRITICAL"]]' \
  "$(printf '%s' "$t11" | jq -c 'map([.id,.pkg,.version,.found_by,.severity])')"
assert_eq "normalized alias preserves only corresponding EPSS and KEV" \
  '[0.4,true]' "$(printf '%s' "$t11" | jq -c '.[0] | [.epss,.kev]')"

t12=$(run_merge \
  '[{"id":"CVE-2026-1234","pkg":"libra","version":"vendor","severity":"HIGH","found_by":"trivy"}]' \
  '[{"id":"CVE-2026-1234","pkg":"libra","version":"endor","severity":"LOW","found_by":"grype","ci_only":true},
    {"id":"CVE-2026-1234","pkg":"libra","version":"endor","severity":"MEDIUM","found_by":"grype"},
    {"id":"CVE-2026-1234","pkg":"other","version":"endor","severity":"MEDIUM","found_by":"grype","ci_only":true},
    {"id":"CVE-2026-1234","pkg":"libra","version":"1.2.4","severity":"LOW","found_by":"grype"}]')
assert_eq "distinct packages, versions and non-numeric v labels survive" "4" "$(echo "$t12" | jq length)"
assert_eq "duplicate Grype observations never imply a shared detection" \
  '["grype","grype","grype","trivy"]' "$(echo "$t12" | jq -c 'map(.found_by)|sort')"
assert_eq "only exclusively CI locations are tagged" '["other"]' \
  "$(echo "$t12" | jq -c '[.[] | select(.ci_only) | .pkg]')"

# A product comparison against a report made before product-only filtering
# must not label workflow findings as fixed. Keep genuine product changes.
previous='[{"schema_version":"2","scanners":{
  "trivy":{"status":"pass"},"grype":{"status":"warn"},
  "dependencies":{"status":"warn","vulns":[
    {"id":"  cve-2026-1234\t","pkg":" LIBRA  ","version":"  V1.2.3\n"},
    {"id":"CVE-2026-1234","pkg":"libra","version":"vendor"},
    {"id":"CVE-2026-1234","pkg":"action","version":"1","ci_only":true}]},
  "semgrep":{"status":"warn","findings":[
    {"check_id":"github-actions.checkout","locations":[{"path":"build.yaml","line":2}]},
    {"check_id":"x","locations":[{"path":"/src/.github/workflows/test.yml","line":4},
      {"path":"script","line":8,"ci_only":true},{"path":"main.py","line":9,"col":1}]}]},
  "hadolint":{"status":"warn","findings":[{"rule":"DL1","file":"ci/Dockerfile","line":1},
    {"rule":"DL2","file":"Dockerfile","line":3}]}
}}]'
current='{"policy":{"view":"product-v1"},"scanners":{
  "trivy":{"status":"pass"},"grype":{"status":"warn"},
  "dependencies":{"status":"warn","vulns":[
    {"id":"CVE-2026-1234","pkg":"libra","version":"1.2.3"},
    {"id":"CVE-2026-1234","pkg":"libra","version":"endor"}]},
  "semgrep":{"status":"pass","findings":[]},"hadolint":{"status":"pass","findings":[]}
}}'
compared=$(printf '%s' "$current" | jq --argjson previous "$previous" -f "$LIB/compare.jq")
assert_eq "comparison and merge share keys, old CI dependencies do not close" \
  '[[false,true],["CVE-2026-1234 · libra@vendor"]]' \
  "$(echo "$compared" | jq -c '[(.scanners.dependencies.vulns|map(.is_new)),.diff.cve.closed]')"
assert_eq "mixed Semgrep groups and Hadolint keep only product locations" \
  '[["x · main.py:9:1"],["DL2 · Dockerfile:3"]]' \
  "$(echo "$compared" | jq -c '[.diff.semgrep.closed,.diff.hadolint.closed]')"

before='[{"artifacts":[{"name":"old","type":"github-action"},{"name":"removed","type":"npm"}]}]'
after='[{"artifacts":[{"name":"new","type":"npm","locations":[{"path":"ci/package.json"}]},
  {"name":"mixed","type":"npm","locations":[{"path":"ci/package.json"},{"path":"package.json"}]}]}]'
prior='[{"scanners":{"syft":{"status":"pass"}}}]'
sbom_diff() {
  jq -n --argjson prior "$prior" --arg view "$1" '$prior[0] | .policy.view = $view' |
    jq --argjson prior "$prior" --argjson before "$before" --argjson after "$after" -f "$LIB/sbom-diff.jq"
}
assert_eq "SBOM comparison filters both raw inventories in product view" \
  '[["mixed · npm"],["removed · npm"]]' "$(sbom_diff product-v1 | jq -c '.diff.sbom | [.new,.closed]')"
assert_eq "unfiltered SBOM comparison retains the full inventory" \
  '[2,2]' "$(sbom_diff all | jq -c '.diff.sbom | [(.new|length),(.closed|length)]')"

# A Go release identifies stdlib by the toolchain version. The two
# catalogers use distinct prefixes, sometimes with a pre-release suffix.
tgo=$(jq -c -f "$LIB/scanner.trivy-normalize.jq" <<'JSON'
{"Results":[{"Type":"gobinary","Vulnerabilities":[
  {"PkgName":"stdlib","InstalledVersion":"v1.24.3","VulnerabilityID":"EXAMPLE-1","Severity":"MEDIUM"},
  {"PkgName":"stdlib","InstalledVersion":"v1.24.4","VulnerabilityID":"EXAMPLE-1","Severity":"LOW"},
  {"PkgName":"other","InstalledVersion":"v1.24.3","VulnerabilityID":"EXAMPLE-2","Severity":"LOW"}]},
  {"Type":"gomod","Vulnerabilities":[
   {"PkgName":"stdlib","InstalledVersion":"1.25rc2","VulnerabilityID":"EXAMPLE-3","Severity":"HIGH"},
   {"PkgName":"stdlib","InstalledVersion":"v1.24.3-custom","VulnerabilityID":"EXAMPLE-4","Severity":"LOW"}]},
  {"Type":"npm","Vulnerabilities":[
   {"PkgName":"stdlib","InstalledVersion":"v1.24.3","VulnerabilityID":"EXAMPLE-5","Severity":"LOW"}]}]}
JSON
)
ggo=$(jq -c -f "$GRYPE_NORM_JQ" <<'JSON'
{"matches":[
 {"artifact":{"type":"go-module","name":"stdlib","version":"go1.24.3"},"vulnerability":{"id":"EXAMPLE-1","severity":"High"}},
 {"artifact":{"type":"go-module","name":"other","version":"go1.24.3"},"vulnerability":{"id":"EXAMPLE-2","severity":"Low"}},
 {"artifact":{"type":"go-module","name":"stdlib","version":"go1.25rc2"},"vulnerability":{"id":"EXAMPLE-3","severity":"Low"}},
 {"artifact":{"type":"go-module","name":"stdlib","version":"go1.24.3-custom"},"vulnerability":{"id":"EXAMPLE-4","severity":"Low"}},
 {"artifact":{"type":"npm","name":"stdlib","version":"go1.24.3"},"vulnerability":{"id":"EXAMPLE-5","severity":"Low"}}]}
JSON
)
go_rows=$(run_merge "$tgo" "$ggo")
assert_eq "Go stdlib aliases share the highest rating" \
  '[["EXAMPLE-1","go1.24.3","HIGH"],["EXAMPLE-3","go1.25rc2","HIGH"]]' \
  "$(jq -c '[.[]|select(.found_by=="both")|[.id,.version,.severity]]|sort' <<< "$go_rows")"
assert_eq "distinct patches, unrelated modules, vendor suffixes and non-Go packages remain distinct" \
  '9' "$(jq length <<< "$go_rows")"

before_go=$(jq -c '.[] | .scanners.dependencies.vulns=[{id:"EXAMPLE-1",pkg:"stdlib",version:"v1.24.3"}] | [.]' <<< "$previous")
after_go=$(jq -c '.policy.dependency_key="component-v2" | .scanners.dependencies.vulns=[{id:"EXAMPLE-1",pkg:"stdlib",version:"go1.24.3"}]' <<< "$current")
assert_eq "a historical untyped stdlib row cannot be reported as fixed by normalization" \
  '[false,[],[]]' "$(jq --argjson previous "$before_go" -f "$LIB/compare.jq" <<< "$after_go" | jq -c '.diff.cve|[.available,.new,.closed]')"

# ── Summary ───────────────────────────────────────────────────────────────────
echo ""
echo "Results: $PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]] && exit 0 || exit 1
