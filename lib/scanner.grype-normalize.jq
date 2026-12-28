# scanner.grype-normalize.jq
# Normalizes a Grype JSON document (`grype --output json`) into the common vuln
# schema consumed by scanner.merge.jq. Input: the grype document. Output: array.
#
# Loaded via `jq -f` from both check.sh (merge_vulns) and
# tests/merge_vulns.test.sh so the production path and its regression tests
# share ONE source of truth (no hand-copied drift).
#
# Two correctness guarantees baked in:
#  1. Crash-safety: each match is bound to $m so the `.` context cannot drift
#     into the array literal inside the cvss `//` fallback. A drifting `.`
#     previously raised "Cannot index array with string vulnerability" whenever
#     no cvss entry was type=="Primary" (i.e. essentially every GHSA advisory),
#     and the swallowed error dropped ALL grype findings.
#  2. GHSA->CVE aliasing: the canonical id prefers a real CVE drawn from the
#     primary id or grype's relatedVulnerabilities, so a grype GHSA finding
#     dedups against the same Trivy CVE in scanner.merge.jq (which keys on
#     id+pkg+version). The `test("^CVE-...")` anchor rejects malformed ids like
#     "CVENOTREAL-1" so only a well-formed CVE is ever adopted. Falls back to
#     the primary id when there is no CVE alias (e.g. a github-action GHSA).
import "scope" as scope {search:"./"};
import "dependency-key" as dep {search:"./"};
def probability: type == "number" and . >= 0 and . <= 1;
[
  .matches[]? as $m |
  ($m.artifact | scope::ci_artifact) as $ci |
  select($ARGS.named.profile != "oss-assessment" or ($ci|not)) |
  $m.vulnerability as $v |
  ([$v] + [$m.relatedVulnerabilities[]?]) as $sources |
  ([$sources[].id | dep::advisory_id | strings | select(test("\\ACVE-[0-9]{4}-[0-9]+\\z"))]
    | first // ($v.id | dep::clean)) as $id |
  ($id | dep::advisory_id) as $key |
  # Never attribute an alias's EPSS or KEV entry to a different CVE.
  ([$sources[] as $src | $src.epss[]? | objects |
    select(((.cve // $src.id) | dep::advisory_id) == $key and (.epss | probability))] | max_by(.date // "")) as $epss |
  ([$sources[] as $src | ($src.knownExploited // $src.knownExploitedVulnerabilities) |
    select(type == "array") |
    if any(.[]; type == "object" and ((.cve // .cveID // $src.id) | dep::advisory_id) == $key) then true
    elif . == [] and ($src.id | dep::advisory_id) == $key then false else empty end]) as $kev |
  {
    id:$id, epss:$epss.epss,
    epss_percentile:($epss.percentile | if probability then . else null end),
    epss_date:($epss.date | if type == "string" then . else null end),
    kev:(if any($kev[]; . == true) then true else $kev[0] end),
    risk:($v.risk | if type=="number" then . else null end),
    fix_state:($v.fix.state | if type=="string" then . else null end),
    version_uncertain:($m.artifact.type == "github-action" and
      (($m.artifact.version // "") | test("^([0-9a-f]{40}|v?[0-9]+[.][0-9]+[.][0-9]+([+-].+)?)$") | not)),
    pkg: ($m.artifact.name | dep::clean),
    version: ($m.artifact.version // "" | dep::clean),
    fix: ([$m.vulnerability.fix.versions[]? | select(type=="string")] | join(", ")),
    severity: ($m.vulnerability.severity // "UNKNOWN" | dep::clean | ascii_upcase),
    title: ($m.vulnerability.description // "N/A"),
    found_by: "grype",
    cvss: (( [ $m.vulnerability.cvss[]? | select(.type == "Primary") | .metrics.baseScore ] | first
             // ($m.vulnerability.cvss[0]?.metrics.baseScore) // null ) | tonumber? // null)
  } + (if $ci then {ci_only:true} else {} end) |
  dep::normalize_stdlib($m.artifact.type == "go-module")
]
