# scanner.merge.jq
# Input: jq -s on two files containing normalized arrays, Trivy then Grype.
# Output: deduplicated array, sorted by severity descending.
#
# Canonical key: advisory ID, package and installed version (see dependency-key.jq).
# found_by: derived from SET of distinct scanner names in the group.
import "dependency-key" as dep {search:"./"};

def sev_rank:
  if . == "CRITICAL"   then 5
  elif . == "HIGH"     then 4
  elif . == "MEDIUM"   then 3
  elif . == "LOW"      then 2
  elif . == "NEGLIGIBLE" then 1
  else 0 end;

if length != 2 or any(.[]; type != "array") then error("Expected two vulnerability arrays") else add end
| group_by(dep::canonical)
| map(
    . as $grp |
    (map(.found_by) | unique) as $scanners |
    (if $scanners == ["grype","trivy"] then "both" else $scanners[0] end) as $fb |
    (sort_by(.severity | sev_rank) | last) as $win |
    (map(select(.epss != null)) | max_by(.epss_date // "")) as $ep |
    $win + {
      epss:$ep.epss, epss_percentile:$ep.epss_percentile, epss_date:$ep.epss_date,
      kev:(if any(.[]; .kev == true) then true elif any(.[]; .kev == false) then false else null end),
      risk:(map(.risk) | max), version_uncertain:any(.[]; .version_uncertain == true),
      fix_state:(map(.fix_state | strings) | first),
      found_by: $fb,
      cvss: ([$grp[].cvss] | map(select(. != null)) | first // null),
      fix:  ([$grp[].fix]  | map(select(. != null and . != "")) | first // "")
    }
      # Keep the package in scope if even one source reports a product
      # location or lacks sufficient evidence to classify the dependency.
      | if all($grp[]; .ci_only == true) then .ci_only = true else del(.ci_only) end
      | if .fix != "" then .fix_state = "fixed" else . end
      | .priority = (if .kev == true or .epss >= 0.5 then "urgent"
          elif .epss >= 0.1 or (.severity | IN("CRITICAL","HIGH")) then "high"
          elif .severity == "MEDIUM" then "medium" else "low" end)
  )
| sort_by(.severity | sev_rank) | reverse
