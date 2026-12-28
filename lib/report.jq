include "verdict";
include "semgrep";
import "scope" as scope;

# Exactly one scanner result per job. Large documents arrive through
# --slurpfile. Keep the unfiltered data in raw/ and derive policy once here.
def counts:
  reduce .[] as $item ({critical:0,high:0,medium:0,low:0};
    .[$item.severity | ascii_downcase] += ($item.count // 1));

def dependency_status($counts; $secrets):
  if $counts.critical > 0 or $secrets > 0 then "fail"
  elif $counts.high > 0 then "warn" else "pass" end;

def engine($rows; $config; $secrets):
  if completed then
    ($rows | counts) as $c |
    ($config | counts) as $m |
    . + $c + {status:dependency_status({critical:($c.critical+$m.critical), high:($c.high+$m.high)}; $secrets)}
  else . end;

# Only collapse observations with the same rule, file and line. Historical
# secrets in another commit are independent, even when coordinates coincide.
def remove_duplicates($lookup; $source):
  .findings as $rows |
  (reduce $rows[] as $r ({findings:[],duplicates:[]};
    $lookup[[$r.id,$r.path,$r.line]|tojson] as $prior |
    if $prior != null and ($source != "trivy" or $r.commit == $commit)
    then .duplicates += [$r + {also_reported_by:$source} +
         (if $source == "semgrep" then {primary_severity:$prior} else {} end)]
    else .findings += [$r] end)) as $result |
  . + $result;

def additional($groups; $secrets):
  del(.trivy,.grype,.syft,.virustotal,.semgrep,.hadolint) |
  if .zizmor.findings then
    (reduce ($groups[] | select(.check_id | endswith(".github-actions-mutable-action-tag"))) as $rule
      ({}; reduce $rule.locations[] as $loc (.;
        (["unpinned-uses",$loc.path,$loc.line]|tojson) as $key |
        if .[$key] == null or ($rule.severity | semgrep_rank) > (.[$key] | semgrep_rank)
        then .[$key] = $rule.severity else . end))) as $pins |
    .zizmor |= remove_duplicates($pins; "semgrep")
  else . end |
  if .gitleaks.findings then
    (reduce $secrets[] as $r ({}; .[[$r.rule,$r.file,$r.line]|tojson] = "critical")) as $index |
    .gitleaks |= remove_duplicates($index; "trivy")
  else . end |
  map_values(
    .findings //= [] | .counts = (.findings | counts) | .count = (.findings | length) |
    if completed then
      .status = (if .counts.critical > 0 then "fail"
                 elif .counts.high + .counts.medium + .counts.low > 0 then "warn"
                 else "pass" end)
    else . end);

def active($ignore): map(select($ignore[.id | ascii_upcase] != true));
def as_set: reduce .[] as $v ({}; .[$v] = true);
def location_count: map(.count) | add // 0;
def new_count: [.[] | .locations[] | select(.is_new)] | length;

(add | with_entries(
    if .value.status == "skipped_no_docker" then .value = {status:"skipped",reason:"no_dockerfiles"}
    elif .value.status == "skipped_too_large" then .value = {status:"skipped",reason:"archive_too_large"}
    elif .value.status == "error" then .value.error_message =
      (if .value.reason == "normalization" then "See logs/merge.log" else "See logs/" + .key + "-run.log" end)
    else . end
)) as $state |
($cfg[0].cve_ignore // [] | map(ascii_upcase) | as_set) as $cves |
($cfg[0].semgrep_rule_ignores // [] | as_set) as $rules |
($merged[0] | active($cves)) as $kept |
($semgrep[0].results // []) as $locations |
($semgrep[0].paths.scanned | if type == "array" then length else null end) as $scanned |
($locations | semgrep_baseline($state.semgrep.baseline; $sg_diff[0])) as $base |
(if $base.available then
  reduce $sg_diff[0].results[] as $row ({}; .[$row | semgrep_key] = true)
 else null end) as $new |
($locations | semgrep_policy($rules; $exceptions[0]; $date[:10])) as $selection |
($contexts[0] | INDEX(semgrep_key)) as $context |
($selection.visible | map(.context_id = $context[semgrep_key].context_id) |
  semgrep_grouped($min; $new)) as $all_groups |
($all_groups | map(select(.category == "security"))) as $groups |
($all_groups | map(select(.category == "audit"))) as $audit |
($groups | counts) as $sg_counts |
($groups | location_count) as $sg_count |
# Engine totals and merged rows must use the same scope.
def trivy_results:
  $trivy[0].Results[]? |
  select($environment.profile != "oss-assessment" or (scope::ci_result | not));
([trivy_results | .Target as $file | .Secrets[]? |
  {rule:.RuleID, category:.Category, severity:((.Severity // "unknown") | ascii_downcase),
   title:.Title, file:$file, line:.StartLine}]) as $secrets |
([trivy_results | .Target as $file | .Misconfigurations[]? |
  select((.Status // "FAIL") == "FAIL") |
  {id:.ID, title:(.Title // .Message), severity:(.Severity | ascii_downcase), file:$file,
   line:.CauseMetadata.StartLine}]) as $configs |
($state.trivy | engine(($trivy_rows[0] | active($cves)); $configs; ($secrets|length))
 | .secrets = ($secrets|length)
 | if completed then
     .product_packages = ([$trivy[0].Results[]? | select(scope::ci_result | not) | .Packages | length] | add // 0)
   else . end) as $tri |
($state.syft |
  if completed then
    .product_packages = ([$syft[0].artifacts[]? | select(scope::ci_artifact | not)] | length)
  else . end) as $inventory |
($state.grype | engine(($grype_rows[0] | active($cves)); []; 0)) as $gry |
($kept | map({id, pkg, version, title, cvss, priority, version_uncertain,
   epss, epss_percentile, epss_date, kev, risk, fix_state,
   severity:(.severity | ascii_downcase), fixed:(if .fix == "" then null else .fix end),
   source:(if .found_by == "both" then "Trivy + Grype" elif .found_by == "trivy" then "Trivy" else "Grype" end)
} + (if .ci_only then {ci_only:true} else {} end))) as $vulns |
($vulns + $configs | counts) as $dep_counts |
($gry.manifests and $gry.package_source == "sbom_catalog" and $gry.packages == 0 and ($tri.packages // 0) == 0
 and ($merged[0] | length) == 0 and ($gry | completed)) as $empty |
(dependency_status($dep_counts; ($secrets|length))) as $level |
($hadolint[0] // [] | map({level,rule:.code,line,msg:.message,file:((.file // "") | ltrimstr("/src/"))})) as $lint |
{
  schema_version:"2",
  environment:$environment,
  target:{provider:$provider,name:$repo,url:$url,ref:$ref,date:$date,commit:(if $commit == "" then null else $commit end)},
  language:$lang, images:$images,
  policy:{strict:$strict,dependency_key:"component-v2",image_overlap:"verified-file-v1",
          overlap:"strongest-v1",priority:"epss-kev-v1",semgrep_min_severity:$min,repo_config:$config_enabled,
          semgrep_exceptions:$exceptions[0], semgrep_classification:"security-audit-v1",
          semgrep_excludes:($cfg[0].semgrep_excludes // []),
          cve_ignore:($cfg[0].cve_ignore // []),semgrep_rule_ignores:($cfg[0].semgrep_rule_ignores // [])},
  scanners:(($state|additional($groups;$secrets)) + {
    trivy:$tri, grype:$gry, syft:$inventory,
    virustotal:($state.virustotal + ($vt[0] // {})),
    semgrep:($state.semgrep + {
      findings:$groups, count:$sg_count, counts:$sg_counts, errors:($semgrep[0].errors | length),
      audit:{findings:$audit, count:($audit|location_count), counts:($audit|counts)},
      exceptions:$selection.exceptions,
      baseline:(if $base.available then $base + {
          files_scanned:($sg_diff[0].paths.scanned | length),
          new_count:($groups|new_count), audit_count:($audit|new_count),
          highest_severity:highest_level([$groups[] | select(any(.locations[]; .is_new))] | counts)
        } else $base end),
      files_scanned:$scanned,
      parse_warnings:([$semgrep[0].errors[]? | select(type=="object" and partial_parse)] | length),
      diagnostics:([$semgrep[0].errors[]? | select(type=="object") |
        {kind:(.type | if type == "array" then .[0] else . end | if type=="string" then . else "Unknown" end),
         file:(.path | if type=="string" then ltrimstr("/src/") else null end)}] |
        group_by([.kind,.file]) | map(.[0] + {count:length})),
      status:(if ($state.semgrep|completed|not) then $state.semgrep.status
              elif $sg_counts.high + $sg_counts.critical > 0 then "fail" elif $sg_count > 0 then "warn"
              elif $scanned == 0 or ($semgrep[0].errors|length) > 0 then "inconclusive" else "pass" end)
    } + (if $semgrep[0].workflow_retry then {workflow_retry:$semgrep[0].workflow_retry} else {} end)
      + (if $scanned == 0 and ($all_groups|length) == 0 then {reason:"no_targets"} else {} end)),
    hadolint:($state.hadolint + {findings:$lint,total:($lint|length),
      errors:([$lint[]|select(.level=="error")]|length),
      warnings:([$lint[]|select(.level=="warning")]|length)}),
    dependencies:({
      status:(if $level != "pass" then $level
              elif ($tri|completed|not) and ($gry|completed|not) then
                if $tri.status=="error" or $gry.status=="error" then "error" else "skipped" end
              elif $empty or $tri.status=="error" or $gry.status=="error" then "inconclusive"
              else "pass" end),
      counts:$dep_counts, vulns:$vulns, secrets:$secrets, misconfigurations:$configs,
      sbom_present:($state.syft.status=="pass"),
      sources:{trivy:([$kept[] | select(.found_by != "grype")]|length),
               grype:([$kept[] | select(.found_by != "trivy")]|length),
               both:([$kept[] | select(.found_by == "both")]|length),merged:($kept|length)}
    } + (if $empty then {warning:"manifests-present-zero-packages"} else {} end))
  }),
  artifacts:$artifacts,
  suppressed:(
    [$merged[0][] | select($cves[.id | ascii_upcase]) | . + {suppressed_by:"cve_ignore",detail:(.pkg + "@" + .version)}] +
    $selection.suppressed
  ),
  diff:null
}
| if (.suppressed | length) > 0 then .artifacts += ["suppressed.json"] else . end
| .scanners |= (scope::mark_ci | scope::mark_development($environment.release))
| if $image_signals[0] then .scanners.image.signals = $image_signals[0].advisories else . end
| decide($lang)
