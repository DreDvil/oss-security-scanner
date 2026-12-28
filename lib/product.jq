include "scope";

# Project the retained scanner data onto the object being assessed. Do this
# before coverage and admission so omitted jobs cannot veto a product result.
def product_report:
  def product_exceptions:
    (. // []) | map(select((.path | ci_path | not) and (.rule | ci_rule | not)));
  .environment.release as $release |
  ($release | standalone_binary) as $binary |
  (if $release.artifact_sha256 then "artifact" else "source" end) as $kind |
  .policy.view = "product-v1" |
  del(.scanners.actionlint, .scanners.zizmor, .images.actionlint, .images.zizmor,
      .scanners.semgrep.workflow_retry, .policy.overlap) |
  if $binary then del(.scanners.shellcheck, .images.shellcheck) else . end |
  .scanners |= product_findings |
  .policy.semgrep_exceptions |= product_exceptions |
  .policy.semgrep_rule_ignores |= ((. // []) | map(select(ci_rule | not))) |
  .policy.semgrep_excludes |= ((. // []) | map(select(ci_path | not))) |
  .scanners.semgrep.exceptions |= product_exceptions |
  .scanners.semgrep.diagnostics |= ((. // []) |
    map(if .file | ci_path then .file = null else . end)) |
  .suppressed |= ((. // []) | map(select(.ci_only != true and
    (.suppressed_by == "cve_ignore" or
     ((.id | ci_rule | not) and ((.path // (.detail | sub(":[0-9]+$";""))) | ci_path | not)))))) |
  (.suppressed | length == 0) as $none |
  .artifacts |= ((. // []) - ["actionlint.json","zizmor.json","semgrep_original.json","semgrep_retry.json"]
    - (if $binary then ["shellcheck.json"] else [] end)
    - (if $none then ["suppressed.json"] else [] end)) |
  (.scanners.trivy | scope_complete) as $tri |
  (.scanners.grype | scope_complete) as $gry |
  ($gry and .scanners.grype.package_source == "sbom_catalog") as $catalog |
  .scanners.syft |= (.role = "inventory" |
    .result = (if .status == "pass" then "generated" else .status end) |
    .consumers = (if $catalog then ["grype"] else [] end)) |
  .scanners.trivy.input = (if $tri then $kind else null end) |
  .scanners.grype.input = (if $catalog then "syft-sbom" elif $gry then $kind else null end) |
  .scanners.trivy.secrets = (.scanners.dependencies.secrets | length) |
  (if .scanners.image then .scanners.image.engine = "trivy" else . end) |
  .scanners.dependencies.target = {kind:$kind,name:($release.artifact_name // .target.name)} |
  .scanners.dependencies |= (
    .deduplication = {key:["id","package","version"],compared:($tri and $gry),
      overlap:(if $tri and $gry then .sources.both else null end),
      unique:(if $tri or $gry then .sources.merged else null end)});
