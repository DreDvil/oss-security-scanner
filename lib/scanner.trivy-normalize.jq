# Match the schema of scanner.grype-normalize.jq. No proprietary scanner
# fields, source snippets or detected secret values enter the merged table.
import "scope" as scope {search:"./"};
import "dependency-key" as dep {search:"./"};
[.Results[]? | scope::ci_result as $ci |
  select($ARGS.named.profile != "oss-assessment" or ($ci|not)) |
  (.Type | IN("gobinary","gomod")) as $go |
  .Vulnerabilities[]? |
  {
    id: (.VulnerabilityID | dep::clean),
    pkg: (.PkgName | dep::clean),
    version: (.InstalledVersion // "" | dep::clean),
    fix: (.FixedVersion // ""),
    severity: ((.Severity // "UNKNOWN") | dep::clean | ascii_upcase),
    title: (.Title // "N/A"),
    found_by: "trivy",
    cvss: ((.CVSS // {} | .nvd.V3Score // .ghsa.V3Score // .redhat.V3Score
            // (to_entries | .[0].value.V3Score)) | tonumber? // null)
  } + (if $ci then {ci_only:true} else {} end) | dep::normalize_stdlib($go)
]
