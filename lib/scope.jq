# Match known pipeline metadata and dedicated top-level pipeline directories.
# A package called "ci", an arbitrary YAML file or src/ci/*.go is not enough.
def ci_path:
  if type != "string" then false else
    (if contains("\\") then split("\\") | join("/") else . end) |
    ltrimstr("/src/") | ltrimstr("./") | ltrimstr("/") | ascii_downcase |
    if contains("/") then
      startswith(".github/workflows/") or startswith(".github/actions/") or startswith(".gitlab/ci/") or
      (split("/")[0] | IN(".circleci",".buildkite",".teamcity","ci",".ci",".azure-pipelines",
                          "github-action","github-actions"))
    elif . == "jenkinsfile" or startswith("jenkinsfile.") then true
    elif endswith(".yml") or endswith(".yaml") then
      (if endswith(".yml") then .[:-4] else .[:-5] end) |
      IN(".gitlab-ci",".travis",".drone","azure-pipelines","bitbucket-pipelines","appveyor",".appveyor","action")
    else false end
  end;

def ci_rule:
  type == "string" and
  test("(^|[._-])(github[-_]?actions?|gitlab[-_]?ci|circleci|azure[-_]?pipelines?|bitbucket[-_]?pipelines?|jenkinsfile|travis[-_]?ci|buildkite)([._-]|$)";"i");

def ci_package:
  type == "string" and
  (ascii_downcase | IN("github-action","github-actions","github_action","github_actions","githubaction","githubactions","gha"));

# Apply the same rule to the package inventory and to actual matches.
# Mixed locations and unknown origins stay in the product scope.
def ci_artifact:
  (.type | ci_package) or
  (((.locations // []) | length) > 0 and
   all(.locations[]; (.path // .accessPath) | ci_path));

def ci_result: (.Type | ci_package) or (.Target | ci_path);

# Keep native scanner output, with explicit scope for mixed evidence.
# A Semgrep group can contain product AND workflow locations.
def mark_ci:
  def mark($rule):
    if $rule or ((.path // .file) | ci_path) then .ci_only = true else . end;
  def tag_groups:
    map((.check_id | ci_rule) as $rule | .locations |= map(mark($rule)));
  if .semgrep.findings then .semgrep.findings |= tag_groups else . end |
  if .semgrep.audit.findings then .semgrep.audit.findings |= tag_groups else . end |
  if .dependencies.secrets then .dependencies.secrets |= map(mark(false)) else . end |
  if .dependencies.misconfigurations then .dependencies.misconfigurations |= map(mark(false)) else . end |
  reduce ["hadolint","shellcheck","gitleaks","antivirus"][] as $key (.;
    if .[$key].findings then .[$key].findings |= map(mark(false)) else . end);

# When cataloguing a standalone binary, ShellCheck has inspected scripts
# from the source checkout. Keep those observations separate from CI and
# from the binary. A shell release retains the conservative source scope.
def shell_filename: test("[.](sh|bash|ksh|dash|bats|zsh|ash)$";"i");
def standalone_binary:
  .artifact_sha256 != null and ((.artifact_name // "") | shell_filename | not);

def mark_development($release):
  if .shellcheck then
    ($release | standalone_binary) as $binary |
    .shellcheck |= (
      .findings |= map(if $binary and .ci_only != true then .dev_only = true else . end) |
      .development_count = ([.findings[] | select(.dev_only)] | length))
  else . end;

def scope_highest:
  (map({critical:4,high:3,medium:2,low:1}[.] // 0) | max // 0) as $n |
  [null,"low","medium","high","critical"][$n];

# One count per visible observation. A higher secondary rating changes
# only the maximum. Corresponding primary locations have already been counted.
def ci_summary:
  mark_ci |
  {dependencies:([(.dependencies.vulns[]?, .dependencies.misconfigurations[]?) |
                   select(.ci_only) | .severity] +
                [.dependencies.secrets[]? | select(.ci_only) | "critical"]),
   semgrep:[.semgrep.findings[]? | .severity as $s | .locations[]? | select(.ci_only) | $s],
   hadolint:[.hadolint.findings[]? | select(.ci_only) |
     ({error:"high",warning:"medium"}[.level] // "info")],
   actionlint:[.actionlint.findings[]?.severity],
   zizmor:[.zizmor.findings[]?.severity],
   shellcheck:[.shellcheck.findings[]? | select(.ci_only) | .severity],
   gitleaks:[.gitleaks.findings[]? | select(.ci_only) | .severity],
   antivirus:[.antivirus.findings[]? | select(.ci_only) | .severity]} as $levels |
  ($levels | map_values(length | select(. > 0))) as $numbers |
  {total:($numbers | add // 0),by_scanner:$numbers,
   highest_severity:([$levels[][], .zizmor.duplicates[]?.severity] | scope_highest)};

def scope_counts:
  reduce .[] as $row ({critical:0,high:0,medium:0,low:0};
    .[$row.severity] += ($row.count // 1));

def scope_complete: .status | IN("pass","warn","fail");

def scope_dependencies:
  .vulns |= map(select(.ci_only != true)) |
  .secrets |= map(select(.ci_only != true)) |
  .misconfigurations |= map(select(.ci_only != true)) |
  .counts = (.vulns + .misconfigurations | scope_counts) |
  .sources = (.vulns | {
    merged:length, trivy:(map(select(.source!="Grype"))|length),
    grype:(map(select(.source!="Trivy"))|length), both:(map(select(.source=="Trivy + Grype"))|length)}) |
  if scope_complete then
    .status = (if .counts.critical > 0 or (.secrets|length) > 0 then "fail"
               elif .counts.high > 0 then "warn" else "pass" end)
  else . end;

def scope_semgrep:
  def groups:
    .findings |= map(.locations |= map(select(.ci_only != true)) |
                     .count = (.locations|length) | select(.count > 0)) |
    .count = ([.findings[].count] | add // 0) |
    .counts = (.findings | scope_counts);
  def new_levels:
    [.findings[]? | .severity as $s | .locations[] | select(.is_new) | $s];
  groups |
  if .audit then .audit |= groups else . end |
  if .baseline.available then
    .baseline.new_count = (new_levels | length) |
    .baseline.audit_count = (.audit | new_levels | length) |
    .baseline.highest_severity = (new_levels | scope_highest)
  else . end |
  if scope_complete then
    .status = (if .counts.critical + .counts.high > 0 then "fail"
               elif .count > 0 then "warn"
               elif .errors > 0 or .files_scanned == 0 then "inconclusive"
               else "pass" end)
  else . end;

def scope_hadolint:
  .findings |= map(select(.ci_only != true)) |
  .total = (.findings | length) |
  .errors = ([.findings[] | select(.level == "error")] | length) |
  .warnings = ([.findings[] | select(.level == "warning")] | length) |
  if scope_complete then
    .status = (if .errors > 0 then "fail" elif .warnings > 0 then "warn" else "pass" end)
  else . end;

def scope_extra($all):
  .findings |= map(select(($all|not) and .ci_only != true and .dev_only != true)) |
  if .duplicates then .duplicates |= map(select(($all|not) and (.path | ci_path | not))) else . end |
  .count = (.findings | length) | .counts = (.findings | scope_counts) |
  if scope_complete then
    .status = (if .counts.critical > 0 then "fail"
               elif .counts.high + .counts.medium + .counts.low > 0 then "warn"
               else "pass" end)
  else . end;

# The report retains the license evaluation for its own decision.
def without_license_risk:
  if .licenses.findings then .licenses |= scope_extra(true) else . end;

def product_findings:
  mark_ci |
  if .dependencies.vulns then .dependencies |= scope_dependencies else . end |
  if .semgrep.findings then .semgrep |= scope_semgrep else . end |
  if .hadolint.findings then .hadolint |= scope_hadolint else . end |
  reduce ["actionlint","zizmor","shellcheck","gitleaks","antivirus"][] as $key (.;
    if .[$key].findings then .[$key] |= scope_extra($key | IN("actionlint","zizmor"))
    else . end);

def product_scanners: product_findings | without_license_risk;
