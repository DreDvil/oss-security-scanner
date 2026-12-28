include "image";
import "dependency-key" as dep;
include "scope";
include "assessment";
include "product";

# Input is the normalized model. A failed operation is distinct from a
# finding: the latter must remain visible even if another check failed.
def completed: .status | IN("pass", "warn", "fail");

def coverage:
  .scanners | del(.dependencies) | to_entries |
  map(select(.value.status != "skipped")) as $tasks |
  [$tasks[] | select(.value.status == "error") | .key] as $failed |
  [$tasks[] | select(.value | completed) | .key] as $done |
  {requested:($tasks|length), completed:($done|length), failed:$failed,
   status:(if ($done - ["syft"] | length) == 0 then "failed"
           elif ($done|length) < ($tasks|length) then "partial" else "complete" end)};

def highest_level($counts):
  if $counts.critical > 0 then "critical"
  elif $counts.high > 0 then "high"
  elif $counts.medium > 0 then "medium"
  elif $counts.low > 0 then "low" else null end;

# Multiple engines can flag the same action reference with different levels.
# Keep the original scanner and native diff data, but score that location once.
def promotions:
  def rank: {critical:4,high:3,medium:2,low:1,info:0}[.] // 0;
  [.zizmor.duplicates[]? | select(.primary_severity and
      (.severity | rank) > (.primary_severity | rank))] |
  group_by([.path,.line]) | map(max_by(.severity | rank));

# Fixed policy owned by the scanner, independent of the scanned repository.
# Scores can raise the verdict, never relax an explicit scanner decision.
def risk_policy:
  {version:"risk-v2", warn_at:20, fail_at:70, cap:100, rounding:"floor",
   image_grouping:"advisory-max-severity",
   weights:{
     standard:{critical:20,high:5,medium:2,low:0.5},
     semgrep:{critical:20,high:3,medium:1,low:0},
     hadolint:{error:3,warning:1}, secret:25, malware:30}};

def weighted($weights):
  . as $levels | reduce ($weights | keys[]) as $level
    (0; . + ($levels[$level] // 0) * $weights[$level]);

def summarize_image:
  # On a VT refresh the original signal fields live on the advisory groups.
  (.signals // (reduce (.findings[] | select(has("kev"))) as $g
     ({}; .[$g.id] = ($g | {kev,epss,epss_percentile,epss_date})))) as $signals |
  del(.signals) |
  .findings |= image_advisories |
  .findings |= map(. + ($signals[.id] // {})) |
  .count = (.findings | length) | .advisories = .count |
  .occurrence_count = ([.findings[].occurrences | length] | add // 0) |
  .counts = (reduce .findings[] as $row ({critical:0,high:0,medium:0,low:0};
    .[$row.severity] += 1));

# Only remove the same finding on the same bytes. An image may also carry
# other copies of a package or report a more severe rating. Keep those, and
# always retain the complete original evidence and scanner status in Atlas.
def image_contribution($s):
  def rank: {critical:4,high:3,medium:2,low:1,info:0}[.];
  .environment.release as $r |
  if .policy.image_overlap == "verified-file-v1" and ($s.image | completed)
     and (($r.artifact_sha256 // "") | test("^[0-9a-f]{64}$"))
     and $r.artifact_sha256 == $r.image_file.sha256 and (($r.image_file.path // "") | length > 0)
  then
    ($r.image_file.path | ltrimstr("/")) as $path |
    (reduce ($s.dependencies.vulns[]? | select(.source | IN("Trivy","Trivy + Grype"))) as $v
        ({}; .[$v | dep::canonical | tojson] = ($v.severity | rank))) as $file |
    def shared:
      .pkg != null and .version != null and ((.path // "") | ltrimstr("/")) == $path and
      (($file[dep::normalize_stdlib(.type | IN("gobinary","gomod")) | dep::canonical | tojson] // -1)
       >= (.severity | rank));
    ($s.image | .findings = [.findings[].occurrences[] | select(shared | not)] | summarize_image) as $extra |
    {image:$extra, overlap:{
       matched_occurrences:($s.image.occurrence_count - $extra.occurrence_count),
       excluded_advisories:($s.image.advisories - $extra.advisories),
       additional_advisories:$extra.advisories}}
  else null end;

def technical_decision($lang; $legacy; $project):
  def tr($en;$ru): if $lang == "ru" then $ru else $en end;
  def describe($label; $levels):
    [$levels | to_entries[] | select(.value > 0) | "\(.value) \(.key | ascii_upcase)"] |
    if length > 0 then $label + " · " + join(", ") else empty end;
  if $legacy then . else .policy.profile = (.environment.profile // "oss-assessment") end |
  .policy.risk = risk_policy |
  if (.scanners.image | completed) then .scanners.image |= summarize_image else . end |
  if $project and .policy.profile == "oss-assessment" then product_report else . end |
  # Project once. The admission decision still needs the actual license
  # records, while the risk score never includes a license rating.
  (if $legacy then .scanners
   elif .policy.view == "product-v1" then .scanners | without_license_risk
   else .scanners | product_scanners end) as $s |
  $s.dependencies as $d |
  $s.semgrep as $sg |
  $s.hadolint as $hl |
  ($d.secrets | length) as $sec |
  (($s.virustotal.malicious // 0) > 0) as $malware |
  $d.counts as $deps |
  ($s | promotions) as $promoted |
  (reduce $promoted[] as $p (($sg.counts // {}); .[$p.primary_severity] -= 1)) as $sem |
  (reduce $promoted[] as $p ({}; .[$p.severity] += 1)) as $upgraded |
  image_contribution($s) as $contribution |
  ($s | del(.dependencies,.trivy,.grype,.semgrep,.syft,.hadolint,.virustotal) |
    if $contribution then .image = $contribution.image else . end) as $extra |
  # Count promoted locations once, at the stronger engine's weight.
  (reduce ($extra[].findings[]?, $promoted[]) as $item
    ({critical:0,high:0,medium:0,low:0,info:0}; .[$item.severity] += 1)) as $x |
  .policy.risk as $policy |
  $policy.weights as $weights |
  ({dependencies:($deps | weighted($weights.standard)),
   semgrep:($sem | weighted($weights.semgrep)),
   semgrep_zizmor:($upgraded | weighted($weights.standard)),
   hadolint:({error:$hl.errors,warning:$hl.warnings} | weighted($weights.hadolint)),
   secrets:($sec * $weights.secret),
   virustotal:(if $malware then $weights.malware else 0 end)}
   + ($extra | map_values(.counts | weighted($weights.standard)))) as $components |
  ($components | add) as $points |
  ([$policy.cap, ($points | floor)] | min) as $score |
  .environment.offline as $root_offline |
  ([.environment.databases // {} | to_entries[] |
      select(.value.status == "expired" or ($root_offline and (.value.status|IN("unknown","missing")))) | .key]) as $invalid |
  .coverage = coverage |
  (if .coverage.status == "complete" and
      (($invalid|length)>0 or $s.antivirus.reason == "stale_database")
     then .coverage.status = "partial" else . end) |
  (if .coverage.status == "complete" and $sg.baseline.available == false
   then .coverage.status = "partial" else . end) |
  ([$d.status, $sg.status, $hl.status, $s.virustotal.status, $extra[].status]) as $statuses |
  (if ($statuses | index("fail")) or $upgraded.critical > 0 then ["fail","scanner_fail"]
   elif .coverage.status == "failed" and (.coverage.failed | length) > 0 then ["error","incomplete"]
   elif $score >= $policy.fail_at then ["fail","score_fail"]
   elif ($statuses | index("warn")) or ($promoted|length) > 0 then ["warn","scanner_warn"]
   elif $score >= $policy.warn_at then ["warn","score_warn"]
   elif .coverage.status != "complete" or $d.warning or ($sg.errors // 0) > 0 then ["inconclusive","incomplete"]
   else ["pass","complete"] end) as [$status,$trigger] |
  (if .coverage.status == "complete" and ($d.warning or ($sg.errors // 0) > 0)
   then .coverage.status = "partial" else . end) |
  # Policy levels for tools without CVE-style severities are documented in README.
  {critical: ($x.critical + $deps.critical + ($sem.critical // 0) + $sec + (if $malware then 1 else 0 end)),
   high:     ($x.high + $deps.high + ($sem.high // 0) + ($hl.errors // 0)),
   medium:   ($x.medium + $deps.medium + ($sem.medium // 0) + ($hl.warnings // 0)),
   low:      ($x.low + $deps.low + ($sem.low // 0))} as $counts |
  (($x | add) - ($promoted | length) + ($d.vulns|length) + ($d.misconfigurations|length) + $sec + ($sg.count // 0) +
   ($hl.total // 0) + (if $malware then 1 else 0 end)) as $total |
  [
    (if $trigger == "score_fail" or $trigger == "score_warn" then
       (if $trigger == "score_fail" then $policy.fail_at else $policy.warn_at end) as $limit |
       tr("Risk score";"Оценка риска") + " · \($score) ≥ \($limit) (\($status|ascii_upcase))"
     else empty end),
    (if $malware then "VirusTotal · \($s.virustotal.malicious)/\($s.virustotal.evaluated // $s.virustotal.engines)" else empty end),
    (if $sg.reason == "no_targets" then tr("Semgrep found no files to check";"Semgrep не нашёл файлов для проверки") else empty end),
    describe((if $d.target.kind == "artifact" then tr("Release file dependencies";"Зависимости файла")
              elif $d.target.kind == "source" then tr("Source code dependencies";"Зависимости исходного кода")
              else tr("Dependencies and configuration";"Зависимости и конфигурация") end);
      {critical:$deps.critical, high:$deps.high, medium:$deps.medium, low:$deps.low}),
    (if $sec > 0 then tr("Secrets";"Секреты") + " · \($sec)" else empty end),
    describe("Semgrep Security"; $sem),
    describe("Semgrep + zizmor"; $upgraded),
    ($extra | to_entries[] |
      describe(({image:tr("Container image";"Контейнерный образ"),licenses:tr("Licenses";"Лицензии"),
        antivirus:"ClamAV",shellcheck:"ShellCheck",gitleaks:"Gitleaks"}[.key] // .key); .value.counts)),
    (if ($invalid|length)>0 then tr("Database unavailable or expired";"База недоступна или просрочена") + " · " + ($invalid | join(", ")) else empty end),
    (if $s.antivirus.reason == "stale_database" then tr("ClamAV signatures out of date";"Устарели сигнатуры ClamAV") else empty end),
    (if $sg.baseline.available == false then
      tr("Semgrep comparison unavailable"; "Сравнение Semgrep недоступно") else empty end),
    (if ($sg.parse_warnings // 0) > 0 then
       tr("Semgrep parse warnings";"Предупреждения разбора Semgrep") + " · \($sg.parse_warnings)" else empty end),
    (if ($sg.errors // 0) > ($sg.parse_warnings // 0) then
       tr("Semgrep errors";"Ошибки Semgrep") + " · \($sg.errors - ($sg.parse_warnings // 0))" else empty end),
    (if $s.virustotal.reason == "hash_not_found" then
       tr("VirusTotal · unknown SHA-256";"VirusTotal · хеш не найден") else empty end),
    (if $s.virustotal.reason == "vt_pending" then
       tr("VirusTotal · awaiting analysis";"VirusTotal · ожидается результат анализа") else empty end),
    describe("Hadolint"; {error:$hl.errors, warning:$hl.warnings}),
    (if $d.warning then tr("No packages identified despite manifests";"Манифесты есть, пакеты не определены") else empty end),
    (if .coverage.failed | length > 0 then
       tr("Check failed";"Ошибка проверки") + " · " + (.coverage.failed | join(", ")) else empty end),
    (if .coverage.status == "failed" and (.coverage.failed | length) == 0 then
       tr("No applicable checks completed";"Нет выполненных проверок") else empty end)
  ] as $reasons |
  .verdict = {
    status:$status, counts:$counts, total:$total, unrated:($total - ($counts|add)),
    score:(if $status | IN("error","inconclusive") then null else $score end),
    risk:({points:$points, components:$components, trigger:$trigger} +
          (if $contribution then {image_overlap:$contribution.overlap} else {} end)),
    highest_severity:highest_level($counts), reasons:$reasons,
    summary:(if $reasons | length > 0 then $reasons | join("  /  ")
             else tr("Checks completed without blocking findings";"Проверки завершены без блокирующих находок") end)
  } | if $legacy then . else assess($s;$lang) end |
  if .policy.view == "product-v1" then del(.assessment.ci,.verdict.risk.components.semgrep_zizmor) else . end;

# Compute each delivery with the same risk rules. A standalone binary is
# independent of Dockerfile and image checks. Carry over binary evidence to
# the image only after the actual image member has matched the binary digest.
def delivery($kind; $lang):
  if $kind=="artifact" then
    del(.scanners.image, .environment.release.image_file) |
    .scanners.hadolint = {status:"skipped"}
  elif .assessment.provenance.image_file.matches_artifact != true then
    del(.assessment.trust, .environment.release.artifact_sha256,
        .environment.release.image_file, .environment.databases.grype) |
    .scanners |= (.dependencies = {status:"skipped",vulns:[],secrets:[],misconfigurations:[],counts:{}} |
       (.trivy,.grype,.syft,.virustotal) = {status:"skipped"} | del(.antivirus,.licenses))
  else . end |
  technical_decision($lang;false;false) |
  {decision:.assessment.decision, advisories:.assessment.applicability.advisories,
   points:.verdict.risk.points, score:.verdict.score, reasons:.assessment.reasons,
   coverage:.coverage.status};

def delivery_preference:
  # No choice between blocked or insufficiently assessed deliveries.
  def rank: {ALLOW:0, CONDITIONAL:1, REVIEW:2, BLOCK:3}[.decision];
  if (.artifact and .image) then
    if (.artifact | rank) < 2 and (.artifact | rank) < (.image | rank) then "artifact"
    elif (.image | rank) < 2 and (.image | rank) < (.artifact | rank) then "image"
    else null end
  else null end;

def decide_with_scope($lang; $legacy; $project):
  (.assessment | {vex,trust,upgrades}) as $release |
  technical_decision($lang; $legacy; $project) |
  if .generator == null or $legacy then . else
    .assessment += $release |
    (.assessment.provenance.artifact_sha256 != null) as $binary |
    (if $binary then "artifact" else "source" end) as $scope |
    # A claim about one product never resolves the same ID in another.
    (reduce ($release.vex.entries[]? | select(.status!="under_investigation")) as $e
      ({}; .[$e.target][$e.id] = true)) as $classified |
    ([ (.scanners.dependencies.vulns[]? | select(.ci_only!=true) | [$scope,.id]),
       (.scanners.image.findings[]? | ["image",.id]) ] |
     map(.[1] |= (gsub("^\\s+|\\s+$";"") | ascii_upcase) | select($classified[.[0]][.[1]] != true) | .[1]) |
     unique | length) as $remaining |
    .assessment.applicability.unconfirmed = $remaining |
    .assessment.deliveries = (
      (if $binary then {artifact:delivery("artifact";$lang)} else {} end) +
      (if .scanners.image then {image:delivery("image";$lang)} else {} end)) |
    .assessment.preferred = (.assessment.deliveries | delivery_preference)
  end;

def decide($lang): decide_with_scope($lang; false; true);

# Older retained models lack package origin, so a VT-only refresh cannot
# reconstruct a reliable product scope. Preserve the historical scoring scope.
def refresh_decision:
  decide_with_scope(.language; .environment.profile == null and .policy.profile == null;
                     .policy.view == "product-v1");
