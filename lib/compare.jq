# Feed a v2 report on stdin and a v1 or v2 report through --slurpfile previous.
# A missing, failed or incompatible scan is not evidence that a finding closed.
import "dependency-key" as dep {search:"./"};
import "scope" as scope {search:"./"};

def unavailable: {available:false,new:[],closed:[],persistent:[]};
def successful: .status | IN("pass", "warn", "fail");
def present: type == "string" and length > 0;
def require_valid(condition):
  if condition then . else error("Incomplete comparison data") end;
def list: require_valid(type == "array");
def path: require_valid(present) | ltrimstr("/src/") | ltrimstr("./");
def line: require_valid(type == "number" and . > 0);

# Index by structured keys, independent of presentation. One pass over each
# set of keys avoids quadratic list subtraction on large dependency reports.
def changes($old; $new):
  {
    available:true,
    new:([$new | keys_unsorted[] as $k | select($old[$k] == null) | $new[$k]] | sort),
    closed:([$old | keys_unsorted[] as $k | select($new[$k] == null) | $old[$k]] | sort),
    persistent:([$new | keys_unsorted[] as $k | select($old[$k] != null) | $new[$k]] | sort)
  };
def compare($before; $after; indexer):
  try (
    ($before | indexer) as $a |
    ($after | indexer) as $b |
    if $a.policy == $b.policy then changes($a.rows; $b.rows) else unavailable end
  ) catch unavailable;

# Older reports retained CI observations. Apply the current scope before
# comparing even column/context availability. Preserve non-CI locations of a
# mixed rule. Malformed input disables only the affected comparison.
def product_baseline:
  def visible: .ci_only != true and ((.path // .file) | scope::ci_path | not);
  .scanners.dependencies.vulns |= (try (list | map(select(visible))) catch null) |
  .scanners.hadolint.findings |= (try (list | map(select(visible))) catch null) |
  .scanners.semgrep.findings |= (try (list | map(
    select(visible and (.check_id | scope::ci_rule | not)) |
    .locations |= (list | require_valid(length > 0) | map(select(visible))) |
    select(.locations | length > 0)
  )) catch null);

def dependency_key($v):
  $v | require_valid((.id | present) and (.pkg | present) and (.version | type == "string")) |
  dep::canonical | tojson;

def dependencies($legacy):
  (.policy.cve_ignore // []) as $ignore |
  .scanners as $s |
  $s.dependencies | require_valid(successful and (.warning | not)) |
  [$s.trivy, $s.grype] as $engines |
  require_valid(all($engines[]; successful or .status == "skipped" or ($legacy and . == null))) |
  {
    policy: [
      ($ignore | list | map(ascii_upcase) | unique),
      (if $legacy then null
       else [($s.trivy | successful), ($s.grype | successful), $s.grype.package_source] end)
    ],
    rows: (reduce (.vulns | list | .[]) as $v ({};
      .[dependency_key($v)] = "\($v.id) · \($v.pkg)\(if $v.version == "" then "" else "@" + $v.version end)"
    ))
  };

def semgrep($with_columns; $with_context):
  .policy as $p |
  .environment.rules as $rules |
  .scanners.semgrep | require_valid(successful and (.errors // 0) == 0) |
  {
    policy:[($rules.digest // null), ($p.strict // false), ($p.semgrep_min_severity // "medium"),
            ($p.semgrep_excludes // [] | list | unique),
            ($p.semgrep_rule_ignores // [] | list | unique),
            ($p.semgrep_classification // "legacy"),
            ([.exceptions[]? | select(.status != "expired") | [.rule,.path,.line]] | sort)],
    # Identical matches in a file form a multiset. A second occurrence must
    # still be reported even if both snippets have the same digest.
    rows:(reduce (.findings | list | .[]) as $rule ({rows:{},seen:{}};
      ($rule.check_id | require_valid(present)) as $id |
      reduce ($rule.locations | list | require_valid(length > 0) | .[]) as $loc (.;
        ($loc.path | path) as $file |
        ($loc.line | line) as $n |
        (if $with_columns then $loc.col else null end) as $col |
        (if $with_context then [$id,$file,$loc.context_id] else [$id,$file,$n,$col] end | tojson) as $key |
        .seen[$key] += 1 |
        .rows[[$key,.seen[$key]] | tojson] = "\($id) · \($file):\($n)\(if $col then ":" + ($col|tostring) else "" end)"
      )
    ) | .rows)
  };

def hadolint:
  .scanners.hadolint | require_valid(successful) |
  {
    rows:(reduce (.findings | list | .[]) as $item ({};
      ($item.rule | require_valid(present)) as $id |
      ($item.file | path) as $file |
      ($item.line | line) as $n |
      .[[$id, $file, $n] | tojson] = "\($id) · \($file):\($n)"
    ))
  };

def vt_count:
  try (.scanners.virustotal | require_valid(successful) |
      .malicious | require_valid(type == "number" and . >= 0)) catch null;

. as $now |
(if ($previous | length) == 1 then $previous[0] else null end) as $candidate |
(try ($candidate | require_valid(
      (.schema_version | IN("1", "2")) and
      (.target.name == null or (.target.name | ascii_downcase) == ($now.target.name | ascii_downcase))
    ) | if $now.policy.view == "product-v1" then product_baseline else . end) catch null) as $prev |
($prev.schema_version == "1") as $legacy |
# v1 and some older scanner outputs have no column numbers. In that case
# compare both sides at file and line granularity.
(try ([$prev, $now] | all(.[]; all(.scanners.semgrep.findings[]?.locations[]?; (.col | type) == "number")))
 catch false) as $with_columns |
(try ([$prev, $now] | all(.[]; all(.scanners.semgrep.findings[]?.locations[]?;
  (.context_id // "") | test("^v1:[a-f0-9]{64}$")))) catch false) as $with_context |
($prev | vt_count) as $vt_prev |
($now | vt_count) as $vt_now |
.diff = {
  # An older export lacks the package type needed to distinguish a Go
  # toolchain version from an unrelated "stdlib" release. Do not invent
  # resolutions when crossing normalization versions on such a baseline.
  cve:(if $prev.policy.dependency_key != $now.policy.dependency_key and
          any($prev.scanners.dependencies.vulns[]? | objects | .pkg | strings;
              (dep::clean | ascii_downcase) == "stdlib")
       then unavailable else compare($prev; $now; dependencies($legacy)) end),
  semgrep:compare($prev; $now; semgrep($with_columns; $with_context)),
  hadolint:compare($prev; $now; hadolint),
  virustotal:{available:($vt_prev != null and $vt_now != null), previous_available:($vt_prev != null), previous:($vt_prev // 0), current:($vt_now // 0)}
}
| if .diff.cve.available then
    ($prev | dependencies($legacy) | .rows) as $prior |
    .scanners.dependencies.vulns |= map(.is_new = ($prior[dependency_key(.)] == null))
  else . end
