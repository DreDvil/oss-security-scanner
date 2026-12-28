# Run the same severity conversion for fresh output and legacy comparisons.
def semgrep_severity:
  ascii_downcase | if . == "error" then "high" elif . == "warning" then "medium" else . end;

def semgrep_rank:
  {critical:4,high:3,medium:2,low:1,info:0}[semgrep_severity] // 0;

def semgrep_dedup:
  sort_by(-(.extra.severity | semgrep_rank)) |
  unique_by([.check_id,.path,.start.line,.start.col]);

def semgrep_results_valid:
  def identifier: type == "string" and length > 0;
  type == "array" and all(.[];
    (.check_id | identifier) and (.path | identifier)
    and (.start.line | type == "number") and (.extra.severity | identifier));

def partial_parse:
  .level == "warn" and (.type | if type == "array" then .[0] else . end) == "PartialParsing";

# The original workflow remains authoritative for all other rules, including
# rules that inspect GitHub expressions themselves.
def merge_workflow_retry($retry):
  $retry.workflow_retry as $meta |
  select($retry.errors == [] and ($retry.results | semgrep_results_valid)
    and $meta.resolved_warnings == (.errors | length) and ($meta.files | length) > 0) |
  (reduce $meta.files[] as $file ({}; .["/src/" + $file.path] = $file.rules)) as $rules |
  select(($rules | keys) == ($retry.paths.scanned | sort)
    and ($rules | keys) == ([.errors[].path] | unique)) |
  [$retry.results[] | .check_id as $id | select($rules[.path] | index($id))] as $extra |
  .results = (.results + $extra | semgrep_dedup) |
  .workflow_retry = $meta | .errors = $retry.errors;

def semgrep_path: ltrimstr("/src/") | ltrimstr("./");
def semgrep_key: [.check_id, (.path | semgrep_path), .start.line, .start.col] | tojson;

# Explicit rule metadata takes priority over legacy rule naming conventions.
def semgrep_category:
  (try .extra.metadata.subcategory catch null) as $kind |
  ([$kind] | flatten | map(select(type == "string" and length > 0) | ascii_downcase)) as $tags |
  if ($tags | index("vuln")) then "security"
  elif ($tags | index("audit")) or (($tags|length) == 0 and
    (.check_id | test("(^|[._-])(audit|tests?|benchmark|example|sample)([._-]|$)";"i")))
  then "audit" else "security" end;

def semgrep_grouped($min; $new):
  map(.extra.severity |= semgrep_severity
      | .category = semgrep_category
      | select((.extra.severity | semgrep_rank) >= ($min | semgrep_rank)))
  | group_by([.check_id,.extra.severity,.category])
  | map({
      rule:(.[0].check_id | split(".") | last), check_id:.[0].check_id,
      category:.[0].category, severity:.[0].extra.severity, message:(.[0].extra.message // ""),
      locations:map({path:(.path | semgrep_path), line:.start.line, col:.start.col}
        + (if .context_id then {context_id} else {} end)
        + (if $new != null then {is_new:($new[semgrep_key] == true)} else {} end)),
      count:length
    } + (.[0].extra.metadata | if type == "object" then
      {confidence,likelihood,impact} | with_entries(select(.value|type=="string"))
    else {} end))
  | sort_by([-(.severity | semgrep_rank), -.count]);

def semgrep_groups($min):
  semgrep_grouped($min; null) | map(select(.category == "security"));

# A missing or inconsistent native result cannot be represented as zero new hits.
def semgrep_baseline($base; $diff):
  if $base == null then null
  else
    (if $base.reason then $base.reason
     elif $base.commit == null or $diff.baseline_commit != $base.commit or
          $diff.errors != [] or ($diff.results | semgrep_results_valid | not)
       then "diff_inconsistent"
     else
       (reduce .[] as $r ({}; .[$r|semgrep_key] = ($r.extra.severity | semgrep_severity))) as $all |
       if all($diff.results[]; $all[semgrep_key] == (.extra.severity | semgrep_severity))
       then null else "diff_inconsistent" end
     end) as $reason |
    $base + {available:($reason == null), reason:$reason, new_count:null, audit_count:null}
  end;

def exception_key: [.check_id, (.path | semgrep_path), .start.line] | tojson;
def policy_key: [.rule,.path,.line] | tojson;

# Evaluate each exception against one UTC scan date and preserve every decision.
def semgrep_policy($rules; $exceptions; $day):
  map(select($rules[.check_id] != true)) as $candidates |
  (reduce $candidates[] as $row ({}; .[$row | exception_key] += 1)) as $matches |
  ($exceptions | map(
    (if .expires < $day then 0 else ($matches[policy_key] // 0) end) as $n |
    . + {matches:$n,status:(if .expires < $day then "expired" elif $n > 0 then "active" else "unused" end)}
  )) as $entries |
  (reduce ($entries[] | select(.status=="active")) as $e ({}; .[$e|policy_key] = $e)) as $active |
  {
    exceptions:$entries,
    visible:[$candidates[] | select($active[exception_key] == null)],
    suppressed:[
      .[] | if $rules[.check_id] then
        {id:.check_id,detail:(.path + ":" + (.start.line|tostring)),suppressed_by:"semgrep_rule_ignores"}
      else $active[exception_key] | select(. != null) |
        {id:.rule,path,line,owner,reason,expires,detail:(.path + ":" + (.line|tostring)),suppressed_by:"semgrep_exceptions"}
      end
    ]
  };
