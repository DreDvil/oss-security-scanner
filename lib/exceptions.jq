# Input is one trusted JSON document, slurped to reject trailing documents.
def nonblank:
  type == "string" and test("\\S") and (test("[[:cntrl:]]") | not);
def day:
  type == "string" and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}$") and
  (. + "T00:00:00Z" | . == (try (fromdateiso8601 | todateiso8601) catch null));
def valid:
  type == "object" and (keys == ["expires","line","owner","path","reason","rule"]) and
  (.rule | nonblank and test("^[A-Za-z0-9_.-]+$")) and
  (.path | nonblank and (contains("\\")|not) and
    (split("/") | all(.[]; . != "" and . != "." and . != ".."))) and
  (.line | type == "number" and . > 0 and . == floor) and
  (.owner | nonblank) and (.reason | nonblank) and (.expires | day);

if length != 1 or (.[0] | type) != "object" or .[0].repository != $repository
then error("Expected one exception policy for " + $repository)
else .[0].semgrep_exceptions end |
if type != "array" or (all(.[]; valid) | not)
then error("Each exception requires rule, relative path, positive line, owner, reason and expires (YYYY-MM-DD)")
elif (unique_by([.rule,.path,.line]) | length) != length
then error("Duplicate exception for the same rule, path and line")
else sort_by([.rule,.path,.line]) end
