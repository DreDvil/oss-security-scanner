# The scope is a single image. Trivy can report one advisory against several
# packages. Retain the original package, version, path, fix and rating in each
# occurrence. An empty identifier cannot establish that two rows are related.
def image_advisory_id:
  .id | gsub("^\\s+|\\s+$"; "") | ascii_upcase |
  if length > 0 then . else error("Missing image advisory ID") end;

def image_advisories:
  def rank: {critical:4,high:3,medium:2,low:1,info:0}[.] // error("Invalid image severity");
  # A VirusTotal refresh or a repeated calculation may receive an already
  # grouped model. Never nest groups or count their occurrences twice.
  [ .[] | if has("occurrences") then .occurrences[] else . end ] |
  group_by(image_advisory_id) |
  map({id:(.[0] | image_advisory_id),
       severity:(max_by(.severity | rank) | .severity), occurrences:.}) |
  sort_by([-(.severity | rank), .id]);
