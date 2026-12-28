include "image";

# Input is one slurped JSON document per invocation, or raw clamscan text.
# Construct an allow-list of fields. Never expose source, matches or fixes.
def required:
  if type == "string" and length > 0 then . else error("missing value") end;
def number:
  if type == "number" and . >= 0 and floor == . then . else error("invalid number") end;
def line:
  number | if . > 0 then . else error("invalid line") end;
def path: required | ltrimstr("/src/") | ltrimstr("./") | required;
def severity:
  required | ascii_downcase |
  if IN("critical","high","medium","low","info") then .
  elif IN("unknown","informational") then "info"
  else error("invalid severity") end;
def array: if type == "array" then . else error("expected array") end;

def lint:
  if $tool == "actionlint" then
    {id:(.kind | required), path:(.filepath | path | ltrimstr("src/")), line:(.line | line),
     severity:"medium", message:(.message | required)}
  elif $tool == "shellcheck" then
    {id:("SC" + (.code | number | tostring)), path:(.file | path), line:(.line | line),
     severity:({"error":"medium", "warning":"low", "info":"info", "style":"info"}[.level] | required),
     message:(.message | required)}
  elif $tool == "zizmor" then
    (.locations | array | map(select(.symbolic.kind == "Primary")) | .[0]) as $loc |
    {id:(.ident | required), path:($loc.symbolic.key.Local.verbatim_path | path),
     line:(($loc.concrete.location.start_point.row | number) + 1),
     severity:(.determinations.severity | severity), message:(.desc | required)}
  elif $tool == "gitleaks" then
    if (.Commit | required | test("^[a-f0-9]{40}([a-f0-9]{24})?$")) then
      {id:(.RuleID | required), path:(.File | required), line:(.StartLine | line), severity:"high",
       commit:.Commit, message:("Potential secret in commit " + .Commit[0:12])}
    else error("invalid commit") end
  else error("unknown scanner") end;

def trivy:
  if .SchemaVersion != 2 or
     (if $tool == "image" then .ArtifactType != "container_image"
      else (.ArtifactType | IN("filesystem", "repository") | not) end)
  then error("invalid Trivy document") else . end |
  if has("Results") then .Results | array
  elif (.ReportID | required) and (.ArtifactName | required) then []
  else error("empty Trivy document") end |
  [.[] | (.Target | path) as $target | (.Type | if type == "string" then . else null end) as $type |
    if $tool == "licenses" then
      (if has("Licenses") then .Licenses | array else [] end)[] |
      {id:(.Name | required), path:(if (.FilePath // "") != "" then .FilePath | path else $target end),
       line:null, severity:(.Severity | severity | if . == "low" then "info" else . end),
       message:([.Name, .Category, .PkgName] | map(select(. != null and . != "") | required) | join(" · "))}
    else
      (if has("Vulnerabilities") then .Vulnerabilities | array else [] end)[] |
      {id:(.VulnerabilityID | required), path:(if (.PkgPath // "") != "" then .PkgPath | path else $target end),
       line:null, severity:(.Severity | severity), type:$type, pkg:.PkgName, version:.InstalledVersion,
       message:((.PkgName | required) + " " + (.InstalledVersion | required) +
         (if (.FixedVersion // "") == "" then "" else " → " + (.FixedVersion | required) end))}
    end];

def antivirus:
  split("\n") as $lines |
  ([$lines[] | capture("^Scanned files: (?<n>[0-9]+)$").n | tonumber]) as $scanned |
  ([$lines[] | capture("^Infected files: (?<n>[0-9]+)$").n | tonumber]) as $counts |
  [$lines[] | capture("^/src/(?<file>.+): (?<signature>[^ ]+) FOUND$") |
     {id:(.signature | required), path:(.file | required), line:null, severity:"critical",
      message:("ClamAV detected " + .signature)}] |
  if ($scanned|length) != 1 or $scanned[0] < 1 or $scanned[0] < length or
     $counts != [length] or ($ec == 1) != (length > 0) or
     any($lines[]; startswith("Total errors: ") and . != "Total errors: 0")
  then error("inconsistent ClamAV results")
  else {files_scanned:$scanned[0],findings:.} end;

# Keep only the inventory size and public image identifiers. Trivy metadata
# can also contain environment variables and build commands.
def image:
  (.Metadata.ImageID // null) as $image_id |
  (.Metadata.ImageConfig.config.Labels["org.opencontainers.image.revision"] // "") as $ref |
  ([.Results[]? | (.Packages // [] | array)[] | .Name | required] | length) as $n |
  (trivy) as $rows |
  if $image_id != null and ($image_id | test("^sha256:[a-f0-9]{64}$") | not)
  then error("invalid image id")
  elif .Metadata.OS.Family and $n == 0 then error("no packages for detected OS")
  else {image_id:$image_id, packages:$n, findings:$rows, advisories:($rows | unique_by(image_advisory_id) | length)}
     + (if ($ref | type) == "string" and ($ref|test("^[0-9a-f]{40}([0-9a-f]{24})?$")) then {revision:$ref} else {} end)
  end;

if $tool == "antivirus" then antivirus
elif length != 1 then error("expected one document")
elif $tool == "licenses" then {findings:(.[0] | trivy)}
elif $tool == "image" then .[0] | image
else .[0] | array |
  if $ec == 1 and length == 0 then error("missing diagnostics") else map(lint) end |
  if $tool == "gitleaks" then
    # The pinned CLI reports only revisions with scannable patches.
    ([$diagnostics | capture("(?<n>[0-9]+) commits? scanned"; "g").n | tonumber]) as $commits |
    if ($commits|length) != 1 or $commits[0] <= 0 then error("incomplete Git history scan")
    else {commits:$commits[0],findings:unique_by([.commit,.id,.path,.line])} end
  else {files_scanned:$targets,findings:.} end
end
