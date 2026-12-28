#!/usr/bin/env bash
# The full report is the only public data source for HTML, CI and terminal.
write_failure_report() {
  local detail=$1
  jq -n --argjson generator "$(generator_json)" --arg repo "$REPO" --arg url "$TARGET" --arg ref "${TARGET_REF:-HEAD}" --arg profile "$PROFILE" \
      --arg sha "$COMMIT" --arg date "$SCAN_DATE" --arg stage "$detail" --arg lang "$LANG_REPORT" '
    {schema_version:"2",generator:$generator,history:[],language:$lang,policy:{profile:$profile},assessment:{decision:"REVIEW",reasons:[$stage],actions:[]},
     target:{name:$repo,url:$url,ref:$ref,date:$date,commit:(if $sha=="" then null else $sha end)},
     coverage:{status:"failed",completed:0,requested:0,failed:[$stage]},
     verdict:{status:"error",score:null,highest_severity:null,reasons:[$stage],
       summary:((if $lang=="ru" then "Проверка прервана на этапе " else "Scan failed during " end) + $stage)},
     scanners:(["trivy","grype","syft","semgrep","hadolint","virustotal","dependencies"] |
       map({key:.,value:{status:"skipped",reason:"run_failed"}}) | from_entries),
     artifacts:[],diff:null,suppressed:[],error:$stage}' \
    > "$REPORT_DIR/report.json.tmp" && mv "$REPORT_DIR/report.json.tmp" "$REPORT_DIR/report.json"
}

scan_input() {
  if [[ -s "$RAW_DIR/$2" ]] && jq -e --arg k "$1" \
      '.[$k].status | IN("pass","warn","fail")' "$LOG_DIR/$1.json" >/dev/null; then
    printf '%s\n' "$RAW_DIR/$2"
  else
    printf '/dev/null\n'
  fi
}

vt_metadata() {
  local input="$RAW_DIR/virustotal.txt"
  [[ -s "$input" ]] || return 0
  # Only metadata, never arbitrary content from the text response.
  jq -Rsc --argjson suspicious "$(_vt_stat suspicious < "$input" | awk 'END{print $1+0}')" \
    --argjson harmless "$(_vt_stat harmless < "$input" | awk 'END{print $1+0}')" \
    --argjson undetected "$(_vt_stat undetected < "$input" | awk 'END{print $1+0}')" \
    --argjson unsupported "$(_vt_stat type-unsupported < "$input" | awk 'END{print $1+0}')" '
    [split("\n")[] | capture("^\\s*(?<key>sha256|sha1|md5|type_description|meaningful_name|size):\\s*(?<value>.*)$")
       | .value |= gsub("\""; "")] | reverse | from_entries |
    {sha256,sha1,md5,filetype:.type_description,name:.meaningful_name,
     filesize:(if .size then .size + " B" else null end),
     suspicious:$suspicious,harmless:$harmless,undetected:$undetected,unsupported:$unsupported}
  ' "$input"
}

# A legacy flat folder may have no report.json. Project only the evidence
# actually present. Never infer that a missing scan resolved old findings.
prior_file() {
  local path
  for path in "$COMPARE_DIR/raw/$1" "$COMPARE_DIR/$1"; do
    if [[ -s "$path" ]]; then printf '%s\n' "$path"; return 0; fi
  done
  printf '/dev/null\n'
}

legacy_report() {
  local vt_count='' vt_file
  for vt_file in "$COMPARE_DIR/logs/vt.env" "$COMPARE_DIR/vt.env"; do
    if [[ -s "$vt_file" ]]; then
      vt_count=$(awk -F= '/^VT_MALICIOUS=[0-9]+$/ {print $2; exit}' "$vt_file")
      break
    fi
  done
  if [[ -z "$vt_count" ]]; then
    vt_count=$(jq -r '.last_analysis_stats.malicious // empty' "$(prior_file vt.json)" 2>/dev/null || true)
  fi
  [[ "$vt_count" =~ ^[0-9]+$ ]] || vt_count=null
  jq -n -L "$SCRIPT_DIR/lib" --argjson vt_count "$vt_count" --slurpfile deps "$(prior_file vulns_merged.json)" \
    --slurpfile sem "$(prior_file semgrep.json)" --slurpfile lint "$(prior_file hadolint.json)" '
    include "semgrep";
    {schema_version:"1",policy:{semgrep_classification:"security-audit-v1"},scanners:{
      virustotal:(if $vt_count != null then {status:"pass",malicious:$vt_count} else null end),
      dependencies:(if ($deps[0]|type)=="array" then {status:"pass",vulns:($deps[0] | map(.version //= ""))} else null end),
      semgrep:(if ($sem[0].results|type)=="array" then {status:"pass",
        errors:($sem[0].errors|length),
        findings:($sem[0].results | semgrep_dedup | semgrep_groups("medium"))} else null end),
      hadolint:(if ($lint[0]|type)=="array" then {status:"pass",
        findings:[$lint[0][] | {rule:.code,file:((.file // "")|ltrimstr("/src/")),line}]} else null end)
    }}'
}

# Context IDs improve historical comparison without copying snippets into the
# model. If the optional helper is unavailable, coordinates remain usable.
semgrep_contexts() {
  local out="$WORK_DIR/contexts.json" log="$LOG_DIR/semgrep-context.log"
  if [[ -s "$RAW_DIR/semgrep.json" && -d "$WORK_DIR/source" ]] &&
     jq -e '(.results|length)>0' "$RAW_DIR/semgrep.json" >/dev/null; then
    if timeout 90 docker run --rm --network none --pull=never -v "$WORK_DIR/source:/src:ro" \
      -v "$RAW_DIR/semgrep.json:/matches.json:ro" -v "$SCRIPT_DIR/lib/semgrep-context.py:/context.py:ro" \
      "$SEMGREP_IMAGE" python3 -I /context.py > "$out" 2>"$log" &&
      jq -es 'length == 1 and (.[0]|type == "array")' "$out" >/dev/null 2>>"$log"; then
      return 0
    fi
    log_warn 'Semgrep context unavailable. Historical comparison will use coordinates.'
  fi
  printf '[]\n' > "$out"
}

build_report_json() {
  local path artifacts previous images model="$WORK_DIR/model.json"
  images=$(jq -n --arg tri "$TRIVY_IMAGE" --arg gry "$GRYPE_IMAGE" --arg syft "$SYFT_IMAGE" \
    --arg vt "$VT_IMAGE_LOCAL" --arg lint "$HADOLINT_IMAGE" --arg sem "$SEMGREP_IMAGE" \
    '{trivy:$tri,grype:$gry,syft:$syft,virustotal:$vt,hadolint:$lint,semgrep:$sem}')
  local tool image rules_source=registry
  local result_files=()
  for tool in trivy grype syft semgrep hadolint virustotal; do result_files+=("$LOG_DIR/$tool.json"); done
  for tool in ${EXTRA_TOOLS:-}; do
    case "$tool" in
      actionlint) image=$ACTIONLINT_IMAGE ;;
      shellcheck) image=$SHELLCHECK_IMAGE ;;
      zizmor) image=$ZIZMOR_IMAGE ;;
      gitleaks) image=$GITLEAKS_IMAGE ;;
      antivirus) image=$CLAMAV_IMAGE ;;
      licenses|image) image=$TRIVY_IMAGE ;;
    esac
    images=$(jq -c --arg k "$tool" --arg image "$image" '.[$k]=$image' <<<"$images")
    result_files+=("$LOG_DIR/$tool.json")
  done
  if [[ "${RUN_SEMGREP:-true}" != true ]]; then rules_source=disabled
  elif [[ -n "${RULES_DIGEST:-}" ]]; then rules_source=local; fi
  local environment signals=/dev/null
  if [[ -s "$RAW_DIR/image_signals.json" ]]; then signals=$RAW_DIR/image_signals.json; fi
  environment=$(jq -cn --argjson offline "${OFFLINE:-false}" --arg source "$rules_source" \
    --argjson member "$IMAGE_MEMBER" --slurpfile signals "$signals" \
    --arg profile "$PROFILE" --arg commit_date "$COMMIT_DATE" --arg expected "$EXPECTED_COMMIT" \
    --arg artifact "$ARTIFACT_NAME" --arg sha "$ARTIFACT_SHA256" --arg expected_sha "$EXPECTED_ARTIFACT_SHA256" \
    --arg tar_sha "$SOURCE_ARCHIVE_SHA256" --arg image_sha "$EXPECTED_IMAGE_SHA256" \
    --arg digest "${RULES_DIGEST:-}" --arg id "${BUNDLE_ID:-}" --arg manifest "${BUNDLE_SHA256:-}" \
    --argjson db "$DB_META" '
      def optional: if . == "" then null else . end;
      {offline:$offline,profile:$profile,image_signals:($signals[0] | del(.advisories)),
       release:{image_file:$member,expected_commit:($expected|optional),commit_date:(try ($commit_date|tonumber|todateiso8601) catch null),
        artifact_name:($artifact|optional),artifact_sha256:($sha|optional),expected_artifact_sha256:($expected_sha|optional),
        source_archive_sha256:($tar_sha|optional),expected_image_sha256:($image_sha|optional)},
       rules:{source:$source,digest:($digest|optional)},databases:$db,
       bundle_id:($id|optional),bundle_sha256:($manifest|optional)}')
  cp "$WORK_DIR/merged.json" "$RAW_DIR/vulns_merged.json"
  artifacts=$(for path in "$RAW_DIR"/*; do
    if [[ -s "$path" ]]; then printf '%s\n' "${path##*/}"; fi
  done | jq -Rsc 'split("\n") | map(select(length>0))')
  vt_metadata > "$WORK_DIR/vt.json"
  semgrep_contexts
  jq -es -L "$SCRIPT_DIR/lib" --arg repo "$REPO" --arg url "$TARGET" --arg ref "${TARGET_REF:-HEAD}" \
    --arg date "$SCAN_DATE" --arg commit "$COMMIT" --arg lang "$LANG_REPORT" \
    --arg min "$SEMGREP_MIN_SEV" --argjson config_enabled "$REPO_CONFIG" --argjson artifacts "$artifacts" \
    --argjson environment "$environment" --arg provider "${PROVIDER:-github}" --argjson strict "${STRICT_POLICY:-false}" \
    --argjson images "$images" \
    --slurpfile cfg "$SCANNER_CONFIG" --slurpfile merged "$WORK_DIR/merged.json" \
    --slurpfile exceptions "$WORK_DIR/exceptions.json" \
    --slurpfile contexts "$WORK_DIR/contexts.json" \
    --slurpfile sg_diff "$(scan_input semgrep semgrep_diff.json)" \
    --slurpfile trivy_rows "$WORK_DIR/trivy.normalized.json" \
    --slurpfile grype_rows "$WORK_DIR/grype.normalized.json" \
    --slurpfile trivy "$(scan_input trivy trivy_fs.json)" \
    --slurpfile syft "$(scan_input syft sbom.syft.json)" \
    --slurpfile image_signals "$signals" \
    --slurpfile semgrep "$(scan_input semgrep semgrep.json)" \
    --slurpfile hadolint "$(scan_input hadolint hadolint.json)" \
    --slurpfile vt "$WORK_DIR/vt.json" \
    -f "$SCRIPT_DIR/lib/report.jq" "${result_files[@]}" > "$model"
  finalize_release "$model"
  if [[ -n "$COMPARE_DIR" ]]; then
    previous="$COMPARE_DIR/report.json"
    if [[ ! -f "$previous" ]]; then
      previous="$WORK_DIR/previous.json"
      if ! legacy_report > "$previous"; then previous=/dev/null; fi
    fi
    if ! jq -es 'length == 1 and (.[0] | type == "object")' "$previous" >/dev/null 2>&1; then
      log_warn 'Cannot read the previous report. Comparison unavailable.'
      previous=/dev/null
    fi
    jq -e --slurpfile previous "$previous" -f "$SCRIPT_DIR/lib/compare.jq" "$model" \
      > "$REPORT_DIR/report.json.tmp"
    if [[ -s "$RAW_DIR/sbom.syft.json" ]]; then
      local prior_sbom
      prior_sbom=$(prior_file sbom.syft.json)
      if ! jq -es 'length == 1' "$prior_sbom" >/dev/null 2>&1; then prior_sbom=/dev/null; fi
      jq -e --slurpfile prior "$previous" --slurpfile before "$prior_sbom" \
        --slurpfile after "$RAW_DIR/sbom.syft.json" -f "$SCRIPT_DIR/lib/sbom-diff.jq" \
        "$REPORT_DIR/report.json.tmp" > "$WORK_DIR/compared.json"
      mv "$WORK_DIR/compared.json" "$REPORT_DIR/report.json.tmp"
    fi
  else
    cp "$model" "$REPORT_DIR/report.json.tmp"
  fi
  if jq -e '.suppressed | length > 0' "$model" >/dev/null; then
    jq '.suppressed' "$model" > "$RAW_DIR/suppressed.json"
  fi
  mv "$REPORT_DIR/report.json.tmp" "$REPORT_DIR/report.json"
}

embed_json() {
  # Compact on a pipe, never in argv. Escape literal < so JSON data cannot
  # terminate its script element. JSON.parse restores the original string.
  jq -ce . "$1" | LC_ALL=C sed 's/</\\u003c/g'
}

render_html() {
  local line assets="$SCRIPT_DIR/report"
  while IFS= read -r line || [[ -n "$line" ]]; do
    case "$line" in
      __STYLES__) cat "$assets/styles.css" || return 1 ;;
      __APP_JS__) cat "$assets/app.js" || return 1 ;;
      __SCAN_DATA__) embed_json "$REPORT_DIR/report.json" || return 1 ;;
      __LANG_DICT__) embed_json "$assets/locales/$LANG_REPORT.json" || return 1 ;;
      *) printf '%s\n' "$line" || return 1 ;;
    esac
  done < "$assets/template.html" > "$REPORT_DIR/report.html.tmp" || return 1
  mv "$REPORT_DIR/report.html.tmp" "$REPORT_DIR/report.html"
}

present_report() {
  local json="$REPORT_DIR/report.json" html="$REPORT_DIR/report.html"
  local warning
  while IFS= read -r warning; do log_warn "$warning"; done < <(
    jq -r '.environment.databases // {} | to_entries[] | select(.value.status != "fresh") |
      "\(.key) database: \(.value.status), age \(.value.age_hours // "?")h"' "$json"
  )
  if [[ "$OUTPUT_FORMAT" == json ]]; then
    jq --arg path "$html" --argjson cached "$CACHE_HIT" '
      {schema_version, generator, history, target, environment, verdict:(.verdict.status|ascii_upcase),risk_score:.verdict.score,
       profile:.policy.profile, decision:.assessment.decision, assessment,
       risk_policy:.policy.risk.version, risk:.verdict.risk,
       coverage, cached:$cached, report_path:$path, scanners:(.scanners |
         (if .virustotal.engines != null then .virustotal.total = .virustotal.engines else . end) |
         with_entries(.value |= (if has("findings") then .findings = (.count // .total // 0) else . end
           | if .audit then .audit |= del(.findings) else . end
           | if .duplicates then .duplicates |= length else . end
          | del(.vulns,.misconfigurations) | if (.secrets|type)=="array" then .secrets |= length else . end)))}' \
      "$json" >&3
  else
    jq -r '
      (if .assessment then
        "Admission: \(.assessment.decision)   Profile: \(.policy.profile)",
        (.assessment.reasons[]?), (.assessment.actions[]?),
        (if .assessment.ci then "CI/CD outside product risk: \(.assessment.ci.total)   Licenses: \(.assessment.license.decision)"
         else "Licenses: \(.assessment.license.decision)" end)
       else empty end),
      "FINAL RESULT: \(.verdict.status | ascii_upcase)   Risk: \(.verdict.score // "—")",
      .verdict.summary,
      "Coverage: \(.coverage.status) (\(.coverage.completed)/\(.coverage.requested))",
      (.scanners.semgrep | select(.audit) |
        "Semgrep: Security=\(.count) Audit=\(.audit.count) Exceptions=\(.exceptions|length)",
        (.baseline | select(. != null) |
          if .available then "  Since \(.commit): new Security=\(.new_count) Audit=\(.audit_count) files=\(.files_scanned)"
          else "  Baseline unavailable (\(.reason))" end)),
      (.scanners.dependencies | select(.deduplication) |
        if .deduplication.compared then
          "Dependency findings: Trivy \(.sources.trivy) + Grype \(.sources.grype) - shared \(.sources.both) = \(.sources.merged)"
        else "Trivy / Grype comparison unavailable" end),
      (.scanners | to_entries[] | "  \(.key)  [" +
        (if .key=="syft" and .value.status=="pass" then "SBOM GENERATED" else .value.status | ascii_upcase end) + "]" +
        (if .key == "dependencies" then "  CVEs=\(.value.vulns|length) secrets=\(.value.secrets|length) misconfig=\(.value.misconfigurations|length)"
         elif .key == "image" and .value.occurrence_count != null then
           "  advisories=\(.value.count) package matches=\(.value.occurrence_count)"
         elif .value.findings then "  findings=\(.value.count // .value.total // 0)" else "" end) +
        (if .value.error_message then "  " + .value.error_message else "" end)),
      (if .diff then (.diff | to_entries[] | select(.key != "virustotal") |
        "  \(.key) diff  " + (if .value.available then
          "new=\(.value.new|length) closed=\(.value.closed|length) persistent=\(.value.persistent|length)"
          else "unavailable" end)) else empty end)
    ' "$json"
    printf 'HTML: %s\nJSON: %s\n' "$html" "$json"
  fi
  if [[ "$OPEN_REPORT" == true && -s "$html" ]]; then
    if [[ "$OSTYPE" == darwin* ]]; then
      open "$html" >/dev/null || log_warn 'Cannot open report'
    else
      xdg-open "$html" >/dev/null || log_warn 'Cannot open report'
    fi
  fi
}

report_exit_code() {
  jq -r -L "$SCRIPT_DIR/lib" --arg threshold "$FAIL_ON" --arg new "${FAIL_ON_NEW:-}" '
    include "scope";
    {critical:4,high:3,medium:2,low:1} as $rank |
    (.scanners | product_scanners).semgrep.baseline as $base |
    if .coverage.status != "complete" or ($new != "" and $base.available != true) then 2
    elif .assessment.trust.status == "unavailable" then 2
    elif .assessment.trust.status == "failed" then 1
    elif $new != "" and ($rank[$base.highest_severity // ""] // 0) >= $rank[$new] then 1
    elif $threshold != "" and ($rank[.verdict.highest_severity // ""] // 0) >= $rank[$threshold] then 1
    else 0 end' "$REPORT_DIR/report.json"
}

# Refresh only missing VT evidence. The other five results and their original
# scan date remain intact. Never replace a report on a failed or pending read.
refresh_vt_report() (
  local dir model sha stage result file
  dir=$(cd "$1" && pwd)
  model="$dir/report.json"
  [[ -f "$model" && -d "$dir/raw" && ! -L "$dir/raw" && ! -L "$dir/logs" ]] ||
    die 'Expected a report directory with local raw evidence'
  sha=$(jq -ers '
    select(length == 1) | .[0] |
    select(.schema_version == "2" and (.language | IN("en","ru"))) |
    .scanners.virustotal | select(.status | IN("inconclusive","error")) |
    .archive_sha256 | select(type=="string" and test("^[a-fA-F0-9]{64}$"))
  ' "$model") || die 'No unfinished VirusTotal analysis with a valid SHA-256'
  LANG_REPORT=$(jq -r '.language' "$model")
  stage=$(mktemp -d "$dir/.vt-refresh.XXXXXXXX")
  WORK_DIR=''
  trap 'rm -rf "$stage"; if [[ -n "$WORK_DIR" ]]; then rm -rf "$WORK_DIR"; fi' EXIT
  WORK_DIR=$(mktemp -d /tmp/check_oss_XXXXXXXX)
  REPORT_DIR=$stage RAW_DIR="$stage/raw" LOG_DIR="$stage/logs"
  mkdir "$RAW_DIR" "$LOG_DIR"
  VT_LOOKUP_ONLY=true
  scan_job virustotal "$sha" > "$LOG_DIR/virustotal-run.log" 2>&1
  cat "$LOG_DIR/virustotal-run.log"
  jq -e '.virustotal | (.status | IN("pass","warn","fail")) and .evaluated > 0' \
    "$LOG_DIR/virustotal.json" >/dev/null || die 'No completed analysis yet. Report unchanged.'
  vt_metadata > "$stage/metadata.json"
  jq -e -L "$SCRIPT_DIR/lib" --slurpfile response "$LOG_DIR/virustotal.json" \
    --slurpfile metadata "$stage/metadata.json" '
    include "verdict";
    .scanners.virustotal.upload_attempted as $attempted |
    .scanners.virustotal = ($response[0].virustotal + $metadata[0] +
      {upload_attempted:($attempted // false),retrieved_at:(now|todateiso8601)}) |
    .artifacts |= (. + ["virustotal.txt"] | unique) |
    if .diff then
      .diff.virustotal.current = .scanners.virustotal.malicious |
      if .diff.virustotal.previous_available == true then .diff.virustotal.available = true else . end
    else . end |
    refresh_decision' "$model" > "$stage/report.json"
  render_html
  result=$(report_exit_code)
  mkdir -p "$dir/logs"
  # Keep the original submission history alongside the later lookup.
  jq '{virustotal:.scanners.virustotal}' "$stage/report.json" > "$LOG_DIR/virustotal.json"
  if [[ -f "$dir/logs/virustotal-run.log" && ! -L "$dir/logs/virustotal-run.log" ]]; then
    cat "$dir/logs/virustotal-run.log" "$LOG_DIR/virustotal-run.log" > "$stage/history"
    mv "$stage/history" "$LOG_DIR/virustotal-run.log"
  fi
  for file in raw/virustotal.txt logs/virustotal.json logs/virustotal-run.log report.json report.html; do
    mv "$stage/$file" "$dir/$file"
  done
  REPORT_DIR=$dir
  present_report
  exit "$result"
)
