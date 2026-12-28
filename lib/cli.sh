#!/usr/bin/env bash
# CLI arguments > process environment > project .env > defaults.
usage() {
  cat <<'HELP'
Usage: ./check.sh https://github.com/owner/repo [options]
       ./check.sh --local DIR --offline (--rules-dir DIR | --bundle DIR) [options]
       ./check.sh --refresh-vt REPORT_DIRECTORY
       ./check.sh --doctor [--offline] [--all] [--rules-dir DIR | --bundle DIR]
                         [--clamav-db DIR_OR_VOLUME] [--output-format json]
       ./check.sh --version | --help

  --local DIR           Scan committed HEAD, or files if DIR has no .git (never uses VT)
  --offline             Local checkout only, no pulls, network or remote rules
  --repo-url URL        HTTPS browser URL for local GitLab/GitHub source links
  --provider NAME       gitlab or github (default gitlab for custom hosts)
  --rules-dir DIR       Use only this trusted local Semgrep rules directory
  --bundle DIR          Verified offline databases + rules, implies --offline
  --strict-policy       Reject .semgrepignore, disable nosem and .scanner-config
  --extra LIST          Comma-separated actionlint,zizmor,shellcheck,gitleaks,
                        licenses,image,antivirus (repeatable)
                        actionlint and zizmor require supply-chain or devsecops
  --image-archive FILE  Scan a prebuilt local image archive, enables image
  --image-sha256 HASH   Verify the archive bytes against a trusted SHA-256
  --image-file PATH     Compare a regular file in a Docker save archive to --artifact
  --threat-data DIR     Match image CVEs against local kev.json and epss.csv.gz
  --clamav-db DIR       Signature volume or absolute path for antivirus
  --release REF         Branch or tag (default HEAD)
  --profile NAME        oss-assessment (default), supply-chain or devsecops
                        full and quick remain available as legacy presets
  --all                 Run all adapters applicable to the selected profile
  --expected-commit SHA Verify the checked-out release against its full Git commit
  --artifact FILE       Catalog a release binary and use its hash for VT lookup
  --artifact-sha256 HEX Verify the binary against a publisher-provided SHA-256
  --no-vt               Skip VirusTotal entirely
  --vt-lookup-only      Query VirusTotal by SHA-256 only (default with key)
  --vt-upload           Allow uploading an unknown public Git source archive
  --trust-policy FILE   Verify publisher evidence for --artifact
  --vex FILE            Match external OpenVEX statements to exact SHA-256s
  --history DIR         Read previous runs for this product (default: output dir)
  --refresh-vt DIR      Update a pending report by hash only, without resubmission
  --no-semgrep          Disable static analysis
  --no-trivy            Disable Trivy
  --no-grype            Disable Grype
  --no-sbom             Disable Syft and use Grype directory mode
  --no-hadolint         Disable Dockerfile lint
  --no-repo-config      Ignore the target repository's .scanner-config
  --semgrep-min-severity info|low|medium|high  Default medium
  --baseline REF        Mark new Semgrep findings since the common ancestor
  --fail-on-new LEVEL   Gate only new Semgrep Security findings (requires --baseline)
  --semgrep-exceptions FILE  Trusted JSON exceptions for this repository
  --lang en|ru          Report language (default en)
  --compare DIR         Compare against an earlier report, always scan fresh
  --cache               Allow reusing a matching complete report for 24 hours
  --force               Always scan fresh
  --output-dir DIR      Parent directory for run folders (default ./reports)
  --open                Open the resulting HTML in a browser
  --output-format json  Print a single JSON summary on stdout
  --fail-on LEVEL       Exit 1 for findings at or above low|medium|high|critical
  --vt-key KEY          Override VirusTotal key (prefer VT_API_KEY in environment)

Environment: VT_API_KEY (optional), LANG_REPORT (en or ru)
Exit codes: 0 complete, 1 threshold reached, 2 invalid input or incomplete scan.
HELP
}

die() { printf 'Error: %s\n' "$*" >&2; exit 2; }

load_defaults() {
  local key value file_key='' file_lang=''
  if [[ -f "$SCRIPT_DIR/.env" ]]; then
    while IFS='=' read -r key value || [[ -n "$key" ]]; do
      value=${value%$'\r'}
      value=${value%\"}; value=${value#\"}
      value=${value%\'}; value=${value#\'}
      [[ -n "$value" ]] || continue
      case "$key" in
        VT_API_KEY)    [[ -n ${VT_API_KEY+x} ]] || file_key=$value ;;
        LANG_REPORT)   [[ -n ${LANG_REPORT+x} ]] || file_lang=$value ;;
      esac
    done < "$SCRIPT_DIR/.env"
  fi
  VT_API_KEY=${VT_API_KEY-${file_key:-}}
  LANG_REPORT=${LANG_REPORT:-${file_lang:-en}}
}

add_extra_tools() {
  local name
  [[ "$1" =~ ^[a-z]+(,[a-z]+)*$ ]] || die 'Expected a comma-separated list of checks'
  for name in ${1//,/ }; do
    case "$name" in
      actionlint|zizmor|shellcheck|gitleaks|licenses|image|antivirus)
        [[ " $EXTRA_TOOLS " == *" $name "* ]] || EXTRA_TOOLS="${EXTRA_TOOLS:+$EXTRA_TOOLS }$name" ;;
      *) die "Unknown extra check: $name" ;;
    esac
  done
}

parse_args() {
  case "${1:-}" in
    --help|-h) usage; exit 0 ;;
    --doctor)
      # shellcheck source=lib/doctor.sh
      . "$SCRIPT_DIR/lib/doctor.sh"
      shift
      run_doctor "$@"
      exit $? ;;
    '') usage >&2; exit 2 ;;
  esac
  if [[ "$1" == --local ]]; then
    [[ -d "${2:-}" && "$2" != -* ]] || die 'Expected --local DIR'
    LOCAL_SOURCE=$(cd "$2" && pwd -P)
    TARGET='' PROVIDER=local REPO=${LOCAL_SOURCE##*/} RUN_VT=false
    [[ -n "$REPO" && "$LOCAL_SOURCE" != *:* ]] || die 'Unsupported source path'
    shift 2
  else
    TARGET=${1%/}; TARGET=${TARGET%.git}
    shift
    if ! [[ "$TARGET" =~ ^https://github\.com/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
      die 'Expected https://github.com/owner/repo or --local DIR'
    fi
    REPO=${TARGET#https://github.com/}
  fi
  load_defaults
  local profile=oss-assessment supplied_key=false all=false explicit_lookup=false
  while (( $# )); do
    case "$1" in
      --repo-url|--provider|--extra|--image-archive|--image-sha256|--clamav-db|--bundle|--rules-dir|--release|--lang|--vt-key|--semgrep-min-severity|--compare|--output-format|--output-dir|--fail-on|--profile|--baseline|--baseline-commit|--fail-on-new|--semgrep-exceptions|--artifact|--artifact-sha256|--expected-commit|--image-file|--threat-data|--vex|--trust-policy|--history)
        [[ -n "${2:-}" && "$2" != -* ]] || die "$1 requires a value"
        case "$1" in
          --repo-url)
            [[ -n "$LOCAL_SOURCE" && "$2" =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._-]+){2,}/?$ ]] ||
              die 'Expected an HTTPS project URL without credentials for --local'
            TARGET=${2%/}; TARGET=${TARGET%.git}
            REPO=${TARGET#https://}; REPO=${REPO#*/}
            [[ "/$REPO/" != */../* && "/$REPO/" != */./* && "$REPO" != */ ]] || die 'Invalid project path' ;;
          --provider) [[ -n "$LOCAL_SOURCE" && "$2" =~ ^(github|gitlab)$ ]] || die 'Invalid --provider'; PROVIDER=$2 ;;
          --extra) add_extra_tools "$2" ;;
          --expected-commit) [[ "$2" =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]] || die 'Invalid --expected-commit'; EXPECTED_COMMIT=$2 ;;
          --artifact)
            [[ -f "$2" && -s "$2" && "${2##*/}" =~ ^[A-Za-z0-9_][A-Za-z0-9._+-]*$ ]] || die 'Expected a release file with a portable name'
            ARTIFACT="$(cd "$(dirname "$2")" && pwd -P)/$(basename "$2")" ;;
          --artifact-sha256) [[ "$2" =~ ^[0-9a-f]{64}$ ]] || die 'Invalid --artifact-sha256'; EXPECTED_ARTIFACT_SHA256=$2 ;;
          --image-archive)
            [[ -s "$2" && -f "$2" && "$2" != *:* ]] || die 'Expected a local image archive'
            IMAGE_ARCHIVE="$(cd "$(dirname "$2")" && pwd -P)/$(basename "$2")"
            add_extra_tools image ;;
          --image-sha256) [[ "$2" =~ ^[0-9a-f]{64}$ ]] || die 'Invalid --image-sha256'; IMAGE_SHA256=$2 ;;
          --image-file) IMAGE_FILE=$2 ;;
          --threat-data)
            [[ -f "$2/kev.json" && -f "$2/epss.csv.gz" ]] || die 'Expected kev.json and epss.csv.gz in --threat-data'
            THREAT_DATA=$(cd "$2" && pwd -P) ;;
          --clamav-db) CLAMAV_DB=$2 ;;
          --bundle) BUNDLE_PATH=$2; OFFLINE=true ;;
          --rules-dir)
            [[ -d "$2" && "$2" != *:* ]] || die 'Invalid --rules-dir'
            SEMGREP_RULES_DIR=$(cd "$2" && pwd -P) ;;
          --release) TARGET_REF=$2 ;;
          --lang) LANG_REPORT=$2 ;;
          --vt-key) VT_API_KEY=$2; supplied_key=true ;;
          --profile) profile=$2 ;;
          --semgrep-min-severity) SEMGREP_MIN_SEV=$2; SEMGREP_CLI=true ;;
          --baseline|--baseline-commit) BASELINE_REF=$2 ;;
          --fail-on-new) FAIL_ON_NEW=$2 ;;
          --semgrep-exceptions) SEMGREP_EXCEPTIONS=$2 ;;
          --history)
            [[ -d "$2" ]] || die 'Expected a directory for --history'
            HISTORY_DIR=$(cd "$2" && pwd -P) ;;
          --trust-policy|--vex)
            [[ -s "$2" && -f "$2" ]] || die "$1 requires a readable JSON file"
            if [[ "$1" == --vex ]]; then VEX_FILE=$2; else TRUST_POLICY=$2; fi ;;
          --compare)
            [[ -d "$2" ]] || die "--compare directory not found: $2"
            COMPARE_DIR=$(cd "$2" && pwd) ;;
          --output-format) [[ "$2" == json ]] || die 'Expected --output-format json'; OUTPUT_FORMAT=json ;;
          --output-dir) REPORTS_ROOT=$2 ;;
          --fail-on) FAIL_ON=$2 ;;
        esac
        shift ;;
      --offline) OFFLINE=true ;;
      --all) all=true ;;
      --strict-policy) STRICT_POLICY=true; REPO_CONFIG=false ;;
      --no-semgrep) RUN_SEMGREP=false ;;
      --no-trivy) RUN_TRIVY=false ;;
      --no-vt) RUN_VT=false ;;
      --vt-lookup-only) explicit_lookup=true ;;
      --vt-upload) VT_UPLOAD=true ;;
      --no-hadolint) RUN_HADOLINT=false ;;
      --no-grype) RUN_GRYPE=false ;;
      --no-sbom) RUN_SBOM=false ;;
      --no-repo-config) REPO_CONFIG=false ;;
      --force) FORCE_SCAN=true ;;
      --cache) ALLOW_CACHE=true ;;
      --open) OPEN_REPORT=true ;;
      -h|--help) usage; exit 0 ;;
      *) die "Unknown option: $1" ;;
    esac
    shift
  done
  case "$profile" in
    oss-assessment|full) PROFILE=oss-assessment ;;
    supply-chain) PROFILE=supply-chain; add_extra_tools actionlint,zizmor,licenses ;;
    devsecops) PROFILE=devsecops; add_extra_tools actionlint,zizmor,shellcheck ;;
    quick) [[ "$all" == false ]] || die 'Choose either quick or --all'
      PROFILE=oss-assessment; RUN_GRYPE=false; RUN_SBOM=false; RUN_VT=false ;;
    *) die 'Expected --profile oss-assessment, supply-chain, devsecops, full or quick' ;;
  esac
  if [[ "$all" == true ]]; then add_extra_tools shellcheck,licenses,antivirus; fi
  if [[ "$PROFILE" == oss-assessment ]]; then
    local requested="$EXTRA_TOOLS" tool binary=false
    if [[ -n "$ARTIFACT" ]] && jq -ne -L "$SCRIPT_DIR/lib" --arg file "${ARTIFACT##*/}" \
        'include "scope"; $file | shell_filename | not' >/dev/null; then
      binary=true
    fi
    EXTRA_TOOLS=''
    for tool in $requested; do
      case "$tool" in
        actionlint|zizmor) log_warn "Skipping $tool in OSS Assessment. Use --profile devsecops for workflow checks." ;;
        shellcheck) if [[ "$binary" != true ]]; then add_extra_tools "$tool"; fi ;;
        *) add_extra_tools "$tool" ;;
      esac
    done
  fi
  if [[ "$all" == true || "$PROFILE" != oss-assessment ]]; then
    if [[ -z "$LOCAL_SOURCE" || -e "$LOCAL_SOURCE/.git" ]]; then add_extra_tools gitleaks; fi
  fi
  [[ -n "$ARTIFACT" || -z "$EXPECTED_ARTIFACT_SHA256" ]] || die '--artifact-sha256 requires --artifact'
  if [[ -n "$LOCAL_SOURCE" ]]; then
    [[ -z "$TARGET_REF" ]] || die 'Check out the requested revision before using --local'
    [[ "$explicit_lookup" == false && "$supplied_key" == false ]] || die 'VirusTotal is disabled for local code'
    RUN_VT=false; unset VT_API_KEY
    if [[ -n "$TARGET" && "$PROVIDER" == local ]]; then
      if [[ "$TARGET" == https://github.com/* ]]; then PROVIDER=github; else PROVIDER=gitlab; fi
    fi
    [[ "$PROVIDER" == local || -n "$TARGET" ]] || die '--provider requires --repo-url'
    [[ -e "$LOCAL_SOURCE/.git" || -z "$BASELINE_REF" ]] || die '--baseline requires a Git checkout'
  elif [[ "$OFFLINE" == true ]]; then
    die '--offline requires --local DIR'
  fi
  if [[ "$VT_UPLOAD" == true ]]; then
    [[ "$explicit_lookup" == false && "$RUN_VT" == true && -n "${VT_API_KEY:-}" &&
       -z "$LOCAL_SOURCE$ARTIFACT" && "$OFFLINE" == false ]] ||
      die '--vt-upload requires public Git sources and a key, without --no-vt, --vt-lookup-only or --artifact'
    VT_LOOKUP_ONLY=false
  fi
  [[ -z "$TRUST_POLICY" || ( -n "$ARTIFACT" && -n "$TARGET" ) ]] ||
    die '--trust-policy requires --artifact and a repository URL'
  if [[ "$OFFLINE" == true && "$RUN_SEMGREP" == true && -z "$BUNDLE_PATH$SEMGREP_RULES_DIR" ]]; then
    die '--offline requires --rules-dir or --bundle for Semgrep'
  fi
  [[ -z "$BUNDLE_PATH" || -z "$SEMGREP_RULES_DIR" ]] || die 'Choose either --bundle or --rules-dir'
  [[ " $EXTRA_TOOLS " != *" image "* || -n "$IMAGE_ARCHIVE" ]] || die 'image requires --image-archive FILE'
  [[ -z "$IMAGE_SHA256" || -n "$IMAGE_ARCHIVE" ]] || die '--image-sha256 requires --image-archive FILE'
  [[ -z "$IMAGE_FILE" || ( -n "$ARTIFACT" && -n "$IMAGE_ARCHIVE" ) ]] || die '--image-file requires --artifact and --image-archive'
  [[ -z "$THREAT_DATA" || -n "$IMAGE_ARCHIVE" ]] || die '--threat-data requires --image-archive'
  if [[ -n "$CLAMAV_DB" ]]; then
    [[ "$CLAMAV_DB" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ||
       ( "$CLAMAV_DB" == /* && "$CLAMAV_DB" != *:* && -d "$CLAMAV_DB" ) ]] || die 'Invalid ClamAV database'
  fi
  [[ -n "${VT_API_KEY:-}" ]] || RUN_VT=false
  [[ "$TARGET_REF" =~ ^[A-Za-z0-9._/-]*$ ]] || die 'Invalid --release'
  case "$LANG_REPORT" in en|ru) ;; *) die 'Expected --lang en or ru' ;; esac
  case "$SEMGREP_MIN_SEV" in info|low|medium|high) ;; *) die 'Invalid --semgrep-min-severity' ;; esac
  case "$FAIL_ON" in ''|low|medium|high|critical) ;; *) die 'Invalid --fail-on' ;; esac
  case "$FAIL_ON_NEW" in ''|low|medium|high|critical) ;; *) die 'Invalid --fail-on-new' ;; esac
  if [[ -n "$FAIL_ON_NEW" && -z "$BASELINE_REF" ]]; then die '--fail-on-new requires --baseline'; fi
  if [[ "$RUN_SEMGREP" != true && -n "$BASELINE_REF$SEMGREP_EXCEPTIONS" ]]; then
    die 'Baseline and exceptions require Semgrep'
  fi
  if [[ -n "$BASELINE_REF" && ! "$BASELINE_REF" =~ ^HEAD(\^|~[1-9][0-9]*)?$ ]]; then
    git check-ref-format "refs/heads/$BASELINE_REF" >/dev/null 2>&1 ||
      die 'Expected a Git branch, tag or commit for --baseline'
  fi
  if [[ -n "$SEMGREP_EXCEPTIONS" && ! -f "$SEMGREP_EXCEPTIONS" ]]; then
    die 'Expected a JSON file for --semgrep-exceptions'
  fi
  if [[ "$FORCE_SCAN" == true && "$ALLOW_CACHE" == true ]]; then
    die 'Choose either --cache or --force'
  fi
}

check_deps() {
  local cmd
  for cmd in docker git jq python3; do
    command -v "$cmd" >/dev/null || die "Missing dependency: $cmd"
  done
  python3 -IB -c 'import sys; sys.exit(sys.version_info < (3, 8))' || die 'Python 3.8+ is required'
  if ! command -v timeout >/dev/null; then
    command -v gtimeout >/dev/null || die 'Install coreutils for timeout or gtimeout'
    timeout() { gtimeout "$@"; }
  fi
  docker info >/dev/null 2>&1 || die 'Docker daemon is not running'
}

read_scanner_config() {
  local cfg="$WORK_DIR/source/.scanner-config" item level
  SCANNER_CONFIG="$WORK_DIR/config.json"
  printf '{}\n' > "$SCANNER_CONFIG"
  [[ "$REPO_CONFIG" == true && -f "$cfg" && ! -L "$cfg" ]] || return 0
  if ! jq -es 'length == 1 and (.[0] | type == "object" and
      ([.semgrep_excludes, .cve_ignore, .semgrep_rule_ignores] |
       all(. == null or (type == "array" and all(.[]; type == "string" and (test("[\\r\\n]")|not))))))' \
      "$cfg" >/dev/null 2>&1; then
    log_warn 'Invalid .scanner-config — ignoring'
    return 0
  fi
  cp "$cfg" "$SCANNER_CONFIG"
  while IFS= read -r item; do
    CFG_SEMGREP_EXCLUDES+=("$item")
  done < <(jq -r '.semgrep_excludes[]?' "$SCANNER_CONFIG")
  if [[ "$SEMGREP_CLI" == false ]]; then
    level=$(jq -r '.min_severity // empty' "$SCANNER_CONFIG")
    case "$level" in
      info|low|medium|high) SEMGREP_MIN_SEV=$level ;;
      '') ;;
      *) log_warn 'Invalid .scanner-config min_severity — ignoring' ;;
    esac
  fi
  log_info 'Applying target .scanner-config (disable with --no-repo-config)'
}

# Only the caller can supply time-limited exceptions. Never inherit them from
# the checkout. Snapshot validated fields so later edits cannot change a run.
load_semgrep_exceptions() {
  local policy="$WORK_DIR/exceptions.json"
  if [[ -n "$SEMGREP_EXCEPTIONS" ]]; then
    jq -es --arg repository "$REPO" -f "$SCRIPT_DIR/lib/exceptions.jq" \
      "$SEMGREP_EXCEPTIONS" > "$policy" || die 'Invalid --semgrep-exceptions file'
  else
    printf '[]\n' > "$policy"
  fi
}
