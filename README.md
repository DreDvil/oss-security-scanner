# OSS Assessment 2.0.0

[Download 2.0.0](https://github.com/DreDvil/oss-security-scanner/releases/download/v2.0.0/oss-assessment-2.0.0.tar.gz) · [SHA-256](https://github.com/DreDvil/oss-security-scanner/releases/download/v2.0.0/oss-assessment-2.0.0.tar.gz.sha256) · [Release notes](https://github.com/DreDvil/oss-security-scanner/releases/tag/v2.0.0) · [Руководство на русском](docs/release.ru.md)

Assess an open source release before deploying it. Scan the source tree, a release binary and a saved container image. Atlas shows the admission decision for each supplied distribution, which dependencies need attention and what changed since a previous scan.

Each run writes a standalone `report.html` in English or Russian and a machine-readable `report.json`. Both use the same findings, risk calculation and coverage data.

## Install 2.0.0

You need a running Docker daemon, Bash 3.2+, Python 3.8+, Git, jq 1.6+ and `timeout` or `gtimeout`. On macOS, `brew install jq coreutils` provides jq and gtimeout.

The following commands download the release archive and its checksum. Run them in a new directory. Stop if either checksum check fails.

```bash
base=https://github.com/DreDvil/oss-security-scanner/releases/download/v2.0.0
archive=oss-assessment-2.0.0.tar.gz
curl -fLO "$base/$archive" &&
curl -fLO "$base/$archive.sha256" &&
shasum -a 256 -c "$archive.sha256" &&
tar -xzf "$archive" &&
cd oss-assessment-2.0.0 &&
shasum -a 256 -c SHA256SUMS &&
./check.sh --version &&
./check.sh --doctor --rules-dir rules/semgrep
```

On Linux, `sha256sum -c` also works in place of `shasum -a 256 -c`. To work from Git, use `git clone --branch v2.0.0 --depth 1 https://github.com/DreDvil/oss-security-scanner.git` and enter `oss-security-scanner`.

## First assessment

Start with a pinned public release. This example checks the source of Glow without contacting VirusTotal.

```bash
./check.sh https://github.com/charmbracelet/glow --release v2.1.1 \
  --expected-commit d37e9887875a2faa4baee6a7d090eb357dd63771 \
  --no-vt --lang en --open
```

The first online run downloads scanner images and databases. Use `--lang ru` for Russian. For a smaller set of source checks, add `--profile quick`. To assess the bytes you plan to deploy, [supply a binary or image](#assessing-a-release-for-internal-use).

## Upgrading from 1.x

| What changed | What to do |
|---|---|
| The CLI loads modules, rules and Atlas resources from the installation directory. | Install the entire archive in a fresh directory. Transfer your own settings separately. |
| OSS Assessment is now the default profile. | Review `assessment.decision` and `coverage.status` together. Pipeline findings are outside the product score. |
| VirusTotal uses hash lookup by default. | An unknown hash can leave coverage incomplete. Only enable `--vt-upload` if you intend to share a public source archive. |
| Atlas shows separate decisions for the binary and image. | Use `--image-file` to identify a matching binary inside the image and avoid scoring the same findings twice. |

See the [changelog](CHANGELOG.md), [publisher verification guide](docs/trust.ru.md) and [offline diagnostics guide](docs/doctor.ru.md).

**VirusTotal is optional.** To enable it, copy `.env.example` to `.env` and set `VT_API_KEY`. Without a key, the scanner skips the service and its image build. Use `--no-vt` to skip a lookup for a specific run. Local sources and supplied release binaries cannot be uploaded.

## Assessing a release for internal use

Select a release and pin its full commit and the SHA-256 of the file you plan to deploy. Obtain the expected values from trusted release metadata. Supply a prebuilt Docker save archive separately when evaluating a container distribution. The tar digest refers to the local bytes and can differ from a registry manifest digest.

```bash
./check.sh https://github.com/owner/repo --release "$TAG" --expected-commit "$COMMIT" \
  --artifact "$BINARY" --artifact-sha256 "$BINARY_SHA256" \
  --image-archive "$TAR" --image-sha256 "$TAR_SHA256" --image-file /usr/bin/tool \
  --all --strict-policy --clamav-db "$CLAMAV_DB" --threat-data "$SIGNALS" --lang ru
```

With `--artifact`, Atlas inspects the supplied file. Syft builds a package inventory (SBOM) and Grype checks that inventory. Trivy independently inspects the file in root filesystem mode. The two inventories can identify the same packages, so their sizes are shown separately. Without a file, these tools inspect the source tree. With `--image-archive`, a separate Trivy job reads the application and operating system packages inside the container.

VirusTotal receives only the release file's SHA-256 when `--artifact` is set. ClamAV scans the checkout and the file. The scanner never executes release code. A hash mismatch against an operator pin stops the scan. The optional `--image-file` comparison reads a regular file in a single-image Docker save archive without extracting layers to disk. A different digest can indicate a separate build, so file reputation applies only to the exact file checked.

| Profile | Scope |
|---|---|
| `oss-assessment` | Default product review. Atlas shows findings for the software, its dependencies and any supplied container. Pipeline checks are disabled. |
| `supply-chain` | Adds actionlint, zizmor, license checks and Git history when available. Reviews origins and build pipeline observations separately. |
| `devsecops` | Adds actionlint, zizmor, ShellCheck and available Git history. Supports native Semgrep baselines for changes. |

`--all` enables the checks applicable to the selected profile. The image adapter requires an archive. VirusTotal requires a key and a public repository. Gitleaks requires Git history. `--no-*` switches remain effective.

In OSS Assessment, `policy.view` is `product-v1`. Even with `--all`, actionlint and zizmor are skipped, as is ShellCheck for a standalone non-shell release. Semgrep skips dedicated workflow directories. The report excludes pipeline-only observations before combining dependency evidence, counting coverage, calculating risk and displaying comparisons. A dependency shared with the product stays in scope. Source evidence from multi-purpose tools remains in `raw/`. The other profiles retain a pipeline summary in `assessment.ci`. All profiles exclude pipeline observations, Semgrep Audit and license findings from the product score and severity gates.

### Building and verifying the distribution

```bash
python3 -IB scripts/build-release.py
(cd dist && shasum -a 256 -c oss-assessment-2.0.0.tar.gz.sha256)
```

The build includes only files named in `scripts/release-files.txt`. It validates the unpacked checksum inputs and runs offline CLI tests in a clean directory. Inside the unpacked directory run `shasum -a 256 -c SHA256SUMS`. The report records both the scanner base commit and a digest over packaged source files and permissions. The examined project's commit stays in `target.commit`.

### Reading the admission decision

`assessment.decision` is the primary recommendation. The technical verdict, coverage and license review remain separate fields. The following rules apply in order.

| Decision | Policy |
|---|---|
| BLOCK | Requested publisher verification fails, a product check fails, the product score reaches 70, a product advisory has KEV evidence, or the image revision conflicts with the selected commit. A VirusTotal detection holds deployment for investigation. |
| REVIEW | Evidence is incomplete or a requested verification tool is unavailable. Check commit and file pins, product inventory, advisory and antivirus coverage. |
| CONDITIONAL | Findings remain, the commit is over a year old or undated, binaries differ or a suspicious result needs review. The two opt-in profiles also request review of CI observations. |
| ALLOW | No prior condition applies to this exact selection of checks and files. |

`assessment.deliveries` gives independent decisions for a binary and a container. Only an exact file match transfers binary evidence into the image assessment. The optional `preferred` field requires one strictly better eligible decision. `assessment.upgrades` lists component fixes and lower bounds to retest, without claiming a safe application release. `history` compares the last 20 compatible runs, including uncapped risk points.

`assessment.vex` explains findings by product digest. The scanner preserves evidence and risk because an external declaration alone does not establish runtime reachability. Requested verification failures exit 1 and unavailable verification exits 2. Incomplete scans take precedence. Without a trust policy, the report marks publisher checks as unrequested.

Review `assessment.license.decision` independently. CLEAR means the license scanner issued no warnings. Verify compatibility with your use. Commit age is an activity indicator only. Compare `assessment.provenance` with publisher evidence and review support status before rollout. Matching an operator-supplied digest does not verify a signature.

The optional directory for `--threat-data` contains an unmodified [CISA KEV JSON snapshot](https://github.com/cisagov/kev-data) as `kev.json` and a [FIRST EPSS daily file](https://www.first.org/epss/) as `epss.csv.gz`. The join runs locally. Check snapshot dates in `environment.image_signals`. The report retains the subset for the image in `raw/image_signals.json`. Unavailable probabilities remain null. `assessment.applicability` counts unique advisory IDs, data coverage, KEV matches, EPSS of at least 10% and available fixes. Each advisory requires a deployment-specific review of runtime reachability.

## Offline and enterprise use

See the [on-premises guide in Russian](docs/onprem.ru.md), [updates and rollback](docs/updates.ru.md), [GitLab CI](ci/gitlab-ci.yml) and [Jenkins](ci/Jenkinsfile). Local policies, bundles and image archives require Python 3.8+. With the pinned images and database volumes already present, run

```bash
./check.sh --local /work/project --offline --rules-dir rules/semgrep --strict-policy \
  --extra shellcheck,gitleaks,licenses --lang ru
```

Git checkouts use committed HEAD. A directory without Git uses a file snapshot and needs an external output directory. The supplied rules cover selected Python and GitHub Actions patterns and Go capability reviews. Expand them for your project. Local sources disable VirusTotal. Add `--offline` to prevent network access and image pulls by the scanner containers. `--bundle DIR` also enables offline mode and verifies the rules, database files and scanner digests.

## What runs

| Tool | Purpose |
|---|---|
| Semgrep | Static analysis. Tries automatic rules, language-specific rules on failure, and `p/default` for missing or clean empty results. Rechecks supported GitHub Actions parsing warnings. Groups findings by rule and links to the scanned commit. |
| Trivy | Scans dependencies, secrets and configuration. The report shows locations of secrets and omits the raw match text. |
| Syft | Generates `raw/sbom.syft.json`, a software bill of materials. |
| Grype | Reads the Syft inventory or scans the source directory with `--no-sbom`. An unsuccessful or invalid SBOM also triggers directory mode and a partial report. |
| Hadolint | Checks Dockerfiles up to six levels deep. A repository with no Dockerfiles gets a skip reason. |
| VirusTotal | Looks up the file hash. Only `--vt-upload` enables submission of a public source archive. The report shows file metadata and engine counts. |

Syft records `role: "inventory"`, `result: "generated"` and the list of SBOM consumers. The compatibility field `status: "pass"` means the catalog was written. Coverage counts the job once. It contributes no vulnerability verdict. The Grype and Trivy `input` fields identify the data each actually checked.

For release files and source trees, `scanners.dependencies.sources` gives the number of unique findings per engine and their intersection. Atlas computes `merged = trivy + grype - both` after exclusions. Each unique advisory, package and version gets one row, with the highest severity and the names of the reporting engines. Grype GHSA identifiers with an explicit related CVE use that CVE. Repeated matches by one engine do not establish overlap. `deduplication.compared` is false and `overlap` is null if either engine was unavailable. The image section has its own grouping by advisory ID.

Under `policy.dependency_key = component-v2`, the Go standard library gets one toolchain version across binary and module catalogs. For example, Trivy's `v1.24.3` and Grype's `go1.24.3` both become `go1.24.3` for a typed Go `stdlib` package. Different patch releases and custom suffixes remain distinct. The file section shows both the number of affected component keys and the number of distinct advisory IDs. Its source filter separates shared results from findings seen by only one scanner.

## Command line

```bash
./check.sh --help
./check.sh https://github.com/owner/repo --release v2.4.0 --no-vt
./check.sh https://github.com/owner/repo --output-dir ./results --lang ru
./check.sh https://github.com/owner/repo --compare ./results/20260101_120000_owner_repo
./check.sh https://github.com/owner/repo --no-repo-config --fail-on high --output-format json > summary.json
./check.sh https://github.com/owner/repo --release feature --baseline main --fail-on-new high --no-vt
```

| Option | Effect |
|---|---|
| `--local DIR`, `--repo-url HTTPS_URL`, `--provider gitlab\|github` | Local input and optional internal source links. Put `--local DIR` first. |
| `--offline`, `--bundle DIR`, `--rules-dir DIR` | Use preloaded images, read-only databases and local Semgrep rules. Choose either a bundle or a rules directory. |
| `--strict-policy` | Ignore project scanner settings, disable inline Semgrep suppression and reject project .semgrepignore files. |
| `--extra LIST` | Select shellcheck, gitleaks, licenses, image or antivirus. The two opt-in profiles also enable actionlint and zizmor. Use comma separators. |
| `--image-archive FILE`, `--image-sha256 SHA` | Enable Trivy on an existing archive and optionally check its byte digest. |
| `--clamav-db DIR_OR_VOLUME` | Mount [ClamAV signatures](docs/clamav.ru.md) read-only for antivirus. |
| `--version` | Print the scanner version without Docker. |
| `--doctor` | Check local dependencies, images, databases and rules. Add `--offline --all --rules-dir rules/semgrep --clamav-db NAME --output-format json` to verify local readiness. |
| `--vt-upload` | Allow one public source archive upload after an explicit hash miss. Incompatible with local input, artifact mode, `--vt-lookup-only` and `--no-vt`. |
| `--trust-policy FILE` | Verify locally supplied Sigstore and/or SLSA evidence for the selected artifact. Requires the corresponding Cosign or GitHub CLI. |
| `--vex FILE` | Annotate findings from an external OpenVEX 0.2.0 file matching the exact product SHA-256. |
| `--history DIR` | Compare prior completed runs in subdirectories of DIR. Defaults to the output directory. |
| `--release REF` | Check a branch or tag. Defaults to the current HEAD of the default branch. |
| `--profile NAME`, `--all` | Select the assessment profile above. Legacy `full` maps to the default. `quick` skips Syft, Grype and VirusTotal. |
| `--expected-commit`, `--artifact`, `--artifact-sha256` | Pin the full source revision and check a local release binary. |
| `--image-file`, `--threat-data` | Compare an absolute file path in the image and enrich image advisories from local snapshots. |
| `--no-vt`, `--no-semgrep`, `--no-trivy`, `--no-grype`, `--no-hadolint` | Disable individual checks. `--no-grype` leaves Syft enabled in the full profile. |
| `--no-sbom` | Skip Syft. Grype uses the directory if enabled. |
| `--semgrep-min-severity LEVEL` | Filter Semgrep results before calculating the verdict. Choose `info`, `low`, `medium` (default) or `high`. |
| `--baseline REF` | Run an additional native Semgrep comparison against the common ancestor with a branch, tag or full commit SHA. Also accepts `HEAD^` and `HEAD~N`. Alias `--baseline-commit`. |
| `--fail-on-new LEVEL` | Exit 1 for new Semgrep Security positions reaching the threshold. Requires `--baseline`. Accepts the same levels as `--fail-on`. |
| `--semgrep-exceptions FILE` | Apply an operator-supplied JSON file of repository-specific exceptions with owners and expiry dates. |
| `--no-repo-config` | Ignore exclusions, suppressions and severity settings from the cloned repository. |
| `--lang en\|ru` | Language for the report. Defaults to `en`. |
| `--output-dir DIR` | Create a unique run folder under DIR. Defaults to `./reports` relative to the caller. |
| `--open` | Open the specific HTML report with `open` on macOS or `xdg-open` on Linux. |
| `--output-format json` | Write a compact summary to stdout and all progress to stderr. |
| `--fail-on LEVEL` | Return exit code 1 for findings at or above `low`, `medium`, `high` or `critical`. |
| `--compare DIR` | Run a fresh check and compare with an earlier report directory. |
| `--cache` | Explicitly allow a matching completed report to be reused, including in CI. |
| `--force` | Bypass cache reuse. Mutually exclusive with `--cache`. |
| `--vt-lookup-only` | Never upload files to VirusTotal. An unknown hash yields `inconclusive` with reason `hash_not_found` and exit code 2. |
| `./check.sh --refresh-vt DIR` | Retrieve the result for an unfinished analysis by its saved SHA-256. Updates the original JSON, HTML and VT evidence without cloning, uploading or rerunning other tools. |
| `--vt-key KEY` | Override the key. Prefer `VT_API_KEY` to keep credentials out of shell history. |

CLI arguments take precedence over exported `VT_API_KEY` and `LANG_REPORT`. The scanner also reads those two keys from `.env` next to `check.sh` when the corresponding environment values are absent.

### Repository settings

A cloned repository can provide a JSON file called `.scanner-config` in its root. Use `--no-repo-config` for an independent review when you do not want the target to define exclusions.

```json
{
  "min_severity": "medium",
  "semgrep_excludes": ["generated/"],
  "semgrep_rule_ignores": ["example.rule-id"],
  "cve_ignore": ["CVE-2099-0001"]
}
```

Semgrep path exclusions affect which files are checked. Advisory and rule suppressions apply before calculating risk, verdicts and the CI threshold. The report lists suppressed findings and their reasons. The raw scanner output and merged dependency list retain the evidence. An explicit `--semgrep-min-severity` overrides `min_severity`.

### Semgrep review and CI

The full scan remains the basis of the verdict. Atlas separates **Security** findings from **Audit** recommendations. Only Security contributes to the score, total and exit thresholds. Both lists respect the minimum severity. The rule metadata subcategory `audit` identifies recommendations, with `vuln` taking precedence. If the subcategory is absent, legacy rule ID segments such as `audit`, `test`, `example` and `benchmark` identify recommendations. These matches remain visible in Atlas. Confidence, impact and likelihood are shown when supplied.

For a pull request, select the head branch with `--release` and the target with `--baseline`. For the last commit on the default branch, use `--baseline 'HEAD^'`. The scanner retrieves Git history and resolves a unique merge base. Semgrep runs a second time with the same configuration arguments in a disposable clone. The source stays read-only. Registry configurations can change, so the scanner checks each returned position and severity against the full report. An unavailable base, failed comparison or mismatch results in incomplete coverage and exit 2. A successful comparison with no applicable changed files has zero targets and zero new findings.

The Atlas **New only** filter and `scanners.semgrep.baseline` use the native comparison. The latter records the requested ref, resolved commit, availability, number of changed files scanned, new Security count (`new_count`), new Audit count (`audit_count`) and highest new Security severity. `raw/semgrep_diff.json` retains the unfiltered delta. Positions in both lists have `is_new` only when the comparison succeeded. The full Security list is in `scanners.semgrep.findings`, and the recommendations are in `scanners.semgrep.audit.findings`.

Use `--fail-on-new high` to gate only the new Semgrep Security findings. Existing findings and other tools still appear in the full verdict. Add `--fail-on critical` to also gate critical findings across the entire report. Either threshold can trigger exit 1. Incomplete coverage takes priority over both.

### Managing Semgrep exceptions

In Atlas, expand the exception editor under Semgrep, select a location, enter the owner, reason and expiry, then save the draft. Update or revoke entries there and download `semgrep-exceptions.json` for review. The draft stays in the browser until reload or close. The report and its verdict remain unchanged until you explicitly apply the file on a fresh scan.

Keep the [example policy](examples/semgrep-exceptions.json) outside the target checkout in CI. Replace its repository, rule ID, relative path, positive line number, owner, reason and UTC expiry date. Use the complete `check_id` from the report. An exact match applies to all columns for that rule on that line. A moved finding requires a fresh review. Duplicate scopes, invalid dates and empty reasons are rejected before cloning.

```bash
./check.sh https://github.com/owner/repo --no-vt --no-repo-config \
  --semgrep-exceptions /etc/scanner/semgrep-exceptions.json
```

Add a record to approve an exception, update its date to renew it, or remove it to revoke it. An empty array grants no exceptions. The file is supplied explicitly, so `--no-repo-config` leaves it enabled. Legacy rule-wide ignores take precedence when repository configuration is enabled. Atlas and `scanners.semgrep.exceptions` show each exception as `active`, `unused` or `expired`. Exceptions apply through the stated UTC date. The next scan restores expired matches automatically. Each excluded position is recorded in `suppressed` and `raw/suppressed.json`. Owner and reason are visible in exports.

## How to read the result

Check **coverage** and **verdict** together. A partial report can still contain a confirmed critical finding. The terminal, CI summary and HTML derive their results from the same `report.json`.

| Coverage | Meaning |
|---|---|
| `complete` | The applicable checks completed. Disabled or inapplicable tools are listed as skipped. |
| `partial` | Some results are usable, but a check failed, Semgrep reported errors, a requested baseline was unavailable or package coverage is inconclusive. |
| `failed` | No applicable security check completed, or the run failed before a usable report could be assembled. An SBOM alone cannot establish a clean verdict. |

| Verdict | Meaning |
|---|---|
| `FAIL` | Score ≥ 70 or a blocking finding such as a critical vulnerability, a Trivy secret, a malware detection, a high Semgrep Security finding or a Hadolint error. |
| `WARN` | Score ≥ 20 or a scanner warning, provided no FAIL condition applies. |
| `PASS` | Complete coverage of the selected applicable checks with no FAIL or WARN condition. Lower-severity findings may remain. |
| `INCONCLUSIVE` | Insufficient evidence to issue a clean verdict, including an empty selection. |
| `ERROR` | A technical failure prevented a usable assessment. |

The local `risk-v2` policy sets a minimum verdict at 20 and 70 points. Individual checks can raise it even at lower scores. For example, one critical dependency scores 20 and triggers FAIL. The score is a prioritization aid. Atlas sums the contributions, rounds down once and caps the score at 100. ERROR and INCONCLUSIVE have a null score.

| Source | Points |
|---|---|
| Merged dependencies, configuration and additional checks | Critical 20, high 5, medium 2, low 0.5 |
| Semgrep Security | Critical 20, high 3, medium 1, low 0 |
| Hadolint | Error 3, warning 1 |
| Trivy secrets | 25 per secret |
| VirusTotal | 30 once if at least one engine reports malicious |
| Informational findings and Semgrep Audit | 0 |

Within one Docker image, each advisory ID contributes one finding at the highest severity reported across all packages, versions and targets. Matching ignores surrounding whitespace and case. Different IDs stay separate. Source dependency matching still uses the advisory ID, package and version. When Semgrep and zizmor flag the same mutable action reference, the CI summary counts one location at the higher severity. Neither engine contributes product points for that reference. The Semgrep-only baseline retains its original severity. Gitleaks checks merge changes and reports the number of commits with scannable patches.

Dependency priority is independent of the score. Under `epss-kev-v1`, KEV evidence or EPSS ≥ 50% is urgent. EPSS ≥ 10% or critical/high severity is high priority. Medium severity receives medium priority. Other rows receive low priority. Missing EPSS and KEV stay unknown. Atlas flags abbreviated GitHub Actions versions for verification against an exact revision before applying an advisory. These are local triage thresholds.

### CI and exit codes

| Code | Meaning |
|---|---|
| `0` | Complete run with no threshold reached. |
| `1` | Complete run with a failed publisher verification or a finding reaching `--fail-on` or `--fail-on-new`. |
| `2` | Invalid input, a missing prerequisite, unavailable requested verification, incomplete coverage or an operational error. This takes precedence over the threshold. |

Policy levels use the reported severity for dependencies and configuration. Secrets and a positive VirusTotal result count as critical. Semgrep ERROR and Hadolint error count as high, WARNING and warning as medium. A verdict of FAIL can therefore pass a `--fail-on critical` gate if the strongest finding is high.

Score thresholds affect the displayed verdict. An exit code of zero can still accompany a `BLOCK` decision. For runs with a report, `--output-format json` emits a summary with `decision`, `verdict`, `risk_score`, `coverage` and `report_path`. The last field points to HTML. Use the adjacent `report.json` for full details. Errors before report setup, such as an invalid URL, go to stderr.

### Report layout and schema

```text
reports/<timestamp>_<owner>_<repo>/
  report.json       Full versioned model
  report.html       Portable HTML with embedded data, styles and JavaScript
  raw/              Tool responses, merged findings, optional SBOM and suppressions
  logs/             Diagnostics, worker status and optional cache metadata
```

Open `report.html` directly. **Atlas** opens in dark mode. Use the sun icon in the header to switch to light mode. Printing and PDF export always use a light background. The report works offline and includes navigation by scanner, a severity chart, coverage status and filters. Use the JSON button to save the model, or Print → Save as PDF to export the current selection. Scanner evidence remains in `raw/` for independent verification. Review raw data and logs before sharing, since they may contain sensitive scanner output.

Atlas draws on Open Design’s `data-report` skill and Clean design system. The charts use inline SVG and CSS so reports need no external fonts, scripts or chart services.

The full model uses `schema_version` `"2"`. `target.commit` identifies the scanned revision when available. `verdict` contains lowercase status, reasons, score, severity counts and highest severity. `verdict.total` includes the four severity counts plus `verdict.unrated`, including informational Hadolint notes. Each distinct Semgrep rule at a location counts separately. Advisory exclusions are case-insensitive.

`policy.risk` records the policy version, weights, thresholds, cap, rounding and image grouping rule. `verdict.risk` records the unrounded `points`, per-source `components` and the verdict `trigger`. The product view omits pipeline-specific components. `--output-format json` also returns `profile`, `decision` and `assessment`. Use `jq -e '.assessment.decision == "ALLOW"'` on the saved report for a strict admission gate.

For completed `risk-v2` image checks, `scanners.image.count` and `advisories` both count unique IDs. `packages` is the inventory size and `occurrence_count` counts all package matches. Each `findings[]` entry contains an ID, the maximum severity and the original rows in `occurrences[]`. To read individual matches from both new and older flat reports, use `jq '.scanners.image.findings[]? | (.occurrences // [.])[]' report.json`.

With `policy.image_overlap = verified-file-v1`, Atlas checks whether the selected `--image-file` has the same SHA-256 as `--artifact`. If it does, Atlas removes duplicate occurrences from the image contribution to the product risk. The path, advisory, package and version must match a Trivy finding on the release file, and the merged severity must be at least as high as the image rating. Other copies, unrelated packages and stronger image ratings remain in scope. Each remaining image advisory contributes its highest remaining severity. The full image evidence and scanner status stay intact. `verdict.risk.image_overlap` records the number of duplicate occurrences, fully excluded advisory groups and additional advisory groups. Without a verified byte match, the two targets are scored separately.

`coverage` records applicable and completed jobs and their failures. A parser warning can make coverage partial even when Semgrep returned findings. See `scanners.semgrep.diagnostics` for diagnostic types, files and counts. `scanners.dependencies` aggregates the dependency checks. `policy`, `images`, `artifacts`, `suppressed` and `diff` describe the run and its outputs. Early failure reports contain diagnostic information instead of scan settings.

In profiles with pipeline checks, Semgrep first checks the original files. Two GitHub Actions rules (`curl-eval` and `gha-curl-pipe-shell`) parse `run` steps as Bash. When only simple `${{ env.NAME }}` or `${{ steps.id.outputs.key }}` references prevent that parse, the scanner rechecks the affected workflows in a disposable container. It represents the references as Bash variables of the same width, preserving line and column numbers. It never evaluates expressions, runs workflow commands or edits the checkout.

The scanner keeps every original finding and adds any new matches from the affected rules. A retry resolves warnings only if Semgrep returns no errors and its timing data confirms that each affected rule ran on each corresponding file. Unsupported cases and failed retries retain the original diagnostics. On success, `scanners.semgrep.workflow_retry` lists the rules, files and lines. The scanner saves `raw/semgrep_original.json` and `raw/semgrep_retry.json` alongside the combined `raw/semgrep.json`.

Under `scanners.virustotal`, `archive_sha256` identifies the release file or locally generated archive. `upload_attempted` records whether the scanner started a submission. Only a completed analysis returns usable engine results. `engines` includes timeouts and unsupported inputs, while `evaluated` counts engines that returned a classification. On transient network failures the adapter retries a read request up to twice. It never automatically retries an upload.

When `reason` is `vt_tls`, the TLS connection failed during the initial lookup. Check the network route from both the host and Docker and keep certificate verification enabled. Analysis can outlast the CLI wait limit. The scanner then checks the archive hash again. A registered file with no classifications yet is reported as `vt_pending`. Use `./check.sh --refresh-vt path/to/run` to retrieve the result. The scanner accepts results only when the file identifier matches the local SHA-256. A pending or failed lookup leaves both reports unchanged. The original scan date stays in `target.date`. A successful refresh adds `scanners.virustotal.retrieved_at`.

```bash
jq '{target, coverage, verdict}' path/to/report.json
jq '.scanners.dependencies.vulns[] | select(.severity == "critical")' path/to/report.json
jq '.diff.cve | select(.available) | .new' path/to/report.json
```

### Comparison and cache

`--compare` shows new, resolved and persistent dependency findings, Semgrep Security locations and Hadolint issues, plus changes to the VirusTotal count. When both Syft catalogs are available and the cataloger matches, it also compares package names, types and versions. It compares exported reports independently of `--baseline`. When both Semgrep lists have context IDs, matches are paired by rule, file and a digest of the matched lines, retaining duplicate occurrences. Line shifts alone then produce no new findings. If context is missing the comparison uses coordinates. Different classification policies or exception scopes make Semgrep comparison unavailable. Older reports and legacy raw folders are supported where the required evidence exists.

Non-interactive runs scan afresh by default. Interactive sessions can prompt for reuse. A reusable result must be complete, less than 24 hours old, and match the repository, resolved commit, scan options and image identities. A cache hit reads the saved report without changing its date, source counts or language. Local inputs, extra checks, comparisons and managed exceptions always scan afresh. The key includes policy, local rules digest, database build dates and freshness status. Trivy and Grype database volumes are separate from this report cache.

## Development

`check.sh` coordinates the run. `lib/cli.sh` handles options, `lib/cache.sh` manages reuse and `lib/runner.sh` starts adapters from `lib/scanners/`. The `lib/scanner.*.jq` filters normalize and merge evidence. `lib/report.jq`, `lib/verdict.jq` and `lib/compare.jq` assemble the model. `lib/report.sh` embeds it in the assets from `report/` and produces terminal and CI output.

Docker image references in [lib/images.sh](lib/images.sh) use immutable digests. The ClamAV image requires linux/amd64 or emulation. To update one, inspect its release with `docker buildx imagetools inspect IMAGE:TAG`, verify the target platforms and use the index digest. The optional local VirusTotal image is built from `docker/Dockerfile.vt`.

Run the offline suites from the repository root with Bash, jq and Python 3.8+. They use synthetic inputs, a clean copy of the runtime and local command stubs. No Docker daemon, API key or network access is required.

```bash
bash tests/merge_vulns.test.sh
bash tests/grype_diag.test.sh
bash tests/integration.test.sh
bash tests/risk.test.sh
bash tests/profile.test.sh
bash tests/doctor.test.sh
bash tests/release.test.sh
bash tests/scope.test.sh
bash tests/semgrep_diff.test.sh
bash tests/semgrep_policy.test.sh
bash tests/onprem.test.sh
bash tests/extra.test.sh
bash tests/extra-clamav.test.sh
bash tests/updates.test.sh
python3 -B tests/test_semgrep_context.py
python3 -B tests/test_image_file.py
python3 -B tests/test_image_signals.py
python3 -B tests/test_trust.py
```

GitHub Actions runs the suites on Linux and macOS and checks shell and JavaScript syntax.

The optional tests in `tests/test_semgrep_workflow.py` use the YAML library already bundled with the pinned Semgrep image. The command at the top of that file runs them offline.

To verify a run, pass the directory that holds both reports and `raw/`. For a full online run, `python3 -B tests/check_report.py --require-all path/to/run` additionally requires all applicable checks to have completed with coverage evidence. The expected total is 10 for OSS Assessment of a non-shell release with an image, 11 for a source tree with an image, and 13 for a full pipeline profile. The first two commands use Python 3 and the standard library. The optional browser check requires Python Playwright and a local Chromium browser. It opens the file offline, exercises Atlas in both themes at five viewport widths and checks the downloaded JSON.

```bash
python3 -B tests/test_check_report.py
python3 -B tests/check_report.py path/to/run
python3 -B tests/check_browser.py --channel chrome path/to/run
```

## License

[MIT License](LICENSE) © 2026 Danil Grechishkin
