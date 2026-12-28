#!/usr/bin/env python3
"""Verify an exported v2 report without running a browser or any scanners."""
import argparse
import json
import re
import sys
from collections import Counter
from datetime import date, datetime
from html.parser import HTMLParser
from pathlib import Path


FILES = {"trivy": "trivy_fs.json", "grype": "grype.json", "syft": "sbom.syft.json",
         "semgrep": "semgrep.json", "hadolint": "hadolint.json", "virustotal": "virustotal.txt"}
EXTRA = {"actionlint", "zizmor", "shellcheck", "gitleaks", "licenses", "image", "antivirus"}
LEVELS = ("critical", "high", "medium", "low")
RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
COMPLETED = {"pass", "warn", "fail"}
UPPER = str.maketrans("abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
SCOPE = {"actionlint": ("files_scanned",), "zizmor": ("files_scanned",),
         "shellcheck": ("files_scanned",), "antivirus": ("files_scanned",),
         "gitleaks": ("commits",), "image": ("packages", "image_id")}
RISK_V2 = {
    "version": "risk-v2", "warn_at": 20, "fail_at": 70, "cap": 100, "rounding": "floor",
    "image_grouping": "advisory-max-severity",
    "weights": {"standard": dict(critical=20, high=5, medium=2, low=0.5),
                "semgrep": dict(critical=20, high=3, medium=1, low=0),
                "hadolint": dict(error=3, warning=1), "secret": 25, "malware": 30},
}


def require(condition, label):
    if not condition:
        raise ValueError(label)


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def product_view(model):
    return model.get("policy", {}).get("view") == "product-v1"


def component_v2(policy):
    return policy.get("dependency_key") == "component-v2"


def binary_release(model):
    release = model.get("environment", {}).get("release", {})
    return bool(release.get("artifact_sha256") and not re.search(
        r"[.](?:sh|bash|ksh|dash|bats|zsh|ash)$", release.get("artifact_name") or "", re.I))


def excluded_tools(model):
    if not product_view(model):
        return set()
    return {"actionlint", "zizmor"} | ({"shellcheck"} if binary_release(model) else set())


class Embedded(HTMLParser):
    def __init__(self):
        super().__init__()
        self.payload = {}
        self.active = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        name = attrs.get("id")
        if tag == "script" and name in ("scan-data", "scan-lang"):
            require(name not in self.payload and attrs.get("type") == "application/json", name)
            self.active = name
            self.payload[name] = ""

    def handle_data(self, data):
        if self.active:
            self.payload[self.active] += data

    def handle_endtag(self, tag):
        if tag == "script":
            self.active = None


def check_html(root, model):
    html = Embedded()
    html.feed((root / "report.html").read_text(encoding="utf-8"))
    html.close()
    require(json.loads(html.payload["scan-data"]) == model, "scan-data differs from report.json")
    lang = model["language"]
    require(lang in ("en", "ru"), "language")
    dictionary = json.loads(html.payload["scan-lang"])
    require(dictionary["lang"] == lang, "scan-lang language")
    locale = Path(__file__).resolve().parents[1] / "report" / "locales" / (lang + ".json")
    # Older, self-contained exports use the dictionary shipped with that build.
    if model.get("generator") and locale.is_file():
        require(dictionary == read(locale), "scan-lang dictionary differs from locale")


def is_partial_parse(error):
    if not isinstance(error, dict) or error.get("level") != "warn":
        return False
    kind = error.get("type")
    if isinstance(kind, list) and kind:
        kind = kind[0]
    return kind == "PartialParsing"


def check_workflow_retry(raw, artifacts, sg, metadata):
    evidence = {"semgrep_original.json", "semgrep_retry.json"}
    require(sg.get("workflow_retry") == metadata, "Semgrep retry metadata")
    if metadata is None:
        require(evidence.isdisjoint(artifacts), "unreported Semgrep retry")
        return
    require(evidence <= set(artifacts), "missing Semgrep retry evidence")
    original = read(raw / "semgrep_original.json")
    retry = read(raw / "semgrep_retry.json")
    require(retry["workflow_retry"] == metadata, "Semgrep retry metadata")
    require(sg["errors"] == retry["errors"] == [] and not retry.get("skipped_rules"), "Semgrep retry errors")
    require(len(original["errors"]) == metadata["resolved_warnings"] > 0, "Semgrep retry warning count")
    require(sorted(sg["paths"]["scanned"]) == sorted(original["paths"]["scanned"]), "Semgrep original paths")

    def locations(rows):
        return Counter((r["check_id"], r["path"], r["start"]["line"], r["start"].get("col")) for r in rows)

    require(not (locations(original["results"]) - locations(sg["results"])), "Semgrep original locations")
    affected = {}
    for error in original["errors"]:
        require(is_partial_parse(error), "Semgrep retry diagnostic")
        rule = re.search(r"metavariable-pattern in rule '([^']+)'", error["message"])
        require(rule, "Semgrep retry rule ID")
        affected.setdefault(error["path"], set()).add(rule[1])
    files = {"/src/" + f["path"]: set(f["rules"]) for f in metadata["files"]}
    require(files == affected and set(files) == set(retry["paths"]["scanned"]) <= set(sg["paths"]["scanned"]),
            "Semgrep retry scope")
    timing = retry["time"]
    for path, rules in files.items():
        for rule in rules:
            require(rule in timing["rules"], "Semgrep retry rule absent")
            index = timing["rules"].index(rule)
            require(any(t["path"] == path and len(t["match_times"]) > index and t["match_times"][index] > 0
                        for t in timing["targets"]), "Semgrep retry rule did not run")


def semgrep_key(row):
    path = re.sub(r"^(?:/src/)?(?:\./)?", "", row["path"])
    return row["check_id"], path, row["start"]["line"], row["start"].get("col")


def semgrep_level(row):
    level = row["extra"]["severity"].lower()
    return {"error": "high", "warning": "medium"}.get(level, level)


def is_audit(row):
    def tags_of(value):
        if isinstance(value, list):
            for item in value:
                yield from tags_of(item)
        elif isinstance(value, str) and value:
            yield value.lower()

    metadata = row["extra"].get("metadata") or {}
    tags = set(tags_of(metadata.get("subcategory"))) if isinstance(metadata, dict) else set()
    if tags:
        return "audit" in tags and "vuln" not in tags
    return bool(re.search(r"(^|[._-])(audit|tests?|benchmark|example|sample)([._-]|$)", row["check_id"], re.I))


def check_semgrep_diff(raw, model, baseline, rows):
    if baseline is None:
        require("semgrep_diff.json" not in model["artifacts"], "unreported Semgrep baseline")
        return None
    if not baseline["available"]:
        require(baseline.get("reason") and model["coverage"]["status"] != "complete"
                and baseline.get("new_count") is None and baseline.get("audit_count") is None,
                "Semgrep baseline unavailable")
        return None
    require("semgrep_diff.json" in model["artifacts"] and not baseline.get("reason")
            and re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", baseline["commit"]), "Semgrep baseline evidence")
    evidence = read(raw / "semgrep_diff.json")
    require(evidence.get("baseline_commit") == baseline["commit"], "Semgrep baseline identity")
    scanned = evidence["paths"]["scanned"]
    require(isinstance(scanned, list) and baseline["files_scanned"] == len(scanned), "Semgrep baseline files")
    diff = {semgrep_key(row): semgrep_level(row) for row in evidence["results"]}
    require(evidence["errors"] == [] and all(k in rows and level == semgrep_level(rows[k]) for k, level in diff.items()),
            "Semgrep diff disagrees with full scan")
    return diff.keys()


def check_semgrep_exceptions(model, rows):
    candidates = Counter(key[:3] for key in rows)
    active = {}
    exceptions = model["policy"].get("semgrep_exceptions", [])
    entries = model["scanners"]["semgrep"]["exceptions"]
    require(len(entries) == len(exceptions), "Semgrep exception count")
    for spec, entry in zip(exceptions, entries):
        key = spec["rule"], spec["path"], spec["line"]
        expired = date.fromisoformat(spec["expires"]) < date.fromisoformat(model["target"]["date"][:10])
        matches = 0 if expired else candidates[key]
        status = "expired" if expired else "active" if matches else "unused"
        require(entry == dict(spec, status=status, matches=matches), "Semgrep exception status")
        if matches:
            active[key] = spec
    hidden = Counter()
    for item in model["suppressed"]:
        if item["suppressed_by"] == "semgrep_exceptions":
            key = item["id"], item["path"], item["line"]
            require(key in active and all(item[k] == active[key][k] for k in ("reason", "owner", "expires")),
                    "Semgrep exception details")
            hidden[key] += 1
    require(hidden == {k: candidates[k] for k in active}, "Semgrep exception suppressions")
    return hidden


def check_semgrep_policy(raw, model, sg):
    """Reconstruct both visible lists independently from the full scan and policy."""
    sem = model["scanners"]["semgrep"]
    policy = model["policy"]
    rows = {semgrep_key(row): row for row in sg.get("results", [])}
    require(len(rows) == len(sg.get("results", [])), "duplicate Semgrep locations")
    baseline = sem.get("baseline")
    diff = check_semgrep_diff(raw, model, baseline, rows)
    if product_view(model):
        rows = {k: row for k, row in rows.items() if not (CI_RULE.search(k[0]) or ci_path(k[1]))}
    ignored = set(policy["semgrep_rule_ignores"])
    hidden = check_semgrep_exceptions(model, (k for k in rows if k[0] not in ignored))
    expected, actual = Counter(), Counter()
    for key, row in rows.items():
        if key[0] in ignored or key[:3] in hidden:
            continue
        level = semgrep_level(row)
        if RANK.get(level, 0) >= RANK[policy["semgrep_min_severity"]]:
            expected[is_audit(row), level, key] += 1
    for audit, section in ((False, sem), (True, sem["audit"])):
        new = Counter()
        counts = Counter(dict.fromkeys(LEVELS, 0))
        for group in section["findings"]:
            require(group["category"] == ("audit" if audit else "security"), "Semgrep group category")
            require(group["count"] == len(group["locations"]), "Semgrep location count")
            counts[group["severity"]] += group["count"]
            for loc in group["locations"]:
                key = group["check_id"], loc["path"], loc["line"], loc.get("col")
                actual[audit, group["severity"], key] += 1
                require(loc.get("is_new") is (None if diff is None else key in diff), "Semgrep new location")
                if loc.get("is_new"):
                    new[group["severity"]] += 1
        require(dict(counts) == section["counts"] and sum(counts.values()) == section["count"], "Semgrep counts")
        if diff is not None:
            require(sum(new.values()) == baseline["audit_count" if audit else "new_count"], "Semgrep new count")
            if not audit:
                highest = next((level for level in LEVELS if new[level]), None)
                require(highest == baseline["highest_severity"], "Semgrep baseline highest severity")
    require(expected == actual, "Semgrep Security and Audit locations")
    return Counter(key[0] for key in hidden.elements())


def row_index(rows):
    return Counter(json.dumps(row, sort_keys=True) for row in rows)


CI_PATH = re.compile(
    r"^(?:(?:[.]github/(?:workflows|actions)|github-actions?|[.]gitlab/ci|[.]circleci|[.]buildkite"
    r"|[.]teamcity|[.]?ci|[.]azure-pipelines)/"
    r"|(?:[.]gitlab-ci|[.]travis|[.]drone|azure-pipelines|bitbucket-pipelines|appveyor|[.]appveyor|action)[.]ya?ml$"
    r"|jenkinsfile(?:[.][^/]*)?$)", re.I)
CI_RULE = re.compile(
    r"(?:^|[._-])(?:github[-_]?actions?|gitlab[-_]?ci|circleci|azure[-_]?pipelines?|bitbucket[-_]?pipelines?"
    r"|jenkinsfile|travis[-_]?ci|buildkite)(?:[._-]|$)", re.I)


def ci_path(value):
    path = re.sub(r"^(?:/src/)?(?:\./)?/?", "", (value or "").replace("\\", "/"))
    return bool(CI_PATH.match(path))


def ci_type(value):
    return bool(re.fullmatch(r"github[-_]?actions?|gha", value or "", re.I))


def ci_package(pkg):
    paths = [location.get("accessPath") if location.get("path") is None else location["path"]
             for location in pkg.get("locations") or []]
    return ci_type(pkg.get("type")) or (bool(paths) and all(map(ci_path, paths)))


def ci_target(result):
    return ci_type(result.get("Type")) or ci_path(result.get("Target"))


def go_standard_version(version):
    # Accept only release, beta or release-candidate versions. An arbitrary
    # package called "stdlib" does not by itself establish the Go ecosystem.
    numeric = re.fullmatch(r"(?:go|v)?([0-9]+[.][0-9]+(?:[.][0-9]+)?(?:(?:beta|rc)[0-9]+)?)", version)
    return "go" + numeric[1] if numeric else None


def component_key(name, package, version, golang=False, legacy=False):
    package = package.strip().translate(LOWER)
    version = (version or "").translate(LOWER)
    normalized = go_standard_version(version.strip()) if golang and package == "stdlib" else None
    if normalized:
        version = normalized
    elif legacy:
        version = re.sub("^v", "", version).strip()
    else:
        version = re.sub(r"^v(?=[0-9])", "", version.strip())
    return name.strip().translate(UPPER), package, version


def check_dependency_scope(merged, results, matches, legacy=False, scanners=None, ignored=(), go_keys=False):
    """Reconstruct each key, its scope, distinct engines and highest reported severity."""
    def key(name, package, version, golang=False):
        return component_key(name, package, version, go_keys and golang, legacy)

    evidence = {}
    observations = {"grype": Counter(), "trivy": Counter()}

    def observe(row, engine, ci, level):
        level = (level or "unknown").strip().lower()
        engines, scopes, severities = evidence.setdefault(row, (set(), set(), set()))
        engines.add(engine)
        scopes.add(ci)
        severities.add(level)
        if row[0] not in ignored:
            observations[engine][level] += 1

    for result in results:
        ci = ci_target(result)
        for vuln in result.get("Vulnerabilities") or []:
            row = key(vuln["VulnerabilityID"], vuln["PkgName"], vuln.get("InstalledVersion"),
                      result.get("Type") in ("gomod", "gobinary"))
            observe(row, "trivy", ci, vuln.get("Severity"))
    for match in matches:
        names = [match["vulnerability"]["id"]] + [item.get("id") for item in match.get("relatedVulnerabilities") or []]
        require(isinstance(names[0], str) and names[0].strip(), "Grype advisory ID")
        if not legacy:
            names = [name.strip().translate(UPPER) for name in names if isinstance(name, str)]
        name = next((name for name in names if re.fullmatch(r"CVE-[0-9]{4}-[0-9]+", name or "")), names[0])
        pkg = match["artifact"]
        row = key(name, pkg["name"], pkg.get("version"), pkg.get("type") == "go-module")
        observe(row, "grype", ci_package(pkg), match["vulnerability"].get("severity"))
    seen = set()
    ranks = {"critical": 5, "high": 4, "medium": 3, "low": 2, "negligible": 1}
    for item in merged:
        row = key(item["id"], item["pkg"], item["version"])
        require(row in evidence, "unknown dependency key")
        engines, scopes, severities = evidence[row]
        require(item.get("ci_only", False) is all(scopes), "dependency scope differs from scanner evidence")
        source = "both" if len(engines) == 2 else next(iter(engines))
        require(item["found_by"] == source, "dependency engines differ from scanner evidence")
        level = item["severity"].lower()
        require(level in severities and ranks.get(level, 0) == max(ranks.get(s, 0) for s in severities),
                "dependency maximum severity")
        seen.add(row)
    require(len(seen) == len(merged) and evidence.keys() == seen, "merged dependency scope")
    if scanners is not None:
        # Engine observations precede deduplication. Repeated rows can affect
        # these diagnostics, never the number of unique results or overlap.
        for engine, counts in observations.items():
            record = scanners[engine]
            if record["status"] in COMPLETED:
                require(all(record.get(level) == counts[level] for level in LEVELS), engine + " observations")
                if engine == "trivy":
                    counts.update(item["severity"] for item in scanners["dependencies"]["misconfigurations"])
                    counts["critical"] += record["secrets"]
                expected = "fail" if counts["critical"] else "warn" if counts["high"] else "pass"
                require(record["status"] == expected, engine + " engine status")


def check_image_groups(record, evidence, structured=False):
    """Rebuild the advisory index from raw occurrences, preserving their multiplicities."""
    groups = {}
    fields = {"id", "path", "line", "message", "severity"}
    if structured:
        fields.update(("pkg", "version", "type"))
    for row in evidence["findings"]:
        require(set(row) == fields and row["severity"] in RANK,
                "image occurrence data")
        if structured:
            require(all(isinstance(row[k], str) and row[k] for k in ("pkg", "version"))
                    and (row["type"] is None or isinstance(row["type"], str))
                    and row["message"].split(" → ", 1)[0] == row["pkg"] + " " + row["version"],
                    "image component identity")
        key = row["id"].strip().translate(UPPER)
        require(key, "empty image advisory")
        groups.setdefault(key, []).append(row)
    require(len(groups) == evidence.get("advisories") == record.get("advisories") == record["count"],
            "image advisories")
    require(record.get("occurrence_count") == len(evidence["findings"]), "image occurrence count")
    require(not record.get("duplicates") and len(record["findings"]) == len(groups)
            and {group["id"] for group in record["findings"]} == set(groups), "image advisory groups")
    for group in record["findings"]:
        require("ci_only" not in group, "image advisory marked as CI")
        rows = groups[group["id"]]
        require(row_index(group["occurrences"]) == row_index(rows), "image occurrence evidence")
        require(group["severity"] == max((row["severity"] for row in rows), key=RANK.get),
                "image maximum severity")


def check_image_signals(scanners, evidence):
    """Image package matches alone cannot establish KEV or EPSS coverage."""
    groups = scanners.get("image", {}).get("findings", [])
    signals = {}
    if evidence is not None:
        require(scanners.get("image", {}).get("status") in COMPLETED, "image signal scope")
        for key in ("kev_date", "epss_date"):
            require(date.fromisoformat(evidence[key]).isoformat() == evidence[key], "image signal date")
        signals = evidence["advisories"]
        expected = {group["id"] for group in groups if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", group["id"])}
        require(isinstance(signals, dict) and set(signals) == expected, "image signal IDs")
    keys = {"kev", "epss", "epss_percentile", "epss_date"}
    for group in groups:
        if group["id"] not in signals:
            require(all(group.get(k) is None for k in keys), "unsubstantiated image signal")
            continue
        source = signals[group["id"]]
        require(isinstance(source, dict) and set(source) == keys and isinstance(source["kev"], bool), "image KEV evidence")
        for key in ("epss", "epss_percentile"):
            value = source[key]
            require(value is None or type(value) in (float, int) and 0 <= value <= 1, "image " + key)
        expected_date = evidence["epss_date"] if source["epss"] is not None else None
        require(source["epss_date"] == expected_date and
                (source["epss"] is None) == (source["epss_percentile"] is None), "image EPSS date")
        require(all(group.get(key) == source[key] and key in group
                    and isinstance(group[key], bool) == isinstance(source[key], bool) for key in keys),
                "image threat signals")


def check_extra_evidence(tool, evidence, model, require_all=False):
    """Reconstruct overlap decisions from the retained evidence and visible primary results."""
    scanners = model["scanners"]
    record = scanners[tool]
    for key in SCOPE.get(tool, ()):
        if not require_all and key not in evidence and key not in record:
            continue
        label = f"{tool} {key}"
        require(key in evidence and key in record and evidence[key] == record[key], label)
        value = record[key]
        if key == "image_id":
            require((not require_all and value is None) or re.fullmatch(r"sha256:[0-9a-f]{64}", value or ""), label)
        else:
            require(type(value) is int and value >= (0 if key == "packages" else 1), label)
    if tool == "image" and (require_all or "archive_sha256" in record):
        require(re.fullmatch(r"[a-f0-9]{64}", record.get("archive_sha256", "")), "image checksum")
    if tool == "image" and ("revision" in evidence or "revision" in record):
        require(record.get("revision") == evidence.get("revision") and
                re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", record.get("revision", "")), "image revision")
    if tool == "image" and model["policy"].get("risk", {}).get("version") == "risk-v2":
        check_image_groups(record, evidence, component_v2(model["policy"]))
        return
    if tool == "image" and ("advisories" in evidence or "advisories" in record):
        require(type(record.get("advisories")) is int and
                record["advisories"] == evidence.get("advisories") == len({row["id"] for row in evidence["findings"]}),
                "image advisories")

    strongest = model["policy"].get("overlap") == "strongest-v1"
    matches = {}
    if tool == "zizmor":
        for rule in scanners["semgrep"]["findings"]:
            if rule["check_id"].endswith(".github-actions-mutable-action-tag"):
                for loc in rule["locations"]:
                    key = "unpinned-uses", loc["path"], loc["line"]
                    if key not in matches or RANK[rule["severity"]] > RANK[matches[key]]:
                        matches[key] = rule["severity"]
    elif tool == "gitleaks":
        # Trivy secret detections always count as critical in the verdict.
        matches = {(s["rule"], s["file"], s["line"]): "critical"
                   for s in scanners["dependencies"]["secrets"]}

    binary = binary_release(model)
    visible, duplicates = [], []
    for row in evidence["findings"]:
        require(set(row) <= {"id", "path", "line", "message", "severity", "commit"},
                tool + " unexpected finding data")
        require(row["severity"] in RANK, tool + " severity")
        if product_view(model) and tool in {"shellcheck", "gitleaks", "antivirus"} and ci_path(row.get("path")):
            continue
        primary = matches.get((row["id"], row["path"], row["line"]))
        if tool == "gitleaks" and (not row.get("commit") or row["commit"] != model["target"]["commit"]):
            primary = None
        # Earlier models without the duplicates list count all observations.
        if primary and (strongest or ("duplicates" in record and RANK[primary] >= RANK[row["severity"]])):
            duplicate = dict(row, also_reported_by="semgrep" if tool == "zizmor" else "trivy")
            if strongest and tool == "zizmor":
                duplicate["primary_severity"] = primary
            duplicates.append(duplicate)
        else:
            tagged = ("assessment" in model and tool in {"shellcheck", "gitleaks", "antivirus"}
                      and ci_path(row.get("path")))
            if tagged:
                row = dict(row, ci_only=True)
            elif tool == "shellcheck" and binary:
                row = dict(row, dev_only=True)
            visible.append(row)
    require(row_index(record.get("duplicates", [])) == row_index(duplicates), tool + " overlap evidence")
    require(row_index(record["findings"]) == row_index(visible), tool + " evidence")
    if "assessment" in model and tool == "shellcheck" and not product_view(model):
        require(record["development_count"] == sum(bool(row.get("dev_only")) for row in visible),
                "ShellCheck development count")


def check_product(model, done):
    """Verify which operations ran, which input each used, and where results were combined."""
    scanners, release = model["scanners"], model["environment"]["release"]
    excluded = excluded_tools(model)
    require(model["policy"]["profile"] == "oss-assessment", "product assessment profile")
    require("ci" not in model["assessment"] and "overlap" not in model["policy"]
            and "workflow_retry" not in scanners["semgrep"], "unexpected pipeline metadata")
    require(excluded.isdisjoint(scanners) and excluded.isdisjoint(model.get("images", {}))
            and all(name + ".json" not in model["artifacts"] for name in excluded), "excluded operations")
    require(not any(ci_path(item.get("file")) for item in scanners["semgrep"].get("diagnostics", [])),
            "unexpected pipeline diagnostic")
    policy = model["policy"]
    require(not any(CI_RULE.search(item["rule"]) or ci_path(item["path"]) for item in policy["semgrep_exceptions"])
            and not any(map(CI_RULE.search, policy["semgrep_rule_ignores"]))
            and not any(map(ci_path, policy["semgrep_excludes"])), "unexpected pipeline policy")
    if "image" in scanners:
        require(scanners["image"].get("engine") == "trivy", "image engine")

    deps, syft = scanners["dependencies"], scanners["syft"]
    kind = "artifact" if release.get("artifact_sha256") else "source"
    name = release["artifact_name"] if kind == "artifact" else model["target"]["name"]
    require(deps.get("target") == dict(kind=kind, name=name), "dependency target")
    require(syft["status"] in {"pass", "skipped", "error"} and syft.get("role") == "inventory"
            and syft.get("result") == ("generated" if "syft" in done else syft["status"]), "Syft inventory")
    catalog = {"grype", "syft"} <= done
    require(syft.get("consumers") == (["grype"] if catalog else []), "Syft consumers")
    if "grype" in done:
        require(scanners["grype"]["package_source"] == ("sbom_catalog" if catalog else "match_proxy"),
                "Grype package source")
    require(scanners["grype"]["input"] == ("syft-sbom" if catalog else kind if "grype" in done else None),
            "Grype input")
    require(scanners["trivy"]["input"] == (kind if "trivy" in done else None), "Trivy input")
    engines = {"trivy", "grype"} & done
    sources = deps["sources"]
    expected = dict(key=["id", "package", "version"], compared=len(engines) == 2,
                    overlap=sources["both"] if len(engines) == 2 else None,
                    unique=sources["merged"] if engines else None)
    require(deps.get("deduplication") == expected and deps["deduplication"]["compared"] is expected["compared"]
            and all(type(value) is int for value in sources.values())
            and all(type(deps["deduplication"][key]) is type(expected[key]) for key in ("overlap", "unique")),
            "dependency deduplication")


def check_raw(raw, model, done, require_all=False):
    scanners, policy = model["scanners"], model["policy"]
    deps, sem, lint = (scanners[key] for key in ("dependencies", "semgrep", "hadolint"))
    projected = product_view(model)
    require(deps["sbom_present"] == ("syft" in done), "SBOM availability")
    if "syft" in done:
        artifacts = read(raw / FILES["syft"])["artifacts"]
        require(scanners["syft"]["packages"] == len(artifacts), "Syft package count")
        if "assessment" in model:
            require(scanners["syft"]["product_packages"] == sum(not ci_package(pkg) for pkg in artifacts),
                    "Syft product package count")
    matches, results = [], []
    if "grype" in done:
        matches = read(raw / FILES["grype"])["matches"]
        packages = (scanners["syft"]["packages"] if "syft" in done else
                    len({(m["artifact"]["name"], m["artifact"].get("version")) for m in matches}))
        require(scanners["grype"]["packages"] == packages, "Grype package count")
    if "trivy" in done:
        results = read(raw / FILES["trivy"]).get("Results") or []
        packages = sum(len(row.get("Packages") or []) for row in results)
        product = [row for row in results if not ci_target(row)]
        if projected:
            results = product
        secrets = sum(len(row.get("Secrets") or []) for row in results)
        configs = sum(c.get("Status", "FAIL") == "FAIL" for row in results
                      for c in row.get("Misconfigurations") or [])
        require(scanners["trivy"]["packages"] == packages, "Trivy package count")
        if "assessment" in model:
            require(scanners["trivy"]["product_packages"] == sum(len(row.get("Packages") or []) for row in product),
                    "Trivy product package count")
        require(scanners["trivy"]["secrets"] == secrets == len(deps["secrets"]), "Trivy secret count")
        if scanners.get("gitleaks", {}).get("duplicates") or "assessment" in model:
            require(Counter((s["rule"], s["file"], s["line"]) for s in deps["secrets"]) ==
                    Counter((s.get("RuleID"), row.get("Target"), s.get("StartLine"))
                            for row in results for s in row.get("Secrets") or []), "Trivy secret locations")
        require(len(deps["misconfigurations"]) == configs, "Trivy misconfigurations")
        if "assessment" in model:
            require(Counter((s["id"], s["file"], s["severity"]) for s in deps["misconfigurations"]) ==
                    Counter((s.get("ID"), row.get("Target"), s["Severity"].lower())
                            for row in results for s in row.get("Misconfigurations") or []
                            if s.get("Status", "FAIL") == "FAIL"), "Trivy misconfiguration paths")
    if "virustotal" in done:
        text = (raw / FILES["virustotal"]).read_text(encoding="utf-8")
        match = re.search(r"(?m)^([ \t]*)last_analysis_stats:[ \t]*\n((?:\1[ \t]+[\w-]+:[ \t]+\d+[ \t]*\n?)+)", text)
        require(match, "VirusTotal analysis stats")
        stats = {k: int(v) for k, v in re.findall(r"([\w-]+):\s+(\d+)", match[2])}
        vt = scanners["virustotal"]
        if vt.get("archive_sha256") and vt.get("sha256"):
            require(vt["archive_sha256"].lower() == vt["sha256"].lower(), "VirusTotal archive identity")
        if "assessment" in model:
            ids = re.findall(r'(?im)^[ \t-]*(?:_id|sha256):[ \t]*["\x27]?([a-f0-9]{64})\b', text)
            require(ids and {value.lower() for value in ids} == {vt["archive_sha256"]}, "VirusTotal raw identity")
            require(vt["suspicious"] == stats.get("suspicious", 0), "VirusTotal suspicious detections")
        require(vt["engines"] == sum(stats.values()) and vt["malicious"] == stats["malicious"],
                "VirusTotal engine counts")
        if "evaluated" in vt:
            evaluated = sum(stats.get(k, 0) for k in ("malicious", "suspicious", "harmless", "undetected"))
            require(evaluated > 0 and vt["evaluated"] == evaluated, "VirusTotal usable results")

    rows = read(raw / FILES["hadolint"]) if "hadolint" in done else []
    if projected:
        rows = [row for row in rows if not ci_path(row.get("file"))]
    require(lint["total"] == len(lint["findings"]) == len(rows), "Hadolint total")
    if "assessment" in model:
        require(Counter((row["file"], row["level"]) for row in lint["findings"]) ==
                Counter((re.sub("^/src/", "", row.get("file") or ""), row["level"]) for row in rows),
                "Hadolint paths")
    for level in ("error", "warning"):
        require(lint[level + "s"] == sum(row["level"] == level for row in rows), "Hadolint " + level)

    # Semgrep may supply usable diagnostics even when no targets matched.
    sg = read(raw / FILES["semgrep"]) if FILES["semgrep"] in model["artifacts"] else {}
    if projected:
        retry_files = {"semgrep_original.json", "semgrep_retry.json"}
        require(retry_files.isdisjoint(model["artifacts"]), "unexpected pipeline artifacts")
        if sg.get("workflow_retry"):
            check_workflow_retry(raw, retry_files, sg, sg["workflow_retry"])
    else:
        check_workflow_retry(raw, model["artifacts"], sg, sem.get("workflow_retry"))
    require(sem["errors"] == len(sg.get("errors") or []), "Semgrep errors")
    scanned = (sg.get("paths") or {}).get("scanned")
    if "files_scanned" in sem:
        require(sem["files_scanned"] == (len(scanned) if scanned is not None else None), "Semgrep files")
    if "parse_warnings" in sem:
        warnings = sum(is_partial_parse(error) for error in sg.get("errors") or [])
        require(sem["parse_warnings"] == warnings, "Semgrep parser warnings")
    managed = Counter()
    if "audit" in sem or "semgrep_exceptions" in policy:
        managed = check_semgrep_policy(raw, model, sg)
    else:
        # Older v2 reports predate the separate Audit list and managed exceptions.
        raw_ids = Counter(row["check_id"] for row in sg.get("results", []))
        for group in sem["findings"]:
            require(group["count"] == len(group["locations"]), "Semgrep location count")
            raw_ids[group["check_id"]] -= group["count"]
            require(group["check_id"] not in policy["semgrep_rule_ignores"] and raw_ids[group["check_id"]] >= 0,
                    "Semgrep rule absent from raw results or suppressed")

    merged = read(raw / "vulns_merged.json")
    cves = {name.upper() for name in policy["cve_ignore"]}
    kept = [v for v in merged if v["id"].upper() not in cves]
    sources = Counter(v["found_by"] for v in kept)
    require(deps["sources"] == {"merged": len(kept), "both": sources["both"],
                                "trivy": len(kept) - sources["grype"],
                                "grype": len(kept) - sources["trivy"]}, "dependency sources")
    require([(v["id"], v["pkg"], v["version"], v["severity"].lower()) for v in kept] ==
            [(v["id"], v["pkg"], v["version"], v["severity"]) for v in deps["vulns"]],
            "dependency rows differ from raw merge")
    if "assessment" in model:
        if projected:
            matches = [row for row in matches if not ci_package(row["artifact"])]
        check_dependency_scope(merged, results, matches, legacy=not projected and policy["profile"] == "oss-assessment",
                               scanners=scanners if projected else None, ignored=cves, go_keys=component_v2(policy))
        require(all(item.get("ci_only", False) is merged_row.get("ci_only", False)
                    for item, merged_row in zip(deps["vulns"], kept)), "dependency scope")
        labels = {"both": "Trivy + Grype", "grype": "Grype", "trivy": "Trivy"}
        require(all(item.get("source") == labels[merged_row["found_by"]]
                    for item, merged_row in zip(deps["vulns"], kept)), "dependency source labels")
    if policy.get("priority") == "epss-kev-v1":
        for raw_row, item in zip(kept, deps["vulns"]):
            for key in ("epss", "epss_percentile", "epss_date", "kev", "risk", "fix_state", "version_uncertain"):
                require(item[key] == raw_row[key], "dependency metadata " + key)
            require(item["fixed"] == (raw_row["fix"] or None), "dependency fix")
            for key in ("epss", "epss_percentile"):
                value = item[key]
                require(value is None or type(value) in (float, int) and 0 <= value <= 1, "bad " + key)
            score = item["epss"] or 0
            priority = ("urgent" if item["kev"] or score >= 0.5 else
                        "high" if score >= 0.1 or item["severity"] in LEVELS[:2] else
                        "medium" if item["severity"] == "medium" else "low")
            require(item["priority"] == raw_row["priority"] == priority, "dependency priority")
    for tool in EXTRA & done:
        check_extra_evidence(tool, read(raw / (tool + ".json")), model, require_all)
    if "assessment" in model:
        signals = read(raw / "image_signals.json") if "image_signals.json" in model["artifacts"] else None
        dates = {key: signals[key] for key in ("kev_date", "epss_date")} if signals is not None else None
        require(model["environment"].get("image_signals") == dates, "image signal snapshots")
        check_image_signals(scanners, signals)
    ignored = Counter(v["id"] for v in merged if v["id"].upper() in cves)
    ignored.update(r["check_id"] for r in sg.get("results", []) if r["check_id"] in policy["semgrep_rule_ignores"]
                   and not (projected and (ci_path(r["path"]) or CI_RULE.search(r["check_id"]))))
    ignored.update(managed)
    require(Counter(v["id"] for v in model["suppressed"]) == ignored, "suppressed findings")
    if ignored:
        require("suppressed.json" in model["artifacts"] and read(raw / "suppressed.json") == model["suppressed"],
                "suppressed.json")


def check_risk(scanners, verdict, policy, coverage, components, promotions):
    """Apply the published risk-v2 thresholds independently of the displayed score."""
    require(policy == RISK_V2, "risk policy")
    breakdown = verdict["risk"]
    points = sum(components.values())
    require(breakdown["components"] == components, "risk components")
    require(breakdown["points"] == points, "risk points")
    # Dependencies aggregate Trivy and Grype. Syft is an inventory only.
    states = {values["status"] for key, values in scanners.items() if key not in {"syft", "grype", "trivy"}}
    if "fail" in states or any(level == "critical" for _, level in promotions.values()):
        status, trigger = "fail", "scanner_fail"
    elif coverage["status"] == "failed" and coverage["failed"]:
        status, trigger = "error", "incomplete"
    elif points >= RISK_V2["fail_at"]:
        status, trigger = "fail", "score_fail"
    elif "warn" in states or promotions:
        status, trigger = "warn", "scanner_warn"
    elif points >= RISK_V2["warn_at"]:
        status, trigger = "warn", "score_warn"
    elif coverage["status"] == "complete":
        status, trigger = "pass", "complete"
    else:
        status, trigger = "inconclusive", "incomplete"
    require(verdict["status"] == status, "risk verdict")
    require(breakdown["trigger"] == trigger, "risk trigger")


def native_counts(scanners):
    deps, sem = scanners["dependencies"], scanners["semgrep"]
    base = dict.fromkeys(LEVELS, 0)
    counts = Counter(base)
    counts.update(row["severity"] for row in deps["vulns"] + deps["misconfigurations"])
    require(dict(counts) == deps["counts"], "dependency counts")
    code = Counter(base)
    for group in sem["findings"]:
        code[group["severity"]] += group["count"]
    require(dict(code) == sem["counts"] and sum(code.values()) == sem["count"], "Semgrep counts")
    extras = {}
    for tool in EXTRA & scanners.keys():
        section = scanners[tool]
        extra = Counter(base)
        extra.update(row["severity"] for row in section["findings"])
        require(dict(extra) == section["counts"] and sum(extra.values()) == section["count"], tool + " count")
        if section["status"] in COMPLETED:
            expected = "fail" if extra["critical"] else "warn" if any(extra[k] for k in LEVELS) else "pass"
            require(section["status"] == expected, tool + " status")
        else:
            require(section["status"] in {"error", "skipped"} and not section["count"]
                    and not section.get("duplicates"), tool + " incomplete results")
        extras[tool] = extra
    return counts, code, extras


def product_evidence(scanners, ci):
    """Partition independently without dropping or rewriting scanner evidence."""
    filtered = {key: dict(section) for key, section in scanners.items()}
    excluded = Counter()
    levels = set()

    def exclude(tool, level):
        excluded[tool] += 1
        levels.add(level)

    def tagged(row, expected):
        require(row.get("ci_only", False) is expected, "CI scope annotation")
        return expected

    def set_status(section, block, warn):
        if section["status"] in COMPLETED:
            section["status"] = "fail" if block else "warn" if warn else "pass"

    deps = filtered["dependencies"]
    for kind in ("vulns", "secrets", "misconfigurations"):
        kept = []
        for item in deps[kind]:
            is_ci = item.get("ci_only") if kind == "vulns" else tagged(item, ci_path(item["file"]))
            if is_ci:
                exclude("dependencies", "critical" if kind == "secrets" else item["severity"])
            else:
                kept.append(item)
        deps[kind] = kept
    counts = Counter(item["severity"] for item in deps["vulns"] + deps["misconfigurations"])
    set_status(deps, counts["critical"] or deps["secrets"], counts["high"])

    sem = filtered["semgrep"]
    code = Counter()
    for audit, section in ((False, sem), (True, sem["audit"])):
        for group in section["findings"]:
            for loc in group["locations"]:
                is_ci = ci_path(loc["path"]) or bool(CI_RULE.search(group["check_id"]))
                tagged(loc, is_ci)
                if not audit:
                    if is_ci:
                        exclude("semgrep", group["severity"])
                    else:
                        code[group["severity"]] += 1
    set_status(sem, code["critical"] or code["high"], sum(code.values()))

    lint = filtered["hadolint"]
    mapping = {"error": "high", "warning": "medium"}
    lint["findings"] = []
    for row in scanners["hadolint"]["findings"]:
        if tagged(row, ci_path(row["file"])):
            exclude("hadolint", mapping.get(row["level"], "info"))
        else:
            lint["findings"].append(row)
    lint["total"] = len(lint["findings"])
    for level in mapping:
        lint[level + "s"] = sum(row["level"] == level for row in lint["findings"])
    set_status(lint, lint["errors"], lint["warnings"])

    extras = {}
    for tool in EXTRA & filtered.keys():
        section = filtered[tool]
        result = Counter()
        for item in section["findings"]:
            if tool == "licenses" or tool == "shellcheck" and item.get("dev_only"):
                continue
            pipeline = tool in {"actionlint", "zizmor"} or (
                tool != "image" and tagged(item, ci_path(item.get("path"))))
            if pipeline:
                exclude(tool, item["severity"])
            else:
                result[item["severity"]] += 1
        extras[tool] = result
        set_status(section, result["critical"], any(result[k] for k in LEVELS))
    # A stronger duplicate may raise the CI severity, never the number of matches.
    levels.update(item["severity"] for item in filtered.get("zizmor", {}).get("duplicates", []))
    if "zizmor" in filtered:
        filtered["zizmor"]["duplicates"] = []
    highest = next((level for level in LEVELS if level in levels), None)
    require(ci == dict(by_scanner=dict(excluded), total=sum(excluded.values()), highest_severity=highest),
            "CI summary")
    return filtered, counts, code, extras


def check_image_overlap(scanners, risk, release):
    """Reconstruct image contributions separately from the full image evidence."""
    image = scanners.get("image", {})
    member = (release or {}).get("image_file") or {}
    digest = (release or {}).get("artifact_sha256")
    if not (image.get("status") in COMPLETED and member.get("path")
            and re.fullmatch(r"[a-f0-9]{64}", digest or "") and member.get("sha256") == digest):
        require("image_overlap" not in risk, "unexpected image overlap")
        return None

    def relative(path):
        return path[1:] if path.startswith("/") else path

    file_levels = {
        component_key(row["id"], row["pkg"], row["version"]): RANK.get(row["severity"], -1)
        for row in scanners["dependencies"]["vulns"] if row["source"] in ("Trivy", "Trivy + Grype")
    }
    remaining = Counter()
    matched = 0
    for group in image["findings"]:
        levels = []
        for row in group["occurrences"]:
            if (row.get("pkg") and row.get("version")
                    and relative(row["path"]) == relative(member["path"])):
                key = component_key(row["id"], row["pkg"], row["version"],
                                    row.get("type") in ("gomod", "gobinary"))
                if file_levels.get(key, -1) >= RANK[row["severity"]]:
                    matched += 1
                    continue
            levels.append(row["severity"])
        if levels:
            remaining[max(levels, key=RANK.get)] += 1
    additional = sum(remaining.values())
    expected = dict(matched_occurrences=matched, excluded_advisories=len(image["findings"]) - additional,
                    additional_advisories=additional)
    require(risk.get("image_overlap") == expected and
            all(type(value) is int for value in risk["image_overlap"].values()), "image overlap evidence")
    return remaining


def check_counts(scanners, verdict, risk_policy=None, coverage=None, ci=None, projected=False, overlap_release=None):
    counts, code, extras = native_counts(scanners)
    if projected:
        ci = dict(by_scanner={}, total=0, highest_severity=None)
    if ci is not None:
        native = scanners
        scanners, counts, code, extras = product_evidence(scanners, ci)
        if projected:
            for name in ("dependencies", "semgrep", "hadolint"):
                require(scanners[name]["status"] == native[name]["status"], name + " product status")
    deps, lint = scanners["dependencies"], scanners["hadolint"]
    image_levels = check_image_overlap(scanners, verdict.get("risk", {}), overlap_release)
    if image_levels is not None:
        extras["image"] = image_levels
    # A stronger overlap replaces one Semgrep location in the aggregate only.
    promoted = {}
    for row in scanners.get("zizmor", {}).get("duplicates", []):
        prior = row.get("primary_severity")
        if prior and RANK[row["severity"]] > RANK[prior]:
            key = row["path"], row["line"]
            if key not in promoted or RANK[row["severity"]] > RANK[promoted[key][1]]:
                promoted[key] = prior, row["severity"]
    upgrades = Counter()
    for prior, level in promoted.values():
        code[prior] -= 1
        upgrades[level] += 1
    require(all(n >= 0 for n in code.values()), "invalid overlap promotion")
    # Legacy reports have the same weights but count each image occurrence.
    weights = RISK_V2["weights"]

    def weighted(rows, category="standard"):
        return sum(rows.get(k, 0) * weight for k, weight in weights[category].items())

    components = {"dependencies": weighted(counts), "semgrep": weighted(code, "semgrep"),
                  "hadolint": weighted(dict(error=lint["errors"], warning=lint["warnings"]), "hadolint"),
                  "secrets": weights["secret"] * len(deps["secrets"]),
                  "virustotal": weights["malware"] * int(scanners["virustotal"].get("malicious", 0) > 0)}
    if not projected:
        components["semgrep_zizmor"] = weighted(upgrades)
    components.update({key: weighted(rows) for key, rows in extras.items()})
    if risk_policy is not None or "risk" in verdict:
        require(isinstance(risk_policy, dict) and isinstance(verdict.get("risk"), dict), "risk metadata")
        check_risk(scanners, verdict, risk_policy, coverage, components, promoted)
    if verdict["score"] is not None:
        require(verdict["score"] == min(RISK_V2["cap"], int(sum(components.values()))), "risk score")
    counts.update(upgrades)
    for rows in extras.values():
        counts.update(rows)
    counts.update(code)
    counts["critical"] += len(deps["secrets"]) + int(scanners["virustotal"].get("malicious", 0) > 0)
    counts["high"] += lint["errors"]
    counts["medium"] += lint["warnings"]
    require(verdict["counts"] == {k: counts[k] for k in LEVELS}, "verdict counts")
    total = sum(counts.values()) + lint["total"] - lint["errors"] - lint["warnings"]
    if "total" in verdict:
        require(verdict["total"] == total, "verdict total")
    if "unrated" in verdict:
        require(verdict["unrated"] == total - sum(verdict["counts"].values()), "unrated findings")
    require(verdict["highest_severity"] == next((k for k in LEVELS if counts[k]), None), "highest severity")
    require((verdict["score"] is None) == (verdict["status"] in ("error", "inconclusive")), "verdict score")


def check_provenance(model, done):
    target, scanners = model["target"], model["scanners"]
    release = model["environment"]["release"]
    origin = model["assessment"]["provenance"]
    image = scanners.get("image", {})
    commit, revision = target["commit"], image.get("revision")
    for value in (release.get("expected_commit"), commit):
        require(value is None or re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", value), "release commit")
    for field in ("artifact_sha256", "expected_artifact_sha256", "expected_image_sha256", "source_archive_sha256"):
        require(release.get(field) is None or re.fullmatch(r"[a-f0-9]{64}", release[field]), "release " + field)
    if "virustotal" in done:
        expected = release.get("artifact_sha256") or release.get("source_archive_sha256")
        if expected:
            require(scanners["virustotal"].get("archive_sha256") == expected, "VirusTotal release identity")
    age = None
    if release.get("commit_date"):
        fmt = "%Y-%m-%dT%H:%M:%SZ"
        delta = datetime.strptime(target["date"], fmt) - datetime.strptime(release["commit_date"], fmt)
        if delta.days >= 0:
            age = delta.days
    for field in ("commit_date", "expected_commit", "artifact_name", "artifact_sha256", "source_archive_sha256"):
        require(origin[field] == release.get(field), "release provenance " + field)
    require(origin["ref"] == target["ref"] and origin["commit"] == commit and origin["age_days"] == age,
            "release identity")
    require(origin["source_verified"] is (bool(commit) and release.get("expected_commit") == commit),
            "source verification")
    require(origin["artifact_verified"] is (bool(origin["artifact_sha256"])
            and release.get("expected_artifact_sha256") == origin["artifact_sha256"]), "artifact verification")
    require(origin["image_verified"] is (bool(image.get("archive_sha256"))
            and release.get("expected_image_sha256") == image["archive_sha256"]), "image verification")
    require(origin["image_revision_match"] is (commit == revision if commit and revision else None),
            "image revision match")
    image_file = release.get("image_file")
    if image_file is None:
        require(origin.get("image_file") is None, "unexpected image file")
    else:
        path, digest = image_file["path"], image_file["sha256"]
        require(origin["artifact_sha256"] and image.get("archive_sha256")
                and re.fullmatch(r"[a-f0-9]{64}", digest), "image file identity")
        require(path.startswith("/") and not {"", ".", ".."}.intersection(path[1:].split("/"))
                and "\\" not in path and all(ord(c) >= 32 for c in path),
                "image file path")
        expected = dict(path=path, sha256=digest, matches_artifact=digest == origin["artifact_sha256"])
        require(origin["image_file"] == expected and isinstance(origin["image_file"]["matches_artifact"], bool),
                "image file verification")


def check_release(model):
    a, gen = model["assessment"], model["generator"]
    require(gen["name"] == "OSS Assessment" and re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+", gen["version"]),
            "generator version")
    require((gen["base_commit"] is None or re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", gen["base_commit"]))
            and (gen["source_sha256"] is None or re.fullmatch(r"[0-9a-f]{64}", gen["source_sha256"])),
            "generator identity")
    past = model["history"]
    require(isinstance(past, list) and len(past) <= 20, "history length")
    dates = []
    for row in past:
        dates.append((row["date"], row["commit"]))
        require(row["date"] < model["target"]["date"] and 0 <= row["score"] == min(100, int(row["points"]))
                and row["advisories"] >= 0 and row["decision"] in ("ALLOW","CONDITIONAL","BLOCK","REVIEW"),
                "history snapshot")
    require(dates == sorted(set(dates)), "history ordering")
    trust = a["trust"]
    statuses = {trust[k]["status"] for k in ("signature", "slsa")}
    require(statuses <= {"verified", "unavailable", "failed", "not_requested"}, "publisher checks")
    overall = next(s for s in ("failed", "unavailable", "verified", "not_requested") if s in statuses)
    require(trust["status"] == overall or (statuses == {"not_requested"} and trust.get("reason")
            and trust["status"] in ("failed","unavailable")), "publisher verification status")
    if "verified" in statuses:
        require(trust["artifact_sha256"] == a["provenance"]["artifact_sha256"] and trust["artifact_sha256"]
                and trust["source_commit"] == model["target"]["commit"], "publisher verification scope")
    source = model["environment"]["release"]
    arch = model["scanners"].get("image")
    identifiers = {"artifact": source["artifact_sha256"], "source": source["source_archive_sha256"],
                   "image": (arch or {}).get("archive_sha256")}
    kind = "artifact" if identifiers["artifact"] else "source"
    ids = {kind: {v["id"].strip().upper() for v in model["scanners"]["dependencies"]["vulns"]
                  if not v.get("ci_only")},
           "image": {v["id"].strip().upper() for v in (arch or {}).get("findings", [])}}
    deliveries = a["deliveries"]
    keys = ({"artifact"} if kind == "artifact" else set()) | ({"image"} if arch else set())
    require(set(deliveries) == keys, "delivery targets")
    for key, result in deliveries.items():
        union = ids[key].copy()
        if key == "image" and (a["provenance"].get("image_file") or {}).get("matches_artifact"):
            union.update(ids[kind])
        require(result["decision"] in ("ALLOW", "CONDITIONAL", "BLOCK", "REVIEW")
                and result["advisories"] == len(union)
                and (result["score"] is None or result["score"] == min(100, int(result["points"])))
                and (result["points"] < 70 or result["decision"] == "BLOCK")
                and (result["coverage"] == "complete" or result["decision"] in ("BLOCK", "REVIEW")),
                "delivery assessment")
    rank = {"ALLOW":0, "CONDITIONAL":1, "REVIEW":2, "BLOCK":3}
    by_rank = sorted(keys, key=lambda k: rank[deliveries[k]["decision"]])
    preferred = None
    if len(keys) == 2:
        first, second = [rank[deliveries[k]["decision"]] for k in by_rank]
        if first < 2 and first < second:
            preferred = by_rank[0]
    require(a["preferred"] == preferred, "preferred delivery")
    for row in a["upgrades"]:
        require(row["target"] in ids and row["fixes"] and 0 < row["with_fix"] <= row["advisories"]
                and (row["candidate"] is None or row["with_fix"] == row["advisories"]),
                "upgrade candidate")
    classified, seen = set(), set()
    for entry in a["vex"]["entries"]:
        target, advisory = entry["target"], entry["id"]
        pair = target, advisory
        require(pair not in seen and target in ids and advisory in ids[target] and identifiers[target]
                and entry["sha256"] == identifiers[target] and entry["reason"]
                and entry["status"] in ("not_affected","affected","under_investigation","fixed"), "VEX scope")
        seen.add(pair)
        if entry["status"] != "under_investigation":
            classified.add(pair)
    require(a["vex"]["matched"] == len(seen), "VEX matches")
    return len({v for target, group in ids.items() for v in group if (target, v) not in classified})


def check_assessment(model, done):
    assessment, scanners = model["assessment"], model["scanners"]
    profile, verdict = model["policy"]["profile"], model["verdict"]
    require(profile in ("oss-assessment", "supply-chain", "devsecops")
            and model["environment"]["profile"] == profile, "assessment profile")
    check_provenance(model, done)
    for field in ("reasons", "actions"):
        require(isinstance(assessment[field], list) and assessment[field]
                and all(isinstance(s, str) and s.strip() for s in assessment[field]),
                "assessment " + field)

    licenses = scanners.get("licenses", {})
    needs_review = any(licenses.get("counts", {}).get(k) for k in LEVELS)
    license_status = "UNKNOWN" if "licenses" not in done else "REVIEW" if needs_review else "CLEAR"
    require(assessment["license"] == dict(decision=license_status, count=licenses.get("count", 0)), "license decision")

    image = scanners.get("image", {})
    advisories, kev, epss, fixed = set(), set(), set(), set()
    kev_coverage, epss_coverage = set(), set()
    for row in scanners["dependencies"]["vulns"] + image.get("findings", []):
        if row.get("ci_only"):
            continue
        key = row["id"].strip().upper()
        advisories.add(key)
        if row.get("kev") is not None:
            kev_coverage.add(key)
        if row.get("epss") is not None:
            epss_coverage.add(key)
        if row.get("kev") is True:
            kev.add(key)
        if (row.get("epss") or 0) >= 0.1:
            epss.add(key)
        if row.get("fixed") or any(" → " in item["message"] for item in row.get("occurrences", [])):
            fixed.add(key)
    expected = dict(advisories=len(advisories), known_exploited=len(kev), high_epss=len(epss),
                    kev_coverage=len(kev_coverage), epss_coverage=len(epss_coverage),
                    with_fix=len(fixed), unconfirmed=len(advisories))
    if model.get("generator"):
        expected["unconfirmed"] = check_release(model)
    require(assessment["applicability"] == expected, "advisory applicability")

    origin = assessment["provenance"]
    age = origin["age_days"]
    maintenance = "unknown" if age is None or age < 0 else "aging" if age > 365 else "recent"
    require(assessment["maintenance"] == maintenance, "release age")
    inventory = any((section.get("product_packages", section.get("packages")) or 0) > 0
                    for section in (scanners.get(name, {}) for name in ("syft", "trivy", "image")))
    trust = assessment.get("trust", {}).get("status")
    if trust == "failed" or verdict["status"] == "fail" or kev or origin["image_revision_match"] is False:
        decision = "BLOCK"
    elif (trust == "unavailable" or model["coverage"]["status"] != "complete" or verdict["status"] in ("error", "inconclusive")
          or not done.intersection({"trivy", "grype", "image"}) or not origin["source_verified"]
          or (origin["artifact_sha256"] and not origin["artifact_verified"])
          or (image.get("archive_sha256") and not origin["image_verified"]) or not inventory
          or not done.intersection({"antivirus", "virustotal"})):
        decision = "REVIEW"
    elif (verdict["status"] == "warn" or verdict["total"] or maintenance != "recent"
          or (origin.get("image_file") or {}).get("matches_artifact") is False
          or (profile != "oss-assessment" and assessment["ci"]["total"])
          or (scanners["virustotal"].get("suspicious") or 0) > 0):
        decision = "CONDITIONAL"
    else:
        decision = "ALLOW"
    require(assessment["decision"] == decision, "admission decision")


def verify(root, require_all=False):
    model = read(root / "report.json")
    require(model["schema_version"] == "2", "schema version")
    require("view" not in model.get("policy", {}) or product_view(model), "unsupported report view")
    policy = model.get("policy", {})
    if "dependency_key" in policy or "image_overlap" in policy:
        require(component_v2(policy) and policy.get("image_overlap") == "verified-file-v1",
                "unsupported component or image overlap policy")
    check_html(root, model)
    scanners, coverage, verdict = model["scanners"], model["coverage"], model["verdict"]
    if require_all:
        required = (set(FILES) | EXTRA) - excluded_tools(model)
        missing = sorted(tool for tool in required if scanners.get(tool, {}).get("status") not in COMPLETED)
        require(not missing, "Incomplete checks: " + ", ".join(missing))
        require(coverage["status"] == "complete" and coverage["requested"] == coverage["completed"] == len(required),
                "Full coverage required")
    if "error" in model:
        require(coverage == dict(status="failed", requested=0, completed=0, failed=[model["error"]])
                and verdict["status"] == "error" and verdict["score"] is None, "early failure")
        if "profile" in model.get("policy", {}):
            require(model["assessment"]["decision"] == "REVIEW", "admission after early failure")
        return
    require(set(FILES) <= set(scanners) <= set(FILES) | EXTRA | {"dependencies"}, "scanner registry")
    states = {name: scan["status"] for name, scan in scanners.items() if name != "dependencies"}
    env = model.get("environment", {})
    if env.get("offline"):
        require(states["virustotal"] == "skipped" and "virustotal.txt" not in model["artifacts"], "offline VirusTotal")
        if states["semgrep"] != "skipped":
            require(env["rules"]["source"] == "local" and re.fullmatch(r"[a-f0-9]{64}", env["rules"]["digest"]),
                    "offline Semgrep policy")
    done = {name for name, state in states.items() if state in COMPLETED}
    projected = product_view(model)
    if projected:
        check_product(model, done)
    failed = sorted(name for name, state in states.items() if state == "error")
    require(coverage["requested"] == sum(state != "skipped" for state in states.values())
            and coverage["completed"] == len(done) and sorted(coverage["failed"]) == failed, "coverage counts")
    baseline = scanners["semgrep"].get("baseline")
    invalid = any(db["status"] == "expired" or env.get("offline") and db["status"] in ("missing", "unknown")
                  for db in env.get("databases", {}).values())
    partial = (invalid or scanners.get("antivirus", {}).get("reason") == "stale_database"
               or len(done) < coverage["requested"] or scanners["dependencies"].get("warning")
               or scanners["semgrep"]["errors"] or (baseline is not None and not baseline["available"]))
    status = "failed" if not done - {"syft"} else "partial" if partial else "complete"
    require(coverage["status"] == status and (status == "complete" or verdict["status"] != "pass"), "coverage status")

    raw = root / "raw"
    artifacts = model["artifacts"]
    require(len(artifacts) == len(set(artifacts)), "duplicate artifacts")
    require({"vulns_merged.json", *(FILES.get(name, name + ".json") for name in done)} <= set(artifacts), "missing artifact links")
    for name in artifacts:
        file = raw / name
        require(re.fullmatch(r"[a-zA-Z0-9._-]+", name) and not file.is_symlink()
                and file.is_file() and file.stat().st_size, "invalid or missing artifact " + name)
    check_raw(raw, model, done, require_all)
    scoped = "profile" in model["policy"] or "profile" in env or "assessment" in model
    ci = model.get("assessment", {}).get("ci")
    require(not scoped or projected or isinstance(ci, dict), "missing assessment")
    check_counts(scanners, verdict, policy.get("risk"), coverage, ci, projected,
                 env.get("release") if component_v2(policy) else None)
    if scoped:
        check_assessment(model, done)
    cache = root / "logs" / "cache.json"
    if cache.exists():
        require(status == "complete" and model["diff"] is None
                and read(cache)["commit"] == model["target"]["commit"], "cache metadata")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-all", action="store_true", help="Require all jobs applicable to the profile and target")
    parser.add_argument("directory", type=Path, metavar="REPORT_DIRECTORY")
    args = parser.parse_args()
    try:
        verify(args.directory, require_all=args.require_all)
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        sys.exit(f"Invalid report: {error}")
    print("OK: HTML, JSON and report evidence agree")
