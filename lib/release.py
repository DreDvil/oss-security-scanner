"""Bounded local history, component upgrade candidates and digest-scoped OpenVEX."""
from collections import defaultdict
from datetime import datetime
import hashlib
import json
import math
from pathlib import Path
import re
import sys


def require(condition, message):
    if not condition:
        raise ValueError(message)


def strict_object(pairs):
    require(len(pairs) == len(dict(pairs)), "Repeated OpenVEX field")
    return dict(pairs)


def timestamp(value):
    require(isinstance(value, str) and "T" in value, "Invalid timestamp")
    parsed = datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", value.replace("Z", "+00:00")))
    require(parsed.tzinfo, "Timezone required")
    return parsed


def label(value):
    require(isinstance(value, str) and value.strip() and len(value) <= 4096, "Invalid OpenVEX text")
    return value.strip()


def parse_vex(raw, date):
    doc = json.loads(raw, object_pairs_hook=strict_object)
    require(doc["@context"] == "https://openvex.dev/ns/v0.2.0", "Expected OpenVEX v0.2.0")
    require(type(doc["version"]) is int and doc["version"] > 0, "Invalid document version")
    issued = timestamp(doc["timestamp"])
    require(issued <= timestamp(date), "Future VEX document")
    rows = doc["statements"]
    require(isinstance(rows, list) and 0 < len(rows) <= 10000, "Invalid statements")
    results = {}
    for entry in rows:
        advisory = label(entry["vulnerability"]["name"]).upper()
        status = entry["status"]
        require(status in ("affected", "not_affected", "fixed", "under_investigation"), "Invalid status")
        when = timestamp(entry.get("timestamp", doc["timestamp"]))
        require(when <= issued, "Statement newer than its document")
        if status == "affected":
            reason = label(entry["action_statement"])
        elif status == "not_affected":
            reason = label(entry.get("impact_statement") or entry.get("justification"))
            if "justification" in entry:
                require(entry["justification"] in {
                    "component_not_present", "vulnerable_code_not_present",
                    "vulnerable_code_not_in_execute_path", "vulnerable_code_cannot_be_controlled_by_adversary",
                    "inline_mitigations_already_exist"}, "Unknown justification")
        else:
            reason = label(entry.get("status_notes") or entry.get("impact_statement") or status)
        require(isinstance(entry["products"], list) and entry["products"], "Expected products")
        for product in entry["products"]:
            ident = product.get("@id", "")
            digest = product.get("hashes", {}).get("sha-256", "")
            if ident.startswith("urn:sha256:"):
                require(not digest or digest == ident[11:], "Conflicting product hashes")
                digest = ident[11:]
            require(re.fullmatch(r"[a-f0-9]{64}", digest), "Each product requires sha-256")
            require(not product.get("subcomponents"), "Component-only scope is unsupported")
            key = digest, advisory
            item = dict(sha256=digest, id=advisory, status=status, reason=reason, timestamp=when.isoformat())
            if key in results:
                previous = timestamp(results[key]["timestamp"])
                require(previous != when or results[key] == item, "Conflicting VEX statements")
                if previous >= when:
                    continue
            results[key] = item
    return dict(document=label(doc["@id"]), author=label(doc["author"]), timestamp=doc["timestamp"],
                version=doc["version"], sha256=hashlib.sha256(raw).hexdigest(), entries=list(results.values()))


def observations(model):
    scanners = model["scanners"]
    target = "artifact" if model["environment"]["release"]["artifact_sha256"] else "source"
    for row in scanners["dependencies"]["vulns"]:
        if not row.get("ci_only"):
            yield target, row, row.get("fixed")
    for group in scanners.get("image", {}).get("findings", []):
        for row in group["occurrences"]:
            yield "image", row, row["message"].partition(" → ")[2]


def match_vex(model, document, rows):
    release = model["environment"]["release"]
    identities = dict(artifact=release["artifact_sha256"], source=release["source_archive_sha256"],
                      image=model["scanners"].get("image", {}).get("archive_sha256"))
    seen = {(target, row["id"].strip().upper()) for target, row, _ in rows}
    by_key = {(entry["sha256"], entry["id"]): entry for entry in document.get("entries", [])}
    matched = [dict(by_key[(identities[target], advisory)], target=target)
               for target, advisory in sorted(seen) if (identities[target], advisory) in by_key]
    return dict(document, entries=matched, matched=len(matched),
                unmatched=len(set(by_key) - {(e["sha256"], e["id"]) for e in matched}))


def stable(value):
    if not isinstance(value, str):
        return None
    match = re.fullmatch(r"(?:go|v)?(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})", value)
    return tuple(map(int, match.groups())) if match else None


def candidate(installed, affected):
    # A lower bound across published fixes, never a claim of clean deployment.
    current = stable(installed)
    if not current:
        return None
    minima = []
    for fixes in affected.values():
        versions = [stable(value) for value in fixes]
        later = [v for v in versions if v and v[0] == current[0] and v > current]
        if not later:
            return None
        minima.append(min(later))
    return ".".join(map(str, max(minima))) if minima else None


def upgrades(rows):
    groups = defaultdict(lambda: defaultdict(set))
    for target, row, fixes in rows:
        versions = {v.strip() for v in (fixes or "").split(",") if v.strip()}
        groups[target, row["pkg"], row.get("version") or ""][row["id"].strip().upper()].update(versions)
    result = []
    for (target, package, installed), by_id in groups.items():
        fixes = set().union(*by_id.values())
        if not fixes:
            continue
        result.append(dict(target=target, package=package, installed=installed,
                           fixes=sorted(fixes, key=lambda x: (stable(x) or (), x)),
                           advisories=len(by_id), with_fix=sum(bool(v) for v in by_id.values()),
                           candidate=candidate(installed, by_id)))
    return sorted(result, key=lambda r: (-r["advisories"], r["target"], r["package"], r["installed"]))


def comparable(model):
    policy = model["policy"]
    target = model["target"]
    # Directory names alone are not sufficient to relate unrelated local products.
    require(target["url"], "Missing project identity")
    tasks = sorted(k for k, v in model["scanners"].items() if v["status"] != "skipped" and k != "dependencies")
    return (target["url"], target["name"], policy["profile"], policy.get("view"), policy["risk"],
            policy.get("dependency_key"), policy.get("image_overlap"), policy["strict"],
            policy["semgrep_min_severity"], model["environment"]["rules"],
            model["environment"]["release"]["artifact_name"], tasks)


def snapshot(old, key, date):
    if (old.get("schema_version") != "2" or old["coverage"]["status"] != "complete"
            or comparable(old) != key):
        return None
    t, verdict, assessment = old["target"], old["verdict"], old["assessment"]
    if (not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", t["date"])
            or timestamp(t["date"]) >= date or not re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", t["commit"])
            or not re.fullmatch(r"[\w./-]{1,256}", t["ref"])):
        return None
    score, points = verdict["score"], verdict["risk"]["points"]
    decision, count = assessment["decision"], assessment["applicability"]["advisories"]
    if (type(score) is not int or type(points) not in (int, float) or not math.isfinite(points) or points < 0
            or score != min(100, int(points)) or decision not in ("BLOCK", "REVIEW", "CONDITIONAL", "ALLOW")
            or type(count) is not int or count < 0):
        return None
    return dict(date=t["date"], ref=t["ref"], commit=t["commit"], decision=decision,
                advisories=count, score=score, points=points)


def history(model, root, compare):
    if not model["target"].get("url"):
        return []
    key, date = comparable(model), timestamp(model["target"]["date"])
    past = {}
    paths = sorted((p for p in root.iterdir() if not p.is_symlink() and p.is_dir()), reverse=True)[:500]
    if compare:
        paths.append(Path(compare))
    for folder in paths:
        path = folder / "report.json"
        try:
            if folder.is_symlink() or path.is_symlink() or not path.is_file() or path.stat().st_size > 32*1024**2:
                continue
            row = snapshot(json.loads(path.read_bytes()), key, date)
            if row:
                past[row["date"], row["commit"]] = row
        except (ValueError, KeyError, TypeError, AttributeError, OSError, OverflowError, RecursionError):
            continue
    return [past[k] for k in sorted(past)[-20:]]


def metadata(path, root, compare):
    model = json.loads(path.read_bytes())
    rows = list(observations(model))
    vex, trust = path.parent / "vex.json", path.parent / "trust.json"
    document = json.loads(vex.read_bytes()) if vex.exists() else {}
    skipped = {"status": "not_requested"}
    origin = json.loads(trust.read_bytes()) if trust.exists() else dict(skipped, signature=skipped, slsa=skipped)
    return dict(history=history(model, root, compare), assessment=dict(
        trust=origin, vex=match_vex(model, document, rows), upgrades=upgrades(rows)))


if __name__ == "__main__":
    try:
        if sys.argv[1] == "vex":
            source = Path(sys.argv[2])
            require(source.stat().st_size <= 8*1024**2, "OpenVEX file exceeds 8 MiB")
            result = parse_vex(source.read_bytes(), sys.argv[3])
        else:
            result = metadata(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4])
        json.dump(result, sys.stdout, allow_nan=False)
    except (ValueError, KeyError, AttributeError, TypeError, OSError, OverflowError, RecursionError) as error:
        sys.exit("Cannot read release evidence: " + str(error))
