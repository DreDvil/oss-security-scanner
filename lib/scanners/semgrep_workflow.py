"""Recheck Bash snippets in Actions workflows inside the Semgrep container."""
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from ruamel.yaml import YAML
from ruamel.yaml.nodes import MappingNode, ScalarNode, SequenceNode


RULES = {
    "yaml.github-actions.security.curl-eval.curl-eval",
    "yaml.github-actions.security.gha-curl-pipe-shell.gha-curl-pipe-shell",
}
REFERENCE = re.compile(
    r"\$\{\{[ \t]*(?:env\.[a-zA-Z_][\w-]*|steps\.[\w-]+\.outputs\.[\w-]+)[ \t]*\}\}", re.ASCII
)
DIAGNOSTIC = re.compile(
    r"When parsing a snippet as Bash for metavariable-pattern in rule '([^']+)', `([^`]+)` was unexpected$"
)


def mapping(node):
    if not isinstance(node, MappingNode):
        return {}
    if node.anchor:
        raise ValueError("ambiguous YAML anchor")
    values = {key.value: value for key, value in node.value}
    if len(values) != len(node.value):
        raise ValueError("duplicate YAML key")
    return values


def run_nodes(text):
    # Compose nodes only. Never construct user-defined YAML objects or run commands.
    doc = YAML(typ="base", pure=True).compose(text)
    for job in mapping(mapping(doc).get("jobs")).values():
        steps = mapping(job).get("steps")
        if not isinstance(steps, SequenceNode) or steps.anchor:
            continue
        for step in steps.value:
            run = mapping(step).get("run")
            if isinstance(run, ScalarNode) and not run.anchor:
                yield run


def normalize(text, tokens):
    """Keep offsets, line numbers and quoting intact in a disposable parser input."""
    seen, lines, variables = set(), set(), {}
    parts, last, line = [], 0, 1
    for node in run_nodes(text):
        affected = {token for token in tokens if token in node.value}
        if not affected:
            continue
        start, end = node.start_mark.index, node.end_mark.index
        if node.style in ("|", ">"):
            start = text.index("\n", start, end) + 1  # skip the block header and its comment
        script = text[start:end]
        if "${{" in REFERENCE.sub("", script) or not affected.issubset(REFERENCE.findall(script)):
            raise ValueError("unsupported workflow expression")
        seen.update(affected)
        for match in REFERENCE.finditer(script):
            token = match.group()
            name = variables.setdefault(token, f"GHA_{len(variables)}")
            replacement = "${" + name.ljust(len(token) - 3, "_") + "}"
            if len(replacement) != len(token):
                raise ValueError("cannot preserve expression width")
            parts.extend((text[last:start + match.start()], replacement))
            line += text.count("\n", last, start + match.start())
            last = start + match.end()
            lines.add(line)
    if not seen or seen != tokens:
        raise ValueError("diagnostic does not match a workflow run step")
    return "".join(parts) + text[last:], sorted(lines)


def prepare(original, source, dest):
    by_file = {}
    for error in original["errors"]:
        kind = error["type"]
        path = error["path"]
        match = DIAGNOSTIC.search(error["message"])
        if (error["level"] != "warn" or (kind[0] if isinstance(kind, list) else kind) != "PartialParsing"
                or not match or match[1] not in RULES or not REFERENCE.fullmatch(match[2])
                or not re.fullmatch(r"/src/\.github/workflows/[^/]+\.ya?ml", path)
                or path not in original["paths"]["scanned"]):
            raise ValueError("not a supported workflow diagnostic")
        rules, tokens = by_file.setdefault(path[5:], (set(), set()))
        rules.add(match[1])
        tokens.add(match[2])

    files = []
    for path, (rules, tokens) in sorted(by_file.items()):
        src = source / path
        if src.resolve(strict=True) != src or not src.is_file():
            raise ValueError("workflow must be a regular file without symlinks")
        text, lines = normalize(src.read_bytes().decode("utf-8"), tokens)
        output = dest / path
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(text.encode("utf-8"))
        files.append(dict(path=path, lines=lines, rules=sorted(rules)))
    if not files:
        raise ValueError("no workflows to recheck")
    return files


def verify_retry(response, files):
    expected = {"/src/" + f["path"] for f in files}
    if (response.get("errors") != [] or response.get("skipped_rules") != []
            or not isinstance(response.get("results"), list)
            or set(response["paths"]["scanned"]) != expected):
        raise ValueError("incomplete workflow recheck")
    # Semgrep may report several target records per file, one per analyzer.
    timing = response["time"]
    for file in files:
        for rule in file["rules"]:
            index = timing["rules"].index(rule)
            if not any(t["path"] == "/src/" + file["path"] and t["match_times"][index] > 0
                       for t in timing["targets"]):
                raise ValueError("no proof the affected rule ran")


def main():
    original = json.loads(Path("/original.json").read_bytes())
    files = prepare(original, Path("/original"), Path("/src"))
    result = subprocess.run(["semgrep", "scan", "--time", *sys.argv[1:]], check=True, stdout=subprocess.PIPE)
    response = json.loads(result.stdout)
    verify_retry(response, files)
    response["workflow_retry"] = dict(
        resolved_warnings=len(original["errors"]), files=files,
        checked_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    json.dump(response, sys.stdout)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, IndexError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"Workflow recheck unavailable: {error}")
