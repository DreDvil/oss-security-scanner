"""Verify local publisher evidence. Neither CLI reads settings from the checkout."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import zlib


SLSA = "https://slsa.dev/provenance/v1"
CHECKS = ("signature", "slsa")
LIMIT = 16 * 1024 * 1024


class Rejected(Exception):
    pass


def require(condition, reason="invalid_policy"):
    if not condition:
        raise Rejected(reason)


def unique_keys(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def evidence(path, limit=LIMIT):
    if not path.is_file():
        raise FileNotFoundError
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(0 < len(data) <= limit, "invalid_evidence")
    return data


def digest(stream, copy=None):
    sha = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        sha.update(chunk)
        if copy is not None:
            copy.write(chunk)
    return sha.hexdigest()


def verify_archive(path, member, artifact_sha):
    # Never extract files or follow links from the publisher's archive.
    require(all(part not in ("", ".", "..") for part in member.split("/")))
    found = False
    total = 0
    with tarfile.open(path, "r|*") as archive:
        for index, info in enumerate(archive):
            total += info.size
            require(index < 100000 and total <= 2**31, "archive_limit")
            require(all(part not in ("", ".", "..") for part in info.name.split("/"))
                    and (info.isfile() or info.isdir()), "unsupported_archive")
            if info.name == member:
                require(not found and info.isfile(), "ambiguous_member")
                with archive.extractfile(info) as stream:
                    require(digest(stream) == artifact_sha, "member_mismatch")
                found = True
    require(found, "missing_member")


def check_manifest(data, name, sha):
    require(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.+-]*", name))
    matches = []
    for line in data.decode("utf-8").splitlines():
        row = re.fullmatch(r"([a-fA-F0-9]{64}) [ *](.+)", line)
        require(row, "invalid_manifest")
        if row.group(2) == name:
            matches.append(row.group(1).lower())
    require(matches == [sha], "checksum_mismatch")


def run_tool(cmd, tmp):
    program = shutil.which(cmd[0])
    if not program:
        return None
    # Isolate verifier configuration, credentials, update checks and stdout.
    env = {"HOME": str(tmp), "PATH": os.defpath, "GH_PROMPT_DISABLED": "1",
           "GH_NO_UPDATE_NOTIFIER": "1", "GH_TELEMETRY": "off"}
    with tempfile.TemporaryFile() as output:
        result = subprocess.run([os.path.abspath(program), *cmd[1:]], cwd=tmp, env=env,
                                stdin=subprocess.DEVNULL, stdout=output,
                                stderr=subprocess.DEVNULL, timeout=60, check=False)
        require(result.returncode == 0, "verification_failed")
        require(output.tell() <= LIMIT, "invalid_verifier_output")
        output.seek(0)
        return output.read()


def verified_statement(row, sha, args, ref, builder):
    # Only use *verified* gh JSON. The CLI has already bound the certificate's
    # source repository, digest and ref. Also require matching signed claims.
    statement = row["verificationResult"]["statement"]
    predicate = statement["predicate"]
    deps = predicate["buildDefinition"]["resolvedDependencies"]
    source = "git+" + args.repo + "@" + ref
    return (statement["_type"] == "https://in-toto.io/Statement/v1"
            and statement["predicateType"] == SLSA
            and any(s["digest"].get("sha256") == sha for s in statement["subject"])
            and predicate["runDetails"]["builder"]["id"] == builder
            and [d.get("digest", {}).get("gitCommit") for d in deps
                 if d.get("uri") == source] == [args.commit])


def verify(kind, config, args, ref, tmp, artifact, sha):
    fields = {"identity", "issuer", "bundle", "trusted_root"}
    extra = {"checksums", "archive", "member"} if kind == "signature" else {"builder"}
    require(isinstance(config, dict) and fields <= set(config) <= fields | extra)
    require(all(isinstance(v, str) and 0 < len(v) <= 2048 for v in config.values()))
    require(("archive" in config) == ("member" in config))
    identity, issuer = config["identity"], config["issuer"]
    require(re.fullmatch(r"https://github\.com/[\w.-]+/[\w.-]+/\.github/workflows/"
                         r"[\w.-]+\.ya?ml@[\w./-]+", identity))
    require(issuer == "https://token.actions.githubusercontent.com")
    repo = args.repo[len("https://github.com/"):]
    folder = args.policy.parent
    suffix = ".jsonl" if config["bundle"].endswith(".jsonl") else ".json"
    root, bundle = tmp / "root.jsonl", tmp / ("bundle" + suffix)
    root.write_bytes(evidence(folder / config["trusted_root"]))
    bundle.write_bytes(evidence(folder / config["bundle"]))
    subject, name, subject_sha = artifact, args.artifact.name, sha
    details = {"identity": identity, "issuer": issuer,
               "bundle_sha256": hashlib.sha256(bundle.read_bytes()).hexdigest(),
               "trusted_root_sha256": hashlib.sha256(root.read_bytes()).hexdigest()}
    if kind == "signature":
        if "archive" in config:
            source = folder / config["archive"]
            require(source.is_file() and source.stat().st_size <= 2**31, "invalid_archive")
            subject, name = tmp / "archive", source.name
            with source.open("rb") as stream, subject.open("wb") as target:
                details["archive_sha256"] = subject_sha = digest(stream, target)
        if "checksums" in config:
            data = evidence(folder / config["checksums"])
            check_manifest(data, name, subject_sha)
            details["checksums_sha256"] = hashlib.sha256(data).hexdigest()
            subject = tmp / "checksums"
            subject.write_bytes(data)
        command = ["cosign", "verify-blob", "--bundle", str(bundle), "--trusted-root", str(root),
                   "--certificate-identity", identity, "--certificate-oidc-issuer", issuer,
                   "--certificate-github-workflow-repository", repo,
                   "--certificate-github-workflow-ref", ref,
                   "--certificate-github-workflow-sha", args.commit, str(subject)]
    else:
        builder = config.get("builder")
        require(builder and re.fullmatch(r"https://[\w./@:-]+", builder))
        details["builder"] = builder
        command = ["gh", "attestation", "verify", str(subject), "--repo", repo,
                   "--cert-identity", identity, "--cert-oidc-issuer", issuer,
                   "--source-digest", args.commit, "--source-ref", ref, "--predicate-type", SLSA,
                   "--bundle", str(bundle), "--custom-trusted-root", str(root), "--format=json"]
    output = run_tool(command, tmp)
    if output is None:
        return {"status": "unavailable", "reason": "missing_" + command[0]}
    if kind == "slsa":
        rows = json.loads(output, object_pairs_hook=unique_keys)
        require(isinstance(rows, list) and any(
            verified_statement(row, sha, args, ref, builder) for row in rows), "statement_mismatch")
    if "archive" in config:
        verify_archive(tmp / "archive", config["member"], sha)
    return {"status": "verified", **details}


def assess(args):
    result = {key: {"status": "not_requested"} for key in CHECKS}
    try:
        raw = evidence(args.policy, 128 * 1024)
        result["policy_sha256"] = hashlib.sha256(raw).hexdigest()
        policy = json.loads(raw, object_pairs_hook=unique_keys)
        require(isinstance(policy, dict) and set(policy) <= {"source_ref", *CHECKS}
                and set(policy).intersection(CHECKS))
        ref = policy.get("source_ref")
        require(isinstance(ref, str) and re.fullmatch(r"refs/(tags|heads)/[\w./-]+", ref))
        require(args.ref in (ref, ref.split("/", 2)[2], "HEAD"), "ref_mismatch")
        require(re.fullmatch(r"https://github\.com/[\w.-]+/[\w.-]+", args.repo),
                "unsupported_repository")
        require(re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", args.commit), "invalid_commit")
        require(args.artifact.is_file(), "invalid_artifact")
        result.update(source_ref=ref, source_commit=args.commit)
        with tempfile.TemporaryDirectory() as work:
            artifact = Path(work) / "artifact"
            with args.artifact.open("rb") as stream, artifact.open("wb") as target:
                result["artifact_sha256"] = digest(stream, target)
            for kind in CHECKS:
                if kind not in policy:
                    continue
                try:
                    result[kind] = verify(kind, policy[kind], args, ref, Path(work), artifact,
                                          result["artifact_sha256"])
                except Rejected as exc:
                    result[kind] = {"status": "failed", "reason": str(exc)}
                except (OSError, subprocess.TimeoutExpired):
                    result[kind] = {"status": "unavailable", "reason": "evidence_or_tool_unavailable"}
                except (ValueError, KeyError, TypeError, AttributeError, EOFError,
                        tarfile.TarError, zlib.error, RecursionError):
                    result[kind] = {"status": "failed", "reason": "invalid_evidence"}
        statuses = {result[key]["status"] for key in CHECKS}
        result["status"] = next(s for s in ("failed", "unavailable", "verified") if s in statuses)
    except Rejected as exc:
        result.update(status="failed", reason=str(exc))
    except (ValueError, RecursionError):
        result.update(status="failed", reason="invalid_policy")
    except OSError:
        result.update(status="unavailable", reason="missing_evidence")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--artifact", type=Path, required=True)
    for option in ("repo", "commit", "ref"):
        parser.add_argument("--" + option, required=True)
    parser.add_argument("--offline", action="store_true", help="Local evidence is always required")
    print(json.dumps(assess(parser.parse_args())))
