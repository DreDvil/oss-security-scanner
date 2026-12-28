#!/usr/bin/env python3
"""Build a reproducible local distribution from the reviewed release manifest."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = "scripts/release-files.txt"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def sources():
    files = {}
    for name in (ROOT / MANIFEST).read_text(encoding="utf-8").splitlines():
        path = ROOT / name
        if (not re.fullmatch(r"[a-zA-Z0-9._/-]+", name) or name in files or
                name.startswith("/") or path.resolve() != path or
                any(part in {"", ".", "..", ".env", ".git", "dist", "reports", ".planning", "raw", "logs"}
                    for part in name.split("/")) or not path.is_file()):
            raise SystemExit("Unsafe, missing or repeated manifest entry: " + name)
        files[name] = (path.read_bytes(), 0o755 if path.stat().st_mode & 0o111 else 0o644)
    for name in (MANIFEST, "lib/VERSION", "check.sh", "report/template.html", "report/app.js", "lib/report.jq"):
        if name not in files:
            raise SystemExit("Missing required file: " + name)
    return files


def revision():
    # The base commit can predate local edits. The source fingerprint identifies
    # the exact tree, including newly created files not yet tracked by Git.
    if (ROOT / "lib/build.json").is_file() and not (ROOT / ".git").exists():
        return json.loads((ROOT / "lib/build.json").read_text())["base_commit"]
    if not (ROOT / ".git").exists():
        return None
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()


def build(dest):
    files = sources()
    version = files["lib/VERSION"][0].decode("ascii").strip()
    if not re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+", version):
        raise SystemExit("Invalid scanner version")
    name = "oss-assessment-" + version
    index = "".join(f"{sha(data)} {mode:o} {key}\n" for key, (data, mode) in sorted(files.items()))
    meta = dict(version=version, base_commit=revision(), source_sha256=sha(index.encode()))
    files["lib/build.json"] = ((json.dumps(meta, sort_keys=True) + "\n").encode(), 0o644)
    sums = "".join(f"{sha(data)}  {key}\n" for key, (data, _) in sorted(files.items()))
    files["SHA256SUMS"] = (sums.encode(), 0o644)
    dest.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest) as work:
        archive = Path(work) / (name + ".tar.gz")
        with archive.open("wb") as fd, gzip.GzipFile(filename="", fileobj=fd, mode="wb", mtime=0) as zipped:
            with tarfile.open(fileobj=zipped, mode="w") as tar:
                for key, (data, mode) in sorted(files.items()):
                    record = tarfile.TarInfo(name + "/" + key)
                    record.size, record.mode = len(data), mode
                    tar.addfile(record, io.BytesIO(data))
        with tarfile.open(archive, "r:gz") as tar:
            for entry in tar:
                # The archive above contains only regular allowlisted files.
                path = Path(work) / entry.name
                path.parent.mkdir(parents=True, exist_ok=True)
                payload = tar.extractfile(entry).read()
                if payload != files[entry.name.split("/", 1)[1]][0]:
                    raise SystemExit("Release roundtrip mismatch")
                path.write_bytes(payload)
                path.chmod(entry.mode)
        check = Path(work) / name
        for arg in ("--version", "--help"):
            subprocess.run(["./check.sh", arg], cwd=check, check=True, stdout=subprocess.DEVNULL)
        subprocess.run(["/bin/bash", "tests/profile.test.sh"], cwd=check, check=True, stdout=subprocess.DEVNULL)
        digest = sha(archive.read_bytes())
        sidecar = Path(str(archive) + ".sha256")
        sidecar.write_text(f"{digest}  {archive.name}\n", encoding="ascii")
        os.replace(archive, dest / archive.name)
        os.replace(sidecar, dest / sidecar.name)
        print(digest, dest / archive.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "dist")
    build(parser.parse_args().output_dir.resolve())
