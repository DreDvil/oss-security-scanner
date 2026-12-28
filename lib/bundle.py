"""Private file operations for scanner bundles. Requires only the standard library."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile


def require(condition, message):
    if not condition:
        raise ValueError(message)


def release_id(name):
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,80}", name) and name != "current",
            "Invalid bundle ID")
    return name


def files(root):
    require(root.is_dir() and not root.is_symlink(), f"Not a regular directory: {root}")
    for child in sorted(root.iterdir()):
        mode = child.lstat().st_mode
        if stat.S_ISDIR(mode):
            yield from files(child)
        else:
            require(stat.S_ISREG(mode), f"Symlink or special file in bundle: {child}")
            yield child


def sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def inventory(root, bundle=False):
    return {f.relative_to(root).as_posix(): sha(f) for f in files(root)
            if not (bundle and f == root / "manifest.json")}


def rule_digest(hashes):
    require(any(name.endswith((".yaml", ".yml")) for name in hashes),
            "No Semgrep YAML rules in bundle")
    canonical = json.dumps(hashes, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(canonical).hexdigest()


def inspect_bundle(root):
    hashes = inventory(root, bundle=True)
    prefixes = ("rules/", "trivy/db/", "trivy/java-db/", "trivy/policy/", "grype/6/")
    require(all(p.startswith(prefixes) or p == "trivy/fanal/fanal.db" for p in hashes),
            "Unexpected files in bundle")
    for p in ("trivy/db/trivy.db", "trivy/db/metadata.json",
              "trivy/policy/metadata.json", "grype/6/vulnerability.db", "grype/6/import.json"):
        require(p in hashes and (root / p).stat().st_size, f"Missing or empty file: {p}")
    require(any(p.startswith("trivy/policy/content/") for p in hashes),
            "Trivy checks missing")
    rules = {p[6:]: value for p, value in hashes.items() if p.startswith("rules/")}
    return {"schema": 1, "files": hashes, "rules_sha256": rule_digest(rules)}


def verify(root, expected=""):
    path = root / "manifest.json"
    require(path.is_file() and not path.is_symlink(), "Missing or invalid manifest")
    digest = sha(path)
    require(not expected or expected == digest, "Manifest SHA-256 mismatch")
    manifest = json.loads(path.read_text(encoding="utf-8"))
    require(isinstance(manifest, dict), "Invalid manifest")
    name = release_id(manifest.get("id", ""))
    images = manifest.get("images")
    require(isinstance(images, dict) and
            all(re.fullmatch(r"[^@\s]+@sha256:[0-9a-f]{64}", images.get(scanner, ""))
                for scanner in ("semgrep", "trivy", "grype")), "Invalid scanner image pins")
    for key, value in inspect_bundle(root).items():
        require(manifest.get(key) == value, f"Bundle verification failed: {key}")
    return name, digest


def destination(store, name):
    store.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = store / release_id(name)
    require(not target.exists() and not target.is_symlink(), f"Version already exists: {name}")
    return target


def copy_cache(source, target):
    require(source.resolve() not in target.resolve().parents, "Store must be outside source")
    # Refuse special files before copying. Do not follow newly introduced links.
    for _ in files(source):
        pass
    shutil.copytree(source, target, symlinks=True)


def main(action, directory, *args):
    root = Path(directory)
    if action == "rules":
        print(rule_digest(inventory(root)))
    elif action == "copy":
        copy_cache(root, Path(args[0]))
    elif action == "sha256":
        print(sha(root))
    elif action == "checksum":
        require(sha(root) == args[0], "Archive SHA-256 mismatch")
    elif action == "verify":
        print(verify(root, *args)[1])
    elif action == "id":
        print(release_id(directory))
    elif action == "seal":
        store, name, images = args
        target = destination(Path(store), name)
        content = inspect_bundle(root)
        content.update(id=name, images=json.loads(images),
                       created_at=datetime.datetime.now(datetime.timezone.utc).isoformat())
        manifest = root / "manifest.json"
        with manifest.open("x", encoding="utf-8") as out:
            json.dump(content, out, sort_keys=True, indent=2)
            out.write("\n")
        digest = sha(manifest)
        root.rename(target)
        print(digest)
    elif action == "import":
        source, expected = args
        require(re.fullmatch(r"[0-9a-f]{64}", expected), "Expected trusted manifest SHA-256")
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            candidate = Path(tmp) / "bundle"
            copy_cache(Path(source), candidate)
            name, digest = verify(candidate, expected)
            candidate.rename(destination(root, name))
            print(name, digest)
    elif action == "activate":
        name, expected = args
        version, digest = verify(root / release_id(name), expected)
        require(name == version, "Directory name does not match bundle ID")
        current = root / "current"
        require(current.is_symlink() or not current.exists(), "Current pointer must be a symlink")
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            link = Path(tmp) / "active"
            link.symlink_to(name, target_is_directory=True)
            os.replace(link, current)
        print(name, digest)
    else:
        raise ValueError("Unknown bundle operation")


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except (OSError, ValueError, TypeError, IndexError) as error:
        sys.exit(f"Bundle: {error}")
