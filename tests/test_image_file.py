"""Small synthetic Docker saves. No daemon, image execution or extraction."""
import gzip
import hashlib
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "lib" / "image-file.py"
TARGET = "usr/bin/tool"


def tar(entries):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w", format=tarfile.USTAR_FORMAT) as out:
        for path, value in entries:
            item = tarfile.TarInfo(path)
            if isinstance(value, bytes):
                item.size = len(value)
                out.addfile(item, io.BytesIO(value))
            else:
                item.type, item.linkname = value
                out.addfile(item)
    return data.getvalue()


def docker_save(*layers, duplicate=False, corrupt=False, extra=()):
    records, hashes, names = [], [], []
    for i, entries in enumerate(layers):
        blob = tar(entries)
        name = f"layer-{i}.tar"
        names.append(name)
        hashes.append("sha256:" + hashlib.sha256(blob).hexdigest())
        records.append((name, gzip.compress(blob) if i % 2 == 0 else blob))
    if corrupt:
        hashes[0] = "sha256:" + "0" * 64
    records.append(("config.json", json.dumps({"rootfs": {"diff_ids": hashes}}).encode()))
    rows = [{"Config": "config.json", "Layers": names}] * (2 if duplicate else 1)
    records.append(("manifest.json", json.dumps(rows).encode()))
    return tar(records + list(extra))


class ImageFileTest(unittest.TestCase):
    def assert_digest(self, image, expected=None, path="/" + TARGET):
        with tempfile.TemporaryDirectory() as d:
            archive = Path(d) / "docker.tar"
            archive.write_bytes(image)
            result = subprocess.run([sys.executable, "-I", str(SCRIPT), str(archive), path],
                                    cwd=d, capture_output=True, timeout=5)
            self.assertEqual(list(Path(d).iterdir()), [archive])
            self.assertEqual(archive.read_bytes(), image)
            if expected is None:
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")
                self.assertNotIn(b"Traceback", result.stderr)
            else:
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout),
                                 {"path": path, "sha256": hashlib.sha256(expected).hexdigest()})

    def test_hash_visible_file_after_upper_layers(self):
        base = [("./" + TARGET, b"old"), ("other", (tarfile.SYMTYPE, "unrelated"))]
        self.assert_digest(docker_save(base, [("usr/bin/.wh.other", b"")]), b"old")
        replacement = [(TARGET, b"new"), ("usr/bin/.wh..wh..opq", b"")]
        self.assert_digest(docker_save(base, replacement), b"new")

    def test_deletion_and_opaque_directories(self):
        for name in ("usr/bin/.wh.tool", "usr/.wh.bin", ".wh.usr", "usr/.wh..wh..opq", ".wh..wh..opq"):
            with self.subTest(name=name):
                self.assert_digest(docker_save([(TARGET, b"old")], [(name, b"")]))
        self.assert_digest(docker_save([(TARGET, b"old")], [("usr/.wh.bin", b"")], [(TARGET, b"later")]), b"later")

    def test_non_regular_files_and_path_aliases(self):
        for path, entry in [(TARGET, (tarfile.SYMTYPE, "other")), (TARGET, (tarfile.LNKTYPE, "other")),
                            (TARGET, (tarfile.DIRTYPE, "")), ("usr", (tarfile.SYMTYPE, "/tmp")),
                            ("usr/bin", b"file"), ("usr/bin/tool/sub", b"file")]:
            with self.subTest(path=path, entry=entry):
                self.assert_digest(docker_save([(TARGET, b"file")], [(path, entry)]))
        alias = [("bin", (tarfile.SYMTYPE, "usr/bin")), (TARGET, b"file")]
        self.assert_digest(docker_save(alias, [("bin/tool", b"ambiguous")]))

    def test_unsafe_names_and_duplicates(self):
        for name in ("../escape", "/absolute", "sub/../relative", "a//b", "./" + TARGET):
            with self.subTest(name=name):
                self.assert_digest(docker_save([(TARGET, b"file"), (name, b"bad")]))
        for requested in ("usr/bin/tool", "/../usr/bin/tool", "/usr//bin/tool", "/./usr/bin/tool"):
            self.assert_digest(docker_save([(TARGET, b"file")]), path=requested)
        self.assert_digest(docker_save([(TARGET, b"file")], extra=[("../bad", b"bad")]))
        self.assert_digest(docker_save([(TARGET, b"file")], extra=[("manifest.json", b"[]")]))

    def test_ambiguous_mismatched_truncated_or_missing(self):
        layer = [(TARGET, b"binary")]
        self.assert_digest(docker_save(layer, duplicate=True))
        self.assert_digest(docker_save(layer, corrupt=True))
        self.assert_digest(docker_save(layer)[:1024])
        self.assert_digest(docker_save(layer) + b"hidden-data")
        self.assert_digest(docker_save([("other", b"no matching file")]))

    def test_bounds_without_large_archives(self):
        read = runpy.run_path(str(SCRIPT))["read_image"]
        data = docker_save([(TARGET, b"oversized")])
        for setting in ("MAX_FILE", "MAX_TOTAL", "MAX_LAYER", "MAX_MEMBERS"):
            with self.subTest(setting=setting):
                original = read.__globals__[setting]
                try:
                    read.__globals__[setting] = 1
                    with self.assertRaises(ValueError):
                        read(io.BytesIO(data), TARGET)
                finally:
                    read.__globals__[setting] = original


if __name__ == "__main__":
    unittest.main()
