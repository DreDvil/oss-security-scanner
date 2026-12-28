"""Offline tests for the Semgrep location context helper."""
import json
import os
import runpy
import tempfile
import unittest
from pathlib import Path


helper = runpy.run_path(str(Path(__file__).resolve().parents[1] / "lib" / "semgrep-context.py"))
contexts = helper["contexts"]


def match(line=1, path="/src/example.py"):
    return {"check_id": "example.rule", "path": path, "start": {"line": line, "col": 1}}


class ContextTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "src"
        self.root.mkdir()
        self.file = self.root / "example.py"

    def test_shift_duplicate_and_changed_code(self):
        self.file.write_bytes(b"first()\n")
        original = contexts([match()], self.root)[0]["context_id"]
        self.file.write_bytes(b"# moved\r\nfirst()\r\nsecond()\r\nfirst()\r\n")
        rows = [match(2), match(3), match(4), match(2)]
        result = contexts(rows, self.root)
        self.assertRegex(original, r"^v1:[0-9a-f]{64}$")
        ids = [r["context_id"] for r in result]
        self.assertEqual(ids[0], original)
        self.assertNotEqual(ids[1], original)
        self.assertEqual(ids[2:], [original, original])
        self.assertEqual([{k: v for k, v in r.items() if k != "context_id"} for r in result], rows)
        self.assertNotIn("first()", json.dumps(result))

    def test_multiline_and_exclusive_end(self):
        self.file.write_bytes(b"header\nfirst\nheader\nsecond\n")
        rows = [dict(match(1), end={"line": 2, "col": 6}),
                dict(match(1), end={"line": 3, "col": 1}),
                dict(match(3), end={"line": 4, "col": 7})]
        a, b, c = contexts(rows, self.root)
        self.assertEqual(a["context_id"], b["context_id"])
        self.assertNotEqual(a["context_id"], c["context_id"])

    def test_outside_and_unsafe_paths(self):
        outside = self.root.parent / "other"
        outside.mkdir()
        target = outside / "file.py"
        target.write_bytes(b"outside\n")
        self.file.symlink_to(target)
        (self.root / "linked").symlink_to(outside, target_is_directory=True)
        os.mkfifo(self.root / "pipe")
        paths = ["/src/example.py", "linked/file.py", "/src/../other/file.py",
                 str(target), "pipe", "missing", ".", "/src", "bad\x00path"]
        self.assertEqual(contexts([match(path=p) for p in paths], self.root), [])

    def test_missing_coordinates_and_size_limit(self):
        self.file.write_bytes(b"ok\n")
        rows = [match(0), match(2), match(True), match("1"), {}, None, dict(match(), end={"line": 9})]
        self.assertEqual(contexts(rows, self.root), [])
        self.file.write_bytes(b"x" * (helper["MAX_BYTES"] + 1))
        self.assertEqual(contexts([match()], self.root), [])


if __name__ == "__main__":
    unittest.main()
