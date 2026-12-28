"""Offline tests using the YAML parser bundled with the pinned Semgrep image."""
# image=$(awk -F'"' '/^SEMGREP_IMAGE=/{print $2}' check.sh)
# docker run --pull=never --rm --network none -v "$PWD/lib/scanners:/work/lib/scanners:ro" \
#   -v "$PWD/tests:/work/tests:ro" "$image" python3 -B /work/tests/test_semgrep_workflow.py
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib" / "scanners"))
try:
    from semgrep_workflow import normalize, prepare, verify_retry
except ModuleNotFoundError as error:
    if error.name not in ("ruamel", "ruamel.yaml") or __name__ == "__main__":
        raise
    raise unittest.SkipTest("Run workflow tests inside the Semgrep image") from error


class WorkflowTest(unittest.TestCase):
    def test_prepare_preserves_the_original_and_rejects_symlinks(self):
        relative = ".github/workflows/ci.yml"
        path = "/src/" + relative
        rule = "yaml.github-actions.security.curl-eval.curl-eval"
        message = ("When parsing a snippet as Bash for metavariable-pattern in rule "
                   f"'{rule}', " + "`${{ env.NAME }}` was unexpected")
        original = {"paths": {"scanned": [path]}, "errors": [
            {"type": ["PartialParsing", []], "level": "warn", "path": path, "message": message}]}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            source, dest = root / "source", root / "retry"
            workflow = source / relative
            workflow.parent.mkdir(parents=True)
            data = b"jobs:\r\n  test:\r\n    steps:\r\n      - run: echo ${{ env.NAME }}\r\n"
            workflow.write_bytes(data)
            files = prepare(original, source, dest)
            self.assertEqual(files, [{"path": relative, "lines": [4], "rules": [rule]}])
            self.assertEqual(workflow.read_bytes(), data)
            self.assertNotIn(b"${{", (dest / relative).read_bytes())
            self.assertEqual(len((dest / relative).read_bytes()), len(data))
            workflow.rename(root / "outside.yml")
            workflow.symlink_to(root / "outside.yml")
            with self.assertRaises(ValueError):
                prepare(original, source, dest)

    def test_only_affected_commands_change(self):
        source = """jobs:
  test:
    steps:
      - with:
          tags: ${{ env.TAG }}
      - run: |
          echo "${{ env.NAME }}"
          echo ${{ env.TAG }}
      - run: echo "${{ steps.test-action.outputs.time }}" # ${{ env.TAG }}
      - run: echo "${{ env.OTHER }}"
"""
        # A multiline Bash diagnostic may name only the first substitution.
        updated, lines = normalize(source, {"${{ env.NAME }}", "${{ steps.test-action.outputs.time }}"})
        self.assertEqual(lines, [7, 8, 9])
        before, after = source.splitlines(keepends=True), updated.splitlines(keepends=True)
        self.assertEqual(list(map(len, before)), list(map(len, after)))
        self.assertEqual(after[:6], before[:6])
        self.assertEqual(after[9:], before[9:])
        self.assertNotIn("${{", "".join(after[6:9]).split("#")[0])
        self.assertTrue(after[8].endswith('" # ${{ env.TAG }}\n'))
        self.assertTrue(after[6].startswith('          echo "'))
        self.assertTrue(after[6].endswith('"\n'))

    def test_unsupported_or_misplaced_expressions_are_not_recovered(self):
        for step in ("with: {name: '${{ env.NAME }}'}", "run: echo ok # ${{ env.NAME }}",
                     "run: echo ${{ env.NAME }} ${{ env.X || 'fallback' }}"):
            with self.subTest(step=step), self.assertRaises(ValueError):
                normalize("jobs:\n  test:\n    steps:\n      - " + step + "\n", {"${{ env.NAME }}"})

    def test_retry_requires_execution_of_each_rule_on_the_affected_path(self):
        path = ".github/workflows/ci.yml"
        target = "/src/" + path
        rules = ["yaml.github-actions.security.curl-eval.curl-eval",
                 "yaml.github-actions.security.gha-curl-pipe-shell.gha-curl-pipe-shell"]
        files = [{"path": path, "lines": [7], "rules": rules}]
        response = {
            "paths": {"scanned": [target]}, "results": [], "errors": [], "skipped_rules": [],
            "time": {"rules": rules, "targets": [
                {"path": target, "match_times": [0.0, 0.0]},
                {"path": target, "match_times": [0.01, 0.02]}]},
        }
        verify_retry(response, files)
        for change in (
            {"paths": {"scanned": []}},
            {"errors": [{"type": "PartialParsing"}]},
            {"skipped_rules": [{"rule_id": rules[0]}]},
            {"time": {"rules": rules, "targets": [
                {"path": target, "match_times": [0.01, 0.0]},
                {"path": target + ".other", "match_times": [0.01, 0.02]}]}},
            {"time": {"rules": rules[:1], "targets": [{"path": target, "match_times": [0.01]}]}},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify_retry({**response, **change}, files)


if __name__ == "__main__":
    unittest.main()
