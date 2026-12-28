"""Publisher verification tests use local files and a mocked external verifier."""
from argparse import Namespace
import hashlib
import io
import json
from pathlib import Path
import runpy
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch


trust = runpy.run_path(str(Path(__file__).resolve().parents[1] / "lib/trust.py"))


class PublisherEvidence(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.args = Namespace(policy=self.root / "policy.json", artifact=self.root / "app",
                              repo="https://github.com/org/app", commit="a" * 40, ref="v1")
        self.args.artifact.write_bytes(b"binary")
        self.sha = hashlib.sha256(b"binary").hexdigest()
        self.ref = "refs/tags/v1"
        self.config = dict(identity="https://github.com/org/app/.github/workflows/release.yml@refs/tags/v1",
                           issuer="https://token.actions.githubusercontent.com",
                           bundle="bundle.jsonl", trusted_root="root.json")
        for key in ("trusted_root", "bundle"):
            (self.root / self.config[key]).write_bytes(b"{}")
        self.signature = dict(source_ref=self.ref, signature=self.config)
        self.slsa = dict(source_ref=self.ref, slsa=dict(self.config, builder="https://example.org/build"))
        self.dep = dict(uri=f"git+{self.args.repo}@{self.ref}", digest={"gitCommit": self.args.commit})
        self.statement = dict(_type="https://in-toto.io/Statement/v1", predicateType=trust["SLSA"],
                              subject=[dict(digest=dict(sha256=self.sha))],
                              predicate=dict(buildDefinition=dict(resolvedDependencies=[self.dep]),
                                             runDetails=dict(builder=dict(id="https://example.org/build"))))
        self.commands = []
        self.code = 0
        for name, options in (("subprocess.run", dict(side_effect=self.verifier)),
                              ("shutil.which", dict(side_effect=lambda tool: "/bin/" + tool))):
            mock = patch(name, **options)
            mock.start()
            self.addCleanup(mock.stop)

    def verifier(self, command, **options):
        self.commands.append(command)
        self.assertNotIn("GH_TOKEN", options["env"])
        self.assertNotIn("VT_API_KEY", options["env"])
        self.assertFalse(options.get("shell"))
        self.assertEqual(options["stderr"], subprocess.DEVNULL)
        if command[0] == "/bin/gh":
            payload = [dict(verificationResult=dict(statement=self.statement))]
            options["stdout"].write(json.dumps(payload).encode())
        return subprocess.CompletedProcess(command, self.code)

    def check(self, policy):
        self.args.policy.write_text(json.dumps(policy), encoding="utf-8")
        return trust["assess"](self.args)

    def test_exact_cosign_pins(self):
        result = self.check(self.signature)
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["artifact_sha256"], self.sha)
        self.assertEqual(result["slsa"]["status"], "not_requested")
        command, = self.commands
        self.assertEqual(command[:2], ["/bin/cosign", "verify-blob"])
        for flag, value in (("identity", self.config["identity"]), ("oidc-issuer", self.config["issuer"]),
                            ("github-workflow-repository", "org/app"), ("github-workflow-ref", self.ref),
                            ("github-workflow-sha", self.args.commit)):
            self.assertEqual(command[command.index("--certificate-" + flag) + 1], value)
        self.assertIn("--trusted-root", command)
        self.assertIn("--bundle", command)
        self.assertNotIn(str(self.root), json.dumps(result))

    def test_verified_slsa_statement(self):
        self.assertEqual(self.check(self.slsa)["slsa"]["status"], "verified")
        command, = self.commands
        self.assertEqual(command[:3], ["/bin/gh", "attestation", "verify"])
        for flag, value in (("repo", "org/app"), ("source-ref", self.ref),
                            ("source-digest", self.args.commit), ("predicate-type", trust["SLSA"]),
                            ("cert-identity", self.config["identity"]), ("cert-oidc-issuer", self.config["issuer"])):
            self.assertEqual(command[command.index("--" + flag) + 1], value)
        self.assertIn("--custom-trusted-root", command)
        self.assertIn("--bundle", command)

    def test_wrong_statement_never_accepted(self):
        for key, wrong in (("subject", [dict(digest=dict(sha256="0" * 64))]),
                           ("predicateType", "https://example.org/other"), ("predicate", {})):
            with patch.dict(self.statement, {key: wrong}):
                self.assertEqual(self.check(self.slsa)["status"], "failed")
        for field in ({"digest": {"gitCommit": "b" * 40}}, {"uri": self.dep["uri"] + "0"}):
            with patch.dict(self.dep, field):
                self.assertEqual(self.check(self.slsa)["status"], "failed")
        self.slsa["slsa"]["builder"] = "https://example.org/other"
        self.assertEqual(self.check(self.slsa)["status"], "failed")

    def test_missing_tool_and_rejected_proof(self):
        with patch("shutil.which", return_value=None):
            self.assertEqual(self.check(self.slsa)["status"], "unavailable")
        self.code = 1
        self.assertEqual(self.check(self.signature)["status"], "failed")
        self.assertEqual(self.check(self.slsa)["status"], "failed")
        self.code = 0
        self.slsa["signature"] = dict(self.config, bundle="absent")
        result = self.check(self.slsa)
        self.assertEqual(result["slsa"]["status"], "verified")
        self.assertEqual(result["status"], "unavailable")

    def test_bad_configuration_does_not_execute_verifier(self):
        for cfg in ({}, dict(self.signature, source_ref="refs/tags/v2"), dict(self.signature, run="echo"),
                    dict(self.signature, signature=dict(self.config, issuer=".*")),
                    dict(self.signature, signature=dict(self.config, identity="")),
                    dict(self.signature, signature=dict(self.config, bundle=""))):
            self.assertEqual(self.check(cfg)["status"], "failed")
        self.args.policy.write_text('{"signature": {}, "signature": {}}', encoding="utf-8")
        self.assertEqual(trust["assess"](self.args)["status"], "failed")
        self.assertEqual(self.commands, [])

    def archive(self, entries):
        path = self.root / "release.tar.gz"
        with tarfile.open(path, "w:gz") as archive:
            for name in entries:
                info = tarfile.TarInfo(name)
                info.size = len(b"binary")
                archive.addfile(info, io.BytesIO(b"binary"))
        self.config.update(archive=path.name, member="dir/app", checksums="checksums.txt")
        sha = hashlib.sha256(path.read_bytes()).hexdigest()
        (self.root / "checksums.txt").write_text(f"{sha}  {path.name}\n", encoding="utf-8")

    def test_signed_manifest_binds_exact_archive_and_member(self):
        self.archive(["dir/app"])
        self.assertEqual(self.check(self.signature)["signature"]["status"], "verified")
        self.args.artifact.write_bytes(b"other")
        self.assertEqual(self.check(self.signature)["signature"]["reason"], "member_mismatch")
        self.args.artifact.write_bytes(b"binary")
        path = self.root / "checksums.txt"
        data = path.read_text(encoding="utf-8")
        for wrong in (data * 2, data.replace("release", "app"), "0" * 64 + data[64:]):
            path.write_text(wrong, encoding="utf-8")
            self.assertEqual(self.check(self.signature)["signature"]["reason"], "checksum_mismatch")

    def test_ambiguous_or_missing_member(self):
        for names in (["dir/other"], ["dir/app", "dir/app"], ["dir/app", "../bad"]):
            self.archive(names)
            self.assertEqual(self.check(self.signature)["signature"]["status"], "failed")


if __name__ == "__main__":
    unittest.main()
