"""Exercise the verifier on isolated reports produced with local scanner stubs."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from check_report import (RISK_V2, check_assessment, check_counts, check_dependency_scope, check_extra_evidence,
                          check_image_overlap, check_image_signals, check_semgrep_policy, check_workflow_retry, verify)
from test_image_file import docker_save


def save_report(root, model):
    data = json.dumps(model)
    locale = Path(__file__).resolve().parents[1] / "report/locales" / (model["language"] + ".json")
    (root / "report.json").write_text(data, encoding="utf-8")
    (root / "report.html").write_text(
        f'<script type="application/json" id="scan-data">{data}</script>'
        f'<script type="application/json" id="scan-lang">{locale.read_text(encoding="utf-8")}</script>',
        encoding="utf-8")


class ReportTest(unittest.TestCase):
    def test_product_report(self):
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "product"
            archive = Path(temp) / "image.tar"
            archive.write_bytes(docker_save([("usr/bin/demo", b"fixture\n")]))
            subprocess.run(["bash", "-c", r'''
                . tests/support/fixture.sh
                fixture product
                mkdir -p "$data/source/.git" "$data/source/.github/workflows"
                touch "$data/source/Dockerfile" "$data/source/demo.sh" "$data/source/.github/workflows/demo.yml"
                echo fixture > "$data/demo-linux"
                printf '  last_analysis_stats:\n    malicious: 0\n    undetected: 5\n' > "$data/vt.json"
                printf 'Scanned files: 1\nInfected files: 0\n' > "$data/antivirus.json"
                echo '{"SchemaVersion":2,"ArtifactType":"filesystem","Results":[]}' > "$data/licenses.json"
                echo '{"SchemaVersion":2,"ArtifactType":"container_image","Results":[],
                  "Metadata":{"ImageID":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
                }' > "$data/image.json"
                echo '[{"RuleID":"demo","File":"Jenkinsfile","StartLine":9,"Commit":"'"$commit"'"}]' > "$data/gitleaks.json"
                echo '[]' > "$data/shellcheck.json"
                echo '[{"code":"DL1234","file":"/src/ci/Dockerfile","level":"error","line":2}]' > "$data/hadolint.json"
                echo '{"semgrep_rule_ignores":["ignored.example"]}' > "$data/source/.scanner-config"
                echo '{"results":[
                  {"check_id":"ignored.example","path":"/src/.gitlab-ci.yml","start":{"line":9},"extra":{"severity":"ERROR"}},
                  {"check_id":"service.check","path":"/src/.github/workflows/demo.yml","start":{"line":4},"extra":{"severity":"WARNING"}},
                  {"check_id":"service.check","path":"/src/file.py","start":{"line":5},"extra":{"severity":"WARNING"}},
                  {"check_id":"security.gitlab-ci.unpinned","path":"/src/foo.yml","start":{"line":8},"extra":{"severity":"ERROR"}}
                ],"errors":[],"paths":{"scanned":["/src/file.py","/src/.github/workflows/demo.yml","/src/foo.yml"]}}' > "$data/semgrep.json"
                echo '{"Results":[
                  {"Target":".gitlab-ci.yml","Secrets":[{"RuleID":"demo","StartLine":1,"Severity":"HIGH"}],
                   "Misconfigurations":[{"ID":"rule","Severity":"HIGH"}]},
                  {"Target":"release","Packages":[{"Name":"demo"}],"Vulnerabilities":[
                    {"PkgName":"demo","VulnerabilityID":"CVE-2099-1111","Severity":"LOW","InstalledVersion":"1"},
                    {"PkgName":"demo","VulnerabilityID":"CVE-2099-2222","Severity":"LOW","InstalledVersion":"1"},
                    {"PkgName":"demo","VulnerabilityID":"CVE-2099-2222","Severity":"LOW","InstalledVersion":"1"}]}
                ]}' > "$data/trivy.json"
                echo '{"matches":[
                  {"artifact":{"name":"Demo","version":"v1"},"vulnerability":{"id":"GHSA-01","severity":"Medium"},
                   "relatedVulnerabilities":[{"id":"CVE-2099-1111"}]},
                  {"artifact":{"name":"demo","version":"1","type":"github-action"},
                   "vulnerability":{"id":"CVE-2099-2222","severity":"Critical"}}
                ]}' > "$data/grype.json"
                run_cli 0 "$target" --vt-key fixture-only --vt-lookup-only --artifact "$data/demo-linux" \
                  --extra gitleaks,licenses,antivirus --image-archive "$2"
                cp -R "${report%/*}" "$1"
                run_cli 0 "$target" --vt-key fixture-only --vt-lookup-only --output-dir sources \
                  --extra shellcheck,gitleaks,licenses,antivirus --image-archive "$2"
                cp -R "$case_dir"/sources/* "$1-source"
            ''', "fixture", root, archive], cwd=project, check=True)
            source = Path(temp) / "product-source"
            verify(source, require_all=True)
            self.assertEqual(json.loads((source / "report.json").read_text(encoding="utf-8"))["coverage"]["completed"], 11)
            verify(root, require_all=True)
            model = json.loads((root / "report.json").read_text(encoding="utf-8"))
            scans = model["scanners"]
            deps = scans["dependencies"]
            self.assertEqual(model["policy"]["view"], "product-v1")
            self.assertEqual(model["coverage"]["completed"], 10)
            self.assertEqual(deps["sources"], dict(trivy=2, grype=1, both=1, merged=2))
            self.assertEqual([item["source"] for item in deps["vulns"]], ["Trivy + Grype", "Trivy"])
            self.assertEqual((model["verdict"]["total"], model["verdict"]["score"]), (3, 3))
            self.assertNotRegex(json.dumps(model), r'ci_only|actionlint|zizmor|shellcheck|\.github/workflows|gitlab-ci')
            for record, field, invalid, label in [
                (deps["sources"], "trivy", 3, "dependency sources"),
                (deps["vulns"][0], "source", "Trivy", "source labels"),
                (deps["deduplication"], "overlap", 0, "dependency deduplication"),
                (deps["target"], "kind", "source", "dependency target"),
                (scans["image"], "engine", "grype", "image engine"),
                (scans["syft"], "result", "pass", "Syft inventory"),
                (scans["syft"], "consumers", ["grype", "trivy"], "Syft consumers"),
                (scans["trivy"], "input", "syft-sbom", "Trivy input"),
                (scans["trivy"], "low", 2, "trivy observations"),
                (scans["grype"], "status", "fail", "grype engine status"),
                (scans["grype"], "input", "source", "Grype input"),
                (scans["semgrep"]["findings"][0]["locations"][0], "path", "ci/foo.yml", "Security and Audit"),
                (model, "artifacts", model["artifacts"] + ["zizmor.json"], "excluded operations"),
            ]:
                with self.subTest(field=field):
                    previous = record[field]
                    record[field] = invalid
                    save_report(root, model)
                    with self.assertRaisesRegex(ValueError, label):
                        verify(root, require_all=True)
                    record[field] = previous
            model["assessment"]["ci"] = {}
            save_report(root, model)
            with self.assertRaisesRegex(ValueError, "pipeline metadata"):
                verify(root)

    def test_require_all(self):
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "report"
            archive = Path(temp) / "image.tar"
            archive.write_bytes(docker_save([("usr/bin/demo", b"fixture\n")]))
            subprocess.run(["bash", "-c", r'''
                . tests/support/fixture.sh
                fixture thirteen
                mkdir -p "$data/source/.git" "$data/source/.github/workflows"
                touch "$data/source/Dockerfile" "$data/source/demo.sh" "$data/source/.github/workflows/demo.yml"
                echo '{"results":[{"check_id":"workflow.github-actions-mutable-action-tag",
                  "path":"/src/.github/workflows/demo.yml","start":{"line":4},"extra":{"severity":"WARNING"}}],
                  "errors":[],"paths":{"scanned":["/src/.github/workflows/demo.yml"]}}' > "$data/semgrep.json"
                printf '  last_analysis_stats:\n    malicious: 0\n    undetected: 5\n' > "$data/vt.json"
                for tool in actionlint gitleaks; do echo '[]' > "$data/$tool.json"; done
                echo '[{"code":2086,"level":"warning","file":"/src/demo.sh","line":2,"message":"Quote"}]' > "$data/shellcheck.json"
                echo '{"artifacts":[{"name":"demo","version":"1"},{"name":"ci","type":"github-action"}]}' > "$data/syft.json"
                echo '{"Results":[{"Target":"github-action/Dockerfile","Packages":[{"Name":"build-only"}]}]}' > "$data/trivy.json"
                echo '[{"ident":"unpinned-uses","desc":"Pin","determinations":{"severity":"High"},
                  "locations":[{"symbolic":{"kind":"Primary","key":{"Local":{"verbatim_path":"/src/.github/workflows/demo.yml"}}},
                  "concrete":{"location":{"start_point":{"row":3}}}}]}]' > "$data/zizmor.json"
                printf 'Scanned files: 12\nInfected files: 0\n' > "$data/antivirus.json"
                echo '{"SchemaVersion":2,"ArtifactType":"filesystem","Results":[]}' > "$data/licenses.json"
                echo fixture > "$data/demo-linux"
                echo '{"dateReleased":"2026-03-03","count":1,"vulnerabilities":[{"cveID":"CVE-2099-0002"}]}' > "$data/kev.json"
                printf '#score_date:2026-03-02\ncve,epss,percentile\nCVE-2099-0001,0.1,0.985\n' | gzip -c > "$data/epss.csv.gz"
                echo '{"SchemaVersion":2,"ArtifactType":"container_image",
                  "Metadata":{"ImageID":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
                  "Results":[{"Target":"demo","Packages":[{"Name":"one"},{"Name":"two"}],"Vulnerabilities":[
                    {"PkgName":"one","VulnerabilityID":" cve-2099-0001 ","Severity":"LOW","InstalledVersion":"1"},
                    {"PkgName":"two","VulnerabilityID":"CVE-2099-0001","Severity":"HIGH","InstalledVersion":"2"}]}]
                }' > "$data/image.json"
                run_cli 0 "$target" --profile devsecops --vt-key fixture-only --vt-lookup-only --lang en --artifact "$data/demo-linux" \
                  --extra actionlint,zizmor,shellcheck,gitleaks,licenses,antivirus --image-archive "$2" \
                  --image-file /usr/bin/demo --threat-data "$data"
                cp -R "${report%/*}" "$1"
            ''', "fixture", root, archive], cwd=project, check=True)
            subprocess.run([sys.executable, "-B", project / "tests/check_report.py", "--require-all", root],
                           check=True, capture_output=True)
            model = json.loads((root / "report.json").read_text(encoding="utf-8"))
            def save():
                save_report(root, model)

            image = model["scanners"]["image"]
            self.assertEqual((image["packages"], image["advisories"], image["count"], image["occurrence_count"]),
                             (2, 1, 1, 2))
            group = image["findings"][0]
            self.assertEqual((group["id"], group["severity"]), ("CVE-2099-0001", "high"))
            self.assertEqual(model["scanners"]["gitleaks"]["commits"], 3)
            self.assertEqual(model["scanners"]["zizmor"]["duplicates"][0]["primary_severity"], "medium")
            self.assertEqual(model["scanners"]["trivy"]["product_packages"], 0)
            self.assertEqual(model["scanners"]["syft"]["product_packages"], 1)
            self.assertEqual(model["scanners"]["shellcheck"]["development_count"], 1)
            self.assertTrue(model["scanners"]["shellcheck"]["findings"][0]["dev_only"])
            self.assertEqual(model["policy"]["profile"], "devsecops")
            assessment = model["assessment"]
            self.assertEqual(assessment["decision"], "REVIEW")
            self.assertTrue(assessment["provenance"]["image_file"]["matches_artifact"])
            self.assertEqual(assessment["applicability"]["kev_coverage"], 1)
            self.assertEqual(assessment["applicability"]["epss_coverage"], 1)
            self.assertEqual(assessment["applicability"]["high_epss"], 1)
            self.assertEqual(assessment["ci"], dict(total=1, by_scanner={"semgrep": 1}, highest_severity="high"))
            self.assertEqual((model["verdict"]["total"], model["verdict"]["score"]), (1, 5))
            self.assertEqual(model["verdict"]["risk"]["components"]["image"], 5)
            self.assertEqual(model["verdict"]["risk"]["components"]["semgrep_zizmor"], 0)
            for record, field, invalid, label in [
                (group, "severity", "low", "maximum severity"),
                (group, "occurrences", group["occurrences"][:1], "occurrence evidence"),
                (group, "id", "CVE-2099-2222", "advisory groups"),
                (image, "occurrence_count", 1, "occurrence count"),
                (model["verdict"]["risk"]["components"], "semgrep_zizmor", 5, "risk components"),
                (model["verdict"]["risk"], "points", 99, "risk points"),
                (model["verdict"]["risk"], "trigger", "score_warn", "risk trigger"),
                (model["policy"]["risk"], "fail_at", 99, "risk policy"),
                (model["policy"]["risk"]["weights"]["standard"], "high", 0, "risk policy"),
                (model["scanners"]["semgrep"]["findings"][0]["locations"][0], "ci_only", False, "CI scope"),
                (assessment["ci"], "total", 3, "CI summary"),
                (assessment["ci"], "highest_severity", "medium", "CI summary"),
                (assessment["license"], "decision", "REVIEW", "license decision"),
                (assessment["applicability"], "advisories", 0, "advisory applicability"),
                (assessment["applicability"], "kev_coverage", 0, "advisory applicability"),
                (group, "kev", True, "image threat signals"),
                (model["environment"]["image_signals"], "epss_date", "2026-03-01", "image signal snapshots"),
                (assessment["provenance"], "image_verified", True, "image verification"),
                (assessment["provenance"]["image_file"], "matches_artifact", False, "image file verification"),
                (assessment["provenance"], "source_verified", True, "source verification"),
                (assessment, "decision", "ALLOW", "admission decision"),
                (assessment, "reasons", [{}], "assessment reasons"),
                (assessment, "actions", [], "assessment actions"),
                (model["scanners"]["virustotal"], "suspicious", 3, "VirusTotal suspicious detections"),
                (model["scanners"]["shellcheck"], "development_count", 0, "ShellCheck development count"),
                (model["scanners"]["shellcheck"]["findings"][0], "dev_only", False, "shellcheck evidence"),
                (model["scanners"]["syft"], "product_packages", 2, "Syft product package count"),
                (model["scanners"]["trivy"], "product_packages", 1, "Trivy product package count"),
                (model["policy"], "profile", "oss-assessment", "assessment profile"),
            ]:
                previous = record[field]
                record[field] = invalid
                save()
                with self.assertRaisesRegex(ValueError, label):
                    verify(root, require_all=True)
                record[field] = previous
            image["advisories"] = 2
            save()
            with self.assertRaisesRegex(ValueError, "image advisories"):
                verify(root, require_all=True)
            image["advisories"] = 1
            model["scanners"]["licenses"]["status"] = "warn"
            save()
            with self.assertRaisesRegex(ValueError, "licenses status"):
                verify(root, require_all=True)
            model["scanners"]["licenses"]["status"] = "skipped"
            save()
            with self.assertRaisesRegex(ValueError, "Incomplete checks: licenses"):
                verify(root, require_all=True)
            model["scanners"]["licenses"]["status"] = "pass"
            model["scanners"]["antivirus"]["files_scanned"] = 0
            save()
            with self.assertRaisesRegex(ValueError, "antivirus files_scanned"):
                verify(root, require_all=True)
            del model["scanners"]["antivirus"]["files_scanned"]
            (root / "raw/antivirus.json").write_text('{"findings":[]}', encoding="utf-8")
            save()
            verify(root)
            with self.assertRaisesRegex(ValueError, "antivirus files_scanned"):
                verify(root, require_all=True)

    def test_admission_policy(self):
        release = dict(commit_date="2026-03-01T04:30:00Z", expected_commit="a" * 40,
                       artifact_name="example.tar.gz", artifact_sha256="b" * 64, expected_artifact_sha256="b" * 64,
                       source_archive_sha256=None, expected_image_sha256=None)
        provenance = dict(commit_date=release["commit_date"], commit=release["expected_commit"],
                          expected_commit=release["expected_commit"], source_verified=True,
                          artifact_name=release["artifact_name"], artifact_sha256=release["artifact_sha256"],
                          source_archive_sha256=None, age_days=1, ref="v1", image_verified=False,
                          artifact_verified=True, image_revision_match=None)
        assessment = dict(decision="ALLOW", ci=dict(total=2), license=dict(count=1, decision="REVIEW"),
                          applicability=dict(advisories=0, known_exploited=0, high_epss=0, with_fix=0, unconfirmed=0,
                                             kev_coverage=0, epss_coverage=0),
                          provenance=provenance, maintenance="recent", reasons=["verified"], actions=["monitor"])
        scanners = dict(trivy=dict(packages=1), dependencies=dict(vulns=[]), virustotal=dict(archive_sha256="b" * 64),
                        licenses=dict(count=1, counts={"medium": 1}))
        model = dict(assessment=assessment, environment=dict(profile="oss-assessment", release=release),
                     target=dict(commit="a" * 40, ref="v1", date="2026-03-03T04:00:00Z"),
                     scanners=scanners, policy=dict(profile="oss-assessment"), coverage={"status": "complete"},
                     verdict=dict(status="pass", total=0))
        done = {"trivy", "virustotal", "licenses"}
        check_assessment(model, done)
        release.update(expected_image_sha256="c" * 64, image_file=dict(path="/usr/bin/demo", sha256="b" * 64))
        scanners["image"] = dict(archive_sha256="c" * 64)
        provenance.update(image_file=dict(release["image_file"], matches_artifact=True), image_verified=True)
        check_assessment(model, done)
        release["image_file"]["sha256"] = "d" * 64
        with self.assertRaisesRegex(ValueError, "image file verification"):
            check_assessment(model, done)
        provenance["image_file"] = dict(release["image_file"], matches_artifact=False)
        assessment["decision"] = "CONDITIONAL"
        check_assessment(model, done)
        release["image_file"]["path"] = "/usr/../demo"
        with self.assertRaisesRegex(ValueError, "image file path"):
            check_assessment(model, done)
        del release["image_file"], provenance["image_file"]
        assessment["decision"] = "REVIEW"
        check_assessment(model, done - {"virustotal"})
        scanners["trivy"]["product_packages"] = 0
        check_assessment(model, done)
        scanners["trivy"]["product_packages"] = 1
        for profile in ("supply-chain", "devsecops"):
            model["environment"]["profile"] = model["policy"]["profile"] = profile
            assessment["decision"] = "CONDITIONAL"
            check_assessment(model, done)
        assessment["decision"] = "BLOCK"
        scanners["dependencies"]["vulns"] = [dict(id="CVE-2099-1111", kev=True, epss=0.1, fixed="2"),
                                             dict(id="cve-2099-1111", kev=True), dict(id="GHSA-xyz", ci_only=True)]
        assessment["applicability"].update(advisories=1, known_exploited=1, high_epss=1, with_fix=1, unconfirmed=1,
                                            kev_coverage=1, epss_coverage=1)
        check_assessment(model, done)
        assessment["decision"] = "ALLOW"
        with self.assertRaisesRegex(ValueError, "admission decision"):
            check_assessment(model, done)

    def test_image_signals(self):
        day = "2026-03-03"
        evidence = dict(kev_date=day, epss_date=day, advisories={
            "CVE-2099-1111": dict(kev=True, epss=0, epss_percentile=0.01, epss_date=day),
            "CVE-2099-2222": dict(kev=False, epss=None, epss_percentile=None, epss_date=None)})
        groups = [dict(record, id=name) for name, record in evidence["advisories"].items()]
        groups.append(dict(id="GHSA-example"))
        scanners = dict(image=dict(status="pass", findings=groups))
        check_image_signals(scanners, evidence)
        with self.assertRaisesRegex(ValueError, "unsubstantiated image signal"):
            check_image_signals(scanners, None)
        groups[0]["kev"] = False
        with self.assertRaisesRegex(ValueError, "image threat signals"):
            check_image_signals(scanners, evidence)
        groups[0]["kev"] = True
        evidence["advisories"]["CVE-2099-2222"]["epss"] = 1.1
        with self.assertRaisesRegex(ValueError, "image epss"):
            check_image_signals(scanners, evidence)
        del evidence["advisories"]["CVE-2099-2222"]
        with self.assertRaisesRegex(ValueError, "image signal IDs"):
            check_image_signals(scanners, evidence)

    def test_pipeline_dependency_scope(self):
        merged = [dict(id="CVE-2099-1111", pkg="example", version="1", ci_only=True,
                       found_by="grype", severity="HIGH")]
        matches = [dict(artifact=dict(name="example", version="  v1 ", type="github-action"),
                        vulnerability=dict(id="GHSA-example", severity="high"),
                        relatedVulnerabilities=[{"id": "  cve-2099-1111 "}])]
        check_dependency_scope(merged, [], matches)
        trivy = [dict(Target="package-lock.json", Vulnerabilities=[
            dict(VulnerabilityID="CVE-2099-1111", PkgName="  Example ", InstalledVersion="1", Severity="LOW")])]
        with self.assertRaisesRegex(ValueError, "scope differs"):
            check_dependency_scope(merged, trivy, matches)
        del merged[0]["ci_only"]
        with self.assertRaisesRegex(ValueError, "dependency engines"):
            check_dependency_scope(merged, trivy, matches)
        merged[0]["found_by"] = "both"
        check_dependency_scope(merged, trivy, matches)
        with self.assertRaisesRegex(ValueError, "dependency maximum severity"):
            check_dependency_scope([dict(merged[0], severity="LOW")], trivy, matches)
        with self.assertRaisesRegex(ValueError, "dependency engines"):
            check_dependency_scope(merged, trivy * 2, [])
        with self.assertRaisesRegex(ValueError, "merged dependency scope"):
            check_dependency_scope([], trivy, matches)

    def test_go_stdlib_component_keys(self):
        merged = [dict(id="CVE-2099-1111", pkg="stdlib", version="go1.24.3", found_by="both", severity="HIGH")]
        match = dict(artifact=dict(name="stdlib", type="go-module", version="go1.24.3"),
                     vulnerability=dict(id="CVE-2099-1111", severity="High"))
        row = dict(VulnerabilityID="CVE-2099-1111", PkgName="  StdLib ", InstalledVersion="v1.24.3",
                   Severity="MEDIUM")
        result = dict(Type="gobinary", Vulnerabilities=[row])
        check_dependency_scope(merged, [result], [match], go_keys=True)
        # Preserve the old two-row evidence when validating a pre-v2 model.
        split = [dict(merged[0], found_by="grype"),
                 dict(merged[0], found_by="trivy", severity="MEDIUM", version="v1.24.3")]
        check_dependency_scope(split, [result], [match])
        with self.assertRaisesRegex(ValueError, "dependency engines"):
            check_dependency_scope(split, [result], [match], go_keys=True)
        for kind, version in (("gem", "v1.24.3"), ("gomod", "v1.24.4"), ("gomod", "1.24.3-custom")):
            with self.subTest(kind=kind, version=version), self.assertRaises(ValueError):
                check_dependency_scope(merged, [dict(Type=kind, Vulnerabilities=[dict(row, InstalledVersion=version)])],
                                       [match], go_keys=True)
        for version in ("1.24", "1.24rc1", "1.24beta2"):
            check_dependency_scope([dict(merged[0], version="go" + version)],
                                   [dict(Type="gomod", Vulnerabilities=[dict(row, InstalledVersion="V" + version)])],
                                   [dict(match, artifact=dict(match["artifact"], version=version))], go_keys=True)

    def test_verified_image_overlap(self):
        digest = "d" * 64
        member = dict(path="/usr/bin/demo", sha256=digest)
        release = dict(artifact_sha256=digest, image_file=member)
        component = dict(pkg="stdlib", version="go1.24.3", severity="high", source="Trivy + Grype")
        in_image = dict(pkg="stdlib", version="v1.24.3", severity="high", path="usr/bin/demo", type="gobinary")
        rows = [dict(in_image, id=str(n)) for n in range(8)]
        groups = [[rows[0]], [rows[1], dict(rows[1], path="/other/bin/demo", severity="low")],
                  [dict(rows[2], type="gem")], [dict(rows[3], severity="critical")], [rows[4]],
                  [dict(rows[5], version="v1.24.4")], [dict(rows[6], pkg="other")], [rows[7]]]
        deps = [dict(component, id=str(n), source="Grype" if n == 4 else "Trivy + Grype") for n in range(7)]
        scans = dict(image=dict(status="fail", findings=[dict(occurrences=items) for items in groups]),
                     dependencies=dict(vulns=deps))
        overlap = dict(matched_occurrences=2, excluded_advisories=1, additional_advisories=7)
        risk = dict(image_overlap=overlap)
        self.assertEqual(check_image_overlap(scans, risk, release), dict(critical=1, high=5, low=1))
        self.assertEqual(len(groups[1]), 2)
        with self.assertRaisesRegex(ValueError, "image overlap evidence"):
            check_image_overlap(scans, dict(image_overlap=dict(overlap, excluded_advisories=2)), release)
        for change in (None, {}, dict(release, artifact_sha256="b" * 64), dict(release, image_file=None)):
            self.assertIsNone(check_image_overlap(scans, {}, change))
            with self.assertRaisesRegex(ValueError, "unexpected image overlap"):
                check_image_overlap(scans, risk, change)
        scans["image"]["status"] = "error"
        self.assertIsNone(check_image_overlap(scans, {}, release))

    def test_file_and_image_export(self):
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temp:
            root, archive = Path(temp) / "report", Path(temp) / "image.tar"
            archive.write_bytes(docker_save([("usr/bin/demo", b"fixture\n")]))
            subprocess.run(["bash", "-c", r'''
                . tests/support/fixture.sh
                fixture shared
                echo fixture > "$data/demo"
                echo '{"Results":[{"Target":"demo","Type":"gobinary","Vulnerabilities":[
                   {"PkgName":"stdlib","VulnerabilityID":"CVE-2099-1111","Severity":"LOW","InstalledVersion":"v1.24.3"},
                   {"PkgName":"stdlib","VulnerabilityID":"CVE-2099-2222","Severity":"LOW","InstalledVersion":"v1.24.3"}
                ]}]}' > "$data/trivy.json"
                echo '{"matches":[{"artifact":{"type":"go-module","name":"stdlib","version":"go1.24.3"},
                  "vulnerability":{"id":"CVE-2099-1111","severity":"High"}}]}' > "$data/grype.json"
                jq '.SchemaVersion=2 | .ArtifactType="container_image" |
                    .Results[0].Target="usr/bin/demo" |
                    .Results += [{Target:"usr/bin/other",Type:"gobinary",
                      Vulnerabilities:[(.Results[0].Vulnerabilities[0] | .Severity="MEDIUM")]}]' \
                    "$data/trivy.json" > "$data/image.json"
                run_cli 0 "$target" --no-vt --artifact "$data/demo" --image-archive "$2" --image-file /usr/bin/demo
                cp -R "$(dirname "$report")" "$1"
            ''', "fixture", root, archive], cwd=project, check=True)
            verify(root)
            model = json.loads((root / "report.json").read_text(encoding="utf-8"))
            scans, verdict = model["scanners"], model["verdict"]
            self.assertEqual(scans["dependencies"]["sources"], dict(trivy=2, grype=1, both=1, merged=2))
            self.assertEqual({row["version"] for row in scans["dependencies"]["vulns"]}, {"go1.24.3"})
            self.assertEqual((scans["image"]["count"], scans["image"]["occurrence_count"]), (2, 3))
            self.assertEqual(verdict["total"], 3)
            risk = verdict["risk"]
            self.assertEqual(risk["image_overlap"],
                             dict(matched_occurrences=2, excluded_advisories=1, additional_advisories=1))
            self.assertEqual((risk["components"]["image"], risk["points"]), (2, 7.5))
            for record, field, invalid, label in [
                (risk["image_overlap"], "matched_occurrences", 3, "image overlap evidence"),
                (risk["components"], "image", 2.5, "risk components"),
                (model["policy"], "image_overlap", "unverified", "overlap policy"),
            ]:
                previous = record[field]
                record[field] = invalid
                save_report(root, model)
                with self.assertRaisesRegex(ValueError, label):
                    verify(root)
                record[field] = previous

    def test_risk_thresholds(self):
        empty = dict(critical=0, high=0, medium=0, low=0)
        policy = RISK_V2
        for medium, low, high, critical, status, trigger in [
            (9, 3, 0, 0, "pass", "complete"),       # 19.5
            (10, 0, 0, 0, "warn", "score_warn"),    # 20
            (34, 3, 0, 0, "warn", "score_warn"),    # 69.5
            (35, 0, 0, 0, "fail", "score_fail"),    # 70
            (0, 0, 1, 0, "warn", "scanner_warn"),
            (0, 0, 0, 1, "fail", "scanner_fail"),
            (0, 0, 21, 0, "fail", "score_fail"),    # 105, capped at 100
        ]:
            with self.subTest(medium=medium, high=high, critical=critical):
                counts = dict(medium=medium, low=low, high=high, critical=critical)
                scanner = "fail" if critical else "warn" if high else "pass"
                rows = [{"severity": key} for key, n in counts.items() for _ in range(n)]
                scanners = dict(semgrep=dict(findings=[], counts=empty, count=0, status="pass"),
                                dependencies=dict(vulns=rows, misconfigurations=[], secrets=[], counts=counts, status=scanner),
                                hadolint=dict(total=0, errors=0, warnings=0, status="pass"),
                                virustotal=dict(malicious=0, status="pass"))
                points = medium * 2 + low * .5 + high * 5 + critical * 20
                components = dict(dependencies=points, semgrep=0, hadolint=0, secrets=0, virustotal=0, semgrep_zizmor=0)
                risk = dict(points=points, components=components, trigger=trigger)
                verdict = dict(status=status, score=min(100, int(points)), counts=counts, total=len(rows), risk=risk,
                               highest_severity="critical" if critical else "high" if high else "medium")
                coverage = dict(status="complete", failed=[])
                check_counts(scanners, verdict, policy, coverage)
                with self.assertRaisesRegex(ValueError, "risk verdict"):
                    check_counts(scanners, dict(verdict, status="pass" if status == "warn" else "warn"), policy, coverage)

    def test_legacy_flat_image(self):
        rows = [dict(id="CVE-2099-4444", path="fixture", line=None, severity="high", message=name)
                for name in ("package-A", "package-B")]
        evidence = {"advisories": 1, "findings": rows}
        model = {"policy": {}, "scanners": {"image": dict(evidence, count=2)}}
        check_extra_evidence("image", evidence, model)
        model["policy"]["risk"] = RISK_V2
        with self.assertRaisesRegex(ValueError, "image advisories"):
            check_extra_evidence("image", evidence, model)

    def test_overlap_evidence_and_scoring(self):
        empty = dict(critical=0, high=0, medium=0, low=0)
        loc = dict(path=".github/workflows/test.yml", line=4)
        sem = dict(check_id="workflow.github-actions-mutable-action-tag", locations=[loc], count=1, severity="medium")
        hit = dict(loc, id="unpinned-uses", severity="high", message="review")
        duplicate = dict(hit, also_reported_by="semgrep", primary_severity="medium")
        scanners = dict(semgrep=dict(findings=[sem], counts=dict(empty, medium=1), count=1),
                        dependencies=dict(vulns=[], misconfigurations=[], secrets=[], counts=empty),
                        hadolint=dict(total=0, errors=0, warnings=0), virustotal=dict(malicious=0),
                        zizmor=dict(status="pass", count=0, findings=[], duplicates=[duplicate], counts=empty))
        model = dict(scanners=scanners, policy={"overlap": "strongest-v1"})
        verdict = dict(status="warn", counts=dict(empty, high=1), score=5, total=1, highest_severity="high")
        check_extra_evidence("zizmor", {"findings": [hit]}, model)
        check_counts(scanners, verdict)
        with self.assertRaisesRegex(ValueError, "risk score"):
            check_counts(scanners, dict(verdict, score=6))
        for edit in (dict(line=9), dict(id="other"), dict(also_reported_by="trivy"), dict(primary_severity="low")):
            scanners["zizmor"]["duplicates"] = [dict(duplicate, **edit)]
            with self.assertRaisesRegex(ValueError, "overlap evidence"):
                check_extra_evidence("zizmor", {"findings": [hit]}, model)
        scanners["zizmor"].update(duplicates=[], findings=[hit])
        model["policy"] = {}
        check_extra_evidence("zizmor", {"findings": [hit]}, model)

    def test_history_overlap_requires_current_commit(self):
        hit = dict(id="demo", path="main.py", line=4, severity="high", commit="a" * 40, message="redacted")
        model = {"policy": {}, "target": {"commit": hit["commit"]}, "scanners": {
            "gitleaks": {"findings": [], "duplicates": [dict(hit, also_reported_by="trivy")]},
            "dependencies": {"secrets": [dict(rule="demo", file="main.py", line=4)]}}}
        check_extra_evidence("gitleaks", {"findings": [hit]}, model)
        model["target"]["commit"] = "b" * 40
        with self.assertRaisesRegex(ValueError, "overlap evidence"):
            check_extra_evidence("gitleaks", {"findings": [hit]}, model)

    def test_security_and_audit_diff(self):
        def result(rule, line, tags):
            return {"check_id": rule, "path": "/src/a.py", "start": {"line": line, "col": 2},
                    "extra": {"severity": "WARNING", "metadata": {"subcategory": tags}}}

        def section(rule, line, new, category):
            location = {"path": "a.py", "line": line, "col": 2, "is_new": new}
            return {"findings": [{"check_id": rule, "category": category, "severity": "medium",
                                  "count": 1, "locations": [location]}],
                    "count": 1, "counts": {"critical": 0, "high": 0, "medium": 1, "low": 0}}

        rows = [result("demo.audit.rule", 2, ["audit", "vuln"]), result("demo.review", 8, ["audit"])]
        sem = section("demo.audit.rule", 2, False, "security")
        sem["audit"] = section("demo.review", 8, True, "audit")
        sem["exceptions"] = []
        sem["baseline"] = {"available": True, "commit": "a" * 40, "new_count": 0, "audit_count": 1,
                           "files_scanned": 1, "highest_severity": None}
        model = {"policy": {"semgrep_min_severity": "medium", "semgrep_rule_ignores": []},
                 "scanners": {"semgrep": sem}, "artifacts": ["semgrep_diff.json"], "suppressed": []}
        with tempfile.TemporaryDirectory() as temp:
            raw = Path(temp)
            path = raw / "semgrep_diff.json"
            evidence = {"baseline_commit": "a" * 40, "results": [rows[1]], "errors": [],
                        "paths": {"scanned": ["/src/a.py"]}}
            path.write_text(json.dumps(evidence), encoding="utf-8")
            check_semgrep_policy(raw, model, {"results": rows})
            sem["baseline"]["highest_severity"] = "medium"
            with self.assertRaisesRegex(ValueError, "baseline highest severity"):
                check_semgrep_policy(raw, model, {"results": rows})
            sem["baseline"]["highest_severity"] = None
            rows[1]["extra"]["metadata"]["subcategory"] = ["vuln"]
            with self.assertRaisesRegex(ValueError, "Security and Audit"):
                check_semgrep_policy(raw, model, {"results": rows})
            rows[1]["extra"]["metadata"]["subcategory"] = ["audit"]
            path.write_text(json.dumps(dict(evidence, baseline_commit="b" * 40)), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "baseline identity"):
                check_semgrep_policy(raw, model, {"results": rows})
            path.write_text(json.dumps(dict(evidence, results=[])), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "new location"):
                check_semgrep_policy(raw, model, {"results": rows})
            path.write_text(json.dumps(dict(evidence, errors=["timeout"])), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "diff disagrees"):
                check_semgrep_policy(raw, model, {"results": rows})
            sem["baseline"] = {"available": False, "reason": "missing_ref"}
            model["coverage"] = {"status": "complete"}
            with self.assertRaisesRegex(ValueError, "baseline unavailable"):
                check_semgrep_policy(raw, model, {"results": rows})
            model["coverage"]["status"] = "partial"
            for bucket in (sem, sem["audit"]):
                del bucket["findings"][0]["locations"][0]["is_new"]
            check_semgrep_policy(raw, model, {"results": rows})

    def test_scoped_exceptions(self):
        spec = {"rule": "demo.one", "path": "app.py", "line": 2, "owner": "qa",
                "reason": "temporary", "expires": "2026-03-01"}
        specs = [spec, dict(spec, line=4, expires="2026-02-28"), dict(spec, line=7)]
        policy = {"semgrep_min_severity": "medium", "semgrep_rule_ignores": [], "semgrep_exceptions": specs}
        sem = {"exceptions": [dict(spec, status="active", matches=1), dict(specs[1], status="expired", matches=0),
                              dict(specs[2], status="unused", matches=0)],
               "findings": [{"check_id": "demo.one", "category": "security", "severity": "high", "count": 1,
                             "locations": [{"path": "app.py", "line": 4}]}],
               "count": 1, "counts": {"critical": 0, "high": 1, "medium": 0, "low": 0},
               "audit": {"findings": [], "count": 0, "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0}}}
        rows = [{"check_id": "demo.one", "path": "/src/app.py", "start": {"line": n}, "extra": {"severity": "ERROR"}}
                for n in (2, 4)]
        model = {"policy": policy, "artifacts": [], "target": {"date": "2026-03-01T22:00:00Z"},
                 "scanners": {"semgrep": sem},
                 "suppressed": [dict(spec, id=spec["rule"], suppressed_by="semgrep_exceptions")]}
        check_semgrep_policy(None, model, {"results": rows})
        model["suppressed"][0]["owner"] = "other"
        with self.assertRaisesRegex(ValueError, "exception details"):
            check_semgrep_policy(None, model, {"results": rows})
        model["target"]["date"] = "2026-03-02T00:00:00Z"
        with self.assertRaisesRegex(ValueError, "exception status"):
            check_semgrep_policy(None, model, {"results": rows})

    def test_workflow_retry(self):
        file = ".github/workflows/ci.yml"
        path = "/src/" + file
        rules = ["demo.one", "demo.two"]
        info = {"resolved_warnings": 2, "files": [{"path": file, "lines": [7], "rules": rules}]}
        sg = {"paths": {"scanned": [path, "/src/other.yml"]}, "errors": [], "workflow_retry": info,
              "results": [{"check_id": "demo.keep", "path": path, "start": {"line": 4, "col": 9}}]}
        errors = [{"path": path, "level": "warn", "type": ["PartialParsing", []],
                   "message": f"metavariable-pattern in rule '{rule}'"} for rule in rules]
        retry = {"paths": {"scanned": [path]}, "errors": [], "workflow_retry": info,
                 "time": {"rules": rules, "targets": [{"path": path, "match_times": [0.1, 0]},
                                                      {"path": path, "match_times": [0, 0.1]}]}}
        with tempfile.TemporaryDirectory() as temp:
            raw = Path(temp)
            artifacts = ["semgrep_original.json", "semgrep_retry.json"]
            original = dict(sg, errors=errors)
            del original["workflow_retry"]
            (raw / artifacts[0]).write_text(json.dumps(original), encoding="utf-8")
            (raw / artifacts[1]).write_text(json.dumps(retry), encoding="utf-8")
            check_workflow_retry(raw, artifacts, sg, info)
            sg["results"][0]["start"]["col"] += 1
            with self.assertRaisesRegex(ValueError, "original locations"):
                check_workflow_retry(raw, artifacts, sg, info)
            sg["results"][0]["start"]["col"] -= 1
            retry["time"]["targets"][1]["match_times"][1] = 0
            (raw / artifacts[1]).write_text(json.dumps(retry), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "rule did not run"):
                check_workflow_retry(raw, artifacts, sg, info)

    def test_export(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            subprocess.run(["bash", "-c", r'''
                . tests/support/fixture.sh
                fixture populated
                touch "$data/source/Dockerfile"
                echo '{"semgrep_rule_ignores":["demo.hidden"]}' > "$data/source/.scanner-config"
                echo '{"results":[
                  {"check_id":"demo.hidden","path":"a.py","start":{"line":1},"extra":{"severity":"ERROR"}},
                  {"check_id":"demo.shown","path":"a.py","start":{"line":2},"extra":{"severity":"WARNING"}}
                ]}' > "$data/semgrep.json"
                run_cli 0 "$target" --no-vt --lang ru --cache
                run_cli 0 "$target" --no-vt --lang ru --cache
                cp -R "${report%/*}" "$1/full"
                fixture partial
                echo 124 > "$data/trivy.exit"
                run_cli 2 "$target" --no-vt
                cp -R "${report%/*}" "$1/partial"
                fixture direct
                run_cli 0 "$target" --no-vt --no-sbom
                cp -R "${report%/*}" "$1/direct"
                fixture isolated
                run_cli 0 "$target" --no-vt --no-grype
                cp -R "${report%/*}" "$1/isolated"
                fixture failed
                touch "$data/clone.error"
                run_cli 2 "$target" --no-vt
                cp -R "${report%/*}" "$1/failed"
            ''', "fixture", temp], cwd=Path(__file__).resolve().parents[1], check=True)
            full = root / "full"
            for path in (full, root / "partial", root / "direct", root / "isolated", root / "failed"):
                verify(path)
                with self.assertRaisesRegex(ValueError, "Incomplete checks"):
                    verify(path, require_all=True)
            direct = json.loads((root / "direct/report.json").read_text(encoding="utf-8"))["scanners"]
            self.assertEqual(direct["syft"]["consumers"], [])
            self.assertEqual(direct["grype"]["input"], "source")
            self.assertEqual(direct["dependencies"]["deduplication"]["overlap"], 0)
            isolated = json.loads((root / "isolated/report.json").read_text(encoding="utf-8"))["scanners"]
            self.assertEqual(isolated["syft"]["result"], "generated")
            self.assertEqual(isolated["syft"]["consumers"], [])
            self.assertIsNone(isolated["dependencies"]["deduplication"]["overlap"])
            model_path = full / "report.json"
            model = json.loads(model_path.read_text(encoding="utf-8"))
            model["coverage"]["requested"] += 1
            model_path.write_text(json.dumps(model), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "scan-data"):
                verify(full)
            model["coverage"]["requested"] -= 1
            model_path.write_text(json.dumps(model), encoding="utf-8")
            (full / "raw" / "sbom.syft.json").write_text('{"artifacts":[]}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Syft package count"):
                verify(full)


if __name__ == "__main__":
    unittest.main()
