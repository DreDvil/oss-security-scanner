"""Optional offline browser checks. Run with Playwright and a local Chromium browser."""
import argparse
import json
from pathlib import Path

from playwright.sync_api import sync_playwright


def check_policy_editor(page, model):
    sem = model["scanners"]["semgrep"]
    editor = page.locator("#sem-policy")
    if not (sem.get("findings") or sem["audit"].get("findings") or sem.get("exceptions")):
        assert not editor.count()
        return
    editor.locator("summary").click()
    scope = editor.locator("#sem-exception-target")
    rule, path, line = json.loads(scope.input_value())
    owner = editor.locator("#sem-exception-owner")
    reason = editor.locator("#sem-exception-reason")
    expires = editor.locator("#sem-exception-expires")
    save = editor.locator("#sem-exception-save")
    export = editor.locator("#sem-exception-download")
    owner.fill("   ")
    assert not owner.evaluate("input => input.checkValidity()")
    owner.fill("Example team")
    reason.fill("Draft for review")
    expires.fill("2099-12-31")
    assert not export.is_enabled()
    save.click()
    reason.fill("Updated draft")
    save.click()
    keys = ("rule", "path", "line", "owner", "reason", "expires")
    record = dict(zip(keys, (rule, path, line, "Example team", "Updated draft", "2099-12-31")))
    original = [{k: row[k] for k in keys} for row in sem.get("exceptions", [])
                if (row["rule"], row["path"], row["line"]) != (rule, path, line)]

    def download_policy(expected):
        with page.expect_download() as downloaded:
            export.click()
        assert downloaded.value.suggested_filename == "semgrep-exceptions.json"
        policy = json.loads(downloaded.value.path().read_text(encoding="utf-8"))
        assert policy.pop("repository") == model["target"]["name"]
        rows = policy.pop("semgrep_exceptions")
        assert not policy and len(rows) == len(expected) and all(item in rows for item in expected)

    download_policy(original + [record])
    editor.locator("#sem-exception-remove").click()
    download_policy(original)
    assert page.evaluate("JSON.parse(document.getElementById('scan-data').textContent)") == model
    editor.locator("summary").click()


def check_semgrep(page, sem):
    audit = sem.get("audit") or {}
    baseline = sem.get("baseline") or {}
    security_count = sem.get("count", 0)
    audit_count = audit.get("count", 0)
    box = page.locator("#sec-semgrep")
    toggle = box.locator("#sem-new-only")
    assert box.locator(".baseline").count() == int(bool(baseline))
    assert box.locator(".baseline.warn-banner").count() == int(bool(baseline) and not baseline.get("available"))
    assert box.locator(".no-changed-targets").count() == int(
        bool(baseline.get("available")) and baseline.get("files_scanned") == 0)
    assert page.locator(".audit-summary").count() == int(audit_count > 0)
    assert box.locator(".exceptions").count() == int(bool(sem.get("exceptions")))

    def counts(security, recommendations):
        for kind, expected in (("security", security), ("audit", recommendations)):
            badge = box.locator(f".sem-category.{kind} h3 b")
            assert (int(badge.inner_text()) if badge.count() else 0) == expected

    counts(security_count, audit_count)
    if not baseline.get("available") or not (security_count + audit_count):
        assert not toggle.count()
        return
    toggle.check()
    counts(baseline["new_count"], baseline["audit_count"])
    expected = baseline["new_count"] + baseline["audit_count"]
    assert int(box.locator("#c-all").inner_text()) == expected
    page.evaluate("window.dispatchEvent(new Event('beforeprint'))")
    assert box.locator(".loclist li").count() == box.locator(".new-tag").count() == expected
    page.evaluate("window.dispatchEvent(new Event('afterprint'))")
    toggle.uncheck()
    counts(security_count, audit_count)
    assert int(box.locator("#c-all").inner_text()) == security_count + audit_count


def check_priority(page, model):
    deps = model["scanners"]["dependencies"]
    rows = deps.get("vulns") or []
    priority = page.locator("#dep-priority")
    signal = page.locator("#dep-signal")
    source = page.locator("#dep-source")
    if not rows:
        assert not priority.count() and not signal.count() and not source.count()
        return
    labels = page.evaluate("JSON.parse(document.getElementById('scan-lang').textContent)")
    table = page.locator("#deps-list")
    compared = (deps.get("deduplication") or {}).get("compared")
    has_sources = compared and len({row.get("source") for row in rows}) > 1
    assert source.count() == int(bool(has_sources and "dep_source" in labels))
    if source.count():
        sources = {"both": "Trivy + Grype", "grype": "Grype", "trivy": "Trivy"}
        for key, name in sources.items():
            matches = [row for row in rows if row["source"] == name]
            option = source.locator(f'option[value="{key}"]')
            assert option.text_content() == labels["source_" + key] + " · " + str(len(matches))
            assert option.evaluate("el => el.disabled") == (not matches)
            if not matches:
                continue
            source.select_option(key)
            assert int(page.locator("#dep-c-all").inner_text()) == len(matches)
            page.evaluate("window.dispatchEvent(new Event('beforeprint'))")
            assert table.locator(".src-pill").all_text_contents() == [" · " + name] * len(matches)
            page.evaluate("window.dispatchEvent(new Event('afterprint'))")
            if matches[0].get("priority"):
                priority.select_option(matches[0]["priority"])
                count = sum(row.get("priority") == matches[0]["priority"] for row in matches)
                assert int(page.locator("#dep-c-all").inner_text()) == count
                priority.select_option("")
        source.select_option("")
        assert int(page.locator("#dep-c-all").inner_text()) == len(rows)
    adoption = model.get("assessment")
    scope = page.locator("#dep-scope")
    ci = sum(bool(r.get("ci_only")) for r in rows) if adoption else 0
    assert scope.count() == int(ci > 0)
    if ci:
        scope.select_option("ci")
        assert int(page.locator("#dep-c-all").inner_text()) == ci
        assert table.locator(".scope-tag").count() == min(20, ci)
        if ci < len(rows):
            scope.select_option("product")
            assert int(page.locator("#dep-c-all").inner_text()) == len(rows) - ci
            assert not table.locator(".scope-tag").count()
        scope.select_option("")
    checks = {
        "new": lambda row: row.get("is_new") is True,
        "kev": lambda row: row.get("kev") is True,
        "verify": lambda row: row.get("version_uncertain") is True,
        "fix": lambda row: bool(row.get("fixed")),
    }
    for selector, expected in (
        (priority, {key: sum(r.get("priority") == key for r in rows)
                    for key in ("urgent", "high", "medium", "low")}),
        (signal, {key: sum(test(r) for r in rows) for key, test in checks.items()}),
    ):
        assert selector.locator("option").count() == 1 + sum(bool(n) for n in expected.values())
        if selector.is_enabled():
            for key, count in expected.items():
                if count:
                    selector.select_option(key)
                    assert int(page.locator("#dep-c-all").inner_text()) == count
                    assert table.locator("tbody tr").count() == min(20, count)
            selector.select_option("")
    page.evaluate("window.dispatchEvent(new Event('beforeprint'))")
    assert table.locator(".step-verify").count() == sum(map(checks["verify"], rows))
    assert table.locator(".new-tag").count() == sum(map(checks["new"], rows))
    assert table.locator(".fix-cell").count() == sum(map(checks["fix"], rows))
    for key, selector in (("epss", ".epss strong"), ("kev", ".kev strong")):
        values = table.locator(selector).all_text_contents()
        assert len(values) == len(rows)
        assert values.count(labels["unknown"]) == sum(r.get(key) is None for r in rows)
    order = ["urgent", "high", "medium", "low", "unknown"]
    levels = table.locator(".priority").evaluate_all("nodes => nodes.map(n => n.classList[1].slice(2))")
    ordered = sorted(rows, key=lambda r: (bool(adoption and r.get("ci_only")),
                                           order.index(r.get("priority") or "unknown")))
    assert levels == [r.get("priority") or "unknown" for r in ordered]
    page.evaluate("window.dispatchEvent(new Event('afterprint'))")


def check_risk(page, model):
    policy = model.get("policy", {}).get("risk") or {}
    verdict = model["verdict"]
    risk = verdict.get("risk") if policy.get("version") == "risk-v2" else None
    trigger = page.locator(".risk-trigger")
    breakdown = page.locator(".risk-breakdown")
    assert trigger.count() == int(bool(risk))
    assert breakdown.count() == int(bool(risk) and verdict["score"] is not None)
    if not risk:
        return
    assert "{" not in trigger.inner_text()
    overlap = risk.get("image_overlap") or {}
    shown = overlap.get("matched_occurrences", 0) > 0
    details = page.locator("#sec-image .image-overlap")
    summary = breakdown.locator(".risk-image-overlap a")
    assert details.count() == int(shown)
    assert summary.count() == int(shown and verdict["score"] is not None)
    if shown:
        labels = page.evaluate("JSON.parse(document.getElementById('scan-lang').textContent)")
        assert details.locator("p").inner_text() == labels["image_shared"].replace(
            "{N}", str(overlap["matched_occurrences"]))
        assert details.locator("strong").all_text_contents() == [
            str(overlap["excluded_advisories"]), str(overlap["additional_advisories"])]
        if summary.count():
            assert summary.get_attribute("href") == "#sec-image"
            assert summary.inner_text() == labels["image_risk"].replace(
                "{N}", str(overlap["additional_advisories"])).replace(
                "{TOTAL}", str(model["scanners"]["image"]["count"]))
            unrated = overlap["additional_advisories"] > 0 and risk["components"]["image"] == 0
            assert (labels["image_unrated"] in breakdown.inner_text()) == unrated
    if verdict["score"] is None:
        return
    thresholds = breakdown.locator(".risk-thresholds").inner_text()
    for level in ("warn", "fail"):
        assert str(policy[level + "_at"]) in thresholds
        if risk["trigger"] == "score_" + level:
            assert str(policy[level + "_at"]) in trigger.inner_text()
            assert str(verdict["score"]) in trigger.inner_text()
            if not model.get("assessment"):
                assert verdict["reasons"][0] not in page.locator(".summary").inner_text()
    values = breakdown.locator(".risk-part").evaluate_all(
        "rows => Object.fromEntries(rows.map(r => [r.dataset.component, r.querySelector('strong').textContent]))")
    expected = {key: value for key, value in risk["components"].items() if value}
    assert set(values) == set(expected)
    for key, number in expected.items():
        assert values[key] == page.evaluate("n => n.toLocaleString(document.documentElement.lang)", number)


def check_product(page, model, labels):
    scans = model["scanners"]
    assert not page.locator('#sec-scope, [href="#sec-scope"], .scope-tag, .dev-review, '
                            '#sec-zizmor, #sec-actionlint').count()
    text = " ".join(page.locator(".navigation, .policy, .scope-note, .scanner").all_text_contents())
    assert all(term not in text for term in ("CI/CD", "zizmor", "actionlint", "GitHub Actions"))
    assert set(page.locator(".scanner").evaluate_all("rows => rows.map(r => r.dataset.tool)")) == (
        set(scans) - {"dependencies"})
    assert page.locator(".segments span").count() == model["coverage"]["requested"]
    license = model["assessment"].get("license")
    if "licenses" in scans and license:
        legal = page.locator("#sec-licenses .license-review")
        assert legal.locator("b").inner_text() == license["decision"]
        assert legal.locator("span").inner_text() == labels["license_" + license["decision"]]
    deps = scans["dependencies"]
    section = page.locator("#sec-dependencies")
    target = deps.get("target")
    if target:
        title = labels["dep_artifact" if target["kind"] == "artifact" else "dep_title"]
        assert section.locator("h2").inner_text() == title
        assert section.locator(".artifact-note").text_content() == target["name"]
    if "image" in scans:
        image = page.locator("#sec-image")
        assert image.locator("h2").inner_text() == labels["image"]
        if scans["image"]["status"] in ("pass", "warn", "fail"):
            assert image.locator(".image-scope").inner_text() == labels["image_scope"]
    syft = page.locator('.scanner[data-tool="syft"]')
    assert not syft.locator(".b-pass").count()
    if scans["syft"].get("result") == "generated":
        assert syft.locator(".b-inventory").inner_text() == labels["sbom_created"]
        assert labels["sbom_created"] in section.locator('[data-tool="syft"]').inner_text()
        if "raw" in labels and "sbom.syft.json" in model["artifacts"]:
            assert section.locator('a[href="raw/sbom.syft.json"][download="sbom.syft.json"]').is_visible()
    for engine in ("trivy", "grype"):
        source = scans[engine].get("input")
        if source:
            label = labels["input_sbom" if source == "syft-sbom" else "input_" + source]
            assert label in section.locator(f'[data-tool="{engine}"]').inner_text()
    merge = deps.get("deduplication") or {}
    formula = section.locator(".formula")
    if merge.get("compared"):
        counts = [deps["sources"][name] for name in ("trivy", "grype", "both", "merged")]
        assert counts[0] + counts[1] - counts[2] == counts[3] == len(deps["vulns"])
        assert formula.locator("strong").all_text_contents() == list(map(str, counts))
        assert formula.locator(":scope > span").all_text_contents() == ["+", "−", "="]
        if "dep_distinct" in labels:
            ids = {row["id"].strip().upper() for row in deps["vulns"]}
            text = labels["dep_distinct" if ids else "dep_merge_key"]
            assert section.locator(".merge-key").inner_text() == (
                text.replace("{N}", str(counts[3])).replace("{IDS}", str(len(ids))))
    else:
        assert not formula.count()
        summary = section.locator(".deduplication")
        if merge.get("unique") is None:
            assert not summary.count()
        else:
            assert summary.locator("p").inner_text() == labels["dep_single"]
            assert summary.locator("strong").inner_text().endswith(" · " + str(merge["unique"]))


def check_release(page, model, labels):
    build = model.get("generator")
    if not build:
        return
    footer = page.locator("footer .build")
    assert build["version"] in footer.locator("summary").inner_text()
    for key in ("base_commit", "source_sha256"):
        if build.get(key):
            assert build[key] in footer.text_content()
    assert page.locator("html").get_attribute("data-theme") == "dark"
    adoption = model.get("assessment") or {}
    release = page.locator("#sec-release")
    choices = adoption.get("deliveries") or {}
    for kind in ("artifact", "image"):
        panel = release.locator(f'[data-delivery="{kind}"]')
        choice = choices.get(kind)
        assert panel.count() == int(bool(choice))
        if choice:
            assert panel.locator(".decision").inner_text() == choice["decision"]
            for key in ("score", "points", "advisories"):
                if choice.get(key) is not None:
                    value = page.evaluate("n => n.toLocaleString(document.documentElement.lang)", choice[key])
                    assert value in panel.locator(".delivery-metrics").text_content()
    if choices.get("artifact") and choices.get("image"):
        preference = release.locator(".preference").inner_text()
        if adoption.get("preferred"):
            assert labels[adoption["preferred"]] in preference
        elif all(choices[key]["decision"] == "BLOCK" for key in ("artifact", "image")):
            assert preference == labels["both_blocked"]
        else:
            assert preference == labels["no_preference"]
    trust = adoption.get("trust") or {}
    if trust and all((trust.get(key) or {}).get("status", "not_requested") == "not_requested"
                     for key in ("signature", "slsa")):
        if trust["status"] != "not_requested" or (adoption.get("provenance") or {}).get("artifact_name"):
            assert release.locator('[data-trust="publisher"] b').inner_text() == labels["trust_" + trust["status"]]
    elif trust:
        for key in ("signature", "slsa"):
            label = release.locator(f'[data-trust="{key}"] b')
            assert label.inner_text() == labels["trust_" + trust[key]["status"]]
    upgrades = [row for row in adoption.get("upgrades", []) if row.get("fixes") or row.get("candidate")]
    history = model.get("history") or []
    vex = (adoption.get("vex") or {}).get("entries", [])
    page.evaluate("window.dispatchEvent(new Event('beforeprint'))")
    assert release.locator(".upgrades .find-package").all_text_contents() == [
        row["package"] for row in upgrades]
    assert release.locator(".upgrades .fix-versions strong").all_text_contents() == [
        row.get("candidate") or "—" for row in upgrades]
    rows = release.locator(".run-history tbody tr")
    assert rows.count() == (len(history) + 1 if history else 0)
    if history:
        assert rows.locator(".decision").all_text_contents() == [adoption["decision"]] + [
            row["decision"] for row in reversed(history)]
        points = [model["verdict"]["risk"]["points"]] + [row["points"] for row in reversed(history)]
        assert rows.locator(".history-points").all_text_contents() == page.evaluate(
            "ns => ns.map(n => n == null ? '—' : n.toLocaleString(document.documentElement.lang))", points)
    assert release.locator(".vex tbody tr .mono-cell").all_text_contents() == [row["id"] for row in vex]
    for row in vex:
        evidence = "#image-list" if row["target"] == "image" else "#deps-list"
        assert "VEX · " + labels["vex_" + row["status"]] in page.locator(
            evidence + " .vex-label summary").all_text_contents()
    page.set_viewport_size({"width": 320, "height": 900})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.set_viewport_size({"width": 1280, "height": 900})
    page.evaluate("window.dispatchEvent(new Event('afterprint'))")
    if upgrades:
        release.locator(".upgrades > summary").click()
        for kind in {row["target"] for row in upgrades}:
            index = next(i for i, row in enumerate(upgrades) if row["target"] == kind)
            if index >= 20:
                continue
            release.locator(".find-package").nth(index).click()
            container = page.locator("#sec-image" if kind == "image" else "#sec-dependencies")
            search = container.locator(".toolbar input")
            assert search.input_value() == upgrades[index]["package"]
            assert container.locator("tbody tr").count()
            search.fill("")
        release.locator(".upgrades > summary").click()


def check_admission(page, model, labels):
    adoption = model.get("assessment")
    verdict = model["verdict"]
    headline = page.locator(".status span").inner_text()
    if not adoption:
        assert headline == verdict["status"].upper()
        assert not page.locator("#sec-release, #sec-scope").count()
        return
    assert headline == adoption["decision"]
    assert page.locator(".technical").inner_text() == verdict["status"].upper()
    assert page.locator(".profile-label").inner_text() == labels["profile_" + model["policy"]["profile"]]
    assert page.locator(".headline h2").inner_text() == labels["decision_" + headline]
    if "next_steps" in labels:  # Older self-contained reports.
        assert page.locator(".next-steps li").all_text_contents() == adoption["actions"]
    else:
        assert not page.locator(".next-steps").count()
        assert page.locator("#sec-release h2").all_text_contents() == [labels["release"]]
        assert set(page.locator("#sec-release li").all_text_contents()).isdisjoint(adoption["actions"])
    if adoption["reasons"] and not model.get("error"):
        assert page.locator(".summary span").all_text_contents() == adoption["reasons"]
    if model["policy"].get("view") == "product-v1" or (
            model["policy"]["profile"] == "oss-assessment" and model.get("error")):
        check_product(page, model, labels)
    else:
        assert page.locator(".pipeline h3 b").inner_text() == str(adoption.get("ci", {}).get("total", "—"))
        license_decision = adoption.get("license", {}).get("decision", "UNKNOWN")
        assert page.locator(".license-review h3 b").inner_text() == license_decision
        assert page.locator(".license-review p").inner_text() == labels["license_" + license_decision]
        for key in ("trivy", "syft"):
            scanner = model["scanners"][key]
            if scanner.get("product_packages") is not None:
                assert f'{scanner["product_packages"]} / {scanner["packages"]}' in page.locator(".inventory").inner_text()
    assert not page.locator(':is([data-component="licenses"],[data-component="actionlint"],'
                            '[data-component="zizmor"],[data-component="semgrep_zizmor"])').count()
    provenance = adoption.get("provenance") or {}
    for key in ("artifact_sha256", "source_archive_sha256", "expected_commit"):
        if provenance.get(key):
            assert provenance[key] in page.locator(".identifiers").text_content()
    if provenance.get("artifact_name") and model["scanners"]["virustotal"]["status"] in {"pass","warn","fail"}:
        assert provenance["artifact_name"] in page.locator("#sec-virustotal .artifact-note").text_content()
    image_file = provenance.get("image_file") or {}
    if image_file.get("sha256"):
        assert image_file["sha256"] in page.locator(".identifiers").text_content()
        assert image_file["sha256"] in page.locator("#sec-image .image-file-hash").text_content()
        if image_file.get("matches_artifact") is False and model["scanners"]["virustotal"]["status"] != "skipped":
            assert image_file["path"] in page.locator("#sec-virustotal .vt-scope").text_content()
    for key in ("advisories", "known_exploited", "with_fix", "high_epss", "unconfirmed"):
        if key in (adoption.get("applicability") or {}):
            signals = adoption["applicability"]
            n = signals[key]
            metric = {"known_exploited": "kev_coverage", "high_epss": "epss_coverage"}.get(key)
            if metric and signals.get(metric) == 0 and signals["advisories"]:
                n = labels["unknown"]
            assert page.locator(f'[data-signal="{key}"]').inner_text() == ("—" if n is None else str(n))
    for key in ("actionlint", "zizmor", "licenses"):
        if key in model["scanners"]:
            assert page.locator(f"#sec-{key} .scope-note").is_visible()
    dev_only = model["scanners"].get("shellcheck", {}).get("development_count", 0)
    if dev_only:
        assert page.locator(".dev-review a").inner_text().strip() == f"ShellCheck · {dev_only}"
        assert str(dev_only) in page.locator("#sec-shellcheck .development-note").inner_text()
    page.evaluate("window.dispatchEvent(new Event('beforeprint'))")
    assert page.locator("#sec-shellcheck .dev-tag").count() == dev_only
    semgrep = model["scanners"]["semgrep"]
    findings = (semgrep.get("findings") or []) + ((semgrep.get("audit") or {}).get("findings") or [])
    assert page.locator(".loclist .scope-tag").count() == sum(
        bool(row.get("ci_only")) for group in findings for row in group["locations"])
    page.evaluate("window.dispatchEvent(new Event('afterprint'))")


def check_image_groups(page, image):
    rows = image["findings"]
    if not rows:
        return
    table = page.locator("#image-list")
    page.evaluate("window.dispatchEvent(new Event('beforeprint'))")
    assert table.locator("tbody tr").count() == len(rows) == image["advisories"]
    messages = [item["message"] for row in rows for item in row["occurrences"]]
    assert len(messages) == image["occurrence_count"]
    assert table.locator(".package-message").all_text_contents() == messages
    assert table.locator(".image-kev").count() == sum(isinstance(row.get("kev"), bool) for row in rows)
    assert table.locator(".image-epss").count() == sum(isinstance(row.get("epss"), (int, float)) for row in rows)
    page.evaluate("window.dispatchEvent(new Event('afterprint'))")
    entry = max(rows, key=lambda row: len(row["occurrences"]))
    search = page.locator("#sec-image .toolbar input")
    query = entry["occurrences"][-1]["message"]
    search.fill(query)
    assert query in table.locator(".package-message").all_text_contents()
    search.fill(entry["id"])
    assert table.locator("tbody tr").count() >= 1
    search.fill("")


def check_context(page, model):
    target = model["target"]
    urls = page.locator("h1 a, .metadata a, a.ln").evaluate_all("nodes => nodes.map(a => a.href)")
    if target.get("provider") == "local" or not (target.get("url") or "").startswith("https://"):
        assert not urls
    elif target.get("provider") in ("gitlab", "github"):
        repo = target["url"].rstrip("/")
        assert page.locator("h1 a").get_attribute("href") == repo
        prefix = repo + ("/-/" if target["provider"] == "gitlab" else "/")
        assert all(url == repo or url.startswith(prefix) for url in urls)
    environment = model.get("environment") or {}
    if environment.get("offline") or (environment.get("rules") or {}).get("source") == "local":
        assert not page.locator("a.fg-doc").count()
    if environment.get("bundle_id"):
        assert environment["bundle_id"] in page.locator(".environment").text_content()
    sbom = (model.get("diff") or {}).get("sbom")
    changes = page.locator('[data-comparison="sbom"]')
    assert changes.count() == int(bool(sbom))
    if sbom and sbom.get("available"):
        page.evaluate("window.dispatchEvent(new Event('beforeprint'))")
        packages = [item for key in ("new", "closed", "persistent") for item in sbom[key]]
        assert changes.locator("li").all_text_contents() == packages
        page.evaluate("window.dispatchEvent(new Event('afterprint'))")
    if model["scanners"]["semgrep"].get("reason") == "untrusted_ignore":
        assert ".semgrepignore" in page.locator("#sec-semgrep").inner_text()
    for key in ("actionlint", "zizmor", "shellcheck", "gitleaks", "licenses", "image", "antivirus"):
        section = page.locator("#sec-" + key)
        check = model["scanners"].get(key)
        assert section.count() == int(check is not None)
        if check:
            assert section.locator("tbody tr").count() == min(20, len(check.get("findings", [])))
            assert section.locator(".duplicates li").count() == min(5, len(check.get("duplicates", [])))
            if check.get("duplicates") and model.get("policy", {}).get("overlap") == "strongest-v1":
                assert section.locator(".overlap-policy").text_content()
            if key == "image":
                assert not section.locator("a.ln").count()
                if "occurrence_count" in check:
                    check_image_groups(page, check)
            if key == "image" and check.get("archive_sha256"):
                assert check["archive_sha256"] in section.locator(".archive-hash").text_content()
            if key == "image" and check.get("image_id"):
                assert check["image_id"] in section.locator(".image-id").text_content()
            if key == "image" and check.get("revision"):
                assert check["revision"] in section.locator(".image-revision").text_content()
                if check["revision"] != target.get("commit"):
                    assert not section.locator(".image-revision a").count()
            scope = check.get({"gitleaks": "commits", "image": "packages"}.get(key, "files_scanned"))
            evidence = section.locator(".extra-scope")
            grouped = key == "image" and "occurrence_count" in check
            compact = key == "licenses" and model.get("policy", {}).get("view") == "product-v1"
            if not compact and (scope is not None or grouped) and check["status"] in ("pass", "warn", "fail"):
                values = [str(scope)] if scope is not None else []
                values.append(str(check["count"]))
                if grouped:
                    values.append(str(check["occurrence_count"]))
                elif key == "image" and check.get("advisories") is not None:
                    values.append(str(check["advisories"]))
                assert evidence.locator("strong").all_text_contents() == values
                if scope is not None and check.get("reason") != "stale_database":
                    metric = page.locator(f'.scanner[href="#sec-{key}"] .metric')
                    assert metric.inner_text() == evidence.locator("span").first.inner_text()
            else:
                assert not evidence.count()
            if check.get("reason") == "stale_database":
                assert page.locator(".environment .needs-update").count()
                assert section.locator(".warn-banner, .empty").count()


def exercise(browser, root):
    model = json.loads((root / "report.json").read_text(encoding="utf-8"))
    errors, requests = [], []
    page = browser.new_page(offline=True, color_scheme="light")
    page.set_default_timeout(4000)
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on("request", lambda req: requests.append(req.url.split(":")[0]))
    page.goto((root / "report.html").resolve().as_uri())
    assert not errors, errors
    assert page.locator("html").get_attribute("lang") == model["language"]
    assert page.locator(".scanner").count() == len(set(model["scanners"]) - {"dependencies"})
    labels = page.evaluate("JSON.parse(document.getElementById('scan-lang').textContent)")
    check_admission(page, model, labels)
    check_release(page, model, labels)
    if "raw" in labels:  # Older exports linked to every scanner artifact.
        assert set(page.locator(".rawlinks a").evaluate_all("links => links.map(a => a.download)")) == set(model["artifacts"])
    else:
        assert not page.locator('.rawlinks, a[href^="raw/"], a[href^="./raw/"]').count()
        downloads = page.locator("a[download]").evaluate_all("links => links.map(a => a.download)")
        assert set(downloads).isdisjoint(model["artifacts"])
    assert page.evaluate("""() => [...document.querySelectorAll('a[href^="#"]')]
        .every(a => document.getElementById(a.hash.slice(1)))""")
    assert page.evaluate("""() => { const ids = [...document.querySelectorAll('[id]')].map(e => e.id);
        return new Set(ids).size === ids.length; }""")
    assert page.locator(".switcher, [data-view]").count() == 0
    assert page.locator(".fraction strong").inner_text() == str(model["coverage"]["completed"])
    check_risk(page, model)
    check_context(page, model)
    check_priority(page, model)
    sem = model["scanners"]["semgrep"]
    if "audit" in sem:
        check_semgrep(page, sem)
        check_policy_editor(page, model)
    # Older standalone reports started in light mode. Ensure scripts preserve
    # the exported theme even if the operating system prefers a light UI.
    initial = "light" if '<html data-theme="light">' in (root / "report.html").read_text(encoding="utf-8") else "dark"
    for theme in (initial, "light" if initial == "dark" else "dark"):
        assert page.locator("html").get_attribute("data-theme") == theme
        assert page.evaluate("getComputedStyle(document.documentElement).colorScheme") == theme
        assert page.locator("#themebtn").get_attribute("aria-pressed") == str(theme == "dark").lower()
        for width in (320, 390, 768, 1024, 1440):
            page.set_viewport_size({"width": width, "height": 900})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), (theme, width)
            assert page.locator("#sec-dependencies h2").evaluate(
                "el => el.clientHeight <= 3 * parseFloat(getComputedStyle(el).lineHeight) + 1"
            ), ("cramped dependency heading", theme, width)
            assert page.locator(".number").is_visible()
            assert page.locator(".coverage-box").is_visible()
        page.click("#themebtn")
    assert page.locator("html").get_attribute("data-theme") == initial
    page.emulate_media(media="print")
    assert page.evaluate("getComputedStyle(document.documentElement).colorScheme") == "light"
    page.emulate_media(media="screen")
    assert page.evaluate("getComputedStyle(document.documentElement).colorScheme") == initial
    vt = model["scanners"]["virustotal"]
    if vt["status"] in ("pass", "warn", "fail"):
        labels = page.locator(".vtstat .x span").all_text_contents()
        assert len(labels) == 6 and all(labels), labels
        assert sum(int(s) for s in page.locator(".vtstat .x b").all_text_contents()) == vt["engines"]
    for toolbar in page.locator(".toolbar").all():
        query = toolbar.locator("input")
        query.fill("no-results-in-this-fixture-7821")
        assert toolbar.locator("xpath=following-sibling::*[1]//div[@class='empty']").is_visible()
        query.fill("")
        for chip in toolbar.locator(".chip").all():
            chip.click()
            assert chip.get_attribute("aria-pressed") == "true"
        toolbar.locator(".chip").first.click()
    before = page.locator("tbody tr").count()
    page.evaluate("window.dispatchEvent(new Event('beforeprint'))")
    assert page.locator("details:not([open])").count() == 0
    assert page.locator(".exceptions tbody tr").count() == len(sem.get("exceptions") or [])
    assert page.locator("tbody tr").count() >= len(model["scanners"]["dependencies"].get("vulns", []))
    page.evaluate("window.dispatchEvent(new Event('afterprint'))")
    assert page.locator("tbody tr").count() == before
    # Page buttons remove themselves on the last page. Work backwards so
    # the remaining live locator indices stay valid across multiple tables.
    for more in reversed(page.locator("button.more:visible").all()):
        more.click()
    with page.expect_download() as download:
        page.click(".primary")
    assert json.loads(download.value.path().read_text(encoding="utf-8")) == model
    assert not errors and not set(requests).intersection({"http", "https"}), (errors, requests)
    page.close()
    print("OK", root.name, "Atlas, both themes, 5 widths, controls, print, offline JSON download")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", type=Path, nargs="+")
    parser.add_argument("--channel", help="Installed browser channel, e.g. chrome")
    args = parser.parse_args()
    with sync_playwright() as pw:
        chromium = pw.chromium.launch(channel=args.channel)
        for directory in args.reports:
            exercise(chromium, directory)
        chromium.close()
