"""Small offline snapshots cover absence, invalid scores and incomplete files."""
import gzip
import json
from pathlib import Path
import runpy
import tempfile
import unittest

enrich = runpy.run_path(str(Path(__file__).resolve().parents[1] / "lib/image-signals.py"))["enrich"]


class ImageSignals(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.kev = self.root / "kev.json"
        self.kev.write_text(json.dumps(dict(dateReleased="2026-03-07T08:00:00Z", count=1,
                                            vulnerabilities=[dict(cveID="CVE-2099-1111")])), encoding="utf-8")
        self.image = dict(findings=[dict(id=name) for name in
                                    (" CVE-2099-1111 ", "cve-2099-1111", "CVE-2099-2222", "GHSA-unknown")])

    def join(self, rows):
        with gzip.open(self.root / "epss.csv.gz", "wt", encoding="utf-8") as out:
            out.write("#model_version:v1,score_date:2026-03-08T05:10:00Z\ncve,epss,percentile\n" + rows)
        return enrich(self.image, self.root)

    def test_scoped(self):
        report = self.join("CVE-2099-1111,0.2,0.8\nCVE-2099-3333,0.5,0.9\n")
        self.assertEqual(report["epss_date"], "2026-03-08")
        rows = report["advisories"]
        self.assertEqual(set(rows), {"CVE-2099-1111", "CVE-2099-2222"})
        self.assertTrue(rows["CVE-2099-1111"]["kev"])
        self.assertFalse(rows["CVE-2099-2222"]["kev"])
        self.assertIsNone(rows["CVE-2099-2222"]["epss"])

    def test_reject_invalid_snapshots(self):
        for scores in ("", "CVE-2099-1111,NaN,1\n", "CVE-2099-1111,0,1.1\n", "CVE-2099-1111,0,0\n" * 2):
            with self.assertRaises(ValueError):
                self.join(scores)
        self.kev.write_text('{"dateReleased":"2026-03-01","count":1,"vulnerabilities":[]}', encoding="utf-8")
        with self.assertRaises(ValueError):
            self.join("CVE-2099-1111,0,0\n")


if __name__ == "__main__":
    unittest.main()
