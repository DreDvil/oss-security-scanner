"""Join trusted CISA and FIRST snapshots to image CVEs without sending an inventory."""
import csv
from datetime import date
import gzip
import json
from pathlib import Path
import re
import sys

CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def probability(raw):
    value = float(raw)
    if not 0 <= value <= 1:
        raise ValueError("Invalid probability")
    return value


def enrich(image, folder):
    targets = {row["id"].strip().upper() for row in image["findings"]}
    targets = {key for key in targets if CVE.fullmatch(key)}
    catalog = json.loads((folder / "kev.json").read_text(encoding="utf-8"))
    stamp = date.fromisoformat(catalog["dateReleased"][:10])
    known = {row["cveID"] for row in catalog["vulnerabilities"]}
    if not known or catalog["count"] != len(known) or not all(CVE.fullmatch(k) for k in known):
        raise ValueError("Invalid KEV snapshot")
    scores = {}
    with gzip.open(folder / "epss.csv.gz", "rt", encoding="utf-8-sig", newline="") as stream:
        match = re.search(r"score_date:(\d{4}-\d{2}-\d{2})", stream.readline(2048))
        if not match:
            raise ValueError("Missing EPSS date")
        asof = date.fromisoformat(match[1]).isoformat()
        rows = csv.DictReader(stream)
        if rows.fieldnames != ["cve", "epss", "percentile"]:
            raise ValueError("Invalid EPSS snapshot")
        for record in rows:
            key = record["cve"]
            if key in targets:
                if key in scores:
                    raise ValueError("Duplicate score")
                scores[key] = (probability(record["epss"]), probability(record["percentile"]))
        if rows.line_num < 2:
            raise ValueError("Empty EPSS snapshot")
    matches = {}
    for key in sorted(targets):
        epss, pct = scores.get(key, (None, None))
        matches[key] = dict(kev=key in known, epss=epss, epss_percentile=pct,
                            epss_date=asof if epss is not None else None)
    return dict(kev_date=stamp.isoformat(), epss_date=asof, advisories=matches)


if __name__ == "__main__":
    try:
        json.dump(enrich(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")), Path(sys.argv[2])),
                  sys.stdout, ensure_ascii=True)
    except (OSError, EOFError, ValueError, KeyError, TypeError, csv.Error):
        sys.exit("Cannot read image or threat snapshots")
