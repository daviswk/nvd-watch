"""brief_checks.py — four checks behind the Dec 7 brief revision. Research script, not part of the site build.

  1. Enrichment output: CVEs with CPE by publication month (local feeds, Nov 8 snapshot) and CVEs with
     CPE in each weekly 30-day window (data/history). Both are proxies: the feeds do not date the CPE.
  2. What moved the 30-day coverage share between the Nov 7 and Dec 7 pulls (data/history).
  3. Median CVE-to-KEV lag by year added, under the page rule (published 2022+) and under fixed age
     limits, with the publication-year mix of each year's additions (local feeds + local KEV file).
  4. Re-check rule at EPSS 0.02 against 0.05: one-time load, stock crossers per 30-day window
     (no change-history correction), cost, and pre-KEV recall (kev_trigger_recall.json rows).

Usage: python -I scripts/research/brief_checks.py NVD_DIR EPSS_DIR KEV_JSON
Writes data/processed/brief_checks.json. Nothing is fetched.
"""
import csv
import gzip
import io
import json
import statistics
import sys
from collections import Counter
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STOCK = {"Deferred", "Awaiting Analysis", "Received"}
V5_START = date(2026, 6, 15)
WINDOWS = [(date(2026, 7, 10), date(2026, 8, 8)), (date(2026, 8, 9), date(2026, 9, 7)),
           (date(2026, 9, 8), date(2026, 10, 7)), (date(2026, 10, 8), date(2026, 11, 6))]
THRESHOLDS = [0.05, 0.02]
MINUTES, RATE = 45, 120


def load_nvd(nvd_dir):
    rows = {}
    for f in sorted(Path(nvd_dir).glob("nvdcve-2.0-*.json.gz")):
        for v in json.load(gzip.open(f))["vulnerabilities"]:
            c = v["cve"]
            rows[c["id"]] = (c.get("vulnStatus"), date.fromisoformat(c["published"][:10]), bool(c.get("configurations")))
    return rows


def read_epss(path):
    out = {}
    for row in csv.reader(io.StringIO(gzip.decompress(Path(path).read_bytes()).decode("utf-8"))):
        if row and not row[0].startswith("#") and row[0] != "cve":
            out[row[0]] = float(row[1])
    return out


def check1_2():
    cov = json.loads((ROOT / "data/processed/coverage_by_month.json").read_text(encoding="utf-8"))
    by_month = [{"month": r["month"], "published": r["n"], "with_cpe": r["cpe"]} for r in cov["rows"] if r["month"] >= "2026-01"]
    pulls = []
    for d in sorted((ROOT / "data/history").glob("2026-*")):
        s = json.loads((d / "summary.json").read_text(encoding="utf-8"))
        sc = s["status_counts"]
        pulls.append({"pull": d.name, "live": s["cves_live"], "with_cpe": s["with_cpe_live"], "pct_cpe": s["pct_with_cpe_live"],
                      "Analyzed": sc.get("Analyzed", 0), "Deferred": sc.get("Deferred", 0),
                      "Awaiting Analysis": sc.get("Awaiting Analysis", 0), "Received": sc.get("Received", 0),
                      "Undergoing Analysis": sc.get("Undergoing Analysis", 0)})
    return {"snapshot": cov["snapshot"], "cpe_by_publication_month_2026": by_month}, pulls


def check3(nvd, kev_json):
    kev = json.load(open(kev_json, encoding="utf-8"))["vulnerabilities"]
    out = {}
    for y in (2023, 2024, 2025, 2026):
        rows = [(date.fromisoformat(r["dateAdded"]), nvd[r["cveID"]][1]) for r in kev
                if r["dateAdded"].startswith(str(y)) and r["cveID"] in nvd]
        lag = lambda sel: [(a - p).days for a, p in rows if sel(a, p)]
        med = lambda xs: {"n": len(xs), "median_days": statistics.median(xs) if xs else None}
        age = Counter(min(a.year - p.year, 4) for a, p in rows)
        out[y] = {
            "additions": len(rows),
            "by_years_before_listing": {("4+" if k == 4 else str(k)): age.get(k, 0) for k in range(5)},
            "page_rule_published_2022_plus": med(lag(lambda a, p: p.year >= 2022)),
            "published_same_or_previous_year": med(lag(lambda a, p: p.year >= a.year - 1)),
            "listed_within_365_days": med(lag(lambda a, p: 0 <= (a - p).days <= 365)),
            "page_rule_share_published_2plus_years_before": None,
        }
        pr = [(a, p) for a, p in rows if p.year >= 2022]
        out[y]["page_rule_share_published_2plus_years_before"] = round(100 * sum(a.year - p.year >= 2 for a, p in pr) / len(pr), 1)
    return {"kev_through": max(r["dateAdded"] for r in kev), "by_year_added": out}


def check4(nvd, epss_dir, kev_json):
    kev = {v["cveID"] for v in json.load(open(kev_json, encoding="utf-8"))["vulnerabilities"]}
    stock = {k for k, (st, _, cpe) in nvd.items() if st in STOCK and not cpe and k not in kev}
    files = sorted((date.fromisoformat(f.name[12:22]), f) for f in Path(epss_dir).glob("epss_scores-2026-*.csv.gz"))
    files = [(d, f) for d, f in files if d >= V5_START]
    first = {t: {} for t in THRESHOLDS}
    latest = {}
    for d, f in files:
        latest = read_epss(f)
        for t in THRESHOLDS:
            ft = first[t]
            for c, s in latest.items():
                if s >= t and c in stock and c not in ft:
                    ft[c] = d
    rec = json.loads((ROOT / "data/processed/kev_trigger_recall.json").read_text(encoding="utf-8"))["rows"]
    out = {"stock": len(stock), "epss_files": [str(files[0][0]), str(files[-1][0])], "thresholds": {}}
    for t in THRESHOLDS:
        once = sum(1 for c in stock if latest.get(c, 0) >= t)
        flow = [sum(1 for c, d in first[t].items() if d != files[0][0] and a <= d <= b) for a, b in WINDOWS]
        cost = lambda n: round(n * MINUTES / 60 * RATE)
        hit = lambda rows: sum(1 for r in rows if (r.get("epss_day_before") or 0) >= t)
        v5 = [r for r in rec if r.get("epss_model") == "v5"]
        out["thresholds"][str(t)] = {
            "one_time_load": once, "one_time_cost": cost(once),
            "stock_crossers_per_window_uncorrected": flow,
            "cost_per_year_at_min_max_flow_uncorrected": [cost(min(flow) * 12), cost(max(flow) * 12)],
            "pre_kev_recall_all": [hit(rec), len(rec)], "pre_kev_recall_v5": [hit(v5), len(v5)],
        }
    return out


def main(nvd_dir, epss_dir, kev_json):
    c1, c2 = check1_2()
    nvd = load_nvd(nvd_dir)
    live = {k: v for k, v in nvd.items() if v[0] != "Rejected"}
    out = {"about": __doc__.split("\n")[0], "minutes": MINUTES, "rate": RATE,
           "check1_enrichment_output_proxies": c1, "check2_window_pulls": c2,
           "check3_kev_lag": check3(nvd, kev_json), "check4_threshold": check4(live, epss_dir, kev_json)}
    (ROOT / "data/processed/brief_checks.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main(*sys.argv[1:4])
