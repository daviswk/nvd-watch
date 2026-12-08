"""redteam_dec7.py — measurements for the Dec 7 red team. Research script, not part of the site build.

  A. First-CPE dates: every "Initial Analysis" event of 2026 in the NVD change history that added CPE
     (same rule as kev_enrichment.is_cpe_event), fetched by change date and cached in
     data/raw/initial_analysis_2026.json. Check: share of 2026 CVEs with CPE in the feeds that have one.
  B. Fixed-age coverage: share of each publication month's non-rejected CVEs with CPE within 30 and
     within 60 days of publication. Unlike the 30-day window share, every CVE is judged at the same age.
  C. Enrichment output: CPE-adding Initial Analysis events per calendar month (replaces the proxy in
     brief_checks check 1).
  D. Does EPSS move when CPE arrives? Within-CVE: change in EPSS over the 7 days before first CPE
     against the 7 days after, for CVEs at least 15 days old at enrichment. Plus a cross-section
     (confounded: NIST enriches what it prioritises).
  E. Backtest of the re-check rule at EPSS 0.05: CVEs without CPE and outside KEV when they first
     crossed (Jul 10 - Nov 6), and the Nov 7 one-time load, followed to the current KEV catalog and to
     CISA Vulnrichment's SSVC "Exploitation" value (cvelist snapshot). Base rate: the whole stock.
  F. CPE already in the CVE record (CNA `affected[].cpes`, CISA-ADP `affected[].cpes`) for CVEs
     without NVD CPE: the 30-day window and the whole stock.
  G. Who published the 2026 volume rise: non-rejected CVEs by month and by source, January to October.

Usage: python -I scripts/research/redteam_dec7.py NVD_DIR EPSS_DIR CVES_ZIP
Writes data/processed/redteam_dec7.json. Fetches the NVD change history (once) and the current KEV file.
"""
import json
import os
import statistics
import sys
import time
import zipfile
from collections import Counter, defaultdict
from datetime import date, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from brief_checks import STOCK, V5_START, WINDOWS, read_epss  # noqa: E402
from fetch_sample import fetch_kev, get_with_retry, load_dotenv  # noqa: E402
from kev_enrichment import HISTORY_URL, is_cpe_event  # noqa: E402

import gzip  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
CACHE = ROOT / "data" / "raw" / "initial_analysis_2026.json"
RANGES = [("2026-01-01", "2026-04-30"), ("2026-05-01", "2026-08-28"), ("2026-08-29", "2026-12-06")]
HISTORY_END = date(2026, 12, 6)
SNAPSHOT = date(2026, 11, 7)          # the local feeds and the last local EPSS file
T = 0.05
CISA_ADP = "134c704f-9b21-4f2e-91b3-4a467353bcc0"


def fetch_first_cpe():
    if CACHE.exists():
        return json.loads(CACHE.read_text())
    load_dotenv()
    key = os.environ.get("NVD_API_KEY")
    headers = {"apiKey": key} if key else {}
    first, events = {}, 0
    for a, b in RANGES:
        start = 0
        while True:
            r = get_with_retry(HISTORY_URL, headers=headers, params={
                "changeStartDate": a + "T00:00:00.000Z", "changeEndDate": b + "T23:59:59.999Z",
                "eventName": "Initial Analysis", "resultsPerPage": 5000, "startIndex": start})
            j = r.json()
            for c in j.get("cveChanges", []):
                e = c["change"]
                events += 1
                if is_cpe_event(e) and e["created"] < first.get(e["cveId"], "9"):
                    first[e["cveId"]] = e["created"]
            start += j["resultsPerPage"]
            print(f"  {a}..{b}: {min(start, j['totalResults']):,} of {j['totalResults']:,}", file=sys.stderr)
            if start >= j["totalResults"]:
                break
            time.sleep(0.8)
    out = {"ranges": RANGES, "events": events, "first_cpe": first}
    CACHE.write_text(json.dumps(out))
    return out


def load_feeds(nvd_dir):
    rows = {}
    for f in sorted(Path(nvd_dir).glob("nvdcve-2.0-*.json.gz")):
        for v in json.load(gzip.open(f))["vulnerabilities"]:
            c = v["cve"]
            rows[c["id"]] = (c.get("vulnStatus"), date.fromisoformat(c["published"][:10]),
                             bool(c.get("configurations")), c.get("sourceIdentifier"))
    return rows


def pct(a, b):
    return round(100 * a / b, 1) if b else None


def part_b_c(nvd, first):
    months = defaultdict(lambda: [0, 0, 0])
    for cve, (st, pub, _, _) in nvd.items():
        if st == "Rejected" or pub.year != 2026 or pub > date(2026, 10, 31):
            continue
        m = months[pub.strftime("%Y-%m")]
        m[0] += 1
        if cve in first:
            age = (first[cve] - pub).days
            m[1] += age <= 30
            m[2] += age <= 60
    cohorts = []
    for k in sorted(months):
        n, d30, d60 = months[k]
        full60 = k <= "2026-09"          # 60 days have passed for the whole month by Dec 6 only to September
        cohorts.append({"month": k, "non_rejected": n, "cpe_within_30d": d30, "pct_30d": pct(d30, n),
                        "cpe_within_60d": d60 if full60 else None, "pct_60d": pct(d60, n) if full60 else None})
    out = Counter(d.strftime("%Y-%m") for d in first.values())
    return cohorts, [{"month": k, "cves_first_given_cpe": out[k]} for k in sorted(out) if k <= "2026-11"]


def part_a_check(nvd, first):
    have = [c for c, (st, pub, cpe, _) in nvd.items() if cpe and st != "Rejected" and pub.year == 2026]
    hit = sum(1 for c in have if c in first and first[c] <= SNAPSHOT + timedelta(days=1))
    return {"cves_2026_with_cpe_in_feeds": len(have), "with_initial_analysis_cpe_event": hit, "pct": pct(hit, len(have))}


def epss_series(epss_dir, want):
    """{date: {cve: score}} for the CVEs in `want`, plus first-crossing dates at T for every CVE."""
    files = sorted((date.fromisoformat(f.name[12:22]), f) for f in Path(epss_dir).glob("epss_scores-2026-*.csv.gz"))
    files = [(d, f) for d, f in files if d >= V5_START]
    series, cross, latest = {}, {}, {}
    for d, f in files:
        latest = read_epss(f)
        series[d] = {c: latest[c] for c in want if c in latest}
        for c, s in latest.items():
            if s >= T and c not in cross:
                cross[c] = d
    return series, cross, latest, files[0][0], files[-1][0]


def part_d(nvd, first, series, latest, d0, d1):
    rows = []
    for cve, d in first.items():
        if cve not in nvd or (d - nvd[cve][1]).days < 15:
            continue
        a, b, c = d - timedelta(days=8), d - timedelta(days=1), d + timedelta(days=7)
        if a < d0 or c > d1:
            continue
        try:
            rows.append((series[a][cve], series[b][cve], series[c][cve]))
        except KeyError:
            continue
    pre = [b - a for a, b, _ in rows]
    post = [c - b for _, b, c in rows]
    moved = lambda xs, k: sum(1 for x in xs if (x >= 0.01 if k > 0 else x <= -0.01))
    within = {
        "rule": "first CPE at age >= 15 days; EPSS at day-8, day-1 and day+7 around the first-CPE date",
        "n": len(rows),
        "median_epss_day_before": round(statistics.median(b for _, b, _ in rows), 5) if rows else None,
        "median_change_7d_before": round(statistics.median(pre), 5) if rows else None,
        "median_change_7d_after": round(statistics.median(post), 5) if rows else None,
        "mean_change_7d_before": round(statistics.mean(pre), 5) if rows else None,
        "mean_change_7d_after": round(statistics.mean(post), 5) if rows else None,
        "rose_0_01_or_more": {"before": moved(pre, 1), "after": moved(post, 1)},
        "fell_0_01_or_more": {"before": moved(pre, -1), "after": moved(post, -1)},
        "crossed_0_05_upward": {"before": sum(1 for a, b, _ in rows if a < T <= b), "after": sum(1 for _, b, c in rows if b < T <= c)},
    }
    cs = {}
    for cve, (st, pub, cpe, _) in nvd.items():
        if st != "Rejected" and date(2026, 7, 1) <= pub <= date(2026, 9, 30) and cve in latest:
            cs.setdefault(cpe, []).append(latest[cve])
    cross = {("with_cpe" if k else "without_cpe"): {
        "n": len(v), "median_epss": round(statistics.median(v), 5),
        "at_or_above_0_05": sum(1 for s in v if s >= T), "pct_at_or_above_0_05": round(100 * sum(1 for s in v if s >= T) / len(v), 2)}
        for k, v in cs.items()}
    return within, {"rule": f"non-rejected CVEs published Jul 1 - Sep 30, 2026; EPSS and CPE on {SNAPSHOT}; confounded by NIST's priorities", **cross}


def ssvc_and_cpes(cves_zip, want):
    """{cve: (ssvc exploitation, cna has cpes, CISA-ADP has cpes)} from the cvelist snapshot."""
    out = {}
    with zipfile.ZipFile(cves_zip) as z:
        for name in z.namelist():
            cve = name.rsplit("/", 1)[-1][:-5]
            if not name.endswith(".json") or cve not in want:
                continue
            cont = json.loads(z.read(name))["containers"]
            ssvc, adp_cpes = None, False
            for a in cont.get("adp", []):
                if a.get("providerMetadata", {}).get("orgId") != CISA_ADP:
                    continue
                adp_cpes = adp_cpes or any(x.get("cpes") for x in a.get("affected", []))
                for m in a.get("metrics", []):
                    o = m.get("other", {})
                    if o.get("type") == "ssvc":
                        for opt in o.get("content", {}).get("options", []):
                            ssvc = opt.get("Exploitation", ssvc)
            out[cve] = (ssvc, any(x.get("cpes") for x in cont.get("cna", {}).get("affected", [])), adp_cpes)
    return out


def part_e(nvd, first, cross, latest, first_file, kev):
    def no_cpe_at(cve, d):
        st, _, cpe, _ = nvd[cve]
        if not cpe:
            return st in STOCK
        return cve in first and first[cve] >= d        # enriched in 2026, on or after the crossing date
    cands = {c: d for c, d in cross.items()
             if c in nvd and nvd[c][0] != "Rejected" and d != first_file
             and WINDOWS[0][0] <= d <= WINDOWS[-1][1] and no_cpe_at(c, d) and not (c in kev and kev[c] <= d)}
    stock = {c for c, (st, _, cpe, _) in nvd.items() if st in STOCK and not cpe and not (c in kev and kev[c] <= SNAPSHOT)}
    load = {c for c in stock if latest.get(c, 0) >= T}
    return cands, stock, load


def summarise_e(cands, stock, load, kev, first, facts, nvd_pub, latest_scores):
    def group(cves, since=None):
        k = [c for c in cves if c in kev and (since is None or kev[c] > since)]
        return {"n": len(cves), "later_in_kev": len(k), "kev_cves": sorted(k),
                "ssvc_active": sum(1 for c in cves if facts.get(c, (None,))[0] == "active"),
                "ssvc_poc": sum(1 for c in cves if facts.get(c, (None,))[0] == "poc"),
                "ssvc_none": sum(1 for c in cves if facts.get(c, (None,))[0] == "none"),
                "no_ssvc_record": sum(1 for c in cves if facts.get(c, (None,))[0] is None)}
    g = group(list(cands))
    lead = sorted((kev[c] - cands[c]).days for c in g["kev_cves"])
    g["days_crossing_to_kev"] = lead
    g["by_window"] = [{"from": str(a), "to": str(b), "n": sum(1 for d in cands.values() if a <= d <= b),
                       "later_in_kev": sum(1 for c, d in cands.items() if a <= d <= b and c in kev)} for a, b in WINDOWS]
    got = [(first[c] - cands[c]).days for c in cands if c in first]
    g["in_kev_or_ssvc_active"] = sum(1 for c in cands if c in kev or facts.get(c, (None,))[0] == "active")
    g["got_cpe_anyway_by_dec_6"] = len(got)
    g["median_days_crossing_to_cpe"] = statistics.median(got) if got else None
    lo = group(load, since=SNAPSHOT)
    lo["got_cpe_nov_8_to_dec_6"] = sum(1 for c in load if c in first)
    base = [c for c in stock if c in kev]
    forward = []
    for c in sorted(base):          # what did EPSS say the day before each listing? (FIRST API, dated query)
        day = kev[c] - timedelta(days=1)
        r = get_with_retry("https://api.first.org/data/v1/epss", params={"cve": c, "date": str(day)})
        d = r.json().get("data", [])
        score = float(d[0]["epss"]) if d else None
        forward.append({"cve": c, "published": str(nvd_pub[c]), "kev_added": str(kev[c]), "epss_day_before": score,
                        "epss_nov7": latest_scores.get(c), "would_requeue_before_listing": bool(score is not None and score >= T)})
        time.sleep(1)
    return {"threshold": T, "kev_catalog_through": str(max(kev.values())),
            "ssvc_source": "CISA Vulnrichment in the cvelist snapshot of Nov 8, 2026",
            "crossers_without_cpe_jul10_nov6": g, "one_time_load_nov7": lo,
            "base_rate_stock_nov7": {"n": len(stock), "added_to_kev_after_nov7": len(base),
                                     "caught_by_rule_before_listing": sum(f["would_requeue_before_listing"] for f in forward),
                                     "public_under_2_days_at_listing": sum((date.fromisoformat(f["kev_added"]) - date.fromisoformat(f["published"])).days < 2 for f in forward),
                                     "rows": forward}}


def part_f(nvd, stock, facts_fn):
    window = {c for c, (st, pub, cpe, _) in nvd.items()
              if st != "Rejected" and not cpe and date(2026, 10, 8) <= pub <= SNAPSHOT}
    facts = facts_fn(window | stock)
    def count(cves):
        f = [facts[c] for c in cves if c in facts]
        return {"without_nvd_cpe": len(cves), "found_in_cvelist": len(f), "cna_cpes": sum(1 for x in f if x[1]),
                "cisa_adp_cpes": sum(1 for x in f if x[2]), "either": sum(1 for x in f if x[1] or x[2]),
                "pct_either": pct(sum(1 for x in f if x[1] or x[2]), len(f))}
    return {"window_oct8_nov7_feeds": count(window), "stock_nov7": count(stock)}, facts


def part_g(nvd, cves_zip):
    by = defaultdict(Counter)
    for cve, (st, pub, _, src) in nvd.items():
        if st != "Rejected" and pub.year == 2026 and pub <= date(2026, 10, 31):
            by[pub.strftime("%Y-%m")][src] += 1
    jan, octo = by["2026-01"], by["2026-10"]
    rise = sum(octo.values()) - sum(jan.values())
    top = sorted(set(jan) | set(octo), key=lambda s: jan[s] - octo[s])[:8]
    one = {}
    for cve, (st, pub, _, src) in nvd.items():
        if src in top and pub.year == 2026 and src not in one:
            one[src] = cve
    names = {}
    with zipfile.ZipFile(cves_zip) as z:
        idx = {n.rsplit("/", 1)[-1][:-5]: n for n in z.namelist() if n.endswith(".json") and "/2026/" in n}
        for src, cve in one.items():
            if cve in idx:
                names[src] = json.loads(z.read(idx[cve]))["cveMetadata"].get("assignerShortName")
    return {"monthly_non_rejected": {k: sum(v.values()) for k, v in sorted(by.items())},
            "rise_jan_to_oct": rise,
            "top_sources_by_rise": [{"source": s, "name": names.get(s), "jan": jan[s], "oct": octo[s], "rise": octo[s] - jan[s],
                                     "pct_of_rise": pct(octo[s] - jan[s], rise)} for s in top]}


def main(nvd_dir, epss_dir, cves_zip):
    raw = fetch_first_cpe()
    first = {c: date.fromisoformat(t[:10]) for c, t in raw["first_cpe"].items()}
    nvd = load_feeds(nvd_dir)
    kev = {c: date.fromisoformat(d) for c, d in fetch_kev().items() if d}
    cohorts, output = part_b_c(nvd, first)
    series, cross, latest, d0, d1 = epss_series(epss_dir, set(first))
    within, cross_section = part_d(nvd, first, series, latest, d0, d1)
    cands, stock, load = part_e(nvd, first, cross, latest, d0, kev)
    f, facts = part_f(nvd, stock, lambda want: ssvc_and_cpes(cves_zip, want | set(cands)))
    out = {"about": __doc__.split("\n")[0], "run_date": str(date.today()),
           "feeds_snapshot": str(SNAPSHOT), "history_through": str(HISTORY_END),
           "initial_analysis_events_2026": raw["events"], "cves_with_first_cpe_event": len(first),
           "A_check": part_a_check(nvd, first), "B_cpe_by_age": cohorts, "C_enrichment_output": output,
           "D_epss_around_first_cpe": within, "D_cross_section": cross_section,
           "E_backtest": summarise_e(cands, stock, load, kev, first, facts, {c: v[1] for c, v in nvd.items()}, latest),
           "F_cpe_in_cve_record": f, "G_volume_by_source": part_g(nvd, cves_zip)}
    (ROOT / "data/processed/redteam_dec7.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main(*sys.argv[1:4])
