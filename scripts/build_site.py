"""
build_site.py — render the scorecard page from processed data.

Reads  data/processed/summary.json; data/processed/cves_sample.csv only as a cross-check, when it is from the
       same pull (it is git-ignored, so it lags after a weekly bot commit)
Fills  site/template.html  ({{token}} placeholders)
Writes site/scorecard.html and site/data/summary.json (the front page, site/index.html, is the 3D story;
       it is hand-written and reads site/data/*.json at runtime)

Why render at build time: the page is then correct with JavaScript off, prints as a
report, and every number on it traces to one JSON file produced by fetch_sample.py.
The build fails loudly if a token has no value, so the page never ships a placeholder.

Usage:
  python scripts/build_site.py
"""

import json
import os
import re
import shutil
import sys
from datetime import datetime, timezone
from html import escape
from pathlib import Path

import pandas as pd

import cost_model as cm   # the re-check cost rule; site/cost.js mirrors it

ROOT = Path(__file__).resolve().parent.parent
PROCESSED = ROOT / "data" / "processed"
SITE = ROOT / "site"
STALE_AFTER_DAYS = 10
# The date a definition on the page last changed, not the pull date (until Nov 9, 2026 the page printed the
# pull date, so the "freeze" moved every week). When a definition changes, move this date and add the change
# to the "Changes" paragraph under Definitions in site/template.html.
DEFINITIONS_FROZEN = "2026-12-07"
BRIEF_PULL = "2026-11-07"     # the pull the policy brief cites; kept as site/snapshots/<pull>/
DEFINITIONS_VERSION = 3   # v1 Nov 7, v2 Nov 8-9, v3 Dec 7, 2026; a change to any definition takes a new number


def fmt_int(n):
    return f"{int(n):,}"


def wilson(x, n, z=1.96):
    """95% Wilson score interval for x of n, as whole percentages (low, high)."""
    if not n:
        return None
    p = x / n
    mid = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / (1 + z * z / n)
    return round(100 * max(0, mid - half)), round(100 * min(1, mid + half))


def ci_text(x, n):
    w = wilson(x, n)
    return f"95% interval {w[0]}% to {w[1]}%" if w else "no listings to score"


def fmt_pct(x, digits=1):
    return "n/a" if x is None else f"{x:.{digits}f}%"


def fmt_date(iso):
    return datetime.fromisoformat(iso).strftime("%B %d, %Y").replace(" 0", " ")


def short_date(iso):
    d = datetime.fromisoformat(iso)
    return f"{d:%b} {d.day}"


def load_dotenv(path=ROOT / ".env"):
    """Read KEY=value lines from .env into the environment without overriding what is already set."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def status_rows(statuses):
    """One table row per NVD status, display label first, API value in a muted span.
    data-label attributes let the stylesheet stack each row into labelled lines on narrow screens."""
    rows = []
    for s in statuses:
        rows.append(
            "<tr>"
            f"<th scope=\"row\">{escape(s['label'])} <span class=\"api\">API: {escape(s['api_status'])}</span></th>"
            f"<td class=\"num\" data-label=\"CVEs\">{fmt_int(s['count'])}</td>"
            f"<td class=\"num\" data-label=\"Share\">{fmt_pct(s['pct_of_live'])}</td>"
            f"<td class=\"num\" data-label=\"With CPE\">{fmt_pct(s['pct_with_cpe'])}</td>"
            f"<td class=\"num\" data-label=\"CNA names a product\">{fmt_pct(s['pct_cna_names_product'])}</td>"
            "</tr>"
        )
    return "\n".join(rows)


def kev_lag_figure(lag):
    """Section 2 chart, its text alternative, the caption's date note, and the highlight sentence,
    all from data/processed/kev_lag.json (scripts/kev_lag.py). Nothing here is typed by hand.

    The longest bar is always 300 px, so a rise can't run off the chart. The sentence lists the
    medians without a trend verb, so a rebuild can't make it claim a rise the data no longer shows."""
    years = sorted(lag["by_year"])
    through = datetime.fromisoformat(lag["through"])
    partial = years[-1] == str(through.year)            # the current year is incomplete
    med = {y: lag["by_year"][y]["median_days"] for y in years}
    days = lambda d: f"{d:g} day" + ("" if d == 1 else "s")
    through_md = f"{through:%B} {through.day}"
    label = lambda y: f"{y} to {through_md}" if (partial and y == years[-1]) else y

    step, top, bar_h, x0, longest = 38, 20, 24, 60, 300
    scale = longest / max(max(med.values()), 1)
    axis_end = 12 + step * len(years) + 2
    labels, bars = [], []
    for i, y in enumerate(years):
        w = round(med[y] * scale)
        labels.append(f'<text x="0" y="{top + 16 + step * i}">{y}</text>')
        bars.append(f'            <rect class="bar" x="{x0}" y="{top + step * i}" width="{w}" height="{bar_h}"/>'
                    f'<text class="val" x="{x0 + w + 8}" y="{top + 17 + step * i}">{days(med[y])}</text>')
    desc = " ".join(f"{label(y)}: {days(med[y])}." for y in years)
    svg = "\n".join([
        f'          <svg viewBox="0 0 560 {axis_end + 24}" role="img" aria-labelledby="chart-title chart-desc">',
        '            <title id="chart-title">Median CVE-to-KEV lag by year</title>',
        f'            <desc id="chart-desc">{desc} Computed by NVD Watch from the CISA KEV feed and NVD publication dates.</desc>',
        '            <g class="lbl">',
        "              " + "".join(labels),
        "            </g>",
        f'            <line class="axis" x1="{x0}" y1="12" x2="{x0}" y2="{axis_end}"/>',
        *bars,
        "          </svg>",
    ])

    parts = [f"{days(med[years[0]])} in {years[0]}"] + [f"{med[y]:g} in {y}" for y in years[1:]]
    if partial:
        parts[-1] = f"{med[years[-1]]:g} so far in {years[-1]}"
    listed = parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + ", and " + parts[-1]
    sentence = f"By our count, the median lag from CVE publication to a KEV listing was {listed}."
    y1 = years[-1]
    earlier = ", ".join(f"{med[y]:g} in {y}" for y in years[:-1])
    lede = (f"That listing took a median of {days(med[y1])} from publication {'so far in' if partial else 'in'} {y1}"
            + (f" ({earlier})" if earlier else "") + ", and it comes after attacks have begun.")
    note = f"{years[-1]} is through {through_md}." if partial else ""
    old = lag.get("by_year_published_2022_plus")
    if not old:
        sys.exit("kev_lag.json has no by_year_published_2022_plus; re-run scripts/kev_lag.py")
    olds = [f"{old[y]['median_days']:g}" for y in sorted(old)]
    note += (f" Counting every CVE published since 2022, the rule this chart used until December 7, 2026, "
             f"the medians are {', '.join(olds[:-1])} and {olds[-1]} days: that rule admits older CVEs each year, "
             f"which lifts the median.")
    return svg, sentence, note.strip(), lede


def kev_lag_in_window(k):
    """Median days from NVD publication to KEV listing for KEV CVEs published in the window.
    k: rows with `published` and `kev_date_added` (the CSV's in_kev rows, or kev_enrichment.json's sample rows)."""
    if k.empty:
        return None, 0
    pub = pd.to_datetime(k["published"].str[:10])
    added = pd.to_datetime(k["kev_date_added"])
    lag = (added - pub).dt.days
    return float(lag.median()), int(len(lag))


def kev_tokens(ke):
    """Every count and sentence the page prints about KEV listings, from kev_enrichment.json.

    Generated here, not typed into the template, so a weekly rebuild cannot leave a claim about NIST's speed
    false. scripts/check_kev_cases.py tests the wording case by case. "listed" = every CVE added to KEV in
    the window, whatever its publication date."""
    kl = ke["listed_in_window"]
    no_cpe = [r for r in ke["rows"] if not r["first_cpe"]]
    pending_note = (
        "" if not no_cpe else
        " " + "; ".join(f"{r['cve_id']} (listed {fmt_date(r['kev_date_added'])})" for r in no_cpe)
        + (" has" if len(no_cpe) == 1 else " have") + " no CPE yet."
    )

    # The goal (metric 4). A listed CVE with no CPE is pending, neither a hit nor a miss, until more than one
    # business day has passed; then it is a miss (overdue_without_cpe; files from before Nov 10, 2026 lack it).
    overdue = kl.get("overdue_without_cpe", 0)
    missed = kl["with_cpe_now"] - kl["within_one_business_day"] + overdue
    resolved = kl["with_cpe_now"] + overdue
    pending = kl["kev_cves"] - resolved
    met, total = fmt_int(kl["within_one_business_day"]), fmt_int(kl["kev_cves"])
    goal = f"{met} of {fmt_int(resolved)} resolved, {fmt_int(pending)} pending" if pending else f"{met} of {total}"
    if overdue:
        goal_sentence = (f"{met} of {total} had CPE within one business day; {fmt_int(overdue)} still had none "
                         "after more than one business day"
                         + (f" ({fmt_int(pending)} more still pending)" if pending else ""))
    elif pending:
        goal_sentence = (f"{met} of the {fmt_int(kl['with_cpe_now'])} with CPE so far had it within one business day "
                         f"({fmt_int(pending)} still pending)")
    else:
        goal_sentence = f"{goal} had CPE within one business day"
    by_nist = kl["first_cpe_by_nist"]

    # Readiness (metric 1): public before listing and not enriched before the triage. Each of these CVEs had
    # CPE before the listing, got it only afterward, or has none yet.
    after = kl["triage_cpe_only_after_kev"]
    not_yet = kl["triage_public_before_kev"] - kl["triage_cpe_before_kev"] - after
    return {
        "ke_headline": ("Once CISA confirms an attack, NIST moves fast. Before that, it mostly waits." if not missed else
                        "Even after CISA confirms an attack, NIST sometimes misses its own goal."),
        "ke_verdict": ("NIST meets its goal once a CVE is listed. The gap is the wait before the listing." if not missed else
                       f"{fmt_int(missed)} took longer than one business day."),
        "ke_l_goal": goal,
        "ke_l_goal_sentence": goal_sentence,
        "ke_l_nist_clause": (", every first CPE record from NIST" if by_nist == kl["with_cpe_now"] else
                             f"; NIST added the first CPE record for {fmt_int(by_nist)} of the {fmt_int(kl['with_cpe_now'])}"),
        "ke_pending_note": pending_note,
        "ke_l_n": total,
        "ke_l_pub": fmt_int(kl["triage_public_before_kev"]),
        "ke_l_sameday": fmt_int(kl["kev_cves"] - kl["public_before_kev"]),
        "ke_l_pretriage": fmt_int(kl["public_before_kev"] - kl["triage_public_before_kev"]),
        "ke_l_ready": fmt_int(kl["triage_cpe_before_kev"]),
        "ke_l_ready_ci": ci_text(kl["triage_cpe_before_kev"], kl["triage_public_before_kev"]),
        "ke_l_goal_ci": ci_text(kl["within_one_business_day"], resolved),
        "ke_l_after_phrase": f"{'Another' if not_yet else 'The other'} {fmt_int(after)}",
        "ke_l_not_yet": (f" The remaining {fmt_int(not_yet)} {'has' if not_yet == 1 else 'have'} no CPE yet."
                         if not_yet else ""),
        "ke_l_2h": fmt_int(kl["triage_cpe_within_2h_of_kev"]),
        "ke_l_maxwait": fmt_int(kl["max_days_public_without_cpe_until_kev"]),
    }


def cpe_by_age_block():
    """Section 1: share of each publication month's CVEs with CPE within 30 and 60 days of publication.
    From data/processed/redteam_dec7.json (scripts/research/redteam_dec7.py; NVD change history). Measured
    once, not rebuilt weekly; the block states its date."""
    path = PROCESSED / "redteam_dec7.json"
    if not path.exists():
        sys.exit("data/processed/redteam_dec7.json missing; run scripts/research/redteam_dec7.py")
    j = json.loads(path.read_text(encoding="utf-8"))
    rows = j["B_cpe_by_age"]
    month = lambda m: datetime.strptime(m, "%Y-%m").strftime("%B %Y")
    best = max(rows, key=lambda r: r["pct_30d"])
    last = rows[-1]
    trs = "".join(
        f'<tr><th scope="row">{month(r["month"])}</th><td class="num">{fmt_int(r["non_rejected"])}</td>'
        f'<td class="num">{r["pct_30d"]}%</td><td class="num">{str(r["pct_60d"]) + "%" if r["pct_60d"] is not None else "not yet"}</td></tr>'
        for r in rows)
    out = [r["cves_first_given_cpe"] for r in j["C_enrichment_output"]]
    return (
        f'        <p><b>At a fixed age, the share fell by half during 2026.</b> The headline share is a queue snapshot: most CVEs in a '
        f'30-day window are days old, so it swings from week to week. Judged at the same age, {best["pct_30d"]}% of CVEs published in '
        f'{month(best["month"])} had CPE within 30 days of publication, and {last["pct_30d"]}% of those published in {month(last["month"])}. '
        f'NIST first gave CPE to {fmt_int(min(out))} to {fmt_int(max(out))} CVEs a month in 2026, so its output held while volume '
        f'grew (NVD change history to {fmt_date(j["history_through"])}; measured once, not refreshed weekly).</p>\n'
        f'        <table class="data"><caption>Share of non-rejected CVEs with CPE within 30 and 60 days of publication</caption>'
        f'<thead><tr><th scope="col">Published</th><th scope="col" class="num">CVEs</th><th scope="col" class="num">30 days</th>'
        f'<th scope="col" class="num">60 days</th></tr></thead><tbody>{trs}</tbody></table>')


def fill_front_page(summary, lag, rm, ke):
    """Write the front page's numbers into site/index.html, so they show without JavaScript.

    site/story.js fills the same [data-fill] elements at runtime from site/data/*.json; this repeats its
    arithmetic at build time. The page stays hand-written: only the text inside those elements changes."""
    short = lambda iso: f"{datetime.fromisoformat(iso[:10]):%b} {int(iso[8:10])}, {iso[:4]}"
    monthly = [w["requeues"] for w in rm["monthly_flow"]["windows"]]
    est = cm.outputs(max(monthly))
    years = sorted(lag["by_year"])
    kl = ke["listed_in_window"]
    win = summary["window_utc"]
    fills = {
        "week": short(win[1]), "window": f"{short(win[0])} to {short(win[1])}",
        "live": fmt_int(summary["cves_live"]), "with_cpe": fmt_int(summary["with_cpe_live"]),
        "kev": f"{summary['in_kev_with_cpe']} of {summary['in_kev']}",
        "ready": fmt_int(kl["triage_cpe_before_kev"]), "ready_of": fmt_int(kl["triage_public_before_kev"]),
        "goal": f"{kl['within_one_business_day']} of {kl['kev_cves']}",
        "lag_first": f"{lag['by_year'][years[0]]['median_days']:g} days ({years[0]})",
        "lag_last": f"{lag['by_year'][years[-1]]['median_days']:g} days ({years[-1]} to date)",
        "requeue": fmt_int(max(monthly)), "share_peak": est["capacity"], "cost": est["cost"],
        "one_time": fmt_int(rm["one_time_load"][rm["threshold_key"]]),
        "t_pct": f"{round(rm['threshold'] * 100)}%", "requeue_range": f"{min(monthly)} to {max(monthly)}",
        "rq_measured": short(rm["measured_on"]), "pulled": short(summary["pulled_at_utc"]),
    }
    path = SITE / "index.html"
    html = path.read_text(encoding="utf-8")
    used = set(re.findall(r'data-fill="(\w+)"', html))
    if used - set(fills):
        sys.exit(f"site/index.html has data-fill keys the build cannot fill: {', '.join(sorted(used - set(fills)))}")
    html = re.sub(r'(<(\w+)[^>]*\bdata-fill="(\w+)"[^>]*>)[^<]*(</\2>)', lambda m: m.group(1) + fills[m.group(3)] + m.group(4), html)
    html = re.sub(r'(<(\w+)[^>]*\bdata-count="pct_cpe"[^>]*>)[^<]*(</\2>)',
                  lambda m: f"{m.group(1)}{summary['pct_with_cpe_live']:.1f}%{m.group(3)}", html)
    path.write_text(html, encoding="utf-8", newline="")


def write_snapshot(pull):
    """A permanent page for one pull: site/snapshots/<pull>/ with its figures and its two JSON files.

    The brief cites the BRIEF_PULL snapshot, so its numbers stay checkable after the weekly page moves on.
    Built from data/history/<pull>/ only; rebuilding writes the same page."""
    src = ROOT / "data" / "history" / pull
    s = json.loads((src / "summary.json").read_text())
    kl = json.loads((src / "kev_enrichment.json").read_text())["listed_in_window"]
    out = SITE / "snapshots" / pull
    out.mkdir(parents=True, exist_ok=True)
    for f in ("summary.json", "kev_enrichment.json"):
        shutil.copy(src / f, out / f)
    st = {x["api_status"]: x for x in s["statuses"]}
    rows = [
        ("Non-rejected CVEs published in the window", fmt_int(s["cves_live"])),
        ("With CPE", f"{fmt_int(s['with_cpe_live'])} ({s['pct_with_cpe_live']}%)"),
        ("Not Scheduled", f"{fmt_int(st['Deferred']['count'])} ({st['Deferred']['pct_of_live']}%)"),
        ("With any CVSS score", f"{s['pct_with_any_cvss_live']}%"),
        ("CNA names a product", f"{s['pct_cna_names_product_live']}%"),
        ("CNA names a product, no CPE", f"{s['pct_cna_product_but_no_cpe_live']}%"),
        ("KEV additions in the window with CPE within one business day",
         f"{kl['within_one_business_day']} of {kl['kev_cves']} ({ci_text(kl['within_one_business_day'], kl['kev_cves'])})"),
        ("Pre-KEV readiness: public before listing, had CPE before it",
         f"{kl['triage_cpe_before_kev']} of {kl['triage_public_before_kev']} "
         f"({ci_text(kl['triage_cpe_before_kev'], kl['triage_public_before_kev'])})"),
    ]
    w0, w1 = (fmt_date(x[:10]) for x in s["window_utc"])
    body = "\n".join(f'      <tr><th scope="row">{a}</th><td class="num">{b}</td></tr>' for a, b in rows)
    (out / "index.html").write_text(f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NVD Watch · Snapshot of {fmt_date(pull)}</title>
<link rel="stylesheet" href="../../styles.css">
<style>table {{ border-collapse: collapse; margin: 20px 0; }} th, td {{ text-align: left; padding: 8px 16px 8px 0; border-bottom: 1px solid #ddd; font-weight: 400; vertical-align: top; }}</style>
</head>
<body>
<main class="wrap" style="max-width:760px;padding:40px 24px">
  <p class="product">NVD Watch <span>· Snapshot</span></p>
  <h1>Data pulled {fmt_date(pull)}</h1>
  <p>This page does not change. It holds the figures the policy brief cites, for CVEs published {w0} to {w1}, under definitions version {DEFINITIONS_VERSION}. The <a href="../../scorecard.html">scorecard</a> shows the current week; its figures differ.</p>
  <table>
    <tbody>
{body}
    </tbody>
  </table>
  <p class="note">Intervals are 95% Wilson score intervals. Files: <a href="summary.json">summary.json</a>, <a href="kev_enrichment.json">kev_enrichment.json</a> (one row per KEV CVE). Method and definitions: the <a href="../../scorecard.html#definitions">scorecard</a>. Code: <a href="https://github.com/daviswk/nvd-watch">github.com/daviswk/nvd-watch</a>.</p>
</main>
</body>
</html>
""", encoding="utf-8")


def load_csv_if_current(summary):
    """The per-CVE CSV, or None if it is missing or from another pull.

    The weekly workflow commits summary.json but cves_sample.csv is git-ignored, so after a bot commit the
    local CSV belongs to an older pull. It matches this summary only if it has the same number of CVEs and
    every publication date falls inside summary.json's window."""
    path = PROCESSED / "cves_sample.csv"
    if not path.exists():
        print("WARNING: data/processed/cves_sample.csv not found; skipping the CSV cross-check.")
        return None
    df = pd.read_csv(path)
    start, end = (pd.Timestamp(w).tz_localize(None) for w in summary["window_utc"])
    pub = pd.to_datetime(df["published"])
    if len(df) != summary["cves_in_window"] or pub.min() < start or pub.max() > end:
        print(f"WARNING: cves_sample.csv is from another pull ({len(df):,} CVEs published {pub.min():%Y-%m-%d} to "
              f"{pub.max():%Y-%m-%d}; summary.json has {summary['cves_in_window']:,}, window "
              f"{start:%Y-%m-%d} to {end:%Y-%m-%d}, pulled {summary['pulled_at_utc'][:16]} UTC). Skipping the CSV "
              "cross-check; KEV lag in the window comes from kev_enrichment.json. Run fetch_sample.py to refresh it.")
        return None
    return df


def main():
    load_dotenv()
    summary = json.loads((PROCESSED / "summary.json").read_text())
    df = load_csv_if_current(summary)   # None when the local CSV lags a bot commit of summary.json

    pulled = datetime.fromisoformat(summary["pulled_at_utc"])
    age_days = (datetime.now(timezone.utc) - pulled).days
    window_start, window_end = summary["window_utc"]
    by_status = {s["api_status"]: s for s in summary["statuses"]}
    deferred = by_status.get("Deferred", {"count": 0, "pct_of_live": 0})
    awaiting = by_status.get("Awaiting Analysis", {"count": 0, "pct_of_live": 0})
    enriched = by_status.get("Analyzed", {"count": 0})
    tiers = summary["epss_without_cpe_not_kev"]
    tte = summary["time_to_enrichment"]
    # Counted by the pipeline, never back-derived from a rounded percentage. The CSV count is a cross-check,
    # run only when the CSV is from the same pull as summary.json.
    n_cpe_live = int(summary["with_cpe_live"])
    if df is not None:
        live = df[df["vuln_status"] != "Rejected"]
        if n_cpe_live != int(live["has_cpe"].sum()):
            sys.exit(f"summary.json with_cpe_live={n_cpe_live} disagrees with the CSV ({int(live['has_cpe'].sum())}); re-run fetch_sample.py")

    # Canonical URL for the static citation (JS-off and print). Set SITE_URL in .env or the environment
    # once the page is deployed; until then the citation carries no URL rather than a placeholder.
    # The citation names the scorecard page itself, not the site root (the root is the 3D story).
    site_url = os.environ.get("SITE_URL", "").strip()
    cite_url = site_url.rstrip("/") + "/scorecard.html" if site_url else ""
    site_url_line = f' Available at <a href="{escape(cite_url)}">{escape(cite_url)}</a>.' if cite_url else ""

    # Re-check volume, measured once from the whole NVD stock (scripts/research/recheck_volume.py plus an
    # NVD change-history check; see docs/research/notes/open_items_recheck_volume.md). Not rebuilt weekly,
    # so the page dates it. The simulator default is the highest month observed.
    fl = summary.get("floodline")   # still used for the score-maturation paragraph in section 2
    rm_path = PROCESSED / "recheck_measured.json"
    if not rm_path.exists():
        sys.exit("data/processed/recheck_measured.json missing; see docs/research/notes/open_items_recheck_volume.md")
    rm = json.loads(rm_path.read_text())
    monthly = [w["requeues"] for w in rm["monthly_flow"]["windows"]]
    rq_lo, rq_hi = min(monthly), max(monthly)
    t_pct = f"{cm.half_up(100 * rm['threshold'])}%"     # the rule's threshold (EPSS 0.05 since Nov 8)
    one_time = rm["one_time_load"][rm["threshold_key"]]
    win = rm["monthly_flow"]["windows"]
    monthly_10 = [w["requeues"] for w in rm["monthly_flow_0_10"]["windows"]]   # shown for comparison
    old_n, old_of = rm["monthly_flow"]["published_over_90_days_before_crossing"]
    requeue_default = rq_hi
    requeue_source = (
        f"we counted it from the whole NVD stock on {fmt_date(rm['measured_on'])}. Of the "
        f"{fmt_int(rm['stock']['total'])} CVEs without CPE in Not Scheduled, Awaiting Enrichment or Received, none "
        f"in KEV, {fmt_int(one_time)} already score EPSS {t_pct} or higher: a one-time load. After that, "
        f"{rq_lo} to {rq_hi} a month crossed {t_pct} before they had CPE, in four 30-day windows from "
        f"{fmt_date(win[0]['from'])} to {fmt_date(win[-1]['to'])} (NVD change history included). {old_n} of the "
        f"{old_of} that were still without CPE had been published more than 90 days before crossing. "
        f"The default below is the highest month. The count covers five months under one EPSS model (v5, from June 15, 2026)."
    )

    # Orphaned CVEs (scripts/research/osv_orphans.py): no CPE and no open package advisory in OSV.
    # A research run over ~3 GB of OSV exports, not part of the weekly pull, so it is shown only while it
    # describes the same window as summary.json; after a new pull the row and its paragraph drop out.
    orphan_row = orphan_para = orphan_foot = osv_source_li = ""
    op_path = PROCESSED / "osv_orphans.json"
    if op_path.exists():
        op = json.loads(op_path.read_text())
        if op["window"] == f"{window_start[:10]} to {window_end[:10]}":
            o, nc = op["orphans"], op["without_cpe"]
            orphan_row = (
                "<tr class=\"sub\">"
                "<th scope=\"row\">No CPE and no open package advisory <span class=\"api\">All statuses; "
                f"OSV, {short_date(op['run_date'])}</span></th>"
                f"<td class=\"num\" data-label=\"CVEs\">{fmt_int(o['n'])}</td>"
                f"<td class=\"num\" data-label=\"Share\">{fmt_pct(o['pct_of_live'])}</td>"
                "<td class=\"num\" data-label=\"With CPE\">0%</td>"
                f"<td class=\"num\" data-label=\"CNA names a product\">{fmt_pct(o['pct_cna_names_product'])}</td>"
                "</tr>"
            )
            ns = op["without_cpe_by_status"].get("Deferred")
            orphan_foot = (' "No open package advisory": no advisory in any package ecosystem that OSV aggregates '
                           "(GitHub, PyPI, npm, Go, Debian, Ubuntu, Red Hat and others) lists the CVE, so neither CPE nor "
                           "a package name lets a scanner match it.")
            orphan_para = (
                "<p><b>Package advisories fill only part of the gap.</b> Of the "
                f"{fmt_int(nc['n'])} CVEs without CPE, {fmt_int(nc['language'])} appear in an open-source package "
                f"advisory (npm, PyPI, Go and others) and {fmt_int(nc['distro'])} only in Linux distribution "
                f"advisories, as OSV aggregates them. The other {fmt_int(nc['none'])} ({fmt_pct(nc['pct_none'])}) "
                "have neither, so a scanner has no CPE and no package name to match on"
                + (f"; among Not Scheduled CVEs the share is {fmt_pct(ns['pct_none'])}" if ns else "")
                + ". They are mostly enterprise products, WordPress components and small open-source projects. "
                "<span class=\"note\">Open advisories only; vendor bulletins are not counted, and the share falls "
                "as late advisories arrive. Data: <a href=\"data/osv_orphans.json\">osv_orphans.json</a>.</span></p>"
            )
            osv_source_li = (
                "      <li>OSV.dev (Google), <a href=\"https://google.github.io/osv.dev/data/\">open-source "
                "vulnerability database exports</a>, all package ecosystems except GIT, downloaded "
                f"{fmt_date(op['run_date'])}. The section 1 orphan count is ours "
                "(<a href=\"data/osv_orphans.json\">osv_orphans.json</a>).</li>"
            )
            (SITE / "data").mkdir(exist_ok=True)
            shutil.copy(op_path, SITE / "data" / "osv_orphans.json")
        else:
            print(f"note: osv_orphans.json is for {op['window']}, not this pull; orphan row left out", file=sys.stderr)
    if not orphan_row:
        # Don't publish a file the page no longer uses or cites.
        (SITE / "data" / "osv_orphans.json").unlink(missing_ok=True)

    # Every figure and sentence of the estimate comes from cost_model; site/cost.js recomputes the
    # same strings in the browser from the model written into the page.
    sim = cm.outputs(requeue_default, one_time=one_time)
    once_lo = cm.outputs(0, minutes=min(cm.MINUTES), one_time=one_time)["once"]
    once_hi = cm.outputs(0, minutes=max(cm.MINUTES), one_time=one_time)["once"]
    rq_window_rows = "\n".join(
        "<tr>"
        f"<th scope=\"row\">{short_date(w['from'])} to {short_date(w['to'])}</th>"
        f"<td class=\"num\" data-label=\"Still no CPE\">{w['stock_crossers']}</td>"
        f"<td class=\"num\" data-label=\"Got CPE later\">{w['enriched_after_crossing']}</td>"
        f"<td class=\"num\" data-label=\"Re-queues\"><b>{w['requeues']}</b></td>"
        "</tr>"
        for w in win
    )

    # Section 2 chart and the highlight's lag sentence (scripts/kev_lag.py).
    lag_path = PROCESSED / "kev_lag.json"
    if not lag_path.exists():
        sys.exit("data/processed/kev_lag.json missing; run scripts/kev_lag.py before build_site.py")
    lag = json.loads(lag_path.read_text())
    kev_lag_svg, kev_lag_sentence, kev_lag_through_note, kev_lag_lede = kev_lag_figure(lag)

    # Legacy share (scripts/kev_lag.py): of each year's KEV additions, the share NVD published 4+ years
    # before the listing. Latest year in full, earlier years for comparison, no trend verb.
    ly = lag.get("legacy_by_year")
    if not ly:
        sys.exit("kev_lag.json has no legacy_by_year; re-run scripts/kev_lag.py")
    ly_years = sorted(ly)
    last = ly[ly_years[-1]]
    legacy_sentence = (
        f"<b>Old flaws are still being exploited.</b> Of the {fmt_int(last['n'])} CVEs CISA added to KEV in "
        f"{ly_years[-1]} through {fmt_date(lag['through'])}, {last['published_4y_before']} "
        f"({fmt_pct(last['pct'])}) had been published four or more years before the listing ("
        + "; ".join(f"{y}: {fmt_pct(ly[y]['pct'])}" for y in ly_years[:-1])
        + "). <span class=\"note\">CVE age, not code age: see Definitions. Data: "
        "<a href=\"data/kev_lag.json\">kev_lag.json</a>.</span>"
    )

    # Readiness (metric 1) and the KEV goal (metric 4), from NVD change history (scripts/kev_enrichment.py).
    # "When defenders need it" = by the day CISA confirms exploitation (KEV listing).
    ke_path = PROCESSED / "kev_enrichment.json"
    if not ke_path.exists():
        sys.exit("data/processed/kev_enrichment.json missing; run scripts/kev_enrichment.py after fetch_sample.py")
    ke = json.loads(ke_path.read_text())
    if ke["kev_cves"] != summary["in_kev"]:
        sys.exit(f"kev_enrichment.json covers {ke['kev_cves']} KEV CVEs, summary.json has {summary['in_kev']}; re-run kev_enrichment.py")
    # The count alone cannot tell two pulls apart (it was 18 in each of the first three), so compare the window too.
    if ke.get("window") != [window_start[:10], window_end[:10]]:
        sys.exit(f"kev_enrichment.json is for {ke.get('window')}, summary.json for {window_start[:10]} to "
                 f"{window_end[:10]}; re-run kev_enrichment.py")
    # KEV lag for CVEs published in the window: from the CSV when it is current, else from kev_enrichment.json's
    # sample rows (same CVEs, same publication and KEV dates; committed by the weekly workflow).
    kev_rows = (df[df["in_kev"]] if df is not None
                else pd.DataFrame([r for r in ke["rows"] if r["in_sample"]], columns=["published", "kev_date_added"]))
    kev_lag_median, kev_lag_n = kev_lag_in_window(kev_rows)

    # "No score yet" belongs to the same group as the EPSS tiers. Summaries pulled before Nov 10, 2026 only have
    # a count over every record (Rejected ones never get a score), so the sentence says what that count covers.
    if "unscored" in tiers:
        epss_unscored_clause = f"{fmt_int(tiers['unscored'])} had no score yet"
    else:
        epss_unscored_clause = (f"{fmt_int(summary['epss_missing_or_zero'])} of the {fmt_int(summary['cves_in_window'])} "
                                "records in the window, Rejected ones included, had no score yet")

    stale_notice = ""
    if age_days > STALE_AFTER_DAYS:
        stale_notice = (
            f"<p class=\"notice\" role=\"status\">This page was last rebuilt from data pulled on "
            f"{fmt_date(summary['pulled_at_utc'])}, {age_days} days ago. Figures may be out of date.</p>"
        )

    values = {
        "week_ending": fmt_date(window_end),
        "window_start": fmt_date(window_start),
        "window_end": fmt_date(window_end),
        "pulled_at": pulled.strftime("%Y-%m-%d %H:%M UTC"),
        "pulled_date": pulled.strftime("%Y-%m-%d"),
        "build_year": str(datetime.now(timezone.utc).year),
        "n_total": fmt_int(summary["cves_in_window"]),
        "n_rejected": fmt_int(summary["rejected"]),
        "n_live": fmt_int(summary["cves_live"]),
        "n_cpe_live": fmt_int(n_cpe_live),
        "pct_cpe_live": fmt_pct(summary["pct_with_cpe_live"]),
        "pct_cpe_live_num": f"{summary['pct_with_cpe_live']:.1f}",
        "pct_nist_cvss_live": fmt_pct(summary["pct_with_nist_cvss_live"]),
        "pct_any_cvss_live": fmt_pct(summary["pct_with_any_cvss_live"]),
        "pct_cna_cvss_live": fmt_pct(summary["pct_with_cna_cvss_live"]),   # added Nov 7; older summaries lack it
        "pct_cna_live": fmt_pct(summary["pct_cna_names_product_live"]),
        "pct_cna_no_cpe_live": fmt_pct(summary["pct_cna_product_but_no_cpe_live"]),
        "kev_n": fmt_int(summary["in_kev"]),
        "kev_with_cpe": fmt_int(summary["in_kev_with_cpe"]),
        "pct_cpe_if_in_kev": fmt_pct(summary["pct_cpe_if_in_kev"], 0),
        "pct_cpe_if_not_in_kev": fmt_pct(summary["pct_cpe_if_not_in_kev"]),
        "kev_lag_median": "n/a" if kev_lag_median is None else f"{kev_lag_median:g}",
        "kev_lag_n": fmt_int(kev_lag_n),
        "epss_ge_010": fmt_int(tiers["ge_0.10"]),
        "epss_ge_005": fmt_int(tiers["ge_0.05"]),
        "epss_ge_001": fmt_int(tiers["ge_0.01"]),
        "epss_unscored_clause": epss_unscored_clause,
        "definitions_frozen": fmt_date(DEFINITIONS_FROZEN),
        "definitions_version": str(DEFINITIONS_VERSION),
        "tte_median": "n/a" if tte["median_days"] is None else f"{tte['median_days']:g}",
        "tte_p90": "n/a" if tte["p90_days"] is None else f"{tte['p90_days']:g}",
        "tte_n": fmt_int(tte["n"]),
        "not_scheduled_n": fmt_int(deferred["count"]),
        "not_scheduled_pct": fmt_pct(deferred["pct_of_live"]),
        "awaiting_n": fmt_int(awaiting["count"]),
        "awaiting_pct": fmt_pct(awaiting["pct_of_live"]),
        "enriched_n": fmt_int(enriched["count"]),
        "status_rows": status_rows(summary["statuses"]),
        "orphan_row": orphan_row,
        "orphan_para": orphan_para,
        "orphan_foot": orphan_foot,
        "stale_notice": stale_notice,
        "site_url_line": site_url_line,
        "requeue_default": fmt_int(requeue_default),
        "requeue_default_num": str(requeue_default),
        "requeue_source": requeue_source,
        "rq_lo": str(rq_lo),
        "rq_hi": str(rq_hi),
        "rq_one_time": fmt_int(one_time),
        "rq_one_time_share": f"{cm.half_up(100 * one_time / cm.CAPACITY_PER_MONTH)}%",
        "rq_one_time_cost": f"{once_lo} to {once_hi}",
        "rq_measured_on": fmt_date(rm["measured_on"]),
        "rq_one_time_num": str(one_time),
        "rq_window_rows": rq_window_rows,
        "sim_once": sim["once"],
        "rq_t_pct": t_pct,
        "rq_one_time_10": fmt_int(rm["one_time_load"]["t_0_10"]),
        "rq_lo_10": str(min(monthly_10)),
        "rq_hi_10": str(max(monthly_10)),
        "rq_one_time_01": fmt_int(rm["one_time_load"]["t_0_01"]),
        "fl_share10": f"{fl['share_cross10_day30_pct']:g}%" if fl else "n/a",
        "fl_share50": f"{fl['share_cross50_day30_pct']:g}%" if fl else "n/a",
        "fl_cross10_day0": fmt_int(fl["cross10_day0"]) if fl else "n/a",
        "fl_cross10_day7": fmt_int(fl["cross10_day7"]) if fl else "n/a",
        "fl_cross10_day30": fmt_int(fl["cross10_day30"]) if fl else "n/a",
        "fl_n": fmt_int(fl["cves_with_30d_score"]) if fl else "n/a",
        "fl_generated": fmt_date(fl["generated"]) if fl else "n/a",
        "sim_hours": sim["hours"],
        "sim_capacity": sim["capacity"],
        "sim_cost": sim["cost"],
        "sim_low_high": sim["low_high"],
        "sim_offset": sim["offset"],
        "sim_sentence": sim["sentence"],
        "cost_model_json": cm.page_json(),
        "cm_capacity": cm.num(cm.CAPACITY_PER_MONTH),
        "cm_oig_short": cm.money(cm.OIG_PER_YEAR),
        "cm_oig_full": f"${cm.num(cm.OIG_PER_YEAR)}",
        "cm_rate": str(cm.RATE),
        "cm_minutes_lo": str(min(cm.MINUTES)),
        "cm_minutes_hi": str(max(cm.MINUTES)),
        "cm_minutes_radios": "\n".join(
            f'                <label><input type="radio" name="minutes" value="{m}"'
            f'{" checked" if m == cm.DEFAULT_MINUTES else ""}><span>{m}</span></label>' for m in cm.MINUTES),
        "osv_source_li": osv_source_li,
        **kev_tokens(ke),   # readiness (metric 1) and the KEV goal (metric 4): counts and sentences
        "kev_lag_svg": kev_lag_svg,
        "kev_lag_sentence": kev_lag_sentence,
        "kev_lag_lede": kev_lag_lede,
        "cpe_by_age_block": cpe_by_age_block(),
        "legacy_sentence": legacy_sentence,
        "kev_lag_through_note": kev_lag_through_note,
    }

    template = (SITE / "template.html").read_text(encoding="utf-8")
    missing = sorted(set(re.findall(r"{{(\w+)}}", template)) - set(values))
    if missing:
        sys.exit(f"template tokens with no value: {', '.join(missing)}")
    html = re.sub(r"{{(\w+)}}", lambda m: values[m.group(1)], template)
    (SITE / "scorecard.html").write_text(html, encoding="utf-8")

    (SITE / "data").mkdir(exist_ok=True)
    shutil.copy(PROCESSED / "summary.json", SITE / "data" / "summary.json")
    shutil.copy(lag_path, SITE / "data" / "kev_lag.json")   # also read by the story page
    (SITE / "data" / "cost_model.json").write_text(json.dumps(cm.MODEL, indent=2))   # read by story.js
    shutil.copy(ke_path, SITE / "data" / "kev_enrichment.json")   # the per-CVE evidence behind metrics 1 and 4
    shutil.copy(rm_path, SITE / "data" / "recheck_measured.json")  # read by the story page
    fill_front_page(summary, lag, rm, ke)
    write_snapshot(BRIEF_PULL)

    # Keep each pull's figures, keyed by pull date, so week-to-week stability can be checked
    # (scripts/stability.py). Rebuilding from the same pull overwrites the same folder.
    hist = ROOT / "data" / "history" / pulled.strftime("%Y-%m-%d")
    hist.mkdir(parents=True, exist_ok=True)
    shutil.copy(PROCESSED / "summary.json", hist / "summary.json")
    shutil.copy(ke_path, hist / "kev_enrichment.json")
    print(f"wrote site/scorecard.html from data pulled {values['pulled_at']} ({values['n_total']} CVEs)")


if __name__ == "__main__":
    main()
