"""cpe_by_age_chart.py — the brief's Figure 1: share of each publication month's CVEs with CPE within
30 days (and 60 days) of publication. Draws data/processed/cpe_by_age.svg from the "B_cpe_by_age" rows of
data/processed/redteam_dec7.json (scripts/research/redteam_dec7.py). No network, no feeds.

Run: python scripts/research/cpe_by_age_chart.py
"""
import json
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INK, LIGHT, RED = "#1d4e5f", "#7fa6b3", "#b5462e"


def main():
    j = json.loads((ROOT / "data/processed/redteam_dec7.json").read_text(encoding="utf-8"))
    rows = j["B_cpe_by_age"]
    w, h, left, top, right = 760, 190, 44, 34, 96
    step = (w - left - right) / (len(rows) - 1)
    x = lambda i: left + i * step
    y = lambda pct: top + h - h * pct / 100
    through = datetime.fromisoformat(j["history_through"])
    p = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{top + h + 52}" viewBox="0 0 {w} {top + h + 52}" '
         'font-family="sans-serif" font-size="11">',
         f'<text x="{left}" y="14" font-size="13">Share of CVEs with CPE within 30 and 60 days of publication, by publication month, 2026</text>']
    for pct in (0, 25, 50, 75, 100):
        p.append(f'<line x1="{left}" x2="{w - right}" y1="{y(pct)}" y2="{y(pct)}" stroke="#ddd"/>'
                 f'<text x="{left - 6}" y="{y(pct) + 4}" text-anchor="end">{pct}%</text>')
    tx = x(3) + step * 14 / 30          # April 15, inside the April-to-May step
    p.append(f'<line x1="{tx}" x2="{tx}" y1="{top}" y2="{top + h}" stroke="{RED}" stroke-dasharray="3,3"/>'
             f'<text x="{tx + 4}" y="{top + 11}" fill="{RED}">Apr 15 triage</text>')
    d60 = [(i, r["pct_60d"]) for i, r in enumerate(rows) if r["pct_60d"] is not None]
    p.append(f'<polyline fill="none" stroke="{LIGHT}" stroke-width="2" points="' + " ".join(f"{x(i):.1f},{y(v):.1f}" for i, v in d60) + '"/>')
    p += [f'<circle cx="{x(i):.1f}" cy="{y(v):.1f}" r="3" fill="{LIGHT}"/>' for i, v in d60]
    p.append(f'<polyline fill="none" stroke="{INK}" stroke-width="2.5" points="' + " ".join(f"{x(i):.1f},{y(r['pct_30d']):.1f}" for i, r in enumerate(rows)) + '"/>')
    for i, r in enumerate(rows):
        p.append(f'<circle cx="{x(i):.1f}" cy="{y(r["pct_30d"]):.1f}" r="4" fill="{INK}"/>'
                 f'<text x="{x(i):.1f}" y="{y(r["pct_30d"]) + 18:.1f}" text-anchor="middle" fill="{INK}" font-weight="bold">{r["pct_30d"]:.0f}%</text>'
                 f'<text x="{x(i):.1f}" y="{top + h + 16}" text-anchor="middle">{datetime.strptime(r["month"], "%Y-%m"):%b}</text>')
    i60, v60 = d60[-1]
    p.append(f'<text x="{x(i60) + 8:.1f}" y="{y(v60) - 6:.1f}" fill="#4f7482">within 60 days</text>')
    p.append(f'<text x="{x(len(rows) - 1) + 10:.1f}" y="{y(rows[-1]["pct_30d"]) + 4:.1f}" fill="{INK}" font-weight="bold">within 30 days</text>')
    p.append(f'<text x="{left}" y="{top + h + 40}" fill="#444">Non-rejected CVEs. First CPE from NVD change history to {through:%b} {through.day}, {through.year}; '
             'the 60-day line stops where 60 days have not yet passed.</text></svg>')
    (ROOT / "data/processed/cpe_by_age.svg").write_text("\n".join(p), encoding="utf-8")
    print("wrote data/processed/cpe_by_age.svg")


if __name__ == "__main__":
    main()
