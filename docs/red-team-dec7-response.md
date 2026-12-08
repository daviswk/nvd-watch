# Red team, December 7, 2026: response

Each item has a status, what was measured, and what changed. All new numbers come from
`scripts/research/redteam_dec7.py` → `data/processed/redteam_dec7.json` (NVD yearly feeds of Nov 7, 2026;
NVD change history Jan 1 – Dec 6, 2026; EPSS daily files Jun 15 – Nov 7; KEV catalog of Dec 7; cvelist
snapshot of Nov 8), or from a source named in the item. Outside sources were read on Dec 7, 2026.

## Summary

| # | Item | Status |
|---|---|---|
| 1 | Who is hurt by missing CPE | Partly done. Tools named from their own documentation; 72% of CVEs without CPE are in no package advisory. No evidence found that named organizations missed a vulnerability; the claim is scaled down. |
| 2 | Volatile 30-day headline | Done. New fixed-age measure: CPE within 30 and 60 days of publication, by month. It leads in the brief; the page shows it beside the weekly share. Not yet in the weekly pipeline. |
| 3 | Benefit of the EPSS re-check | Done, and the result is weak. 6 of 108 past candidates later reached KEV; 0 of 15 in the forward month. The brief and page now say so and state a drop rule. |
| 4 | Does EPSS depend on CPE | Done. Yes for v3 (vendor labels from CPE); v4 uses CNA data as backup; v5 undocumented. In our data scores barely move when CPE arrives. |
| 5 | KEV-lag wording | Done. |
| 6 | "Triage turned a backlog into standing policy" | Done. Rephrased; the "about half before and after" claim is dropped. |
| 7 | Version the definitions | Done. v1, v2, v3 with dates; "cannot drift" removed. |
| 8 | "19 of 58" double counting | No double counting: the 58 are unique CVEs. The brief now says "unique". |
| 9 | Intervals | Done. 95% Wilson intervals on readiness and the KEV goal, page and brief. |
| 10 | Permanent snapshot | Done. `site/snapshots/2026-11-07/`, linked from the brief and the scorecard. |
| 11 | Tighten 1b | Done. One-time load cleared separately within 90 days; cap justified as about 3× the highest month. |
| 12 | Provisional CPE | Done as far as the schema allows: no provisional flag exists; a new `cveTags` value is proposed. Risk and who bears it stated. |
| 13 | Coverage counts NVD only | Done. CPE in the CVE record counted; added to alternatives. |
| 14 | Lead cost with capacity | Done. |
| 15 | Front page without JavaScript | Done: numbers written at build time, canvas label, static chart for no WebGL, Open Graph tags. |
| 16 | CVE-2026-59774 | Done. Public exploit code; no confirmed exploitation in any source checked. |
| 17 | "Why now" | Done. The kernel CNA is 6% of the rise. Volume leads; AI is the accelerant. |
| 18 | Alternatives | Done. Four, one sentence each. |

## Items

### 1. Who is hurt
- **Tools (their own documentation):** OWASP Dependency-Check matches wholly on NVD CPE. Grype uses CPE for binaries and several ecosystems and as a fallback. Dependency-Track's internal analyzer takes CPE or PURL and "relies heavily" on NVD. Microsoft Defender says it does not rely solely on NVD. OSV-Scanner does not use NVD or CPE. Trivy uses OS vendor feeds and GitHub advisories (search summary, not read directly). Greenbone and Tenable (vendors) say their detection does not depend on NVD CPE.
- **CVEs without CPE, Nov 7 window (`osv_orphans.json`):** 13,207, of which 1,167 are named in an application-package advisory, 2,512 only in Linux distribution advisories, and 9,528 (72.1%) in no package advisory OSV aggregates. Most common vendors among the 9,528: Oracle 538, IBM 310, Apache 214, Juniper 169, HPE 127.
- **Not found:** any study or CISA, MS-ISAC, HHS or GAO statement showing that state or local governments, hospitals or small organizations missed vulnerabilities because CPE was absent. The page and brief now say "organizations that rely on free CPE matching" and state that no count exists.

### 2. The headline number
- **Fixed-age measure** (first CPE from change history; non-rejected CVEs by publication month): CPE within 30 days was 49.7% for January 2026, 64.4% for April, 50.2% for July, 30.9% for August, 31.2% for September, 29.0% for October. Within 60 days: 57.2%, 66.7%, 53.2%, 33.3%, 32.6% (October not yet complete).
- **NIST's output:** CVEs first given CPE per month in 2026 ran from 3,619 (May) to 5,047 (September); November 4,369. This replaces the proxy in the old note 5. Check: 41,442 of 41,446 CVEs published in 2026 with CPE in the feeds have such an event.
- **The 22.6% → 11.6% drop in one sentence:** the weekly share counts CVEs mostly days old, so it depends on how much of the month's output went to that month's CVEs; new CVEs were up 10% and those with CPE down 43%.
- **Decision taken:** the fixed-age figure leads in the brief. The front page and the citation still use the weekly share, because the fixed-age figure is not in the weekly pipeline. **Open, Will's call:** add the change-history fetch (about 10 API calls) to the weekly build and move the front-page headline to it.

### 3. Benefit of the re-check
- **Backtest:** 108 CVEs crossed EPSS 0.05 between Jul 10 and Nov 6 while without CPE and outside KEV (the earlier method counted 113). 6 were later KEV-listed, 2, 3, 4, 7, 31 and 104 days after crossing: 5.6% (95% interval 3–12%), about 1.5 a month. 22 of the 108 got CPE anyway, a median of 3 days after crossing.
- **Non-KEV source:** CISA Vulnrichment SSVC (Nov 8 snapshot) marks 6 of the 108 "active", the same 6; 43 "poc"; 59 "none". So no exploitation outside KEV is confirmed by this source.
- **Forward check:** of the 76,217 stock CVEs on Nov 7, 15 were KEV-listed by Dec 7. None was at EPSS 0.05 the day before listing (highest 0.037). None of the 443 in the one-time load was listed in that month.
- **What this means:** the rule costs little and catches little. It is a safety net, not the main fix. The brief says "the yield outside KEV is unproven".
- **Drop rule (our proposal, not a measured threshold):** retire or re-tune after four quarters if fewer than 1 in 50 re-queued CVEs is later KEV-listed or confirmed exploited.

### 4. EPSS and CPE
- EPSS v3 paper (Jacobs et al., arXiv 2302.14172, Table I): 1,096 vendor-label features from NVD CPE; missing vendor data is not imputed.
- EPSS v4 (Empirical Security, the model's maintainer): CNA and ADP information is the backup to NVD enrichment.
- EPSS v5: no published input list. FIRST's "how it works" page names vendor and product features without a source.
- **Our test:** 4,753 CVEs first given CPE at 15 or more days old. Median change in EPSS: 0 in the 7 days before and 0 in the 7 days after. Rose by 0.01 or more: 5 before, 20 after. Crossed 0.05 upward: 4 before, 7 after. Cross-section (confounded): of CVEs published Jul–Sep 2026, 0.39% of those with CPE and 0.11% of those without are at 0.05 or more.
- **Conclusion:** enrichment lifts a few scores; it does not explain the rule's low recall.

### 5–9, 11–14, 18
- **5.** Page: "That listing took a median of 6 days from publication so far in 2026 (4 in 2023, 6 in 2024, 7 in 2025)", generated from `kev_lag.json`, no trend verb. Brief: "rose from 4 days in 2023 to 7 in 2025 and was 6 in 2026 to December 7". The old-method figures are out of the brief; the page caption keeps them, dated.
- **6.** "The gap predates the triage; the triage made waiting the stated policy."
- **7.** `DEFINITIONS_VERSION = 3` in `build_site.py`; the Definitions section lists v1 (Nov 7), v2 (Nov 8–9), v3 (Dec 7) and says v3 is frozen for the brief.
- **8.** `scripts/stability.py` takes the union over unique CVEs: 80 unique KEV CVEs, 58 public before listing, 19 with CPE first.
- **9.** 10 of 23: 26–63%. 34 of 35: 85–99%. 19 of 58: 22–46%. Dec 7 page: 9 of 35, 14–42%.
- **11.** The 443 are a separate batch with a 90-day deadline; the one-business-day goal applies to new crossings. Cap 100 = about 3 × 36.
- **12.** NVD API 2.0 has no field that marks a configuration provisional. The nearest existing field is the record-level `cveTags` list; a new tag value is our proposal, not an NVD feature. False positives fall on scanner users as extra alerts.
- **13.** 1,432 of 13,240 window CVEs without NVD CPE (10.8%) carry CNA CPE in the CVE record; none carry CISA-ADP CPE. In the stock: 9,566 of 76,217 (12.6%; CNA 6,165, CISA-ADP 3,403).
- **14.** Cost table: share of output first (0.2–0.7% of the peak of about 5,000 a month), dollars labelled illustrative.
- **18.** Restore full enrichment; use CPE already in the CVE record; commercial data; CNA mandates alone.

### 10, 15
- **10.** `build_site.write_snapshot("2026-11-07")` writes the page and copies `summary.json` and `kev_enrichment.json`.
- **15.** `build_site.fill_front_page` writes every `data-fill` value into `site/index.html`; `story.js` still sets the same values at runtime (checked equal in the browser). `rebuild.yml` now commits `site/index.html` and `site/snapshots`. `site/og.png` is a rendered card.

### 16. CVE-2026-59774 (Gitea)
- Not in KEV (Dec 7). CISA Vulnrichment: Exploitation "none" (Oct 14). Gitea's advisory (Aug 2) reports none. A nuclei template (Aug 13), a Metasploit module (Aug 21) and four public proof-of-concept repositories exist. One vendor blog (Rescana, Aug 6) claims active exploitation, citing social posts only. VulnCheck, GreyNoise, Shadowserver and SANS ISC: nothing found by search; their dashboards were not queried.
- Verdict: weaponized, not confirmed exploited. EPSS 0.27 on Dec 7.

### 17. Why now
- Non-rejected CVEs by publication month: 4,302 (January) to 17,052 (October). Share of the rise by source: VulnCheck 15.7%, Microsoft 10.6%, Oracle 7.9%, GitHub 7.0%, Linux kernel 6.3%, Chrome 5.6%, WPScan 4.3%, Patchstack 4.0%; together 61.4%.

## Questions to prepare for

1. **Evidence that hospitals or local governments missed vulnerabilities?** None published that we found. What we can show: which free tools need CPE, and that 72% of CVEs without CPE have no package advisory to fall back on.
2. **Which single recommendation matters most?** The metrics (1c), then automated CPE (1a). The re-check (1b) is the cheapest and, on the backtest, the smallest.
3. **CVEs that got CPE within two hours of listing: is NIST holding finished work?** The data cannot say. It shows speed after the listing, which fits a fast queue as well as held work. On Nov 7 the page counted these (`triage_cpe_within_2h_of_kev`); it is a question for NIST, not a finding.
4. **If EPSS scores CVEs without CPE lower?** v3 used CPE vendor labels and v4 has a CNA fallback; our before-and-after test found almost no movement (20 of 4,753).
5. **What metric 3 result would drop the rule?** Fewer than 1 in 50 re-queued CVEs later listed or confirmed exploited after four quarters (backtest: 1 in 18).
6. **Is the June 2025 GAO request underway?** No public record of acceptance or an engagement was found (gao.gov search was blocked; press search only). The letter itself is confirmed.
7. **Why rely on FIRST's EPSS, and who decides a substitute?** It is free, daily and published. NIST owns the rule and the threshold and may substitute another published score.
8. **How do our figures relate to the published 8.4% to about 50%?** Those are shares at different ages and dates. Ours: 11.6–22.6% in a 30-day window, about 30% at 30 days for recent months, 55–68% for April–July cohorts by November.

## Second review, December 7 (later)
- **Order:** the brief is retitled "Pass Through, Measure, Then Re-check"; recommendations run 1a automated CPE, 1b metrics, 1c re-check. The scorecard and front page follow the same order.
- **Metric 2** is now coverage at 30 and 60 days from publication on the scorecard as in the brief; definitions version 4, with a change-log entry that corrects "no definition changed".
- **The 1-in-50 drop rule** is set against a base rate from our own data: 15 of 76,217 waiting CVEs reached KEV in the month after Nov 7, roughly 1 in 420 a year (one month multiplied by twelve, so rough). 1 in 50 is about eight times that.
- **Sources added:** Trivy and Microsoft Defender documentation (both read Dec 7: Trivy uses NVD only as a severity fallback; Defender does not support software without a CPE); the Metasploit module for CVE-2026-59774.
- **One volume series:** non-rejected CVEs, 4,302 to 17,052. **One denominator:** NIST's peak of about 5,000 a month. **Dollars** no longer lead the front page. The front page labels its two KEV groups and shows the lag for all four years.

## Not done
- The fixed-age measure is measured once, not rebuilt weekly.
- No second non-KEV exploitation source beyond CISA Vulnrichment was queried directly.
- EPSS files after Nov 7 are not held locally; the forward check used FIRST's dated API for the 15 listed CVEs only.
