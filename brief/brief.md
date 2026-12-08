# Pass Through, Measure, Then Re-check: Closing the Product-Data Gap in the National Vulnerability Database

*Policy brief · William Davis, Pardee RAND Graduate School · December 2026*  
*Data: NVD Watch pull of November 7, 2026 ([permanent snapshot](https://daviswk.github.io/nvd-watch/snapshots/2026-11-07/)), definitions version 4, with ranges across seven pulls to December 7. The live site's figures will differ.*

## Bottom line

Once CISA lists a vulnerability as exploited, NIST adds the product data scanners need within one business day. Before that, most new vulnerabilities lack it, and nothing re-checks them. **NIST** should add product data automatically where the record already allows it, which reaches 29% of the gap with no analyst; publish three quarterly metrics; and, as a cheap backstop, re-queue any other vulnerability once its EPSS score reaches 0.05. **Congress** should direct that reporting through appropriations report language and the GAO review requested in June 2025. None of this needs a new appropriation; the re-check takes under 1% of NIST's monthly output.

## Background

**Why now.** Volume is the driver. NIST's backlog began in February 2024 when a support contract lapsed.¹ In 2026, CVEs published rose from 4,302 in January to 17,052 in October, while NIST first gave product data to 3,600–5,000 a month all year. The rise is broad: the Linux kernel is 6% of it. AI is an accelerant, not the cause: Google counts exploited vulnerabilities rising from 10.5 to 18 a month, and a RAND study found an off-the-shelf AI agent solved three hacking tests in under an hour each.²

**What the NVD does.** A CVE record names a software flaw; NIST's National Vulnerability Database (NVD) adds a standardized product identifier, called CPE, so scanners can tell an organization it runs the affected software. Severity scores are not the gap (94.5% of new CVEs carry one), nor are free-text product names (94.0% name a product, yet 71.3% lack CPE). No one publishes how quickly NIST adds CPE; NVD Watch measures it.

**The triage and "in time."** On April 15, 2026, NIST formalized triage: it adds CPE first to CISA's Known Exploited Vulnerabilities (KEV) catalog, federal software, and critical software under Executive Order 14028. Everything else waits, often marked "Not Scheduled." The gap predates the triage; the triage made waiting the stated policy. We score CPE as "in time" if it is present *before* the KEV listing. That listing has not sped up: for CVEs published in the listing year or the year before, the median wait rose from 4 days in 2023 to 7 in 2025 and was 6 in 2026 to December 7.

## Challenges and opportunities

![Share of CVEs with CPE within 30 and 60 days of publication, by publication month, 2026](../data/processed/cpe_by_age.svg)

> **Figure 1. Product data at a fixed age.** Share of each month's CVEs with CPE within 30 and 60 days of publication. Waiting longer adds little: 0–8 points by day 60. *Source: NVD change history to Dec 6, 2026; NVD feeds, Nov 7, 2026.*

**Finding 1: After KEV, NIST performs. Before it, product data mostly isn't there.** From October 8 to November 7, 34 of 35 KEV additions got CPE within one business day (95% interval 85–99%). Yet only 10 of the 23 public before listing had CPE beforehand (26–63%); across seven weekly pulls, 19 of 58 unique CVEs (22–46%).³ Counts this small make the quarter, not the week, the metric.

**Finding 2: Before KEV, nothing re-checks.** Of CVEs published in October 2026, 29% had CPE within 30 days of publication, down from 64% for April.⁵ (The site's weekly share, 22.6% on November 7 and 11.6% on December 7, counts CVEs mostly days old, so it swings.) On November 7, 40.8% of new CVEs were Not Scheduled; of those published April 15 – June 15, 37.9% still were five months later. Example: CVE-2026-59774 (Gitea), Not Scheduled, no CPE, EPSS 0.28 (an estimated 28% chance of exploitation activity within 30 days). A public [Metasploit module](https://github.com/rapid7/metasploit-framework/pull/21778) exists; CISA records no exploitation.

**Finding 3: KEV confirms exploitation late and is narrow by design.** CISA logs its "actively exploited" flag about an hour before the KEV listing. VulnCheck (vendor) logged 884 newly exploited CVEs in 2025 versus 245 in KEV.

**Who bears the cost.** Tools that match on CPE: OWASP Dependency-Check wholly; Grype, Dependency-Track and Microsoft Defender in part. Package-based tools do not need CPE, but 72% of CVEs without CPE appear in no package advisory (Oracle, IBM, Juniper and HPE products lead). The gap falls on organizations that rely on free CPE matching; no published study counts what they missed.

**Opportunities.** *Automated CPE is sized to the gap:* of 13,207 new CVEs without CPE, 3,849 (29.1%) already carry CPE in the CVE record (1,430), which NVD does not pass through, or name a vendor and product that exactly match NIST's dictionary (2,846). *EPSS is a cheap backstop, not an early warning:* it reached 0.05 before listing for 22 of 172 KEV CVEs without CPE. In a backtest, 6 of the 108 CVEs without CPE that crossed 0.05 from July 10 to November 6 were later KEV-listed, four within a week. But the rule would have caught none of the 15 waiting CVEs CISA listed in the month after November 7, and CISA marks no other candidate as exploited: the yield outside KEV is unproven. EPSS draws on NVD vendor data, with CNA data as backup; scores barely moved when CPE arrived (20 of 4,753 rose 0.01 or more in the next week).⁶

## Recommendations

**1. NIST**
- **1a. Automated day-0 CPE, in two tiers.** (i) Pass through CPE already in the CVE record after schema and dictionary checks. (ii) On exact dictionary matches, assign provisional, product-level CPE. NVD has no provisional flag today; NIST would add a value to its `cveTags` field. A product-level match flags every version, so the tag lets tools opt in and a quarterly sample measures false matches.
- **1b. Three quarterly metrics.** Publish the metrics below with versioned definitions and a status-category change log.
- **1c. Daily EPSS re-check, as a backstop.** Move any CVE still without CPE into the KEV queue, under the existing one-business-day goal, once its EPSS score reaches 0.05, and log every re-queue. Clear the one-time load of 443 separately, within 90 days. Cap re-queues at 100 a month, about three times the highest month measured (36). NIST owns the rule and may substitute another published score. After four quarters, retire or re-tune it if fewer than 1 in 50 re-queued CVEs is later KEV-listed or confirmed exploited. That bar is about eight times the rate at which waiting CVEs reach KEV (15 of 76,217 in the month after November 7, roughly 1 in 420 a year); the backtest gave 1 in 18.

**2. Congress**
- Add Commerce-Justice-Science appropriations report language directing NIST to publish the three quarterly metrics, and make them the yardstick for the GAO review that House Homeland Security and Science ranking members requested in June 2025. No new appropriation.

### Cost of the re-check (1c)⁴

| Measure | Estimate |
|---|---|
| Ongoing monthly flow | 11–36 CVEs: 0.2–0.7% of NIST's peak monthly output, about 5,000 (OIG; our count: 5,047 in September 2026)⁵ |
| One-time backlog load | 443 CVEs: about 9% of one peak month |
| Illustrative dollars | ~$40K once; ~$12K–$39K a year (45 analyst-minutes at $120/hr; $5K–$52K across 20–60 min) |

1a and the metrics need one-time engineering, not costed here: no new appropriation, not zero cost.

### Three quarterly metrics

1. **Pre-KEV readiness:** share of KEV additions public before listing that had CPE beforehand (at ≥ 1 and ≥ 7 days public), reported alongside NIST's one-business-day KEV compliance.
2. **CPE coverage by publication month:** share of non-rejected CVEs with CPE at 30 and 60 days from publication.
3. **Re-queues and hit rate (if 1c is adopted):** monthly re-queues, time to enrichment after re-queue, and how many later reach KEV or show exploitation.

NVD Watch already computes these from public APIs, and they answer NIST's 2026 request for success metrics.

### Alternatives considered

- **Restore full enrichment:** about 17,000 CVEs a month against output of about 5,000, more than triple.
- **Use CPE already in the CVE record:** adopted as tier (i) of 1a; alone it reaches 11% of new CVEs without CPE.
- **Commercial data:** leaves out those who cannot pay.
- **Upstream CNA mandates alone:** essential long-term, but too slow for the 76,217 CVEs already waiting.

---

### Notes

1. Commerce OIG, OIG-26-020-I.
2. Google Threat Intelligence Group, September 30, 2026 (vendor); RAND RR-A3892-2. Disclosure: the agent tested was Claude Code; this brief used AI assistance ([AI collaboration log](https://github.com/daviswk/nvd-watch/blob/main/docs/ai-collaboration-log.md)).
3. 35 additions minus 6 listed on/before NVD publication day minus 6 enriched pre-triage = 23 (Nov 7). Intervals are 95% Wilson intervals.
4. NVD stock on Nov 7, 2026 (76,217 CVEs without CPE, not in KEV); flow from four 30-day windows (Jul 10 – Nov 6). For scale only, OIG valued the routine re-scoring NIST stopped at ~$400K/year (disputed by NIST).
5. First CPE per CVE from NVD change history ("Initial Analysis" events, January 1 – December 6, 2026).
6. Jacobs et al., EPSS version 3 paper (vendor labels from NVD CPE); Empirical Security, version 4 note (model maintainer). Version 5 inputs are not documented. Backtest, base rate, tool documentation: NVD Watch robustness checks, Dec 7, 2026 ([method](https://github.com/daviswk/nvd-watch/blob/main/docs/red-team-dec7-response.md), [data](https://github.com/daviswk/nvd-watch/blob/main/data/processed/redteam_dec7.json)).
