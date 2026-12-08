# Re-check, Then Measure: Closing the Product-Data Gap in the National Vulnerability Database

*Policy brief · William Davis, Pardee RAND Graduate School · December 2026*  
*Data: NVD Watch pull of November 7, 2026 ([data/history/2026-11-07](https://github.com/daviswk/nvd-watch/tree/main/data/history/2026-11-07)), with ranges across seven pulls to December 7. The live site's figures will differ.*

## Bottom line

Once CISA lists a vulnerability as exploited, NIST adds the product data scanners need within one business day. Before that, most new vulnerabilities lack it, and nothing re-checks them. **NIST** should add product data automatically where the record already allows it, re-queue any other vulnerability once its EPSS score reaches 0.05, and publish three quarterly metrics. **Congress** should direct that reporting through appropriations report language and the pending GAO review. The re-check uses under 1% of NIST's peak capacity (about $40,000 once and up to $39,000 a year), with no new appropriation.

## Background

**Why now.** AI is accelerating a capacity problem it did not create. NIST's backlog began in February 2024 when a support contract lapsed.¹ Two forces now intensify it: volume (the NVD published about 17,000 records in the 30 days to November 7) and speed (Google Threat Intelligence counts exploited vulnerabilities rising from 10.5 to 18 a month, and a RAND study found an off-the-shelf AI agent solved each of three hacking tests in under an hour).²

**What the NVD does.** A CVE (Common Vulnerabilities and Exposures) record names a software flaw; NIST's National Vulnerability Database (NVD) adds a standardized product identifier, called CPE, so scanners can tell an organization it runs the affected software. Severity scores are not the gap (94.5% of new CVEs carry one), nor are free-text product names (94.0% name a product, yet 71.3% lack CPE). No one publishes how quickly NIST adds CPE; NVD Watch measures it.

**The triage and "in time."** On April 15, 2026, NIST formalized triage: it adds CPE first to CISA's Known Exploited Vulnerabilities (KEV) catalog, federal software, and critical software under Executive Order 14028. Everything else waits, often marked "Not Scheduled." We score CPE as "in time" if it is present *before* the KEV listing, apart from NIST's one-business-day goal after it. About half of later-listed CVEs had CPE in time both before April 15 and on November 7: triage turned a backlog into standing policy. KEV listing has not sped up as attacks have, because its lag measures CISA's confirmation, not attacker speed: for CVEs published in the listing year or the year before, the median rose from 4 days in 2023 to 7 in 2025 and in 2026 to November 6 (10 and 9 with older CVEs counted).

## Challenges and opportunities

![CPE share and Not Scheduled share by publication month](../data/processed/coverage_by_month.svg)

> **Figure 1. Product data by month of publication.** Recent months are still queued; older cohorts plateau (April–July 2026: 55–68% CPE, 28–43% Not Scheduled). *Source: NVD yearly feeds, Nov 8, 2026.*

**Finding 1: After KEV, NIST performs. Before it, product data mostly isn't there.** From October 8 to November 7, 34 of 35 KEV additions got CPE within one business day (90–97% across seven weekly pulls). Yet only 10 of the 23 public before listing had CPE beforehand; later pulls were lower (range 21–43%; 19 of 58 across all pulls).³ The other 13 waited a median of 6 days, then got CPE about a business day after listing.

**Finding 2: Before KEV, nothing re-checks.** On November 7, only 22.6% of new CVEs had CPE (11.6% by December 7, when new CVEs were up 10% and those with CPE down 43%), and 40.8% were Not Scheduled. Of CVEs published April 15 – June 15, 37.9% remained Not Scheduled five months later. Example: CVE-2026-59774 (Gitea), Not Scheduled, no CPE, EPSS 0.28 on Nov 7 (an estimated 28% chance of exploitation activity within 30 days); not confirmed exploited.

**Finding 3: KEV confirms exploitation late and is narrow by design.** CISA logs its "actively exploited" flag about an hour before the KEV listing. VulnCheck (vendor) logged 884 newly exploited CVEs in 2025 versus 245 in KEV.

**Who bears the cost.** Newer tools match open-source packages by PURL, but installed vendor software and appliances still need CPE, so the gap hits state and local governments, hospitals, and small firms that cannot buy commercial data.

**Won't AI make this obsolete?** No. Old code stays in service (30 of 285 KEV additions in 2026 were published four or more years earlier), and patching still depends on knowing what you run.

**Opportunities.** *Automated CPE is sized to the gap:* of 13,207 new CVEs without CPE (Nov 7), 3,849 (29.1%) already carry CPE from the record's author (1,430) or name a vendor and product that exactly match NIST's dictionary (2,846). *EPSS is a safety net outside KEV, not an early warning for it:* it reached 0.05 before listing for 22 of 172 KEV CVEs without CPE (4 of 51 under the current model). A lower threshold is not cheap: at 0.02 the one-time load triples to 1,282 and monthly crossings reach 69–370, for 32 of 172. We hold no data on exploited CVEs outside KEV, so its yield there is untested; metric 3 measures it.

## Recommendations

**1. NIST**
- **1a. Automated day-0 CPE, in two tiers.** (i) Pass through author-supplied CPE after automated schema and dictionary checks. (ii) On exact dictionary matches, assign provisional, product-level CPE, tagged as having no version bounds, so tools can route advisories by product without flagging every version as affected.
- **1b. Daily EPSS re-check, as a safety net.** Move any CVE still without CPE (Not Scheduled, Awaiting, or Received) into the KEV queue under the existing one-business-day goal once its EPSS score reaches 0.05, and log every re-queue. Cap re-queues at 100 a month after the one-time load, and let NIST substitute a federal or open score if EPSS changes. Review the threshold after four quarters using metric 3; adjust or sunset it if baseline enrichment closes the gap.
- **1c. Three quarterly metrics.** Publish the metrics below with frozen definitions and a status-category change log. They also show whether AI-assisted enrichment delivers.

**2. Congress**
- Add Commerce-Justice-Science appropriations report language directing NIST to publish the three quarterly metrics, and make them the yardstick for the GAO review that House Homeland Security and Science ranking members requested in June 2025. No new appropriation.

### Cost of the re-check (EPSS ≥ 0.05; 45 analyst-minutes at $120/hr, range 20–60 min)⁴

| Measure | Estimate |
|---|---|
| One-time backlog load | 443 CVEs · ~$40K ($18K–$53K) |
| Ongoing monthly flow | 11–36 CVEs · ~$12K–$39K/yr at 45 min ($5K–$52K across 20–60 min) |
| Share of ~5,000/month peak output | 0.22–0.72% |
| Share of recent output (~4,500/month)⁵ | 0.24–0.80% |

1a and the metrics need one-time engineering and quality checks, not costed here: no new appropriation, not zero cost.

### Three quarterly metrics

1. **Pre-KEV readiness:** share of KEV additions public before listing that had CPE beforehand (at ≥ 1 and ≥ 7 days public), reported alongside NIST's one-business-day KEV compliance.
2. **CPE coverage by publication month:** share of non-rejected CVEs with CPE, split by KEV and NVD status.
3. **Re-queues and hit rate:** monthly re-queues, time to enrichment after re-queue, and how many later reach KEV or show exploitation.

NVD Watch already computes these from public APIs, so publishing them costs NIST little and answers its 2026 request for success metrics.

### Alternatives considered

- **Restore full enrichment:** ~17,000 CVEs a month against a ~5,000 peak.
- **Commercial data:** leaves out those who cannot pay.
- **Upstream CNA mandates alone:** essential long-term, and they feed 1a, but too slow for the existing stock.

---

### Notes

1. Commerce OIG, OIG-26-020-I.
2. Google Threat Intelligence Group, September 30, 2026 (vendor); RAND RR-A3892-2. Disclosure: the agent tested was Claude Code; this brief used AI assistance ([AI collaboration log](https://github.com/daviswk/nvd-watch/blob/main/docs/ai-collaboration-log.md)).
3. 35 additions minus 6 listed on/before NVD publication day minus 6 enriched pre-triage = 23 (Nov 7). Weekly windows overlap.
4. NVD stock on Nov 7, 2026 (76,217 CVEs without CPE, not in KEV); flow from four 30-day windows (Jul 10 – Nov 6). For scale only, OIG valued the routine re-scoring NIST stopped at ~$400K/year (disputed by NIST).
5. CVEs published May–October 2026 with CPE on Nov 8: 3,970–5,424 a month, mean 4,523. A proxy: the feeds do not date CPE.
