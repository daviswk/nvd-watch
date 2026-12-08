# Re-check, Then Measure: Closing the Product-Data Gap in the National Vulnerability Database

*Policy brief · William Davis, Pardee RAND Graduate School · December 2026*  
*Data: NVD Watch pull of November 7, 2026 (`data/history/2026-11-07/`), with ranges across seven weekly pulls to December 7. The live site's figures will differ.*

## Bottom line

Once CISA lists a vulnerability as exploited, NIST adds the product data scanners need within one business day. Before that listing, most new vulnerabilities lack it, and nothing sends them back for review. **NIST** should add product data automatically where the record already allows it, re-queue any other vulnerability once its EPSS score reaches 0.05, and publish three quarterly metrics. **Congress** should direct that reporting through appropriations report language and the pending GAO review. The re-check uses under 1% of NIST's peak capacity (about $40,000 once and $39,000 a year), with no new funding.

## Background

**Why now.** AI is accelerating a capacity problem it did not create. NIST's backlog began in February 2024 when a support contract lapsed.¹ Two forces now intensify it: volume (the NVD published about 17,000 records in the 30 days to November 7) and speed (Google's threat intelligence team, a vendor, counts exploited vulnerabilities rising from 10.5 to 18 a month, and a RAND study found an off-the-shelf AI agent solved each of three hacking tests in under an hour).²

**What the NVD does.** A CVE (Common Vulnerabilities and Exposures) record names a software flaw; NIST's National Vulnerability Database (NVD) adds a standardized product identifier, called CPE, so scanners can tell an organization it runs the affected software. Severity scores are not the gap (94.5% of new CVEs carry one), nor are free-text product names (94.0% name a product, yet 71.3% lack CPE). No one publishes how quickly NIST adds CPE; NVD Watch measures it weekly from public data.

**The triage and "in time."** On April 15, 2026, NIST formalized triage: it adds CPE first to CISA's Known Exploited Vulnerabilities (KEV) catalog, federal software, and critical software under Executive Order 14028. Everything else waits, often marked "Not Scheduled." We score CPE as "in time" if it is present *before* the KEV listing, apart from NIST's one-business-day goal after it. About half of later-listed CVEs had CPE in time both before April 15 and on November 7 (later pulls: 27–36%): triage turned a backlog into standing policy. Median CVE-to-KEV lag rose from 4 days in 2023 to 10 in 2025, and was 9 days in 2026 to November 6.

## Challenges and opportunities

![CPE share and Not Scheduled share by publication month](../data/processed/coverage_by_month.svg)

> **Figure 1. Product data by month of publication.** Recent months are still queued; older cohorts plateau (April–July 2026: 55–68% CPE, 28–43% Not Scheduled). Status labels changed April 15, 2026, so the figure cannot date when parking began. *Source: NVD yearly feeds, Nov 8, 2026.*

**Finding 1: After KEV, NIST performs. Before it, product data mostly isn't there.** Between October 8 and November 7, 34 of 35 KEV additions got CPE within one business day (90–97% across seven weekly pulls to December 7). Yet only 10 of the 23 public before listing had CPE beforehand; later pulls were lower (range 21–43%; 19 of 58 across all pulls).³ The other 13 waited a median of 6 days and received CPE about a business day after listing.

**Finding 2: Before KEV, nothing re-checks.** On November 7, only 22.6% of new CVEs had CPE (11.6% by December 7), and 40.8% were Not Scheduled. Of CVEs published April 15 – June 15, 37.9% remained Not Scheduled five months later. Example: CVE-2026-59774 (Gitea), Not Scheduled, no CPE, EPSS 0.28 (Nov 7); at risk, not confirmed exploited.

**Finding 3: KEV confirms exploitation late and is narrow by design.** CISA logs its "actively exploited" flag about an hour before the KEV listing. VulnCheck (vendor) logged 884 newly exploited CVEs in 2025 versus 245 in KEV.

**Who bears the cost.** Tools that scan installed software and appliances rely on CPE. The gap hits state and local governments, hospitals, and small firms that cannot buy commercial product data.

**Won't AI make this obsolete?** Old code stays in service: zero-days in a RAND sample averaged 6.9 years undiscovered, and 30 of 285 KEV additions in 2026 were published four or more years earlier. Deploying a patch still depends on knowing what software you run.

**Opportunities.** Much of the gap needs no analyst: of 13,207 new CVEs without CPE (Nov 7), 3,849 (29.1%) already carry CPE from the record's author or name a vendor and product that exactly match NIST's dictionary. EPSS is a weak early warning for KEV (reaching 0.05 before listing for 22 of 172 KEV CVEs without CPE; 4 of 51 under the current EPSS model), but it is an inexpensive trigger to re-check the set-aside stock outside KEV.

## Recommendations

**1. NIST**
- **Automated day-0 CPE.** Pass through the CPE that record authors already supply, and assign provisional, product-level CPE on exact dictionary matches, with a quality-check sample. No per-CVE analyst time.
- **Daily EPSS re-check.** Move any CVE still without CPE (Not Scheduled, Awaiting, or Received) into the KEV queue under the existing one-business-day goal once its EPSS score reaches 0.05, and log every re-queue.
- **Three quarterly metrics.** Publish the metrics below with frozen definitions and a status-category change log. If AI-assisted enrichment scales, coverage and readiness will rise; these metrics will show whether they do.

**2. Congress**
- Add Commerce-Justice-Science appropriations report language directing NIST to publish the three quarterly metrics, and make them the yardstick for the GAO review requested by House Homeland Security and Science ranking members in June 2025. No new funding is needed.

### Cost of the re-check (EPSS ≥ 0.05; 45 analyst-minutes at $120/hr, range 20–60 min)⁴

| Measure | Estimate |
|---|---|
| One-time backlog load | 443 CVEs · ~$40K ($18K–$53K) |
| Ongoing monthly flow | 11–36 CVEs · ~$39K/yr ($5K–$52K) |
| Share of ~5,000/month peak output | 0.22–0.72% |

### Three quarterly metrics

1. **Pre-KEV readiness:** share of KEV additions public before listing that had CPE beforehand (at ≥ 1 and ≥ 7 days public), reported alongside NIST's one-business-day KEV compliance.
2. **CPE coverage by publication month:** share of non-rejected CVEs with CPE per publication-month cohort, split by KEV and NVD status.
3. **Re-queues and hit rate:** monthly re-queues, time to enrichment after re-queue, and how many later reach KEV or show exploitation.

*Why NIST must publish.* Outsiders can measure coverage only after the fact and cannot see NIST's priority tiers or re-queue decisions. NVD Watch already computes these metrics weekly from public APIs, so publishing them costs NIST little; they also answer NIST's own 2026 request for success metrics.

### Alternatives considered

- **Restore full enrichment:** ~17,000 CVEs a month against a ~5,000 peak.
- **Commercial data:** leaves out public-sector and small organizations that cannot pay.
- **Upstream CISA/CNA mandates:** right long-term, but slow, and it helps future records only.
- **Status quo:** product data keeps waiting on KEV, which is late and narrow.

*What would change this recommendation.* If high-EPSS Not Scheduled CVEs receive CPE within weeks without a rule, the ask shrinks to automated CPE and the metrics.

---

### Notes

1. Commerce OIG, OIG-26-020-I. NIST's April 15, 2026 notice cites a 263% rise in submissions (2020–2025).
2. Google Threat Intelligence Group, September 30, 2026 (vendor); RAND RR-A3892-2. Disclosure: the agent tested was Claude Code, and this brief was prepared with AI assistance (`docs/ai-collaboration-log.md`).
3. 35 additions minus 6 listed on/before NVD publication day minus 6 enriched pre-triage = 23 (Nov 7). Weekly windows overlap, so the pulls are not independent samples.
4. Full NVD stock on Nov 7, 2026 (76,217 CVEs without CPE, not in KEV); monthly flow from four 30-day windows (Jul 10 – Nov 6). For scale only, OIG valued the routine re-scoring NIST stopped at ~$400K/year (disputed by NIST).
