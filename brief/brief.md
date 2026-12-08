# Re-check, Then Measure: Closing the Product-Data Gap in the National Vulnerability Database

*Policy brief · William Davis, Pardee RAND Graduate School · December 2026*  
*Data: NVD Watch snapshot of November 7–8, 2026 (tag `brief-v1`). The live site updates weekly, so its figures will differ.*

## Bottom line

Once CISA lists a vulnerability as exploited, NIST adds the product data scanners need within one business day. Before that listing, most new vulnerabilities lack product data, and nothing sends them back for review. We recommend two steps. **NIST** should re-queue any vulnerability without product data once its EPSS score reaches 0.05, and publish three quarterly performance metrics. **Congress** should direct NIST to publish those metrics through appropriations report language and fold them into the pending GAO review. The re-check uses under 1% of NIST's peak capacity—about $40,000 once and $39,000 a year in analyst time—with no new funding required.

## Background

**Why now.** AI is accelerating a capacity problem it did not create. NIST's backlog began in February 2024 when a support contract lapsed.¹ Two forces now intensify it: volume (FIRST forecasts ~66,000 vulnerability records in 2026) and speed (exploited vulnerabilities rose from 10.5 to 18 a month, and a RAND study found an off-the-shelf AI agent solved each of three hacking tests in under an hour).²

**What the NVD does.** A CVE (Common Vulnerabilities and Exposures) record names a software flaw; NIST's National Vulnerability Database (NVD) adds a standardized product identifier, called CPE, so scanners can tell an organization it runs the affected software. Severity scores are not the gap (94.5% of new CVEs carry one), nor are free-text product names (94.0% name a product, yet 71.3% lack CPE). No one publishes how quickly NIST adds CPE; NVD Watch measures it weekly from public data.

**The triage and "in time."** On April 15, 2026, NIST formalized triage: it adds CPE first to CISA's Known Exploited Vulnerabilities (KEV) catalog, federal software, and critical software under Executive Order 14028. Everything else waits, often marked "Not Scheduled." About half of later-listed CVEs had CPE in time both before and after April 15—triage turned a backlog into standing policy. We score CPE as arriving "in time" if it is present *before* KEV listing, separate from NIST's one-business-day post-listing goal. Median CVE-to-KEV lag rose from 4 days in 2023 to 10 in 2025, and is 9 days in 2026 so far.

## Challenges and opportunities

> **Figure 1. Product data by month of publication.** *(Insert `coverage_by_month.svg`.)* One bar per month shows CPE share vs. Not Scheduled. Recent months are still queued; older cohorts plateau (April–July 2026 reached 55–68% CPE, with 28–43% Not Scheduled). Because Not Scheduled was already 28–50% from November 2024 to February 2026 and status labels changed April 15, 2026, the figure cannot date when parking began. *Source: NVD yearly feeds, Nov 8, 2026.*

**Finding 1: After KEV, NIST performs. Before it, product data mostly isn't there.** Between October 8 and November 7, 34 of 35 KEV additions got CPE within one business day. Yet only 10 of the 23 public before listing had CPE beforehand.³ The other 13 waited a median of 6 days (five Not Scheduled, the rest queued); all 13 received CPE about a business day after listing.

**Finding 2: Before KEV, nothing re-checks.** Only 22.6% of new CVEs have CPE, and 40.8% are Not Scheduled (Nov 7). Of CVEs published April 15 – June 15, 37.9% remained Not Scheduled five months later. For example, CVE-2026-59774 (Gitea) is Not Scheduled with no CPE and an EPSS score of 0.28—high-risk, though not confirmed exploited.

**Finding 3: KEV confirms exploitation late and is narrow by design.** CISA logs its "actively exploited" flag only hours before KEV listing. KEV held ~0.5% of all CVEs in December 2024 versus NIST's 1.5% likely-exploited estimate; VulnCheck (vendor) logged 884 newly exploited CVEs in 2025 versus 245 in KEV.

**Who bears the cost.** Package scanners use separate advisory feeds, but tools scanning installed software and appliances rely on CPE. The gap hits state and local governments, hospitals, and small firms that cannot buy commercial product data.

**Won't AI make this obsolete?** Old code stays in service: zero-days in a RAND sample averaged 6.9 years undiscovered, and 30 of 285 KEV additions in 2026 were published four or more years earlier. Even if AI speeds patching, deploying a patch still depends on knowing what software you run.

**Opportunities.** EPSS is a weak early warning for KEV (reaching 0.05 before listing for 22 of 172 KEV CVEs without CPE), but it is an inexpensive trigger to re-check the set-aside stock outside KEV. NIST also asked for success metrics in its 2026 Request for Information; NVD Watch provides a working baseline.

## Recommendations

**1. NIST**
- **Daily EPSS re-check.** Move any CVE without CPE, whatever its status, into the KEV queue under the existing one-business-day goal once its EPSS score reaches 0.05, and log every re-queue.
- **Three quarterly metrics.** Publish the metrics below with frozen definitions and a status-category change log. If AI-assisted enrichment scales, coverage will rise and delays will fall—these metrics will show whether it does.

**2. Congress**
- Add Commerce-Justice-Science appropriations report language directing NIST to publish the three quarterly metrics, and make them the yardstick for the GAO review requested by House Homeland Security and Science ranking members in June 2025. No new funding is needed.

### Cost of the re-check (EPSS ≥ 0.05; 45 analyst-minutes at $120/hr, range 20–60 min)⁴

| Measure | Estimate |
|---|---|
| One-time backlog load | 443 CVEs · ~$40K ($18K–$53K) |
| Ongoing monthly flow | 11–36 CVEs · ~$39K/yr ($5K–$52K) |
| Share of ~5,000/month peak output | 0.22–0.72% |
| KEV CVEs caught before listing (2025–26) | 22 of 172 |

### Three quarterly metrics

1. **Pre-KEV readiness:** share of KEV additions public before listing that had CPE beforehand (at ≥ 1 and ≥ 7 days public), reported alongside NIST's one-business-day KEV compliance.
2. **CPE coverage by publication month:** share of non-rejected CVEs with CPE per publication-month cohort, split by KEV and NVD status.
3. **Re-queues and hit rate:** monthly re-queues, time to enrichment after re-queue, and how many later reach KEV or show exploitation.

*Why NIST must publish.* Outsiders can measure coverage only after the fact and cannot audit NIST's internal priority tiers or re-queue decisions. Because NVD Watch already computes these figures weekly from public APIs, publishing them costs NIST little.

### Alternatives considered

- **Restore full enrichment:** ~17,000 CVEs/month against ~5,000 peak capacity.
- **Commercial data:** leaves out public-sector and small organizations that cannot pay.
- **Upstream CISA/CNA mandates:** right long-term, but slow, and leaves the 76,217-CVE backlog untouched.
- **Status quo:** product data keeps waiting on KEV, which is late and narrow.

*What would change this recommendation.* If high-EPSS Not Scheduled CVEs receive CPE within weeks without a rule, the ask shrinks to the metrics alone. Metric 3 lets NIST tune or retire the 0.05 threshold on evidence.

---

### Notes

1. Commerce OIG, OIG-26-020-I. NIST's April 15, 2026 notice cites a 263% rise in submissions (2020–2025).
2. RAND RR-A3892-2. Disclosure: the agent tested was Claude Code, and this brief was prepared with AI assistance (`docs/ai-collaboration-log.md`).
3. 35 additions minus 6 listed on/before NVD publication day minus 6 enriched pre-triage = 23. Small sample; treat as fragile.
4. Full NVD stock on Nov 7, 2026 (76,217 CVEs without CPE, not in KEV); monthly flow from four 30-day windows (Jul 10 – Nov 6). For scale only, OIG valued the routine re-scoring NIST stopped at ~$400K/year (disputed by NIST).
