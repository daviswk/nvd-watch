# Mockups (reference only)

These are exports from the design canvas used during planning. They are `.dc.html` files that depend on the canvas runtime (`support.js`), so they **won't render on their own**. Read them for layout, copy, and logic ideas; build the real page fresh in `site/`.

| File | What it is | Status |
|---|---|---|
| `Scorecard2.dc.html` | NVD Watch v2: headline, gap tiles, KEV lag strip with PHP2Shell timeline, simulator, recommendations | Closest to final. Headline numbers and PHP2Shell/Ivanti wording are outdated (see CLAUDE.md) |
| `Scorecard.dc.html` | v1 scorecard | Superseded |
| `Main.dc.html` | PHP2Shell lifecycle tracker (swimlanes + scanner panel) | Cut as a standalone page |
| `Hero.dc.html` | Wildfire hero map (illustrative data) | Cut |

Live canvas: https://claude.ai/artifact/Db8WH5nPZ1tWxqfaBEWY9J

## `front-page/` — front-page options (Dec 7, 2026)

Four ways to open the site, built on the live weekly data when "The data in 3D" became the front page. Will chose **A, Answer first**; it now ships as `site/index.html` + `site/story.js`. The others are kept for the record.

| File | What it is | Status |
|---|---|---|
| `a-answer-first.*` | The towers story re-cut: the first screen gives the CPE share, the re-check rule and its cost; chapter rail; readiness on the gate screen; a closing "who should act" screen | Chosen, shipped |
| `b-field.*` | Every CVE as a tile on a 3D floor: a flat unit chart from above, then a tilt; KEV columns rise, the monthly re-checks lift out of Not Scheduled | Not chosen. Phone layout hides the scene |
| `c-exploited.*` | The window's KEV listings as lanes on a log time axis centred on the listing; a dot marks first CPE before or after (metric 1, drawn directly) | Not chosen. Candidate for a future gate chapter |
| `d-numbers.*` | No WebGL: count-up lead figure, pinned 2D unit chart, mini simulator, recommendations | Not chosen (the contrast case) |
| `index.html` | One-page index of the options with their trade-offs | — |

To view them, copy the folder to `site/mockups/` and serve `site/` (they read `../data/*.json`, `../cost.js`), then delete the copy; nothing in `site/mockups/` should reach `main`.
