/* NVD Watch, mockup D: "Numbers first" (d-numbers.html). No WebGL.
   The answer is on the first screen; scrolling adds evidence. Every figure is filled from site/data/*.json.

   Motion budget (nothing else moves):
     1. The lead figure counts up from 0 once on load: 1200 ms, ease-out cubic, tabular numerals.
     2. The unit chart recolours between scroll steps: 400 ms, ease-in-out cubic, per square (colour and the
        size of the marked squares). Interrupting mid-way starts from the colours on screen.
   prefers-reduced-motion: the figure shows its final value and the chart switches instantly. */

const REDUCED = matchMedia("(prefers-reduced-motion: reduce)").matches;
const fmt = n => Math.round(n).toLocaleString("en-US");
const fmtDate = s => new Date(s.length === 10 ? s + "T00:00:00Z" : s)
  .toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric", timeZone: "UTC" });
const num = v => String(Number(v));   // 4.0 -> "4", 6.5 -> "6.5"

const [data, ke, lag, rm, model] = await Promise.all(
  ["summary", "kev_enrichment", "kev_lag", "recheck_measured", "cost_model"]
    .map(f => fetch(`../data/${f}.json`).then(r => r.json())));

/* ---------- numbers into the copy ---------- */
const live = data.cves_live;
const monthly = rm.monthly_flow.windows.map(w => w.requeues);
const requeue = Math.max(...monthly), requeueMin = Math.min(...monthly);
const oneTime = rm.one_time_load[rm.threshold_key];
const est = NVDCost.outputs(model, requeue, model.default_minutes, model.rate, 0);
const kl = ke.listed_in_window;   // KEV additions in the window, any publication year (readiness, goal)
const wins = rm.monthly_flow.windows;
const fills = {
  live: fmt(live),
  window: `${fmtDate(data.window_utc[0])} to ${fmtDate(data.window_utc[1])}`,
  pulled: fmtDate(data.pulled_at_utc),
  pct_cpe: `${data.pct_with_cpe_live}%`,
  with_cpe: fmt(data.with_cpe_live),
  cna_product: `${data.pct_cna_names_product_live}%`,
  any_cvss: `${data.pct_with_any_cvss_live}%`,
  kev: `${data.in_kev_with_cpe} of ${data.in_kev}`,
  kev_n: fmt(data.in_kev),
  listed: fmt(kl.kev_cves),
  rd_pub: fmt(kl.triage_public_before_kev),
  rd_ready: fmt(kl.triage_cpe_before_kev),
  rd_after: fmt(kl.triage_cpe_only_after_kev),
  rd_2h: fmt(kl.triage_cpe_within_2h_of_kev),
  goal: `${kl.within_one_business_day} of ${kl.kev_cves}`,
  requeue: fmt(requeue),
  requeue_range: `${requeueMin} to ${requeue}`,
  one_time: fmt(oneTime),
  t_pct: `${Math.round(rm.threshold * 100)}%`,
  capacity: est.capacity,
  cost: est.cost,
  peak: fmt(model.capacity_per_month),
  stock: fmt(rm.stock.total),
  rq_span: `${fmtDate(wins[0].from)} to ${fmtDate(wins[wins.length - 1].to)}`,
  rq_measured: fmtDate(rm.measured_on),
  ns_share: `${(100 * data.statuses.find(s => s.api_status === "Deferred").count / live).toFixed(1)}%`,
  none_list: (l => l.length > 1 ? `${l.slice(0, -1).join(", ")} and ${l[l.length - 1]}` : l.join(""))(
    data.statuses.filter(s => Number(s.pct_with_cpe) === 0).map(s => s.label)),
};
document.querySelectorAll("[data-fill]").forEach(el => { el.textContent = fills[el.dataset.fill] ?? ""; });

/* ---------- 1. the lead figure counts up ---------- */
{
  const el = document.querySelector("[data-count]");
  const final = fills.pct_cpe, target = Number(data.pct_with_cpe_live);
  const dec = (String(data.pct_with_cpe_live).split(".")[1] || "").length;
  // The hidden ghost holds the final width, so the definition beside it does not shift while counting.
  el.innerHTML = `<span class="ghost" aria-hidden="true">${final}</span><span class="count" aria-hidden="true"></span><span class="sr-only">${final}</span>`;
  const out = el.querySelector(".count");
  if (REDUCED) out.textContent = final;
  else {
    const t0 = performance.now(), D = 1200;
    const tick = now => {
      const f = Math.min(1, (now - t0) / D), e = 1 - Math.pow(1 - f, 3);
      out.textContent = f < 1 ? `${(target * e).toFixed(dec)}%` : final;
      if (f < 1) requestAnimationFrame(tick);
    };
    out.textContent = `${(0).toFixed(dec)}%`;
    requestAnimationFrame(tick);
  }
}

/* ---------- 2. the unit chart: one square per CVE, grouped by NVD status ---------- */
const statuses = data.statuses;   // six non-rejected statuses, largest first; counts sum to cves_live
const N = statuses.reduce((a, s) => a + s.count, 0);
const sq = [];                    // { si, cpe, kev, rq }
const bands = [];                 // index range per status
statuses.forEach((s, si) => {
  const nCpe = Math.round(s.count * s.pct_with_cpe / 100);
  bands.push({ start: sq.length, end: sq.length + s.count, nCpe });
  for (let j = 0; j < s.count; j++) sq.push({ si, cpe: j < nCpe, kev: false, rq: false });
});
// Mark k squares spread evenly through a list of square indices, so the marks are visible. Placement is arbitrary.
const pickInto = (list, k, key) => {
  for (let j = 0; j < Math.min(k, list.length); j++) sq[list[Math.floor((j + 0.5) * list.length / k)]][key] = true;
};
const range = (b, test) => { const out = []; for (let i = b.start; i < b.end; i++) if (test(sq[i])) out.push(i); return out; };
const iOf = api => statuses.findIndex(s => s.api_status === api);
// KEV CVEs in the window: the ones with CPE drawn from Enriched, any without CPE from Undergoing, then any other no-CPE square.
pickInto(range(bands[iOf("Analyzed")], p => p.cpe), data.in_kev_with_cpe, "kev");
{
  const need = data.in_kev - data.in_kev_with_cpe;
  if (need > 0) {
    let pool = range(bands[iOf("Undergoing Analysis")], p => !p.cpe);
    if (pool.length < need) pool = sq.map((p, i) => i).filter(i => !sq[i].cpe);
    pickInto(pool, need, "kev");
  }
}
// The monthly re-check, shown for scale in Not Scheduled.
pickInto(range(bands[iOf("Deferred")], () => true), requeue, "rq");

// Text alternative (also the printed version of the chart).
document.querySelector("#units-table tbody").innerHTML = statuses.map((s, si) =>
  `<tr><th scope="row">${s.label}</th><td>${fmt(s.count)}</td><td>${fmt(bands[si].nCpe)}</td></tr>`).join("") +
  `<tr><th scope="row">All, excluding Rejected</th><td>${fmt(N)}</td><td>${fmt(data.with_cpe_live)}</td></tr>`;

// Palette and states.
const hex = h => [1, 3, 5].map(i => parseInt(h.slice(i, i + 2), 16));
const PAL = [hex("#5f8591"), hex("#0e7c99"), hex("#cdc5b8"), hex("#e2ddd3"), hex("#9c9284")];
const BASE = 0, CPE = 1, NOCPE = 2, FADED = 3, KEVNOCPE = 4;
const STATES = 4;
const colourOf = [
  () => BASE,
  p => (p.cpe ? CPE : NOCPE),
  p => (p.kev ? (p.cpe ? CPE : KEVNOCPE) : FADED),
  p => (p.rq ? CPE : FADED),
];
const markOf = [() => 0, () => 0, p => (p.kev ? 1 : 0), p => (p.rq ? 1 : 0)];
const target = Array.from({ length: STATES }, (_, s) => Uint8Array.from(sq, colourOf[s]));
const targetMark = Array.from({ length: STATES }, (_, s) => Uint8Array.from(sq, markOf[s]));
const cur = new Float32Array(N * 3), from = new Float32Array(N * 3);
const mCur = new Float32Array(N), mFrom = new Float32Array(N);
for (let i = 0; i < N; i++) for (let c = 0; c < 3; c++) cur[i * 3 + c] = PAL[target[0][i]][c];

const box = document.querySelector(".units");
const canvas = box.querySelector("canvas");
const ctx = canvas.getContext("2d");
const labels = statuses.map(s => {
  const el = document.createElement("span");
  el.className = "lbl"; el.setAttribute("aria-hidden", "true");
  el.innerHTML = `<b>${fmt(s.count)}</b>${s.label}`;
  box.appendChild(el);
  return el;
});

let L = null;   // layout in device pixels
const layout = () => {
  const dpr = Math.min(devicePixelRatio || 1, 2);
  const w = box.clientWidth, h = box.clientHeight;
  if (!w || !h) return;
  const labelSpace = w < 600 ? 64 : 76;
  const gw = w, gh = Math.max(60, h - labelSpace);
  let best = { p: 0 };
  const c0 = Math.max(1, Math.round(Math.sqrt(N * gw / gh)));
  for (let cols = Math.max(1, c0 - 60); cols <= c0 + 60; cols++) {
    const rows = Math.ceil(N / cols), p = Math.min(gw / cols, gh / rows);
    if (p > best.p) best = { p, cols, rows };
  }
  const P = Math.max(1, Math.floor(best.p * dpr));             // pitch, whole device pixels
  const gap = P >= 5 ? Math.round(P * 0.2) : P >= 3 ? 1 : 0;
  canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
  const img = ctx.createImageData(canvas.width, canvas.height);
  L = { dpr, P, cell: P - gap, cols: best.cols, rows: best.rows, w, h, img, buf: new Uint32Array(img.data.buffer) };
  // Labels under the grid at the left edge of each band, stacked down a level when they would overlap.
  const gridBottom = best.rows * P / dpr;
  const right = [];
  labels.forEach((el, si) => {
    const col = Math.floor(bands[si].start / best.rows) + (bands[si].start % best.rows > best.rows / 2 ? 1 : 0);
    const x = Math.min(col, best.cols - 1) * P / dpr;
    const lw = el.offsetWidth;
    const left = Math.max(0, Math.min(x, w - lw));
    let lev = 0;
    while (right[lev] !== undefined && left < right[lev] + 10) lev++;
    right[lev] = left + lw;
    el.style.left = `${left}px`;
    el.style.top = `${gridBottom + 12 + lev * 34}px`;
    el.style.zIndex = 10 - lev;   // lower labels' ticks pass behind the labels above them
    el.style.setProperty("--tx", `${x - left}px`);
    el.style.setProperty("--th", `${12 + lev * 34}px`);
  });
  draw();
};

const draw = () => {
  if (!L) return;
  const { P, cell, rows, dpr, img, buf } = L;
  const W = canvas.width, H = canvas.height;
  buf.fill(0);
  for (let i = 0; i < N; i++) {
    const x0 = Math.floor(i / rows) * P, y0 = (i % rows) * P;
    const r = cur[i * 3] | 0, g = cur[i * 3 + 1] | 0, b = cur[i * 3 + 2] | 0;
    const px = (255 << 24) | (b << 16) | (g << 8) | r;
    for (let y = y0; y < y0 + cell && y < H; y++) {
      const row = y * W;
      for (let x = x0; x < x0 + cell && x < W; x++) buf[row + x] = px;
    }
  }
  ctx.putImageData(img, 0, 0);
  // Marked squares (KEV, re-queues): drawn larger, on top, with a paper edge.
  const M = Math.max(P * 2.4, 9 * dpr);
  ctx.lineWidth = Math.max(1, dpr);
  ctx.strokeStyle = "#f7f5f1";
  for (let i = 0; i < N; i++) {
    const m = mCur[i];
    if (m < 0.01) continue;
    const s = M * m, cx = Math.floor(i / rows) * P + cell / 2, cy = (i % rows) * P + cell / 2;
    ctx.fillStyle = `rgb(${cur[i * 3] | 0},${cur[i * 3 + 1] | 0},${cur[i * 3 + 2] | 0})`;
    ctx.fillRect(cx - s / 2, cy - s / 2, s, s);
    ctx.strokeRect(cx - s / 2, cy - s / 2, s, s);
  }
};

let state = 0, anim = null;
const setState = s => {
  if (s === state) return;
  state = s;
  from.set(cur); mFrom.set(mCur);
  const tc = target[s], tm = targetMark[s];
  const apply = e => {
    for (let i = 0; i < N; i++) {
      const c = PAL[tc[i]];
      for (let k = 0; k < 3; k++) cur[i * 3 + k] = from[i * 3 + k] + (c[k] - from[i * 3 + k]) * e;
      mCur[i] = mFrom[i] + (tm[i] - mFrom[i]) * e;
    }
    draw();
  };
  if (anim) cancelAnimationFrame(anim);
  if (REDUCED) { apply(1); return; }
  const t0 = performance.now(), D = 400;
  const tick = now => {
    const f = Math.min(1, (now - t0) / D);
    apply(f < 0.5 ? 4 * f * f * f : 1 - Math.pow(-2 * f + 2, 3) / 2);
    anim = f < 1 ? requestAnimationFrame(tick) : null;
  };
  anim = requestAnimationFrame(tick);
};

new ResizeObserver(layout).observe(box);
document.fonts?.ready.then(layout);
const steps = [...document.querySelectorAll(".step")];
const io = new IntersectionObserver(entries => {
  entries.forEach(en => {
    if (!en.isIntersecting) return;
    steps.forEach(st => st.classList.toggle("is-active", st === en.target));
    setState(Number(en.target.dataset.state));
  });
}, { rootMargin: "-45% 0px -45% 0px" });
steps.forEach(st => io.observe(st));

/* ---------- 3. the gate by year: median CVE-to-KEV lag (2D SVG) ---------- */
{
  const years = Object.keys(lag.by_year).sort();
  const max = Math.max(...years.map(y => Number(lag.by_year[y].median_days)));
  const rowH = 38, top = 12, x0 = 60, span = 300, H = top + years.length * rowH + 14;
  const last = years[years.length - 1];
  const through = fmtDate(lag.through);
  const desc = years.map(y => `${y}${y === last ? ` to ${through}` : ""}: ${num(lag.by_year[y].median_days)} days`).join(". ") +
    ". Computed by NVD Watch from the CISA KEV feed and NVD publication dates.";
  const bars = years.map((y, i) => {
    const v = Number(lag.by_year[y].median_days), w = Math.round(span * v / max), yy = top + i * rowH + 8;
    return `<text class="yr" x="0" y="${yy + 17}">${y}</text>` +
      `<rect class="bar" x="${x0}" y="${yy}" width="${w}" height="24"/>` +
      `<text class="val" x="${x0 + w + 8}" y="${yy + 17}">${num(v)} days</text>`;
  }).join("");
  document.getElementById("lag-figure").innerHTML =
    `<h3>Median days from CVE publication to KEV listing</h3>` +
    `<svg viewBox="0 0 560 ${H}" role="img" aria-labelledby="lag-t lag-d"><title id="lag-t">Median CVE-to-KEV lag by year</title>` +
    `<desc id="lag-d">${desc}</desc><line class="axis" x1="${x0}" y1="${top}" x2="${x0}" y2="${H - 10}"/>${bars}</svg>` +
    `<figcaption class="note">KEV listings by year added, CVEs published in the listing year or the year before; calendar days from NVD publication to KEV <code>dateAdded</code>. ${last} is through ${through}. Computed by NVD Watch (<code>scripts/kev_lag.py</code>).</figcaption>`;
  const parts = years.map((y, i) => `${num(lag.by_year[y].median_days)}${i === 0 ? " days" : ""} in ${y}`);
  parts[parts.length - 1] = `${num(lag.by_year[last].median_days)} so far in ${last}`;
  document.getElementById("lag-sentence").textContent =
    `By our count, the median lag from CVE publication to a KEV listing was ${parts.slice(0, -1).join(", ")}, and ${parts[parts.length - 1]}. ` +
    `In this window, ${fills.rd_ready} of the ${fills.rd_pub} newly listed CVEs that were already public had CPE before the listing.`;
}

/* ---------- 4. the mini simulator ---------- */
{
  const slider = document.getElementById("sim-cves"), out = document.getElementById("sim-cves-out");
  slider.min = requeueMin; slider.max = requeue; slider.value = requeue;
  const seg = document.getElementById("sim-minutes");
  seg.innerHTML = model.minutes.map(m =>
    `<label><input type="radio" name="minutes" value="${m}"${m === model.default_minutes ? " checked" : ""}><span>${m}</span></label>`).join("");
  const update = () => {
    const cves = Number(slider.value);
    const minutes = Number(seg.querySelector("input:checked").value);
    const o = NVDCost.outputs(model, cves, minutes, model.rate, oneTime);
    out.textContent = fmt(cves);
    document.getElementById("sim-sentence").innerHTML = o.sentence;   // the model's own template; values are numbers
    document.getElementById("sim-once").textContent =
      `The one-time load of ${fills.one_time} CVEs already at EPSS ${fills.t_pct} costs about ${o.once} once, at the same minutes and $${fmt(model.rate)} an hour. ` +
      `Across ${Math.min(...model.minutes)} to ${Math.max(...model.minutes)} minutes, ${fmt(cves)} a month costs ${o.low_high} a year.`;
  };
  slider.addEventListener("input", update);
  seg.addEventListener("change", update);
  update();
}
