/* NVD Watch — Mockup B, "The field" (mockups/b-field.html).
   Every non-rejected CVE in the 30-day window is one square tile on a flat floor: a unit chart that tilts
   into 3D. Tiles sit in six blocks, one per NVD status, each block's area proportional to its count
   (data/summary.json). Which tile stands for which CVE is arbitrary; counts and colours are real.

   Scroll states (one per screen):
     0  overhead, every tile one neutral colour
     1  overhead, teal = has CPE, warm grey = none
     2  camera tilts; the window's KEV CVEs rise into tall columns
     3  one month of re-checks lifts out of Not Scheduled into a row; everything else fades
     4  the field settles flat and faded under the recommendations

   Motion budget (everything that moves):
     - Scroll scrub between states: tile positions, heights, colours and the camera interpolate with
       smoothstep; the scrub follows the scroll position at 0.08 per frame (settles in about 0.5 s).
     - Camera: overhead (states 0–1, FOV 16°) → tilted 36–40° (states 2–3, FOV 26°) → 62° (state 4), same scrub.
     - Mouse parallax: up to ±7° of azimuth, tilted states only, eased at 0.06 per frame.
     - Re-check tiles in state 3: bob ±0.03 world units, sine, 2.4 s period.
     - Scroll hint: opacity fade over 0.4 s (CSS).
     Reduced motion: the stage snaps to the nearest state with no easing; no parallax, no bob. */
import * as THREE from "three";

const REDUCED = matchMedia("(prefers-reduced-motion: reduce)").matches;
const FINE_POINTER = matchMedia("(pointer: fine)").matches;
const fmt = n => Math.round(n).toLocaleString("en-US");
const fmtDate = s => new Date(s).toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric", timeZone: "UTC" });
const clamp = (x, a, b) => Math.min(b, Math.max(a, x));
const lerp = (a, b, f) => a + (b - a) * f;
const smooth = t => t * t * (3 - 2 * t);

const [data, ke, lag, rm, model] = await Promise.all([
  fetch("../data/summary.json").then(r => r.json()),
  fetch("../data/kev_enrichment.json").then(r => r.json()),
  fetch("../data/kev_lag.json").then(r => (r.ok ? r.json() : null)).catch(() => null),
  fetch("../data/recheck_measured.json").then(r => r.json()),
  fetch("../data/cost_model.json").then(r => r.json()),   // the re-check cost rule (scripts/cost_model.py)
]);

/* ---------- numbers into the copy ---------- */
const live = data.cves_live;
const statuses = data.statuses;                 // six non-rejected statuses; counts sum to cves_live
const monthly = rm.monthly_flow.windows.map(w => w.requeues);
const requeue = Math.max(...monthly);           // the highest month measured, as on the scorecard
const est = NVDCost.outputs(model, requeue, model.default_minutes, model.rate, 0);
const kl = ke.listed_in_window;                 // every KEV listing in the window, any publication year
const years = lag ? Object.keys(lag.by_year).sort() : [];
const pulledYear = new Date(data.pulled_at_utc).getUTCFullYear();
const lagParts = years.map((y, i) => {
  const d = fmt(lag.by_year[y].median_days);
  if (i === 0) return `${d} days in ${y}`;
  return `${d} ${i === years.length - 1 && Number(y) === pulledYear ? "so far in" : "in"} ${y}`;
});
const joinAnd = a => (a.length < 3 ? a.join(" and ") : `${a.slice(0, -1).join(", ")}, and ${a[a.length - 1]}`);
const largest = statuses.reduce((a, s) => (s.count > a.count ? s : a));
const days = Math.round((Date.parse(data.window_utc[1]) - Date.parse(data.window_utc[0])) / 864e5);

const fills = {
  days: String(days),
  live: fmt(live),
  window: `${fmtDate(data.window_utc[0])} to ${fmtDate(data.window_utc[1])}`,
  pct_cpe: `${data.pct_with_cpe_live}%`,
  with_cpe: fmt(data.with_cpe_live),
  largest_note: largest.pct_with_cpe === 0
    ? `The largest block, ${largest.label}, has none.`
    : `The largest block, ${largest.label}, has ${largest.pct_with_cpe}% with CPE.`,
  pct_names: `${data.pct_cna_names_product_live}%`,
  kev: `${fmt(data.in_kev_with_cpe)} of ${fmt(data.in_kev)}`,
  kev_n: fmt(data.in_kev),
  kev_cpe: fmt(data.in_kev_with_cpe),
  listed: fmt(kl.kev_cves),
  lw: `${fmtDate(ke.window[0])} to ${fmtDate(ke.window[1])}`,
  ready_den: fmt(kl.triage_public_before_kev),
  ready_num: fmt(kl.triage_cpe_before_kev),
  ready: `${fmt(kl.triage_cpe_before_kev)} of ${fmt(kl.triage_public_before_kev)}`,
  goal: `${fmt(kl.within_one_business_day)} of ${fmt(kl.kev_cves)}`,
  lag_series: lagParts.length ? joinAnd(lagParts) : "not available this week",
  requeue: fmt(requeue),
  requeue_range: `${Math.min(...monthly)} to ${requeue}`,
  one_time: fmt(rm.one_time_load[rm.threshold_key]),
  t_pct: `${Math.round(rm.threshold * 100)}%`,
  capacity: est.capacity,
  cost: est.cost,
  rq_measured: fmtDate(rm.measured_on),
  minutes: String(model.default_minutes),
  rate: `$${fmt(model.rate)}`,
  pulled: fmtDate(data.pulled_at_utc),
};
document.querySelectorAll("[data-fill]").forEach(el => {
  if (!(el.dataset.fill in fills)) console.warn(`no value for data-fill="${el.dataset.fill}"`);
  el.textContent = fills[el.dataset.fill] ?? "";
});

/* ---------- layout: six blocks in two rows, area proportional to count ---------- */
const PITCH = 0.1, TILE = 0.082, FLAT = 0.02, GAP = 3;       // GAP in tiles
const COL_H = 3.0, RQ_Y = 0.85, RQ_TILE = 0.16, RQ_H = 0.05;
const ASPECT = 1.25;                                          // field about 1.25 times as wide as deep
const blocks = statuses.map(s => ({ s, count: s.count, nCpe: Math.round(s.count * s.pct_with_cpe / 100) }));

function arrange(split) {
  const rows = split >= blocks.length ? [blocks] : [blocks.slice(0, split), blocks.slice(split)];
  const target = Math.sqrt(live * ASPECT);                    // field width in tiles
  const placed = [], rowW = [];
  let z = 0;
  rows.forEach((row, r) => {
    const h = Math.max(1, Math.round(row.reduce((a, b) => a + b.count, 0) / target));
    let x = 0;
    row.forEach(b => {
      const cols = Math.max(1, Math.ceil(b.count / h));
      placed.push({ ...b, row: r, x0: x, z0: z, cols, h });
      x += cols + GAP;
    });
    rowW[r] = x - GAP;
    z += h + GAP;
  });
  const width = Math.max(...rowW), depth = z - GAP;
  placed.forEach(p => { p.x0 += (width - rowW[p.row]) / 2; });    // centre each row
  const score = Math.abs(width / depth - ASPECT) + Math.abs(rowW[0] - (rowW[1] ?? rowW[0])) / width;
  return { placed, width, depth, score };
}
const splits = blocks.length > 1 ? blocks.map((_, k) => k).slice(1) : [1];
const lay = splits.map(arrange).reduce((a, b) => (b.score < a.score ? b : a));
const wx = tx => (tx - lay.width / 2 + 0.5) * PITCH;            // tile column → world x
const wz = tz => (tz - lay.depth / 2 + 0.5) * PITCH;            // tile row → world z
lay.placed.forEach(p => {
  p.wx0 = wx(p.x0) - PITCH / 2; p.wx1 = wx(p.x0 + p.cols - 1) + PITCH / 2;
  p.wz0 = wz(p.z0) - PITCH / 2; p.wz1 = wz(p.z0 + p.h - 1) + PITCH / 2;
});
const bounds = { x0: -lay.width * PITCH / 2, x1: lay.width * PITCH / 2, z0: -lay.depth * PITCH / 2, z1: lay.depth * PITCH / 2 };

/* ---------- one record per CVE ---------- */
const tiles = [];
lay.placed.forEach((p, bi) => {
  for (let j = 0; j < p.count; j++) {
    const col = Math.floor(j / p.h), row = j % p.h;              // column-major: the partial column is last
    tiles.push({ bi, x: wx(p.x0 + col), z: wz(p.z0 + row), cpe: j < p.nCpe, kev: false, rq: false });
  }
});
const N = tiles.length;

// Deterministic scatter: which tiles are KEV or re-checks is arbitrary, the counts are not.
const mulberry32 = seed => () => {
  seed = (seed + 0x6D2B79F5) | 0;
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
};
const rand = mulberry32(20261207);
const blockOf = api => lay.placed.findIndex(p => p.s.api_status === api);
function mark(n, flag, preferBlock, test) {
  const pool = (bi, ok) => tiles.filter(t => (bi < 0 || t.bi === bi) && ok(t) && !t.kev && !t.rq);
  let cand = pool(preferBlock, test);
  if (cand.length < n) cand = pool(-1, test);                     // fall back to any matching tile
  for (let k = cand.length - 1; k > 0; k--) { const r = Math.floor(rand() * (k + 1)); [cand[k], cand[r]] = [cand[r], cand[k]]; }
  cand.slice(0, n).forEach(t => { t[flag] = true; });
  return Math.min(n, cand.length);
}
// KEV CVEs with CPE stand in the Enriched block; any without CPE come from Undergoing Enrichment.
mark(data.in_kev_with_cpe, "kev", blockOf("Analyzed"), t => t.cpe);
mark(data.in_kev - data.in_kev_with_cpe, "kev", blockOf("Undergoing Analysis"), t => !t.cpe);
// One month of re-checks, drawn from Not Scheduled to show scale.
const iNS = blockOf("Deferred");
mark(requeue, "rq", iNS, t => !t.cpe);

/* ---------- target position, scale and colour for each state ---------- */
const STATES = 5;
const P = Array.from({ length: STATES }, () => new Float32Array(N * 3));
const S = Array.from({ length: STATES }, () => new Float32Array(N * 3));
const C = Array.from({ length: STATES }, () => new Float32Array(N * 3));
const col = {
  neutral: new THREE.Color("#5f8591"), cpe: new THREE.Color("#0e7c99"), noCpe: new THREE.Color("#cdc5b8"),
  kev: new THREE.Color("#1d4e5f"), kevNoCpe: new THREE.Color("#9c9284"), faded: new THREE.Color("#e2ddd3"),
};
col.fadedCpe = col.cpe.clone().lerp(new THREE.Color("#f7f5f1"), 0.72);
const nsBlock = lay.placed[iNS] ?? lay.placed[0];
const rqStep = Math.min(0.25, (nsBlock.wx1 - nsBlock.wx0) / Math.max(1, requeue));
const rqX0 = (nsBlock.wx0 + nsBlock.wx1) / 2 - rqStep * (requeue - 1) / 2;
const rqZ = (nsBlock.wz0 + nsBlock.wz1) / 2;
const set3 = (arr, i, a, b, c) => { arr[i * 3] = a; arr[i * 3 + 1] = b; arr[i * 3 + 2] = c; };
const setC = (arr, i, c) => set3(arr, i, c.r, c.g, c.b);
const rqFlag = new Uint8Array(N);
let rqI = 0;
const kevSum = { x: 0, z: 0, n: 0 };
tiles.forEach((t, i) => {
  const flat = s => { set3(P[s], i, t.x, FLAT / 2, t.z); set3(S[s], i, TILE, FLAT, TILE); };
  for (let s = 0; s < STATES; s++) flat(s);
  setC(C[0], i, col.neutral);
  setC(C[1], i, t.cpe ? col.cpe : col.noCpe);
  if (t.kev) {
    set3(P[2], i, t.x, COL_H / 2, t.z); set3(S[2], i, TILE, COL_H, TILE);
    setC(C[2], i, t.cpe ? col.kev : col.kevNoCpe);
    kevSum.x += t.x; kevSum.z += t.z; kevSum.n++;
  } else setC(C[2], i, t.cpe ? col.cpe : col.noCpe);
  if (t.rq) {
    rqFlag[i] = 1;
    set3(P[3], i, rqX0 + rqI++ * rqStep, RQ_Y, rqZ); set3(S[3], i, Math.min(RQ_TILE, rqStep * 0.7), RQ_H, Math.min(RQ_TILE, rqStep * 0.7));
    setC(C[3], i, col.cpe);
  } else setC(C[3], i, t.cpe ? col.fadedCpe : col.faded);
  setC(C[4], i, t.cpe ? col.fadedCpe : col.faded);
});

/* ---------- scene ---------- */
const canvas = document.querySelector(".stage");
// No WebGL (off, blocked, or lost): hide the empty canvas and say so. The text steps are already filled in.
const noWebGL = () => {
  document.documentElement.classList.add("no-webgl");
  document.querySelector(".nogl").hidden = false;
};
let renderer;
try {
  renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true });
} catch (e) {
  noWebGL();
  throw new Error("WebGL unavailable; the field is replaced by a notice.");
}
canvas.addEventListener("webglcontextlost", e => { e.preventDefault(); renderer.setAnimationLoop(null); noWebGL(); });
renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
const scene = new THREE.Scene();
// Lit so that a tile's top face shows its colour at about full value and the column sides read darker.
// (three.js r155+ lights are physical: intensities are multiplied by pi to match the old units.)
scene.add(new THREE.AmbientLight(0xffffff, 0.55 * Math.PI));
const sun = new THREE.DirectionalLight(0xffffff, 0.5 * Math.PI);
sun.position.set(3, 10, 4);
scene.add(sun);

const mesh = new THREE.InstancedMesh(new THREE.BoxGeometry(1, 1, 1), new THREE.MeshLambertMaterial({ color: 0xffffff }), N);
mesh.instanceColor = new THREE.InstancedBufferAttribute(new Float32Array(N * 3), 3);
mesh.instanceMatrix.setUsage(THREE.DynamicDrawUsage);
mesh.instanceColor.setUsage(THREE.DynamicDrawUsage);
mesh.frustumCulled = false;                    // instance matrices move; the default bounds would go stale
scene.add(mesh);
const im = mesh.instanceMatrix.array, ic = mesh.instanceColor.array;

/* ---------- camera: one framing per state, fitted to the free part of the screen ---------- */
const CAM = [
  { elev: 89.9, azim: 0, fov: 16 },
  { elev: 89.9, azim: 0, fov: 16 },
  { elev: 36, azim: -24, fov: 26 },
  { elev: 40, azim: -12, fov: 26 },
  { elev: 62, azim: 0, fov: 20 },
];
const TOP = [FLAT, FLAT, COL_H + 0.3, RQ_Y + 0.3, FLAT];   // highest point in each state (with room for callouts)
const D2R = Math.PI / 180;
const camera = new THREE.PerspectiveCamera(16, 1, 0.1, 2000);
const fitCam = new THREE.PerspectiveCamera(16, 1, 0.1, 2000);
const origin = new THREE.Vector3();
const v = new THREE.Vector3();
const place = (cam, elev, azim, d) => {
  const el = elev * D2R, az = azim * D2R;
  cam.position.set(d * Math.cos(el) * Math.sin(az), d * Math.sin(el), d * Math.cos(el) * Math.cos(az));
  cam.up.set(0, 1, 0);
  cam.lookAt(origin);
  cam.updateMatrixWorld();
};
// The part of the screen the field may use: right of the copy on wide screens, above it on narrow ones.
// 40px top and bottom are left for the block labels.
const region = (W, H) => {
  if (W > 900) {
    const x = Math.min(W - 300, Math.max(600, W * 0.42));
    return { x, y: 84 + 40, w: W - x - 80, h: H - 84 - 48 - 80 };   // 80px right: scrollbar plus the end labels
  }
  return { x: 12, y: 64 + 36, w: W - 24, h: Math.max(120, H * 0.5 - 64 - 72) };
};
function fit(s, W, H, reg) {
  const c = CAM[s];
  fitCam.fov = c.fov; fitCam.aspect = W / H; fitCam.clearViewOffset(); fitCam.updateProjectionMatrix();
  const corners = [];
  for (const x of [bounds.x0, bounds.x1]) for (const y of [0, TOP[s]]) for (const z of [bounds.z0, bounds.z1]) corners.push(new THREE.Vector3(x, y, z));
  const measure = d => {
    place(fitCam, c.elev, c.azim, d);
    const e = { x0: Infinity, x1: -Infinity, y0: Infinity, y1: -Infinity, behind: false };
    for (const p of corners) {
      v.copy(p).applyMatrix4(fitCam.matrixWorldInverse);
      if (v.z > -0.5) e.behind = true;
      v.copy(p).project(fitCam);
      e.x0 = Math.min(e.x0, v.x); e.x1 = Math.max(e.x1, v.x); e.y0 = Math.min(e.y0, v.y); e.y1 = Math.max(e.y1, v.y);
    }
    return e;
  };
  let lo = 4, hi = 1500;
  for (let k = 0; k < 40; k++) {
    const mid = (lo + hi) / 2, e = measure(mid);
    const ok = !e.behind && (e.x1 - e.x0) / 2 * W <= reg.w && (e.y1 - e.y0) / 2 * H <= reg.h;
    if (ok) hi = mid; else lo = mid;
  }
  const e = measure(hi);
  const cx = ((e.x0 + e.x1) / 2 + 1) / 2 * W, cy = (1 - (e.y0 + e.y1) / 2) / 2 * H;
  return { d: hi, offX: cx - (reg.x + reg.w / 2), offY: cy - (reg.y + reg.h / 2) };
}

/* ---------- DOM labels projected from the field ---------- */
const labelLayer = document.querySelector(".labels");
const statusLabels = lay.placed.map(p => {
  const el = document.createElement("span");
  el.innerHTML = `<b>${fmt(p.count)}</b>${p.s.label}`;
  if (p.row === 0) el.classList.add("up");
  labelLayer.appendChild(el);
  const cx = (p.wx0 + p.wx1) / 2;
  return { el, row: p.row, ns: p === nsBlock, w: 0, anchor: new THREE.Vector3(cx, 0, p.row === 0 ? p.wz0 - 0.12 : p.wz1 + 0.12) };
});
const callout = (html, anchor) => {
  const el = document.createElement("span");
  el.className = "callout up";
  el.innerHTML = html;
  labelLayer.appendChild(el);
  return { el, anchor };
};
const kevCallout = callout(`<b>${fmt(data.in_kev)}</b>in KEV`,
  new THREE.Vector3(kevSum.n ? kevSum.x / kevSum.n : 0, COL_H + 0.12, kevSum.n ? kevSum.z / kevSum.n : 0));
const rqCallout = callout(`<b>${fmt(requeue)}</b>re-checks a month`, new THREE.Vector3((nsBlock.wx0 + nsBlock.wx1) / 2, RQ_Y + 0.12, rqZ));
// Opacity per state: block labels in states 1–2; Not Scheduled stays for the re-checks; callouts in their own state.
const OP_STATUS = [0, 1, 1, 0, 0], OP_NS = [0, 1, 1, 1, 0], OP_KEV = [0, 0, 1, 0, 0], OP_RQ = [0, 0, 0, 1, 0];
const measureLabels = () => statusLabels.forEach(l => { l.w = l.el.offsetWidth; });

let fits = [];
const resize = () => {
  const W = innerWidth, H = innerHeight;
  renderer.setSize(W, H, false);
  const reg = region(W, H);
  fits = CAM.map((_, s) => fit(s, W, H, reg));
  measureLabels();
  dirty = true;
};
let dirty = true;
addEventListener("resize", resize);
document.fonts?.ready.then(() => { measureLabels(); });

const mouse = { x: 0, y: 0 }, mouseE = { x: 0 };
if (FINE_POINTER && !REDUCED) addEventListener("pointermove", e => { mouse.x = e.clientX / innerWidth - 0.5; });

/* ---------- loop ---------- */
const progress = document.querySelector(".progress"), hint = document.querySelector(".scrollhint");
const rail = [...document.querySelectorAll(".rail a")];
let stage = 0, lastStage = -1, lastChapter = -1;
resize();

const toScreen = (anchor, W, H) => {
  v.copy(anchor).project(camera);
  return { x: (v.x + 1) / 2 * W, y: (1 - v.y) / 2 * H };
};

renderer.setAnimationLoop(t => {
  const W = innerWidth, H = innerHeight;
  const scrolled = scrollY / H;                      // one state per screen
  progress.style.width = `${100 * clamp(scrolled / (STATES - 1), 0, 1)}%`;
  hint.style.opacity = scrolled > 0.2 ? 0 : 1;
  const target = clamp(scrolled, 0, STATES - 1);
  if (REDUCED) stage = Math.round(target);
  else { stage += (target - stage) * 0.08; if (Math.abs(target - stage) < 1e-4) stage = target; }
  const a = Math.floor(stage), b = Math.min(STATES - 1, a + 1), f = REDUCED ? 0 : smooth(stage - a);

  // Chapter rail: state 1–4 is chapter 1–4; the opening state has none.
  const chapter = Math.round(stage);
  if (chapter !== lastChapter) {
    rail.forEach(l => (Number(l.dataset.ch) === chapter ? l.setAttribute("aria-current", "step") : l.removeAttribute("aria-current")));
    lastChapter = chapter;
  }

  // Tiles: rewrite every instance while the stage moves, and the re-check tiles while they bob.
  const bobW = REDUCED ? 0 : Math.max(0, 1 - Math.abs(stage - 3));
  if (dirty || stage !== lastStage || bobW > 0) {
    const Pa = P[a], Pb = P[b], Sa = S[a], Sb = S[b], Ca = C[a], Cb = C[b];
    const bob = 0.03 * bobW;
    for (let i = 0; i < N; i++) {
      const o = i * 3, m = i * 16;
      im[m] = Sa[o] + (Sb[o] - Sa[o]) * f;
      im[m + 5] = Sa[o + 1] + (Sb[o + 1] - Sa[o + 1]) * f;
      im[m + 10] = Sa[o + 2] + (Sb[o + 2] - Sa[o + 2]) * f;
      im[m + 12] = Pa[o] + (Pb[o] - Pa[o]) * f;
      im[m + 13] = Pa[o + 1] + (Pb[o + 1] - Pa[o + 1]) * f + (rqFlag[i] && bob ? bob * Math.sin(t / 2400 * 2 * Math.PI + i) : 0);
      im[m + 14] = Pa[o + 2] + (Pb[o + 2] - Pa[o + 2]) * f;
      ic[o] = Ca[o] + (Cb[o] - Ca[o]) * f;
      ic[o + 1] = Ca[o + 1] + (Cb[o + 1] - Ca[o + 1]) * f;
      ic[o + 2] = Ca[o + 2] + (Cb[o + 2] - Ca[o + 2]) * f;
    }
    mesh.instanceMatrix.needsUpdate = true;
    mesh.instanceColor.needsUpdate = true;
    lastStage = stage; dirty = false;
  }

  // Camera: interpolate the fitted framings; parallax only once the field is tilted.
  const ca = CAM[a], cb = CAM[b], fa = fits[a], fb = fits[b];
  const elev = lerp(ca.elev, cb.elev, f);
  mouseE.x += (mouse.x - mouseE.x) * 0.06;
  const tilt = clamp((80 - elev) / 40, 0, 1);
  const azim = lerp(ca.azim, cb.azim, f) + mouseE.x * 14 * tilt;
  camera.fov = lerp(ca.fov, cb.fov, f);
  camera.aspect = W / H;
  camera.setViewOffset(W, H, lerp(fa.offX, fb.offX, f), lerp(fa.offY, fb.offY, f), W, H);
  camera.updateProjectionMatrix();
  place(camera, elev, azim, lerp(fa.d, fb.d, f));
  renderer.render(scene, camera);

  // Labels: project, then push apart any that collide within a row (down for the front row, up for the back).
  const opS = lerp(OP_STATUS[a], OP_STATUS[b], f), opN = lerp(OP_NS[a], OP_NS[b], f);
  for (const row of [0, 1]) {
    const ls = statusLabels.filter(l => l.row === row)
      .map(l => ({ l, p: toScreen(l.anchor, W, H) }))
      .sort((p, q) => p.p.x - q.p.x);
    let prevRight = -Infinity, level = 0;
    for (const { l, p } of ls) {
      level = p.x - l.w / 2 < prevRight + 6 ? level + 1 : 0;
      prevRight = p.x + l.w / 2;
      l.el.style.left = `${p.x}px`;
      l.el.style.top = `${p.y + (row === 0 ? -1 : 1) * level * 30}px`;
      l.el.style.opacity = l.ns ? opN : opS;
    }
  }
  for (const [c, ops] of [[kevCallout, OP_KEV], [rqCallout, OP_RQ]]) {
    const p = toScreen(c.anchor, W, H);
    c.el.style.left = `${p.x}px`;
    c.el.style.top = `${p.y}px`;
    c.el.style.opacity = lerp(ops[a], ops[b], f);
  }
});
