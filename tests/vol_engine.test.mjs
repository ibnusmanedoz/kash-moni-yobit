// Parity test: web/lib/vol_engine.js (BigInt port used by the app) must
// return exactly the same data as server/vol_engine.py on the recorded
// YoBit snapshot and on synthetic mock markets.
//
// Run:  node tests/vol_engine.test.mjs
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import path from "node:path";

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const VOL = require(path.join(root, "web/lib/vol_engine.js"));

const REF_PY = `
import sys, json
sys.path.insert(0, "server")
import vol_engine as V
cases = json.load(sys.stdin)
out = []
for c in cases:
    op = c["op"]
    try:
        if op == "optimize":
            r = V.optimize(c["dataset"], c.get("params"))
        elif op == "simulate":
            ds = c["dataset"]; info = ds["info"].get(c["pair"]); tick = ds["ticker"].get(c["pair"])
            depth = ds["depth"].get(c["pair"])
            rate = V.usd_rates(ds["info"], ds["ticker"]).get(V.split_pair(c["pair"])[1])
            o = c.get("opts") or {}
            r = V.simulate(info, tick, depth, rate, c.get("params"), budget_quote=o.get("budget_quote"),
                           trips_day=o.get("trips_day"), days=o.get("days"), pair=c["pair"],
                           budget_usd=o.get("budget_usd"))
        elif op == "annual":
            r = V.annual_plan(c["row"], c.get("params"))
        elif op == "evaluate":
            ds = c["dataset"]; info = ds["info"].get(c["pair"]); tick = ds["ticker"].get(c["pair"])
            depth = ds["depth"].get(c["pair"])
            rate = V.usd_rates(ds["info"], ds["ticker"]).get(V.split_pair(c["pair"])[1])
            r = V.evaluate_pair(c["pair"], info, tick, depth, rate, V.Params(c.get("params")))
        else:
            r = None
        out.append({"ok": True, "value": r})
    except Exception as e:
        out.append({"ok": False, "error": type(e).__name__ + ": " + str(e)})
json.dump(out, sys.stdout)
`;

function runPython(cases) {
  const raw = execFileSync("python3", ["-c", REF_PY], {
    cwd: root, input: JSON.stringify(cases), maxBuffer: 64 * 1024 * 1024,
  }).toString();
  return JSON.parse(raw);
}

function jsOp(c) {
  const ds = c.dataset;
  if (c.op === "optimize") return VOL.optimize(ds, c.params);
  if (c.op === "simulate") {
    const sp = VOL.splitPair(c.pair);
    const rate = VOL.usdRates(ds.info, ds.ticker)[sp[1]];
    return VOL.simulate(ds.info[c.pair], ds.ticker[c.pair], ds.depth[c.pair], rate || null, c.params,
      Object.assign({ pair: c.pair }, c.opts || {}));
  }
  if (c.op === "annual") return VOL.annualPlan(c.row, c.params);
  if (c.op === "evaluate") {
    const sp = VOL.splitPair(c.pair);
    const rate = VOL.usdRates(ds.info, ds.ticker)[sp[1]];
    return VOL.evaluatePair(c.pair, ds.info[c.pair], ds.ticker[c.pair], ds.depth[c.pair], rate || null,
      new VOL.Params(c.params));
  }
  throw new Error("unknown op " + c.op);
}

function canon(v) {
  if (Array.isArray(v)) return v.map(canon);
  if (v && typeof v === "object") {
    const o = {};
    for (const k of Object.keys(v).sort()) o[k] = canon(v[k]);
    return o;
  }
  return v;
}
function diff(a, b, p = "") {
  if (JSON.stringify(canon(a)) === JSON.stringify(canon(b))) return null;
  if (typeof a === "bigint") a = a.toString();
  if (a && b && typeof a === "object" && typeof b === "object") {
    const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
    for (const k of keys) {
      const d = diff(a[k], b[k], p + "." + k);
      if (d) return d;
    }
  }
  return p + ": py=" + JSON.stringify(a) + " js=" + JSON.stringify(b);
}

// ------------------------------------------------------------ datasets
const snap = JSON.parse(readFileSync(path.join(here, "fixtures", "snapshot_2026-12-30.json"), "utf8"));
delete snap.source;

// synthetic mock market: odd decimals, per-side fees, a crossed book, a
// thin book, a depth-1 pair, a quote coin needing a btc bridge.
const mock = {
  info: {
    aaa_bbb: { decimal_places: 6, amount_decimal_places: 4, min_price: "0.000001", min_amount: "0.01", min_total: "0.001", fee: "0.2", fee_buyer: "0.2", fee_seller: "0.2", hidden: 0 },
    ccc_usd: { decimal_places: 3, amount_decimal_places: 2, min_amount: "0.5", min_total: "1", fee: "0.3", hidden: 0 },
    ddd_usd: { decimal_places: 2, amount_decimal_places: 3, min_amount: "0.001", min_total: "0.5", fee_buyer: "0.15", fee_seller: "0.25", hidden: 0 },
    eee_usd: { decimal_places: 8, amount_decimal_places: 8, min_amount: "0.0001", min_total: "0.0001", fee: "0.2", hidden: 0 },
    fff_usd: { decimal_places: 8, amount_decimal_places: 8, min_amount: "0.0001", min_total: "0.0001", fee: "0.2", hidden: 0 },
    ggg_usd: { decimal_places: 8, amount_decimal_places: 8, min_amount: "0.0001", min_total: "0.0001", fee: "0.2", hidden: 0 },
    hhh_bbb: { decimal_places: 5, amount_decimal_places: 2, min_amount: "0.1", min_total: "0.001", fee: "0.2", hidden: 1 },
  },
  ticker: {
    bbb_usdt: { last: "1.5", vol: "900000", vol_cur: "600000" },
    usdt_usd: { last: "1", vol: "1", vol_cur: "1" },
    aaa_bbb: { last: "0.25", vol: "400000", vol_cur: "100000", updated: 1700000000 },
    ccc_usd: { last: "12.5", vol: "50000", vol_cur: "4000" },
    ddd_usd: { last: "3.333", vol: "200000", vol_cur: "60000" },
    eee_usd: { last: "1.01", vol: "90000", vol_cur: "89109" },
    fff_usd: { last: "0.5", vol: "80000", vol_cur: "160000" },
    ggg_usd: { last: "2", vol: "9000000", vol_cur: "4500000" },
    btc_usdt: { last: "48000", vol: "100", vol_cur: "0.002" },
  },
  depth: {
    aaa_bbb: { asks: [["0.2501", "40"], ["0.2505", "60"], ["0.251", "100"], ["0.252", "200"], ["0.255", "400"], ["0.26", "800"]],
               bids: [["0.2499", "40"], ["0.2495", "60"], ["0.249", "100"], ["0.248", "200"], ["0.245", "400"], ["0.24", "800"]] },
    ccc_usd: { asks: [["12.51", "100"], ["12.52", "150"], ["12.55", "300"], ["12.6", "500"], ["12.8", "900"], ["13", "2000"]],
               bids: [["12.49", "100"], ["12.48", "150"], ["12.45", "300"], ["12.4", "500"], ["12.2", "900"], ["12", "2000"]] },
    ddd_usd: { asks: [["3.34", "1000"], ["3.35", "1500"], ["3.36", "3000"], ["3.4", "5000"], ["3.5", "9000"], ["3.6", "20000"]],
               bids: [["3.32", "1000"], ["3.31", "1500"], ["3.3", "3000"], ["3.25", "5000"], ["3.15", "9000"], ["3.0", "20000"]] },
    // crossed (bid >= ask) -> rejected
    eee_usd: { asks: [["1.0", "10"], ["1.01", "10"], ["1.02", "10"], ["1.03", "10"], ["1.04", "10"]],
               bids: [["1.05", "10"], ["1.04", "10"], ["1.03", "10"], ["1.02", "10"], ["1.01", "10"]] },
    // thin book of 2 levels per side -> BOOK_TOO_THIN
    fff_usd: { asks: [["0.51", "5"], ["0.52", "5"]], bids: [["0.49", "5"], ["0.48", "5"]] },
    // one huge but wide level each side -> feasible if the floor allows it
    ggg_usd: { asks: [["2.01", "50000"], ["2.02", "50000"], ["2.03", "50000"], ["2.04", "80000"], ["2.06", "100000"], ["2.1", "200000"]],
               bids: [["1.99", "50000"], ["1.98", "50000"], ["1.97", "50000"], ["1.96", "80000"], ["1.94", "100000"], ["1.9", "200000"]] },
  },
};

// ------------------------------------------------------------ cases
const cases = [];
for (const [name, ds] of [["snapshot", snap], ["mock", mock]]) {
  for (const [tag, params] of [["default", null], ["trips2", { max_trips_day: 2 }], ["trips50", { max_trips_day: 50 }],
                               ["buffer50", { cost_buffer_pct: 50, candidates: 20 }], ["tilt", { max_impact_pct: 0.8, participation_pct: 5 }]]) {
    cases.push({ name: name + "/opt/" + tag, op: "optimize", dataset: ds, params });
  }
  const opt = VOL.optimize(ds, null);
  opt.ranked.forEach((r, i) => {
    cases.push({ name: name + "/annual/" + r.pair, op: "annual", row: r, params: null });
    cases.push({ name: name + "/sim/" + r.pair, op: "simulate", dataset: ds, pair: r.pair, params: null, opts: {} });
    cases.push({ name: name + "/sim-budget/" + r.pair, op: "simulate", dataset: ds, pair: r.pair, params: null, opts: { budget_usd: "5" } });
    cases.push({ name: name + "/sim-2x/" + r.pair, op: "simulate", dataset: ds, pair: r.pair, params: null, opts: { budget_usd: "20", trips_day: "3", days: "180" } });
    if (i === 0) cases.push({ name: name + "/sim-q/" + r.pair, op: "simulate", dataset: ds, pair: r.pair, params: null,
      opts: { budget_quote: r.q_quote, trips_day: "4" } });
  });
  for (const p of Object.keys(ds.depth)) {
    cases.push({ name: name + "/sim-all/" + p, op: "simulate", dataset: ds, pair: p, params: null, opts: {} });
    cases.push({ name: name + "/eval/" + p, op: "evaluate", dataset: ds, pair: p, params: null });
  }
}

// ------------------------------------------------------------ run
const py = runPython(cases.map(c => ({ op: c.op, dataset: c.dataset, params: c.params, pair: c.pair, opts: c.opts, row: c.row })));
let fails = 0, checked = 0;
cases.forEach((c, i) => {
  const ref = py[i];
  if (!ref.ok) {
    if (!/Exception/.test(ref.error)) { console.log("py error in " + c.name + ": " + ref.error); fails++; }
    return;
  }
  let mine;
  try { mine = jsOp(c); } catch (e) { console.log("JS threw in " + c.name + ": " + e.stack); fails++; return; }
  checked++;
  const d = diff(ref.value, mine);
  if (d) { console.log("MISMATCH " + c.name + "\n  " + d); fails++; }
});

// ------------------------------------------------------------ invariants
function check(cond, msg) { checked++; if (!cond) { fails++; console.log("FAIL " + msg); } }
const p = VOL.parse, f = VOL.fm;
check(f(p("0.00000001"), 8) === "0.00000001", "parse/fm 1e-8");
check(f(p("123456.789012345678"), 8) === "123456.78901235", "fm rounds half up");
check(f(p("1e-8"), 12) === "0.00000001", "exponent string");
check(p("48073.07") === 48073070000000000n, "parse scale");
check(p("0.1") + p("0.2") === p("0.3"), "exact 0.1+0.2");
check(VOL.parse("abc") === null && VOL.parse("") === null && VOL.parse(null) === null, "bad parse -> null");
check(VOL.dv(1n, 0n) === null, "div by zero -> null");
const so = VOL.optimize(snap, null);
for (const r of so.ranked) {
  const s = Number(r.score_total);
  check(s >= 0 && s <= 100, r.pair + " score in 0..100 (" + s + ")");
  const eg = s >= 80 ? "A" : s >= 70 ? "B" : s >= 60 ? "C" : s >= 50 ? "D" : "F";
  check(r.grade === eg, r.pair + " grade matches score (" + s + " -> " + r.grade + ")");
  check(Number(r.trips_total) <= 365 * 10, r.pair + " trips <= cap");
  check(Number(r.trips_day) <= 10.0001, r.pair + " trips/day <= 10");
  check(Math.abs(Number(r.volume_total_usd) - 50000) < 50, r.pair + " volume ~ 50000");
  check(p(r.capital_usd) >= p(r.position_usd) + p(r.drag_usd), r.pair + " capital >= position + drag");
  check(Math.abs(Number(r.fee_drag_usd) + Number(r.slip_drag_usd) - Number(r.drag_usd)) < 0.02, r.pair + " drag = fee + slip");
  check(Math.abs(Number(r.fee_pct) + Number(r.slip_pct) - Number(r.cost_pct)) < 0.002, r.pair + " cost% = fee% + slip%");
  const ap = VOL.annualPlan(r, null);
  check(Math.abs(Number(ap.months[11].cost_cum_usd) - Number(r.drag_usd)) < 0.05, r.pair + " annual cost == drag");
  check(Math.abs(Number(ap.months[11].volume_cum_usd) - Number(r.volume_total_usd)) < 60, r.pair + " annual volume == total");
  check(Math.abs(Number(ap.months[11].volume_cum_usd) - 50000) < 0.01, r.pair + " annual volume == target");
  check(ap.months.every(m => m.cushion_usd >= "0"), r.pair + " cushion never negative");
  check(ap.months.reduce((a, m) => a + m.trips, 0) === Number(r.trips_total), r.pair + " month trips sum");
}
const mopt = VOL.optimize(mock, null);
check(mopt.ranked.length + mopt.excluded.length === 6, "mock: 6 evaluated (hidden pair skipped)");
check(mopt.excluded.some(r => r.pair === "eee_usd" && r.reasons.includes("CROSSED_BOOK")), "crossed book rejected");
check(!mopt.excluded.some(r => r.pair === "hhh_bbb"), "hidden pair not evaluated");
check(mopt.stats.evaluated === 6, "mock: evaluated 6");
const simx = VOL.simulate(mock.info.eee_usd, mock.ticker.eee_usd, mock.depth.eee_usd, VOL.SCALE, null, {});
check(simx.ok === false && /crossed/.test(simx.error), "simulate refuses crossed book");
const sim2 = VOL.simulate(null, null, null, null, null, {});
check(sim2.ok === false, "simulate with no data fails cleanly");
check(JSON.stringify(so).indexOf("NaN") < 0 && JSON.stringify(so).indexOf("null") < 0, "optimize has no NaN/null in JSON");

console.log((fails ? "FAILED " : "OK ") + checked + " checks, " + fails + " failures; snapshot feasible=" +
  so.ranked.map(r => r.pair + " " + r.score_total + r.grade).join(", "));
process.exit(fails ? 1 : 0);