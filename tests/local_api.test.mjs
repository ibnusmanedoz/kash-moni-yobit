// Tests for web/local_api.js (the Android / in-phone backend), no network:
// fetch is stubbed with canned YoBit replies.
//
// Run: node tests/local_api.test.mjs
import vm from "node:vm";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
let fails = 0, checks = 0;
function eq(a, b, msg) {
  checks++;
  if (JSON.stringify(a) !== JSON.stringify(b)) { fails++; console.log("FAIL", msg, "\n  got:", JSON.stringify(a), "\n  exp:", JSON.stringify(b)); }
}
function ok(c, msg) { checks++; if (!c) { fails++; console.log("FAIL", msg); } }

// --- fake browser environment ------------------------------------------------
const store = {};
const calls = [];
let reply = () => new Response("{}", { status: 200 });

globalThis.window = globalThis;
globalThis.localStorage = {
  getItem: (k) => (k in store ? store[k] : null),
  setItem: (k, v) => { store[k] = String(v); },
  removeItem: (k) => { delete store[k]; },
};
globalThis.fetch = async (url, opts) => { calls.push({ url: String(url), opts: opts || {} }); return reply(String(url), opts || {}); };

function load(file) { vm.runInThisContext(fs.readFileSync(path.join(ROOT, file), "utf8"), { filename: file }); }
load("web/lib/vol_engine.js");
load("web/local_api.js");
const api = globalThis.KMLocalApi;
ok(typeof api === "function", "KMLocalApi loaded");

// --- volume optimizer params (mirrors the Python server's messages) ---------
const cases = [
  [{ params: { days: "0" } }, "days must be at least 1"],
  [{ params: { days: "ab" } }, "days must be a whole number"],
  [{ params: { days: "30.5" } }, "days must be a whole number"],
  [{ params: { days: "-1" } }, "days must be a whole number"],
  [{ params: { target_usd: "0" } }, "Target USD must be greater than zero"],
  [{ params: { target_usd: "x" } }, "target usd must be a positive number"],
  [{ params: { target_usd: "1; drop" } }, "target usd must be a positive number"],
  [{ params: { max_trips_day: "ten" } }, "max trips day must be a whole number"],
  [{ params: { max_trips_day: "0" } }, "max trips day must be at least 1"],
  [{ params: { max_impact_pct: "-1" } }, "max impact pct must be a positive number"],
];
for (const [body, want] of cases) {
  const r = await api("/api/vol/optimize", body);
  eq(r.ok, false, "vol params rejected: " + JSON.stringify(body));
  eq(r.error, want, "vol params message: " + JSON.stringify(body));
}
eq(calls.length, 0, "bad params never hit the network");

// --- yobicode redeem ---------------------------------------------------------
const CODE = "YOBITUZ0HH25L3H01ABTC";
const MASK = "YOBIT...ABTC";  // same as server/app.py mask_code
for (const bad of ["", "YOBIT-SHORT", "XOBITUZ0HH25L3H010", CODE + "!", "YOBIT" + "a".repeat(70)]) {
  const r = await api("/api/yobicode/redeem", { coupon: bad });
  eq(r.ok, false, "bad code rejected: " + JSON.stringify(bad).slice(0, 40));
  ok(/doesn't look like a YoBit code/.test(r.error), "bad code message");
}
eq(calls.length, 0, "bad code never hits the network");

// no API key set yet -> friendly message, not a network call
const noKey = await api("/api/yobicode/redeem", { coupon: "  yobit uz0hh25l3h01abtc " });
eq(noKey.ok, false, "no key -> error");
eq(noKey.error, "Add your API key and secret in Settings first.", "no key message");
eq(calls.length, 0, "no key never hits the network");

// add a key, then a successful redeem
await api("/api/settings", { profile_name: "main", key: "key-123", secret: "sec-456" });
reply = () => new Response(JSON.stringify({ success: 1, return: {
  couponAmount: "0.50000000", couponCurrency: "BTC", transID: "987654", funds: { btc: "0.51" } } }), { status: 200 });
const good = await api("/api/yobicode/redeem", { coupon: " yobit" + CODE.slice(5).toLowerCase() + " " });
eq(good.ok, true, "redeem ok");
eq(good.data.amount, "0.50000000", "amount");
eq(good.data.currency, "BTC", "currency");
eq(good.data.trans_id, "987654", "trans id");
eq(good.data.code, MASK, "code masked in reply");
eq(good.data.funds, { btc: "0.51" }, "funds");
eq(calls.length, 1, "redeem made exactly ONE request (no retry)");
const c0 = calls[0];
ok(c0.url.endsWith("/tapi/"), "posted to /tapi/");
eq(c0.opts.method, "POST", "POST");
ok(String(c0.opts.body).indexOf("method=RedeemYobicode") === 0, "method=RedeemYobicode first");
ok(String(c0.opts.body).indexOf("coupon=" + CODE) > 0, "code normalised (upper, no spaces) in body");
ok(!!c0.opts.headers["Sign"] || !!c0.opts.headers["sign"], "request signed");
ok(JSON.stringify(good).indexOf(CODE) < 0, "raw code never returned to the page");

// YoBit error (top-level, the shape /tapi/ uses) that echoes the code back
reply = () => new Response(JSON.stringify({ success: 0, error: "Coupon code " + CODE + " is invalid" }), { status: 200 });
const err = await api("/api/yobicode/redeem", { coupon: CODE });
eq(err.ok, false, "yobit error -> failure");
ok(err.error.indexOf(CODE) < 0, "code scrubbed from YoBit's error");
ok(err.error.indexOf(MASK) >= 0, "masked in its place");
ok(err.error.indexOf("is invalid") >= 0, "rest of the message kept");
ok(err.error.indexOf("only be redeemed once") < 0, "definite rejection carries NO retry warning");

// nested error shape -> generic message, like the Python server
reply = () => new Response(JSON.stringify({ success: 0, return: { error: "Coupon code " + CODE + " is invalid" } }), { status: 200 });
const nested = await api("/api/yobicode/redeem", { coupon: CODE });
eq(nested.ok, false, "nested error -> failure");
eq(nested.error, "YoBit returned an error", "nested error message (same as Python)");
ok(JSON.stringify(nested).indexOf(CODE) < 0, "no code in a generic error either");

// network failure that leaks the body in the exception -> also scrubbed
reply = () => { throw new Error("boom " + CODE); };
const net = await api("/api/yobicode/redeem", { coupon: CODE });
eq(net.ok, false, "network failure -> failure");
ok(net.error.indexOf(CODE) < 0, "code scrubbed from exception text");

// non-object "return" -> friendly failure (same as Python: not a dict)
reply = () => new Response(JSON.stringify({ success: 1, return: [] }), { status: 200 });
const odd = await api("/api/yobicode/redeem", { coupon: CODE });
eq(odd.ok, false, "odd reply -> failure");
eq(odd.error.indexOf("Unexpected reply from YoBit."), 0, "odd reply message");
ok(odd.error.indexOf("only be redeemed once") >= 0, "ambiguous reply warns it may have been used");

// a transport failure is reported once, never retried: 6 redeems -> 6 calls
const before = calls.length;
reply = () => { throw new Error("socket hang up"); };
eq((await api("/api/yobicode/redeem", { coupon: CODE })).ok, false, "transport failure -> failure");
eq(calls.length - before, 1, "transport failure made exactly ONE request (no retry)");
const tr = await api("/api/yobicode/redeem", { coupon: CODE });
ok(tr.error.indexOf("Cannot reach") === 0, "transport failure message kept");
ok(tr.error.indexOf("only be redeemed once") >= 0, "transport failure warns it may have been used");

console.log(fails ? `FAILED ${fails} of ${checks} checks` : `OK ${checks} checks`);
process.exit(fails ? 1 : 0);