/*
 * Kash Moni Yobit - in-app backend for the Android version.
 *
 * Does the same job as the Python program on the desktop: keeps your API key
 * profiles, signs Trade API requests (HMAC-SHA512) and talks to YoBit. Network
 * calls go through Capacitor's native HTTP, so they are not blocked by the
 * browser's cross-site rules. Settings stay in this app's private storage.
 */
(function(){
"use strict";

const KNOWN_BASES = ["https://yobit.net", "https://yovip.net"];
const MAX_NONCE = 2147483646;
const PAIR_RE = /^[a-z0-9]+_[a-z0-9]+$/;
const PAIRS_RE = /^[a-z0-9]+_[a-z0-9]+(-[a-z0-9]+_[a-z0-9]+)*$/;
const COIN_RE = /^[A-Za-z0-9]{1,20}$/;
const STORE_KEY = "km_config_v2";

class ApiError extends Error {}

// ---------------------------------------------------------------- settings
const DEFAULTS = {
  base: KNOWN_BASES[0], save_secret: true, withdrawals_enabled: false,
  recent_pairs: [], coin_notes: {}, pair_ids: {}, profiles: {}, active: ""
};
const memSecrets = {};
let cfg = loadCfg();

function loadCfg(){
  let d = JSON.parse(JSON.stringify(DEFAULTS));
  try{
    const raw = localStorage.getItem(STORE_KEY);
    if(raw){ const st = JSON.parse(raw); for(const k in DEFAULTS){ if(k in st) d[k] = st[k]; } }
  }catch(e){}
  for(const [name, p] of Object.entries(d.profiles || {})){
    p.nonce = parseInt(p.nonce || 0, 10) || 0;
    if(p.secret) memSecrets[name] = p.secret;
    delete p.secret;
  }
  if(!(d.active in d.profiles)) d.active = Object.keys(d.profiles)[0] || "";
  return d;
}
function saveCfg(){
  const out = JSON.parse(JSON.stringify(cfg));
  for(const [name, p] of Object.entries(out.profiles)) p.secret = out.save_secret ? (memSecrets[name] || "") : "";
  try{ localStorage.setItem(STORE_KEY, JSON.stringify(out)); }
  catch(e){ throw new ApiError("Could not save settings on this phone: " + e.message); }
}
// the key in use, or a specific saved key by name (for the multi-key bot)
const profile = (name) => cfg.profiles[name || cfg.active || ""] || null;
const activeKey = () => (profile() || {}).key || "";
const activeSecret = () => memSecrets[cfg.active || ""] || "";

function cleanName(n){
  n = String(n || "").replace(/\s+/g, " ").trim();
  if(!n || n.length > 40) throw new ApiError("Give the key a name (up to 40 characters).");
  return n;
}
function nextNonce(name){
  const p = profile(name);
  if(!p) throw new ApiError("Add an API key in Settings first.");
  const n = (parseInt(p.nonce || 0, 10) || 0) + 1;
  if(n > MAX_NONCE) throw new ApiError("This API key has used up its nonce range. Create a new API key on YoBit and enter it in Settings.");
  p.nonce = n; saveCfg(); return n;
}
function bumpNonceTo(v, name){ const p = profile(name); if(p && v > (p.nonce || 0)){ p.nonce = v; saveCfg(); } }

// ---------------------------------------------------------------- numbers
function isDec(v){ return typeof v === "string" ? /^-?\d+(\.\d+)?([eE][-+]?\d+)?$/.test(v.trim()) : typeof v === "number"; }
function positiveDecimal(v, name){
  const s = String(v == null ? "" : v).trim();
  if(!isDec(s)) throw new ApiError(name + " must be a number");
  const n = Number(s);
  if(!isFinite(n) || n <= 0) throw new ApiError(name + " must be greater than zero");
  // normalise without losing digits: strip leading zeros / trailing zeros
  let out = s;
  if(/e/i.test(out)) out = n.toFixed(12);
  if(out.indexOf(".") >= 0) out = out.replace(/0+$/, "").replace(/\.$/, "");
  out = out.replace(/^0+(?=\d)/, "");
  return out;
}
const cleanPair = (v) => { v = String(v || "").trim().toLowerCase(); if(!PAIR_RE.test(v)) throw new ApiError("Pair must look like ltc_btc"); return v; };

// keep decimal values exact by turning float literals in YoBit's JSON into strings
function parseJSONExact(text){
  const t = text.replace(/("(?:[^"\\]|\\.)*")|(-?\d+\.\d+(?:[eE][-+]?\d+)?)/g, (m, str, num) => str ? str : '"' + num + '"');
  return JSON.parse(t);
}

// ---------------------------------------------------------------- HTTP
const base = () => (cfg.base || KNOWN_BASES[0]).replace(/\/+$/, "");
async function http(url, opts){
  const host = url.replace(/^https?:\/\//, "").split("/")[0];
  let r;
  try{
    const ctl = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timer = ctl ? setTimeout(() => ctl.abort(), 25000) : null;
    r = await fetch(url, Object.assign({cache: "no-store", signal: ctl ? ctl.signal : undefined}, opts || {}));
    if(timer) clearTimeout(timer);
  }catch(e){
    throw new ApiError("Cannot reach " + host + ". Check your internet/DNS or switch the domain in Settings.");
  }
  const text = await r.text();
  const head = text.slice(0, 300).toLowerCase();
  if(!text.trim().startsWith("{") && !text.trim().startsWith("[")){
    if(head.indexOf("<html") >= 0 || head.indexOf("cloudflare") >= 0)
      throw new ApiError(host + " sent a web page instead of data (probably an anti-bot check). Wait a minute or switch the domain in Settings.");
    throw new ApiError(r.ok ? "Unexpected reply from " + host + "." : host + " answered HTTP " + r.status + ". If this keeps happening, switch the domain in Settings.");
  }
  try{ return parseJSONExact(text); }catch(e){ throw new ApiError("Unexpected reply from " + host + "."); }
}

const cache = new Map();
async function cached(url, ttlMs){
  const hit = cache.get(url), now = Date.now();
  if(hit && now - hit.t < ttlMs) return hit.d;
  const d = await http(url, {headers: {"Accept": "application/json"}});
  if(d && d.success === 0) throw new ApiError(String(d.error || "YoBit returned an error"));
  cache.set(url, {t: now, d});
  if(cache.size > 400){ const first = cache.keys().next().value; cache.delete(first); }
  return d;
}

async function publicCall(method, pairs, limit){
  if(["info","ticker","depth","trades"].indexOf(method) < 0) throw new ApiError("Unknown public method");
  let url = base() + "/api/3/" + method;
  const q = [];
  if(method !== "info"){
    if(!PAIRS_RE.test(pairs || "")) throw new ApiError("Invalid pair list");
    url += "/" + pairs; q.push("ignore_invalid=1");
  }
  if(limit) q.push("limit=" + Math.max(1, Math.min(parseInt(limit, 10) || 150, 2000)));
  if(q.length) url += "?" + q.join("&");
  return cached(url, method === "info" ? 3600e3 : 2000);
}
async function defiInfo(pools){
  let url = base() + "/api/defi/info";
  if(pools){ if(!PAIRS_RE.test(pools)) throw new ApiError("Invalid pool list"); url += "/" + pools; }
  return cached(url, 3000);
}
// ---------------------------------------------------------------- candles
// Same data as the chart on YoBit's website. The chart needs YoBit's numeric
// pair id, which we read once from the pair's public trade page.
const CHART_MODES = [12, 24, 168, 744, 4464];
async function pairId(pair){
  const known = (cfg.pair_ids || {})[pair];
  if(known) return known;
  const [b, q] = pair.toUpperCase().split("_");
  let html = "";
  try{ const r = await fetch(base() + "/en/trade/" + b + "/" + q, {cache: "no-store"}); html = await r.text(); }
  catch(e){ throw new ApiError("Chart is not available right now."); }
  const m = html.match(/pair_id\s*[=:]\s*["']?(\d+)/), t = html.match(/<title>([^<]*)<\/title>/i);
  if(!m || !t || t[1].toLowerCase().indexOf((b + "/" + q).toLowerCase()) < 0) throw new ApiError("YoBit has no chart for this pair.");
  cfg.pair_ids = Object.assign({}, cfg.pair_ids || {}, {[pair]: parseInt(m[1], 10)}); saveCfg();
  return cfg.pair_ids[pair];
}
async function chartData(pair, mode){
  if(!PAIR_RE.test(pair || "")) throw new ApiError("Invalid pair");
  mode = parseInt(mode || 24, 10);
  if(CHART_MODES.indexOf(mode) < 0) throw new ApiError("Invalid chart range");
  const key = "chart:" + pair + ":" + mode, hit = cache.get(key);
  if(hit && Date.now() - hit.t < 30000) return hit.d;
  const pid = await pairId(pair);
  const d = await http(base() + "/ajax/system_chart.php", {method: "POST", body: "method=chart&pair_id=" + pid + "&mode=" + mode,
    headers: {"Content-Type": "application/x-www-form-urlencoded; charset=UTF-8", "X-Requested-With": "XMLHttpRequest", "Accept": "application/json"}});
  const candles = ((d && d.data) || []).filter(c => Array.isArray(c) && c.length >= 7).map(c => [parseInt(c[0], 10), c[1], c[2], c[3], c[4], c[5], c[6]]);
  const out = {pair, mode, candles};
  cache.set(key, {t: Date.now(), d: out});
  return out;
}

async function pairList(){
  const info = await publicCall("info");
  const out = {};
  for(const [name, p] of Object.entries(info.pairs || {})){
    out[name] = {dp: p.decimal_places != null ? p.decimal_places : 8, min_price: p.min_price, max_price: p.max_price,
      min_amount: p.min_amount, min_total: p.min_total, fee: p.fee, hidden: p.hidden || 0};
  }
  return out;
}

// ---------------------------------------------------------------- signing
const enc = new TextEncoder();
async function hmacSha512Hex(secret, msg){
  const k = await crypto.subtle.importKey("raw", enc.encode(secret), {name: "HMAC", hash: "SHA-512"}, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", k, enc.encode(msg));
  return Array.from(new Uint8Array(sig)).map(b => b.toString(16).padStart(2, "0")).join("");
}
function formEncode(fields){
  return fields.map(([k, v]) => encodeURIComponent(k) + "=" + encodeURIComponent(v).replace(/%20/g, "+")).join("&");
}

// requests must reach YoBit in nonce order: run them one at a time
let queue = Promise.resolve();
function serial(fn){ const run = queue.then(fn, fn); queue = run.catch(() => {}); return run; }

async function privateCall(method, params, attempt, prof){
  attempt = attempt || 0;
  if(prof && !profile(prof)) throw new ApiError("No saved key called '" + prof + "'.");
  const key = ((profile(prof) || {}).key || "").trim(), secret = (memSecrets[prof || cfg.active || ""] || "").trim();
  if(!key || !secret) throw new ApiError("Add your API key and secret in Settings first.");
  const data = await serial(async () => {
    const nonce = nextNonce(prof);
    const fields = [["method", method]];
    for(const [k, v] of Object.entries(params || {})){ if(v !== undefined && v !== null && v !== "") fields.push([k, String(v)]); }
    fields.push(["nonce", String(nonce)]);
    const body = formEncode(fields);
    const sign = await hmacSha512Hex(secret, body);
    return http(base() + "/tapi/", {method: "POST", body,
      headers: {"Key": key, "Sign": sign, "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}});
  });
  if(!data || typeof data !== "object") throw new ApiError("Unexpected reply from YoBit.");
  if(data.success === 1) return data;
  const err = String(data.error || "YoBit returned an error");
  if(/nonce/i.test(err)){
    const m = err.match(/should send\D*(\d+)/i);
    const nums = m ? [parseInt(m[1], 10)] : (err.match(/\d{4,}/g) || []).map(x => parseInt(x, 10));
    const cur = (profile(prof) || {}).nonce || 0;
    let target = null;
    if(nums.length && attempt === 0) target = Math.max.apply(null, nums);
    else if(attempt <= 1) target = Math.max(cur, Math.floor(Date.now() / 1000));
    else if(attempt === 2) target = Math.max(cur, Math.floor((cur + MAX_NONCE) / 2));
    if(target !== null && target < MAX_NONCE - 10){ bumpNonceTo(target, prof); return privateCall(method, params, attempt + 1, prof); }
    throw new ApiError("YoBit keeps rejecting this key's nonce (it was used by another app or bot with very high numbers). Create a new API key on YoBit and add it in Settings - new keys start fresh.");
  }
  throw new ApiError(err);
}

function buildPrivateParams(method, p){
  p = p || {};
  if(method === "getInfo") return {};
  if(method === "Trade"){
    const t = String(p.type || "").toLowerCase();
    if(t !== "buy" && t !== "sell") throw new ApiError("Type must be buy or sell");
    return {pair: cleanPair(p.pair), type: t, rate: positiveDecimal(p.rate, "Price"), amount: positiveDecimal(p.amount, "Amount")};
  }
  if(method === "RedeemYobicode") return {coupon: cleanYobicode(p.coupon)};
  if(method === "ActiveOrders") return p.pair ? {pair: cleanPair(p.pair)} : {};
  if(method === "OrderInfo" || method === "CancelOrder"){
    const oid = String(p.order_id || "").trim();
    if(!/^\d+$/.test(oid)) throw new ApiError("Order ID must be a number");
    return {order_id: oid};
  }
  if(method === "TradeHistory"){
    const out = {count: String(Math.max(1, Math.min(parseInt(p.count || 100, 10) || 100, 1000))), order: "DESC"};
    if(p.pair) out.pair = cleanPair(p.pair);
    if(/^\d+$/.test(String(p.from || ""))) out.from = String(parseInt(p.from, 10));  // skip this many newest trades (paging)
    if(/^\d+$/.test(String(p.since || ""))) out.since = String(parseInt(p.since, 10));  // unix time; per YoBit docs, with "since" only the last week is returned
    return out;
  }
  if(method === "GetDepositAddress"){
    const coin = String(p.coinName || "").trim();
    if(!COIN_RE.test(coin)) throw new ApiError("Coin must look like BTC");
    return {coinName: coin.toUpperCase(), need_new: p.need_new ? "1" : "0"};
  }
  if(method === "WithdrawCoinsToAddress"){
    if(!cfg.withdrawals_enabled) throw new ApiError("Withdrawals are switched off in Settings.");
    const coin = String(p.coinName || "").trim(), addr = String(p.address || "").trim();
    if(!COIN_RE.test(coin)) throw new ApiError("Coin must look like BTC");
    if(!addr || addr.length > 200 || /\s/.test(addr)) throw new ApiError("Address looks invalid");
    return {coinName: coin.toUpperCase(), amount: positiveDecimal(p.amount, "Amount"), address: addr};
  }
  if(method === "CreateYobicode"){
    // Docs (https://yovip.net/en/api/): CreateYobicode (alias CreateCoupon),
    // params currency + amount, needs the "withdrawals" privilege. The amount
    // leaves the balance, so the withdrawal safety switch applies.
    if(!cfg.withdrawals_enabled) throw new ApiError("Creating a code takes the coins out of your balance, so switch on withdrawals in Settings first.");
    const coin = String(p.currency || "").trim();
    if(!COIN_RE.test(coin)) throw new ApiError("Coin must look like BTC");
    return {currency: coin.toUpperCase(), amount: positiveDecimal(p.amount, "Amount")};
  }
  if(method === "DefiSwapInfo" || method === "DefiSwap"){
    const pool = cleanPair(p.pool), pay = String(p.PayCurrency || "").trim().toLowerCase();
    if(pool.split("_").indexOf(pay) < 0) throw new ApiError("Pay currency must be one of the pool's two coins");
    return {pool, PayCurrency: pay, PayAmount: positiveDecimal(p.PayAmount, "Amount")};
  }
  throw new ApiError("Method not allowed: " + method);
}

// ---------------------------------------------------------------- profiles
function profileList(){
  return Object.entries(cfg.profiles).map(([name, p]) => {
    const k = p.key || "";
    return {name, key_hint: k.length > 8 ? k.slice(0, 4) + "…" + k.slice(-4) : "set", secret_set: !!memSecrets[name]};
  });
}
function status(){
  const key = activeKey();
  return {
    base: base(), known_bases: KNOWN_BASES, key_set: !!key,
    key_hint: key.length > 8 ? key.slice(0, 4) + "…" + key.slice(-4) : "",
    secret_set: !!activeSecret(), profiles: profileList(), active: cfg.active || "",
    save_secret: !!cfg.save_secret, withdrawals_enabled: !!cfg.withdrawals_enabled,
    recent_pairs: cfg.recent_pairs || [], coin_notes: cfg.coin_notes || {},
    config_path: "this phone (app storage)", nonce: (profile() || {}).nonce || 0
  };
}
function settings(b){
  if("base" in b){
    const v = String(b.base).trim().replace(/\/+$/, "");
    if(!/^https:\/\/[a-z0-9.-]+$/i.test(v)) throw new ApiError("Domain must look like https://yobit.net");
    cfg.base = v; cache.clear();
  }
  if("save_secret" in b) cfg.save_secret = !!b.save_secret;
  if("withdrawals_enabled" in b) cfg.withdrawals_enabled = !!b.withdrawals_enabled;
  if(b.profile_name){
    const name = cleanName(b.profile_name), key = String(b.key || "").trim(), secret = String(b.secret || "").trim();
    if(!(name in cfg.profiles)){
      if(!key) throw new ApiError("Enter the API key for the new profile.");
      cfg.profiles[name] = {key, nonce: 0};
    } else if(b.new){
      throw new ApiError("A key called '" + name + "' already exists.");
    } else if(key && key !== cfg.profiles[name].key){
      cfg.profiles[name].key = key; cfg.profiles[name].nonce = 0;
    }
    if(secret) memSecrets[name] = secret;
    cfg.active = name;
  }
  if(b.switch_profile){
    if(!(b.switch_profile in cfg.profiles)) throw new ApiError("No saved key called '" + b.switch_profile + "'.");
    cfg.active = b.switch_profile;
  }
  if(b.rename_profile){
    const old = String(b.rename_profile), nn = cleanName(b.new_name);
    if(!(old in cfg.profiles)) throw new ApiError("No saved key called '" + old + "'.");
    if(nn !== old){
      if(nn in cfg.profiles) throw new ApiError("A key called '" + nn + "' already exists.");
      cfg.profiles[nn] = cfg.profiles[old]; delete cfg.profiles[old];
      if(old in memSecrets){ memSecrets[nn] = memSecrets[old]; delete memSecrets[old]; }
      if(cfg.active === old) cfg.active = nn;
    }
  }
  if(b.delete_profile){
    delete cfg.profiles[b.delete_profile]; delete memSecrets[b.delete_profile];
    if(cfg.active === b.delete_profile) cfg.active = Object.keys(cfg.profiles)[0] || "";
  }
  saveCfg();
  return status();
}
// ---------------------------------------------------------------- volume optimizer
// Mirror of server/app.py (/api/vol/optimize): same params check, same data fetch.
const VOL_INT_KEYS = ["days", "max_trips_day", "depth_limit", "candidates"];
const VOL_KEYS = ["target_usd", "days", "max_trips_day", "max_impact_pct", "max_book_share_pct",
  "participation_pct", "cost_buffer_pct", "depth_limit", "candidates", "cost_ref_pct", "cap_good_usd"];
let VOL_CACHE = {}, VOL_TTL = 20e3;

function volParams(b){
  const src = (b && b.params && typeof b.params === "object") ? b.params : (b || {});
  const out = {};
  for(const k of VOL_KEYS){
    const v = src[k];
    if(v === undefined || v === null || v === "") continue;
    const s = String(v).trim();
    if(VOL_INT_KEYS.indexOf(k) >= 0){
      if(!/^\d{1,6}$/.test(s)) throw new ApiError(k.replace(/_/g, " ") + " must be a whole number");
      if(parseInt(s, 10) < 1) throw new ApiError(k.replace(/_/g, " ") + " must be at least 1");
    } else if(!/^\d{1,9}(\.\d{1,6})?$/.test(s)){
      throw new ApiError(k.replace(/_/g, " ") + " must be a positive number");
    }
    out[k] = s;
  }
  if("target_usd" in out && !(parseFloat(out.target_usd) > 0)) throw new ApiError("Target USD must be greater than zero");
  const P = new VOL.Params(out);
  if(!(P.target_usd > 0n)) throw new ApiError("Target USD must be greater than zero");
  if(!(P.days >= 1)) throw new ApiError("Days must be at least 1");
  return P;
}

async function volDataset(P){
  const raw = await publicCall("info", "", undefined);
  const info = raw && raw.pairs;
  if(!info || typeof info !== "object") throw new ApiError("YoBit did not return market info.");
  const names = Object.keys(info).sort();
  const ticker = {};
  for(let i = 0; i < names.length; i += 250){
    try{
      const t = await publicCall("ticker", names.slice(i, i + 250).join("-"));
      if(t && typeof t === "object") for(const k in t) if(t[k] && typeof t[k] === "object") ticker[k] = t[k];
    }catch(e){ /* a chunk that fails is skipped, like the server does */ }
  }
  const rates = VOL.usdRates(info, ticker);
  const cands = VOL.selectCandidates(info, ticker, rates);
  const top = cands.slice(0, P.candidates).map(c => c[1]);
  const depth = {};
  for(let i = 0; i < top.length; i += 12){
    try{
      const d = await publicCall("depth", top.slice(i, i + 12).join("-"), P.depth_limit);
      if(d && typeof d === "object") for(const k in d) if(d[k] && typeof d[k] === "object") depth[k] = d[k];
    }catch(e){}
  }
  if(!Object.keys(ticker).length || !Object.keys(depth).length) throw new ApiError("YoBit did not return market data. Try again in a moment.");
  return {info: info, ticker: ticker, depth: depth};
}

async function volOptimize(b){
  const P = volParams(b);
  const key = JSON.stringify(P.raw);
  const now = Date.now();
  const hit = VOL_CACHE[key];
  if(hit && now - hit[0] < VOL_TTL && !(b && b.fresh)) return Object.assign({}, hit[1], {cached: true});
  const data = await volDataset(P);
  const res = VOL.optimize(data, P);
  res.domain = base();
  res.cached = false;
  VOL_CACHE[key] = [now, res];
  const keys = Object.keys(VOL_CACHE);
  while(keys.length > 6) delete VOL_CACHE[keys.shift()];
  return res;
}

// ---------------------------------------------------------------- YoBit codes
const YOBICODE_RE = /^YOBIT[A-Z0-9]{16,64}$/;
function cleanYobicode(v){
  const c = String(v || "").replace(/\s+/g, "").toUpperCase();
  if(!YOBICODE_RE.test(c)) throw new ApiError("That doesn't look like a YoBit code (it starts with YOBIT and is made of letters and digits only).");
  return c;
}
function maskCode(c){ c = String(c || ""); return c.length > 12 ? c.slice(0, 5) + "..." + c.slice(-4) : "..."; }
function scrubCode(text, code){ return code ? String(text).split(code).join(maskCode(code)) : String(text); }

const REDEEM_MAYBE = " The code may already have been used - check your balance on YoBit before trying it again, because a code can only be redeemed once.";
function redeemErr(msg, code){
  msg = scrubCode(msg || "", code);
  if(/^(Cannot reach|Connection to|answered HTTP|Unexpected reply)/.test(msg) || msg.indexOf("sent a web page") >= 0) msg += REDEEM_MAYBE;
  return new ApiError(msg);
}

async function redeemYobicode(b){
  const code = cleanYobicode(b.coupon);
  const params = buildPrivateParams("RedeemYobicode", {coupon: code});
  let res;
  try{ res = await privateCall("RedeemYobicode", params, 0, b.profile ? String(b.profile) : undefined); }
  catch(e){ throw redeemErr(e && e.message || e, code); }
  const isObj = (x) => !!x && typeof x === "object" && !Array.isArray(x);   // same as a Python dict
  const r = (isObj(res) && "return" in res) ? res["return"] : res;
  if(isObj(r) && r.error) throw new ApiError(scrubCode(r.error, code));
  if(!isObj(r)) throw redeemErr("Unexpected reply from YoBit.", code);
  return {ok: true, amount: String(r.couponAmount || ""), currency: String(r.couponCurrency || "").toUpperCase(),
    trans_id: String(r.transID || ""), funds: isObj(r.funds) ? r.funds : null, code: maskCode(code)};
}

const CREATE_MAYBE = " If YoBit did create the code, the coins have already left your balance - check YoBit before trying again (a code is shown only once).";
function createFail(msg){
  msg = String(msg || "");
  if(/^(Cannot reach|Connection to|answered HTTP|Unexpected reply)/.test(msg) || msg.indexOf("sent a web page") >= 0) msg += CREATE_MAYBE;
  return new ApiError(msg);
}

async function createYobicode(b){
  const params = buildPrivateParams("CreateYobicode", {currency: b.currency, amount: b.amount});
  let res;
  try{ res = await privateCall("CreateYobicode", params, 0, b.profile ? String(b.profile) : undefined); }
  catch(e){ throw createFail(e && e.message || e); }
  const isObj = (x) => !!x && typeof x === "object" && !Array.isArray(x);
  const r = (isObj(res) && "return" in res) ? res["return"] : res;
  if(isObj(r) && r.error) throw new ApiError(String(r.error));
  if(!isObj(r)) throw createFail("Unexpected reply from YoBit.");
  const code = String(r.coupon || "").replace(/\s+/g, "").toUpperCase();
  if(!YOBICODE_RE.test(code)) throw new ApiError("YoBit did not return a code." + CREATE_MAYBE);
  return {ok: true, code: code, currency: params.currency, amount: params.amount,
    trans_id: String(r.transID || ""), funds: isObj(r.funds) ? r.funds : null};
}

function addRecentPair(pair){
  const rp = (cfg.recent_pairs || []).filter(p => p !== pair);
  rp.unshift(pair); cfg.recent_pairs = rp.slice(0, 20); saveCfg();
  return cfg.recent_pairs;
}

// ---------------------------------------------------------------- router
async function route(path, b){
  b = b || {};
  switch(path){
    case "/api/status": return status();
    case "/api/settings": return settings(b);
    case "/api/pairs": return pairList();
    case "/api/public": return publicCall(String(b.method), String(b.pairs || "").toLowerCase(), b.limit);
    case "/api/defi": return defiInfo(String(b.pools || "").toLowerCase());
    case "/api/chart": return chartData(String(b.pair || "").toLowerCase(), b.mode);
    case "/api/private": {
      const method = String(b.method || "");
      const params = buildPrivateParams(method, b.params);
      const res = await privateCall(method, params, 0, b.profile ? String(b.profile) : undefined);  // the bot can sign with any saved key
      if(method === "Trade") addRecentPair(params.pair);
      return ("return" in res) ? res["return"] : res;
    }
    case "/api/vol/optimize": return volOptimize(b);
    case "/api/yobicode/redeem": return redeemYobicode(b);
    case "/api/yobicode/create": return createYobicode(b);
    case "/api/recent": return addRecentPair(cleanPair(b.pair));
    case "/api/coinnote": {
      const coin = String(b.coin || "").trim().toUpperCase();
      if(!COIN_RE.test(coin)) throw new ApiError("Coin must look like BTC");
      const val = String(b.min_deposit || "").trim();
      const notes = Object.assign({}, cfg.coin_notes || {});
      if(val) notes[coin] = positiveDecimal(val, "Minimum deposit"); else delete notes[coin];
      cfg.coin_notes = notes; saveCfg();
      return notes;
    }
  }
  throw new ApiError("Unknown endpoint");
}

window.KMLocalApi = async function(path, body){
  try{ return {ok: true, data: await route(path, body)}; }
  catch(e){ return {ok: false, error: (e instanceof ApiError) ? e.message : "Internal error: " + (e && e.message || e)}; }
};
window.KMLocalApi._test = {parseJSONExact, positiveDecimal, hmacSha512Hex, formEncode};
})();
