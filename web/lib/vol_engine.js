/* Volume Optimizer engine — browser port of server/vol_engine.py.
 *
 * 1:1 port, exact same algorithms and output strings.  All arithmetic is
 * BigInt fixed point scaled by 10^12, so nothing here touches a float.
 * tests/vol_engine.test.mjs compares the JSON of both engines.
 *
 * A round trip = market buy of q (quote) then market sell of the base coins
 * received, filled level by level from the real public order book, amounts
 * quantised to the pair amount precision, fees charged like YoBit charges
 * them.  One round trip adds 2*q of volume.  The year's drag is
 * trips * (quote spent - quote received), independent of q, so q is kept as
 * small as the pacing allows and capital = position + drag * (1 + buffer).
 */
(function () {
  "use strict";
  var SCALE = 1000000000000n;      // 10^12
  var INT_DP = 12;

  var DEFAULTS = {
    target_usd: "50000", days: 365, max_trips_day: "10", max_impact_pct: "1.5",
    max_book_share_pct: "25", participation_pct: "10", cost_buffer_pct: "25",
    depth_limit: 50, candidates: 40, cost_ref_pct: "2.0", cap_good_usd: "200"
  };
  var REASON_TEXT = {
    NO_INFO: "no market info", NO_TICKER: "no 24h ticker", NO_RATE: "quote coin has no USD rate",
    NO_VOLUME: "no 24h quote volume", THIN_MARKET: "24h volume too small for your daily target",
    NO_BOOK: "empty order book", CROSSED_BOOK: "order book is crossed (bid >= ask)",
    BAD_BOOK: "order book levels are invalid", BOOK_TOO_THIN: "order book too thin for the pacing size",
    TOO_SLIPPERY: "spread + slippage above the limit",
    BOOK_SHARE: "one order would use too much of the visible book",
    MAX_TRIPS: "needs more than max trips/day", NO_DEPTH: "depth not loaded"
  };
  var GRADE_A = 80n, GRADE_B = 70n, GRADE_C = 60n, GRADE_D = 50n;

  // ------------------------------------------------------------ fixed point
  function parse(x) {
    if (x === null || x === undefined || typeof x === "boolean" || x === "") return null;
    if (typeof x === "bigint") return x * SCALE;
    var s = (typeof x === "number") ? String(x) : String(x).trim();
    if (s === "") return null;
    var m = /^([+-]?)(\d*)(?:\.(\d*))?(?:[eE]([+-]?\d+))?$/.exec(s);
    if (!m || (!m[2] && !m[3])) return null;
    var sign = m[1] === "-" ? -1n : 1n;
    var ip = m[2] || "", fp = m[3] || "";
    var digits = (ip + fp).replace(/^0+/, "");
    if (digits === "") return 0n;
    var e = (m[4] ? parseInt(m[4], 10) : 0) - fp.length + INT_DP;
    var v;
    if (e >= 0) {
      if (e > 40) return null;
      v = BigInt(digits) * (10n ** BigInt(e));
    } else {
      var p = -e;
      if (p > 200) return 0n;
      v = BigInt(digits) / (10n ** BigInt(p));
    }
    return sign * v;
  }
  function mul(a, b) { return (a * b) / SCALE; }
  function dv(a, b) { if (b <= 0n) return null; return (a * SCALE) / b; }
  function pctOf(a, b) { var r = dv(a, b); return r === null ? null : r * 100n; }
  function frac(p) { return p / 100n; }
  function ceilDiv(a, b) { return (a + b - 1n) / b; }
  function flo(x, dp) { if (dp >= INT_DP) return x; var u = 10n ** BigInt(INT_DP - dp); return (x / u) * u; }
  function cei(x, dp) { if (dp >= INT_DP) return x; var u = 10n ** BigInt(INT_DP - dp); return ceilDiv(x, u) * u; }
  function rnd(x, dp) {
    if (dp >= INT_DP) return x;
    var u = 10n ** BigInt(INT_DP - dp);
    if (x >= 0n) return ((x + u / 2n) / u) * u;
    return -(((-x) + u / 2n) / u) * u;
  }
  function fm(x, dp) {
    if (x === null || x === undefined) return "";
    if (dp === undefined) dp = 8;
    var q = rnd(x, dp);
    var neg = q < 0n;
    if (neg) q = -q;
    var whole = q / SCALE;
    var fr = q - whole * SCALE;
    var digits = dp > INT_DP ? INT_DP : dp;
    var fs = String(fr).padStart(INT_DP, "0").slice(0, digits).replace(/0+$/, "");
    var s = String(whole) + (fs ? "." + fs : "");
    return neg ? "-" + s : s;
  }
  function fmPct(x, dp) { return fm(x, dp === undefined ? 4 : dp); }
  function clamp01(x) { return x < 0n ? 0n : (x > SCALE ? SCALE : x); }
  function absB(x) { return x < 0n ? -x : x; }

  // ------------------------------------------------------------ params
  function Params(over) {
    var g = {}, k;
    for (k in DEFAULTS) g[k] = DEFAULTS[k];
    this.raw = {};
    if (over) for (k in over) {
      if (over[k] !== null && over[k] !== undefined && DEFAULTS.hasOwnProperty(k)) {
        g[k] = over[k]; this.raw[k] = over[k];
      }
    }
    this.target_usd = parse(g.target_usd);
    this.days = Math.max(1, Number(parse(g.days) / SCALE));
    this.max_trips_day = Math.max(1, Number(parse(g.max_trips_day) / SCALE));
    this.max_impact_frac = frac(parse(g.max_impact_pct));
    this.max_book_share_frac = frac(parse(g.max_book_share_pct));
    this.participation_frac = frac(parse(g.participation_pct));
    this.buffer_frac = frac(parse(g.cost_buffer_pct));
    this.depth_limit = Math.max(1, Math.min(2000, Number(g.depth_limit) || 50));
    this.candidates = Math.max(1, Math.min(200, Number(g.candidates) || 40));
    this.cost_ref_frac = frac(parse(g.cost_ref_pct));
    this.cap_good_usd = parse(g.cap_good_usd);
    if (!this.target_usd || this.target_usd <= 0n) this.target_usd = parse(DEFAULTS.target_usd);
    if (this.max_impact_frac <= 0n) this.max_impact_frac = frac(parse(DEFAULTS.max_impact_pct));
    if (this.max_book_share_frac <= 0n) this.max_book_share_frac = frac(parse(DEFAULTS.max_book_share_pct));
    if (this.participation_frac <= 0n) this.participation_frac = frac(parse(DEFAULTS.participation_pct));
    if (this.cost_ref_frac <= 0n) this.cost_ref_frac = frac(parse(DEFAULTS.cost_ref_pct));
    if (!this.cap_good_usd || this.cap_good_usd <= 0n) this.cap_good_usd = parse(DEFAULTS.cap_good_usd);
  }
  Params.prototype.target_quote = function (rate) { return dv(this.target_usd, rate); };
  Object.defineProperty(Params.prototype, "trips_total_max", {
    get: function () { return this.days * this.max_trips_day; }
  });
  function asParams(p) { return (p instanceof Params) ? p : new Params(p); }

  // ------------------------------------------------------------ helpers
  function splitPair(p) {
    var i = p.indexOf("_");
    return i > 0 ? [p.slice(0, i), p.slice(i + 1)] : [p, ""];
  }
  function quoteVol24(tick) {
    var vol = parse(tick.vol), vc = parse(tick.vol_cur), last = parse(tick.last);
    if (vol === null) vol = 0n;
    if (vc === null) vc = 0n;
    if (vol > 0n && vc > 0n && last && last > 0n) {
      var p1 = mul(vc, last), p2 = mul(vol, last), tol = parse("0.15");
      if (absB(p1 - vol) <= mul(vol, tol)) return [vol, vc, "vol"];
      if (absB(p2 - vc) <= mul(vc, tol)) return [vc, vol, "vol_cur"];
      return vol >= p2 ? [vol, vc, "vol?"] : [vc, vol, "vol_cur?"];
    }
    return [vol > 0n ? vol : 0n, vc > 0n ? vc : 0n, "vol"];
  }
  function sortedBook(asks, bids, limit) {
    if (!Array.isArray(asks) || !Array.isArray(bids)) return null;
    var a = [], b = [], i, lv, p, q;
    var al = limit ? asks.slice(0, limit) : asks;
    for (i = 0; i < al.length; i++) {
      lv = al[i];
      if (!Array.isArray(lv) || lv.length < 2) return null;
      p = parse(lv[0]); q = parse(lv[1]);
      if (p === null || q === null || p <= 0n || q < 0n) return null;
      if (q > 0n) a.push([p, q]);
    }
    var bl = limit ? bids.slice(0, limit) : bids;
    for (i = 0; i < bl.length; i++) {
      lv = bl[i];
      if (!Array.isArray(lv) || lv.length < 2) return null;
      p = parse(lv[0]); q = parse(lv[1]);
      if (p === null || q === null || p <= 0n || q < 0n) return null;
      if (q > 0n) b.push([p, q]);
    }
    a.sort(function (x, y) { return x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : 0; });
    b.sort(function (x, y) { return x[0] > y[0] ? -1 : x[0] < y[0] ? 1 : 0; });
    if (!a.length || !b.length) return null;
    return [a, b];
  }
  function sweepBuy(asks, budget, amt_dp) {
    var unit = amt_dp < INT_DP ? 10n ** BigInt(INT_DP - amt_dp) : 1n;
    var spent = 0n, base = 0n, used = [], remaining = budget, full = false, i, p, a, lot, avail, want, amt, cost;
    if (remaining <= 0n) return null;
    for (i = 0; i < asks.length; i++) {
      p = asks[i][0]; a = asks[i][1];
      lot = mul(p, unit);
      if (remaining < lot) { full = true; break; }
      avail = (a / unit) * unit;
      if (avail <= 0n) continue;
      want = dv(remaining, p);
      amt = want < avail ? want : avail;
      amt = (amt / unit) * unit;
      if (amt <= 0n) { full = true; break; }
      cost = mul(p, amt);
      while (cost > remaining && amt >= unit) { amt -= unit; cost = mul(p, amt); }
      if (cost > remaining || amt <= 0n) { full = true; break; }
      spent += cost; base += amt; remaining = budget - spent;
      used.push([p, amt, cost]);
      if (i === asks.length - 1 && remaining >= lot) full = false;
    }
    return { full: full && spent > 0n, quote: spent, base: base, used: used };
  }
  function sweepSell(bids, amount, amt_dp) {
    var unit = amt_dp < INT_DP ? 10n ** BigInt(INT_DP - amt_dp) : 1n;
    var remaining = (amount / unit) * unit, base = 0n, quote = 0n, used = [], i, p, a, avail, amt, got;
    if (remaining <= 0n) return { full: false, base: 0n, quote: 0n, used: [] };
    for (i = 0; i < bids.length; i++) {
      if (remaining <= 0n) break;
      p = bids[i][0]; a = bids[i][1];
      avail = (a / unit) * unit;
      if (avail <= 0n) continue;
      amt = avail < remaining ? avail : remaining;
      got = mul(p, amt);
      quote += got; base += amt; remaining -= amt;
      used.push([p, amt, got]);
    }
    return { full: remaining <= 0n && base > 0n, base: base, quote: quote, used: used };
  }
  function roundTrip(asks, bids, budget, fee_b, fee_s, amt_dp) {
    var b = sweepBuy(asks, budget, amt_dp);
    if (!b || !b.full) return null;
    var spent = b.quote, base_gross = b.base;
    var fee_buy = mul(base_gross, fee_b);
    var base_net = flo(base_gross - fee_buy, amt_dp);
    var s = sweepSell(bids, base_net, amt_dp);
    if (!s || !s.full) return null;
    var fee_sell = mul(s.quote, fee_s);
    var net_out = s.quote - fee_sell;
    var g = sweepSell(bids, base_gross, amt_dp);
    var nofee_out;
    if (g && g.full) nofee_out = g.quote;
    else {
      var avg_sell = dv(s.quote, s.base);
      nofee_out = s.quote - mul(fee_buy, avg_sell === null ? 0n : avg_sell);
    }
    var total_cost = spent - net_out;
    var slip_cost = spent - nofee_out;
    var fee_cost = nofee_out - net_out;
    if (slip_cost < 0n) slip_cost = 0n;
    if (fee_cost < 0n) fee_cost = 0n;
    return {
      spent: spent, base_bought: base_gross, base_sold: base_net,
      fee_buy_base: fee_buy, fee_sell_quote: fee_sell,
      gross_out: nofee_out, net_out: net_out,
      total_cost: total_cost, slip_cost: slip_cost, fee_cost: fee_cost,
      buy_levels: b.used, sell_levels: s.used
    };
  }
  function fitBudget(asks, bids, target_quote, fee_b, fee_s, amt_dp, P, min_quote) {
    var a0 = asks[0][0];
    var unit = amt_dp < INT_DP ? 10n ** BigInt(INT_DP - amt_dp) : SCALE;
    var lot_cost = mul(a0, unit);
    if (lot_cost <= 0n) lot_cost = 1n;
    var pace = ceilDiv(target_quote, BigInt(2 * P.trips_total_max));
    var budget = pace > min_quote ? pace : min_quote;
    var rt = null, i, trips, bump;
    for (i = 0; i < 25; i++) {
      rt = roundTrip(asks, bids, budget, fee_b, fee_s, amt_dp);
      if (rt === null) return [null, budget];
      trips = ceilDiv(target_quote, 2n * rt.spent);
      if (trips <= BigInt(P.trips_total_max)) return [rt, budget];
      bump = mul(budget, parse("0.02"));
      if (bump < lot_cost) bump = lot_cost * 2n;
      budget = budget + bump;
    }
    return [null, budget];
  }
  function intField(v, def) {
    if (!v) return def;
    var n = parseInt(v, 10);
    return isNaN(n) ? def : n;
  }
  function row(pair, base, quote) {
    return { pair: pair, base: base, quote: quote, feasible: false, reasons: [], flags: [], reason_text: [] };
  }
  function reject(r, code) {
    if (r.reasons.indexOf(code) < 0) { r.reasons.push(code); r.reason_text.push(REASON_TEXT[code] || code); }
    return r;
  }
  function infoFee(info, side) {
    var v = info["fee_" + side];
    if (v === null || v === undefined) v = info.fee;
    var p = parse(v);
    return (p === null || p < 0n) ? 0n : p;
  }

  // ------------------------------------------------------------ evaluate
  function evaluatePair(pair, info, tick, depth, rate, P) {
    var sp = splitPair(pair), base = sp[0], quote = sp[1];
    var r = row(pair, base, quote);
    if (!info) return reject(r, "NO_INFO");
    if (!tick) return reject(r, "NO_TICKER");
    if (!rate || rate <= 0n) return reject(r, "NO_RATE");
    var dp = intField(info.decimal_places, 8); if (dp < 0 || dp > INT_DP) dp = 8;
    var amt_dp = intField(info.amount_decimal_places, dp); if (amt_dp < 0 || amt_dp > INT_DP) amt_dp = dp;
    var fee_b_pct = infoFee(info, "buyer"), fee_s_pct = infoFee(info, "seller");
    var fee_b = frac(fee_b_pct), fee_s = frac(fee_s_pct);
    var min_amount = parse(info.min_amount) || 0n, min_total = parse(info.min_total) || 0n;
    r.dp = dp; r.amt_dp = amt_dp;
    r.fee_buy_pct = fmPct(fee_b_pct, 4); r.fee_sell_pct = fmPct(fee_s_pct, 4);
    r.rate_usd = fm(rate, 8);
    var last = parse(tick.last);
    if (!last || last <= 0n) last = parse(tick.sell) || parse(tick.avg);
    if (!last || last <= 0n) return reject(r, "BAD_TICKER");
    r.last = fm(last, Math.max(8, dp));
    var qv = quoteVol24(tick), qvol = qv[0], bvol = qv[1], basis = qv[2];
    r.vol_basis = basis;
    if (/\?$/.test(basis)) r.flags.push("vol-ambiguous");
    r.base_vol24 = fm(bvol, 6);
    if (qvol <= 0n) { r.quote_vol24_usd = "0"; return reject(r, "NO_VOLUME"); }
    var qvol_usd = mul(qvol, rate);
    r.quote_vol24_usd = fm(qvol_usd, 4);
    var target_quote = dv(P.target_usd, rate);
    var our_daily_usd = dv(P.target_usd, BigInt(P.days) * SCALE);
    var part = dv(our_daily_usd, qvol_usd);
    r.participation_pct = part === null ? "" : fmPct(part * 100n, 4);
    if (part === null || part > P.participation_frac) return reject(r, "THIN_MARKET");
    if (!depth) return reject(r, "NO_DEPTH");
    var book = sortedBook(depth.asks, depth.bids, P.depth_limit);
    if (book === null) return reject(r, "NO_BOOK");
    var asks = book[0], bids = book[1];
    var a0 = asks[0][0], b0 = bids[0][0];
    if (b0 >= a0) return reject(r, "CROSSED_BOOK");
    var mid = (a0 + b0) / 2n;
    var spread_pct = pctOf(a0 - b0, mid);
    r.mid = fm(mid, Math.max(8, dp));
    r.spread_pct = fmPct(spread_pct, 4);
    var asks_usd = 0n, bids_usd = 0n, i;
    for (i = 0; i < asks.length; i++) asks_usd += mul(mul(asks[i][0], asks[i][1]), rate);
    for (i = 0; i < bids.length; i++) bids_usd += mul(mul(bids[i][0], bids[i][1]), rate);
    r.asks_usd = fm(asks_usd, 4); r.bids_usd = fm(bids_usd, 4);
    if (asks.length < 5 || bids.length < 5) r.flags.push("thin-book");
    if (spread_pct > P.max_impact_frac * 100n) r.flags.push("wide-spread");
    var min_quote = min_total, mt = mul(min_amount, a0);
    if (mt > min_quote) min_quote = mt;
    r.min_order_usd = fm(mul(min_quote, rate), 6);
    var fit = fitBudget(asks, bids, target_quote, fee_b, fee_s, amt_dp, P, min_quote);
    var rt = fit[0];
    if (rt === null) return reject(r, "BOOK_TOO_THIN");
    var spent = rt.spent;
    if (spent <= 0n) return reject(r, "BOOK_TOO_THIN");
    var trips = ceilDiv(target_quote, 2n * spent);
    if (trips <= 0n) trips = 1n;
    var cost_frac = dv(rt.total_cost, spent);
    var slip_frac = dv(rt.slip_cost, spent);
    var fee_frac = dv(rt.fee_cost, spent);
    if (slip_frac > P.max_impact_frac) return reject(r, "TOO_SLIPPERY");
    var ask_share = dv(mul(spent, rate), asks_usd);
    var sell_usd = mul(mul(rt.base_sold, mid), rate);
    var bid_share = dv(sell_usd, bids_usd);
    if (ask_share > P.max_book_share_frac || bid_share > P.max_book_share_frac) return reject(r, "BOOK_SHARE");
    var q_usd = mul(spent, rate);
    var volume_total_usd = mul(2n * spent * trips, rate);
    var fee_drag_usd = mul(rt.fee_cost * trips, rate);
    var slip_drag_usd = mul(rt.slip_cost * trips, rate);
    var drag_usd = fee_drag_usd + slip_drag_usd;
    var position_usd = q_usd;
    var capital_floor = position_usd + drag_usd;
    var capital = capital_floor + mul(drag_usd, P.buffer_frac);
    var fee_floor = mul(dv(P.target_usd, 2n * SCALE), fee_b + fee_s);
    var cost_score = clamp01(SCALE - dv(cost_frac, P.cost_ref_frac));
    var impact_score = clamp01(SCALE - dv(slip_frac, P.max_impact_frac));
    var liq_score = clamp01(SCALE - dv(part, P.participation_frac));
    var share_max = ask_share > bid_share ? ask_share : bid_share;
    var depth_score = clamp01(SCALE - dv(share_max, P.max_book_share_frac));
    var cap_score = clamp01(dv(P.cap_good_usd, capital));
    var W = [["score_cost", 40n, cost_score], ["score_impact", 20n, impact_score],
             ["score_liquidity", 15n, liq_score], ["score_depth", 10n, depth_score],
             ["score_capital", 15n, cap_score]];
    var total = 0n, w;
    for (i = 0; i < W.length; i++) { r[W[i][0]] = fm(W[i][2], 4); total += W[i][2] * W[i][1]; }
    total = (total / 100n) * 100n;
    var grade = total >= GRADE_A * SCALE ? "A" : total >= GRADE_B * SCALE ? "B" :
      total >= GRADE_C * SCALE ? "C" : total >= GRADE_D * SCALE ? "D" : "F";
    r.feasible = true;
    r.q_quote = fm(spent, Math.max(8, dp)); r.q_base = fm(rt.base_bought, amt_dp);
    r.q_usd = fm(q_usd, 6); r.trips_total = Number(trips);
    r.trips_day = fm(dv(trips * SCALE, BigInt(P.days) * SCALE), 4);
    r.volume_total_usd = fm(volume_total_usd, 4);
    r.cost_trip_quote = fm(rt.total_cost, Math.max(8, dp));
    r.cost_pct = fmPct(cost_frac * 100n, 4);
    r.fee_pct = fmPct(fee_frac * 100n, 4);
    r.slip_pct = fmPct(slip_frac * 100n, 4);
    r.fee_trip_quote = fm(rt.fee_cost, Math.max(8, dp));
    r.slip_trip_quote = fm(rt.slip_cost, Math.max(8, dp));
    r.fee_drag_usd = fm(fee_drag_usd, 4); r.slip_drag_usd = fm(slip_drag_usd, 4);
    r.drag_usd = fm(drag_usd, 4);
    r.position_usd = fm(position_usd, 6);
    r.capital_floor_usd = fm(capital_floor, 4);
    r.capital_usd = fm(capital, 4);
    r.participation_pct = fmPct(part * 100n, 4);
    r.ask_share_pct = fmPct(ask_share * 100n, 4);
    r.bid_share_pct = fmPct(bid_share * 100n, 4);
    r.fee_floor_usd = fm(fee_floor, 4);
    r.score_total = fm(total, 2); r.grade = grade;
    r.levels_used = rt.buy_levels.length;
    if (part > mul(P.participation_frac, parse("0.7"))) r.flags.push("high-participation");
    if (capital > P.cap_good_usd * 2n) r.flags.push("capital-heavy");
    return r;
  }
  function sortKey(r) {
    return [-parse(r.score_total), parse(r.capital_usd), r.pair];
  }
  function cmpKey(a, b) {
    if (a[0] !== b[0]) return a[0] < b[0] ? -1 : 1;
    if (a[1] !== b[1]) return a[1] < b[1] ? -1 : 1;
    return a[2] < b[2] ? -1 : a[2] > b[2] ? 1 : 0;
  }
  function rank(rows) {
    var ok = rows.filter(function (r) { return r && r.feasible; });
    ok.sort(function (x, y) { return cmpKey(sortKey(x), sortKey(y)); });
    return ok;
  }
  function pairKey(r) { return [parse(r.score_total), parse(r.capital_usd), r.pair]; }

  // ------------------------------------------------------------ rates
  function usdRates(info, ticker) {
    var quotes = {}, rates = {}, q, t, last, p;
    for (p in info) { q = splitPair(p)[1]; if (q) quotes[q] = 1; }
    var qs = Object.keys(quotes).sort();
    var i;
    for (i = 0; i < qs.length; i++) {
      q = qs[i];
      if (q === "usd" || q.indexOf("usdt") === 0 || q === "usdc") { rates[q] = SCALE; continue; }
      t = ticker[q + "_usdt"] || ticker[q + "_usd"];
      if (t) { last = parse(t.last); if (last && last > 0n) { rates[q] = last; continue; } }
      t = ticker["usdt_" + q];
      if (t) { last = parse(t.last); if (last && last > 0n) { rates[q] = dv(SCALE, last); continue; } }
    }
    var btc = rates.btc;
    if (btc) {
      for (i = 0; i < qs.length; i++) {
        q = qs[i];
        if (rates[q]) continue;
        t = ticker[q + "_btc"];
        if (t) { last = parse(t.last); if (last && last > 0n) rates[q] = mul(last, btc); }
      }
    }
    return rates;
  }
  function bridgePairs(info) {
    var quotes = {}, out = [], p, q, qs;
    for (p in info) { q = splitPair(p)[1]; if (q) quotes[q] = 1; }
    qs = Object.keys(quotes).sort();
    for (var i = 0; i < qs.length; i++) {
      q = qs[i];
      if (q !== "usd" && q.indexOf("usdt") !== 0 && q !== "usdc") out.push(q + "_usdt");
      if (q === "rur") out.push("usdt_rur");
    }
    return out;
  }
  function selectCandidates(info, ticker, rates) {
    var out = [], pair, meta, q, rate, tk, qv, v;
    for (pair in info) {
      meta = info[pair];
      if (meta && intField(meta.hidden, 0) === 1) continue;
      q = splitPair(pair)[1]; rate = rates[q];
      if (!rate) continue;
      tk = ticker[pair]; if (!tk) continue;
      qv = quoteVol24(tk)[0];
      if (qv <= 0n) continue;
      out.push([mul(qv, rate), pair]);
    }
    out.sort(function (a, b) {
      if (a[0] !== b[0]) return a[0] > b[0] ? -1 : 1;
      return a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0;
    });
    return out;
  }

  // ------------------------------------------------------------ optimize
  function optimize(dataset, params) {
    var P = asParams(params);
    var info = dataset.info || {}, ticker = dataset.ticker || {}, depths = dataset.depth || {};
    var rates = usdRates(info, ticker);
    var cands = selectCandidates(info, ticker, rates);
    var rows = [], evaluated = 0, i, cand, pair, depth, rate;
    for (i = 0; i < cands.length && evaluated < P.candidates; i++) {
      cand = cands[i]; pair = cand[1];
      depth = depths[pair];
      if (!depth) continue;
      evaluated++;
      rate = rates[splitPair(pair)[1]];
      rows.push(evaluatePair(pair, info[pair], ticker[pair], depth, rate, P));
    }
    var ranked = rank(rows);
    var excluded = rows.filter(function (r) { return !r.feasible; });
    excluded.sort(function (a, b) { return a.pair < b.pair ? -1 : a.pair > b.pair ? 1 : 0; });
    var min_fee_b = null, min_fee_s = null, fb, fs, m;
    for (pair in info) {
      m = info[pair]; if (!m) continue;
      fb = parse(m.fee_buyer !== null && m.fee_buyer !== undefined ? m.fee_buyer : m.fee);
      fs = parse(m.fee_seller !== null && m.fee_seller !== undefined ? m.fee_seller : m.fee);
      if (fb === null || fs === null) continue;
      if (min_fee_b === null || fb + fs < min_fee_b + min_fee_s) { min_fee_b = fb; min_fee_s = fs; }
    }
    if (min_fee_b === null) { min_fee_b = 0n; min_fee_s = 0n; }
    var fee_floor_usd = mul(dv(P.target_usd, 2n * SCALE), frac(min_fee_b) + frac(min_fee_s));
    return {
      params: {
        target_usd: fm(P.target_usd, 2), days: P.days, max_trips_day: P.max_trips_day,
        max_impact_pct: fmPct(P.max_impact_frac * 100n, 4),
        max_book_share_pct: fmPct(P.max_book_share_frac * 100n, 4),
        participation_pct: fmPct(P.participation_frac * 100n, 4),
        cost_buffer_pct: fmPct(P.buffer_frac * 100n, 4),
        candidates: P.candidates, depth_limit: P.depth_limit,
        cost_ref_pct: fmPct(P.cost_ref_frac * 100n, 4), cap_good_usd: fm(P.cap_good_usd, 2)
      },
      stats: {
        pairs_listed: Object.keys(info).length, pairs_with_ticker: Object.keys(ticker).length,
        candidates: Math.min(evaluated, cands.length), evaluated: evaluated,
        feasible: ranked.length, excluded: excluded.length,
        min_fee_buyer_pct: fmPct(min_fee_b, 4), min_fee_seller_pct: fmPct(min_fee_s, 4),
        fee_floor_usd: fm(fee_floor_usd, 4),
        fee_floor_with_buffer_usd: fm(fee_floor_usd + mul(fee_floor_usd, P.buffer_frac), 4)
      },
      ranked: ranked, excluded: excluded.slice(0, 40),
      recommend: recommend(ranked, P, dataset, rates, fee_floor_usd)
    };
  }

  function minBy(list, keyFn) {
    var best = null, bk = null, i, k;
    for (i = 0; i < list.length; i++) {
      k = keyFn(list[i]);
      if (best === null || cmpKey(k, bk) < 0) { best = list[i]; bk = k; }
    }
    return best;
  }
  function recommend(ranked, P, dataset, rates, fee_floor_usd) {
    var out = { fee_floor_usd: fm(fee_floor_usd, 4), notes: [] };
    if (!ranked.length) { out.notes.push("no-feasible-market"); return out; }
    var best = ranked[0], i, q, r, mt, P2, sens = [], best2, row2, pair, info, ticker, depths;
    out.best_overall = best.pair;
    var byQuote = {};
    for (i = 0; i < ranked.length; i++) { r = ranked[i]; q = r.quote; if (!byQuote[q]) byQuote[q] = r.pair; }
    out.best_by_quote = byQuote;
    out.lowest_capital = minBy(ranked, function (x) { return [parse(x.capital_usd), -parse(x.score_total), x.pair]; }).pair;
    out.lowest_cost = minBy(ranked, function (x) { return [parse(x.cost_pct), parse(x.capital_usd), x.pair]; }).pair;
    out.lowest_slippage = minBy(ranked, function (x) { return [parse(x.slip_pct), parse(x.capital_usd), x.pair]; }).pair;
    out.most_liquid = minBy(ranked, function (x) { return [-parse(x.quote_vol24_usd), x.pair]; }).pair;
    out.top3 = ranked.slice(0, 3).map(function (x) { return x.pair; });
    out.cheaper_than_fee_floor = parse(best.capital_usd) < fee_floor_usd;
    info = dataset.info || {}; ticker = dataset.ticker || {}; depths = dataset.depth || {};
    var MT = [2, 5, 10, 20, 50, 100];
    for (i = 0; i < MT.length; i++) {
      mt = MT[i];
      if (mt === P.max_trips_day) {
        sens.push({ max_trips_day: mt, best_pair: best.pair, capital_usd: best.capital_usd,
          trips_day: best.trips_day, position_usd: best.position_usd });
        continue;
      }
      var over = {}, k;
      for (k in P.raw) over[k] = P.raw[k];
      over.max_trips_day = mt;
      P2 = new Params(over);
      best2 = null;
      for (var j = 0; j < ranked.length && j < 12; j++) {
        pair = ranked[j].pair;
        row2 = evaluatePair(pair, info[pair], ticker[pair], depths[pair], rates[splitPair(pair)[1]], P2);
        if (row2.feasible && (best2 === null || cmpKey(sortKey(row2), sortKey(best2)) < 0)) best2 = row2;
      }
      if (best2) sens.push({ max_trips_day: mt, best_pair: best2.pair, capital_usd: best2.capital_usd,
        trips_day: best2.trips_day, position_usd: best2.position_usd });
      else sens.push({ max_trips_day: mt, best_pair: "", capital_usd: "", trips_day: "", position_usd: "" });
    }
    out.sensitivity = sens;
    return out;
  }

  // ------------------------------------------------------------ simulate
  function alignFloor(rowArr) {
    // identical to Python's flo but without importing dp logic elsewhere
    return rowArr;
  }
  function fillsView(used, dp, amt_dp, rate) {
    var out = [], i, p, a, c;
    for (i = 0; i < used.length; i++) {
      p = used[i][0]; a = used[i][1]; c = used[i][2];
      out.push({ price: fm(p, dp), amount: fm(a, amt_dp), quote: fm(c, dp), quote_usd: fm(mul(c, rate), 6) });
    }
    return out;
  }
  function simulate(info, tick, depth, rate, params, opts) {
    opts = opts || {};
    var P = asParams(params);
    var pairName = opts.pair || "";
    if (!info || !tick || !depth || !rate) return { ok: false, error: "Market data missing for this pair." };
    var dp = intField(info.decimal_places, 8); if (dp < 0 || dp > INT_DP) dp = 8;
    var amt_dp = intField(info.amount_decimal_places, dp); if (amt_dp < 0 || amt_dp > INT_DP) amt_dp = dp;
    var fb_pct = infoFee(info, "buyer"), fs_pct = infoFee(info, "seller");
    var fee_b = frac(fb_pct), fee_s = frac(fs_pct);
    var book = sortedBook(depth.asks, depth.bids, P.depth_limit);
    if (book === null) return { ok: false, error: "Order book is empty or invalid." };
    var asks = book[0], bids = book[1], a0 = asks[0][0], b0 = bids[0][0];
    if (b0 >= a0) return { ok: false, error: "Order book is crossed." };
    if (opts.days) P.days = Math.max(1, Number(parse(opts.days) / SCALE));
    var target_quote = P.target_quote(rate);
    var min_quote = parse(info.min_total) || 0n, mt = mul(parse(info.min_amount) || 0n, a0);
    if (mt > min_quote) min_quote = mt;
    if (opts.trips_day) P.max_trips_day = Math.max(1, Number(parse(opts.trips_day) / SCALE));
    var bq = opts.budget_quote;
    if (opts.budget_usd && !bq) bq = dv(parse(opts.budget_usd), rate);
    var budget = parse(bq) || null, rt;
    if (budget === null) {
      budget = dv(target_quote, BigInt(2 * P.days * P.max_trips_day) * SCALE);
      if (budget < min_quote) budget = min_quote;
    }
    if (bq) rt = roundTrip(asks, bids, budget, fee_b, fee_s, amt_dp);
    else { var fit = fitBudget(asks, bids, target_quote, fee_b, fee_s, amt_dp, P, min_quote); rt = fit[0]; budget = fit[1]; }
    if (rt === null) return { ok: false, error: "The order book cannot fill this size." };
    var spent = rt.spent, trips = ceilDiv(target_quote, 2n * spent);
    if (trips <= 0n) trips = 1n;
    var cost_frac = dv(rt.total_cost, spent), slip_frac = dv(rt.slip_cost, spent), fee_frac = dv(rt.fee_cost, spent);
    var q_usd = mul(spent, rate);
    var fee_drag = mul(rt.fee_cost * trips, rate), slip_drag = mul(rt.slip_cost * trips, rate);
    var drag = fee_drag + slip_drag;
    var capital = q_usd + drag + mul(drag, P.buffer_frac);
    return {
      ok: true, pair: pairName, dp: dp, amt_dp: amt_dp,
      rate_usd: fm(rate, 8), fee_buy_pct: fmPct(fb_pct, 4), fee_sell_pct: fmPct(fs_pct, 4),
      mid: fm((a0 + b0) / 2n, 8), spread_pct: fmPct(pctOf(a0 - b0, (a0 + b0) / 2n), 4),
      min_order_usd: fm(mul(min_quote, rate), 6),
      budget_quote: fm(budget, 8), budget_usd: fm(mul(budget, rate), 6),
      q_quote: fm(spent, 8), q_base: fm(rt.base_bought, amt_dp), q_usd: fm(q_usd, 6),
      base_after_buy_fee: fm(rt.base_sold, amt_dp),
      fee_buy_base: fm(rt.fee_buy_base, amt_dp), fee_sell_quote: fm(rt.fee_sell_quote, dp),
      quote_out: fm(rt.net_out, dp), quote_out_usd: fm(mul(rt.net_out, rate), 6),
      gross_out: fm(rt.gross_out, dp),
      cost_trip_quote: fm(rt.total_cost, dp), cost_trip_usd: fm(mul(rt.total_cost, rate), 6),
      cost_pct: fmPct(cost_frac * 100n, 4), fee_pct: fmPct(fee_frac * 100n, 4), slip_pct: fmPct(slip_frac * 100n, 4),
      fee_trip_quote: fm(rt.fee_cost, dp), slip_trip_quote: fm(rt.slip_cost, dp),
      trips_total: Number(trips), trips_day: fm(dv(trips * SCALE, BigInt(P.days) * SCALE), 4),
      volume_total_usd: fm(mul(2n * spent * trips, rate), 4),
      fee_drag_usd: fm(fee_drag, 4), slip_drag_usd: fm(slip_drag, 4), drag_usd: fm(drag, 4),
      position_usd: fm(q_usd, 6), capital_floor_usd: fm(q_usd + drag, 4), capital_usd: fm(capital, 4),
      fills_buy: fillsView(rt.buy_levels, dp, amt_dp, rate),
      fills_sell: fillsView(rt.sell_levels, dp, amt_dp, rate)
    };
  }

  // ------------------------------------------------------------ annual plan
  function annualPlan(r, params) {
    var P = asParams(params);
    if (!r || !r.feasible) return null;
    var target = P.target_usd, trips_total = parseInt(r.trips_total, 10);
    var cap = parse(r.capital_usd), pos = parse(r.position_usd);
    var fee_drag = parse(r.fee_drag_usd), slip_drag = parse(r.slip_drag_usd), drag = parse(r.drag_usd);
    var crow = dv(drag, BigInt(Math.max(1, trips_total)) * SCALE);
    var months = [], base_trips = Math.floor(trips_total / 12), extra = trips_total - base_trips * 12;
    var base_vol = target / 12n, vol_left = target, cumCost = 0n, m, mt, month_vol, cost;
    for (m = 1; m <= 12; m++) {
      mt = BigInt(base_trips + (m <= extra ? 1 : 0));
      if (m === 12) month_vol = vol_left;
      else month_vol = base_vol < vol_left ? base_vol : vol_left;
      vol_left -= month_vol;
      cost = m < 12 ? crow * mt : drag - cumCost;
      cumCost += cost;
      months.push({
        month: m, trips: Number(mt), trips_day: fm(dv(mt * SCALE, 30n * SCALE), 4),
        volume_usd: fm(month_vol, 2), volume_cum_usd: fm(target - vol_left, 2),
        cost_usd: fm(cost, 4), cost_cum_usd: fm(cumCost, 4),
        equity_end_usd: fm(cap - cumCost, 4),
        cushion_usd: fm(cap - cumCost - pos, 4)
      });
    }
    return {
      pair: r.pair, months: months, capital_usd: fm(cap, 4), position_usd: fm(pos, 4),
      fee_drag_usd: fm(fee_drag, 4), slip_drag_usd: fm(slip_drag, 4), drag_usd: fm(drag, 4),
      volume_total_usd: r.volume_total_usd, trips_total: trips_total,
      min_cushion_usd: months[11].cushion_usd
    };
  }

  var VOL = {
    SCALE: SCALE, DEFAULTS: DEFAULTS, REASON_TEXT: REASON_TEXT, Params: Params,
    parse: parse, fm: fm, fmPct: fmPct, mul: mul, dv: dv, pctOf: pctOf, frac: frac,
    splitPair: splitPair, quoteVol24: quoteVol24, sortedBook: sortedBook,
    sweepBuy: sweepBuy, sweepSell: sweepSell, roundTrip: roundTrip, fitBudget: fitBudget,
    evaluatePair: evaluatePair, rank: rank, usdRates: usdRates, bridgePairs: bridgePairs,
    selectCandidates: selectCandidates, optimize: optimize, recommend: recommend,
    simulate: simulate, annualPlan: annualPlan
  };
  if (typeof module !== "undefined" && module.exports) module.exports = VOL;
  if (typeof window !== "undefined") window.VOL = VOL;
  if (typeof globalThis !== "undefined") globalThis.VOL = VOL;
})();
