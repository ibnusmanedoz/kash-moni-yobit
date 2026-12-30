"""Volume Optimizer engine for Kash Moni Yobit.

Pure stdlib, no network, no I/O.  Everything here is exact: every number is an
integer scaled by 10^12 (fixed point).  web/lib/vol_engine.js is a 1:1 port of
this file and tests/vol_engine.test.mjs compares the two on shared fixtures.

What it models
--------------
A "round trip" is one market buy of q (quote currency) followed by a market
sell of the base coins received.  The fills are swept level by level from the
real public order book (no assumptions about hidden liquidity), amounts are
quantised to the pair's amount precision, and fees are charged the way YoBit
charges them (buyer pays in the coin received, seller pays in the quote coin
received).  One round trip adds 2*q of quoted volume.

The plan is: repeat the round trip N times over `days`.  N is limited by
`max_trips_day`; the smallest q that fits the pacing is used, because the
year's fee/spread drag is ~ cost_pct * target / 2 (independent of q) while the
capital tied up in the position grows with q.

capital_usd = position + drag * (1 + buffer)
    position = q (you must own what you trade)
    drag     = N * (quote spent - quote received)  (fees + spread + slippage)
"""
import re
from decimal import Decimal

SCALE = 10 ** 12
INT_DP = 12

DEFAULTS = {
    "target_usd": "50000",
    "days": 365,
    "max_trips_day": "10",
    "max_impact_pct": "1.5",
    "max_book_share_pct": "25",
    "participation_pct": "10",
    "cost_buffer_pct": "25",
    "depth_limit": 50,
    "candidates": 40,
    "cost_ref_pct": "2.0",
    "cap_good_usd": "200",
}

REASON_TEXT = {
    "NO_INFO": "no market info",
    "NO_TICKER": "no 24h ticker",
    "NO_RATE": "quote coin has no USD rate",
    "NO_VOLUME": "no 24h quote volume",
    "THIN_MARKET": "24h volume too small for your daily target",
    "NO_BOOK": "empty order book",
    "CROSSED_BOOK": "order book is crossed (bid >= ask)",
    "BAD_BOOK": "order book levels are invalid",
    "BOOK_TOO_THIN": "order book too thin for the pacing size",
    "TOO_SLIPPERY": "spread + slippage above the limit",
    "BOOK_SHARE": "one order would use too much of the visible book",
    "MAX_TRIPS": "needs more than max trips/day",
    "NO_DEPTH": "depth not loaded",
}

GRADE_A, GRADE_B, GRADE_C, GRADE_D = 80, 70, 60, 50


# ---------------------------------------------------------------- fixed point
def parse(x):
    """Decimal-ish input -> scaled int (truncating toward zero past 12 dp)."""
    if x is None or isinstance(x, bool):
        return None
    if isinstance(x, int):
        return x * SCALE
    if isinstance(x, float):
        s = repr(x)
    else:
        s = str(x).strip()
        if s == "":
            return None
    try:
        d = Decimal(s)
    except Exception:
        return None
    if not d.is_finite():
        return None
    sign, digits, exp = d.as_tuple()
    n = 0
    for dg in digits:
        n = n * 10 + dg
    shift = exp + INT_DP
    if shift >= 0:
        v = n * (10 ** shift)
    else:
        v = n // (10 ** (-shift))
    return -v if sign else v


def d_add(a, b):
    return a + b


def d_sub(a, b):
    return a - b


def d_mul(a, b):
    """fixed(a) * fixed(b) -> fixed.  Both non-negative (truncating)."""
    return (a * b) // SCALE


def d_div(a, b):
    """fixed(a) / fixed(b) -> fixed.  b > 0."""
    if b <= 0:
        return None
    return (a * SCALE) // b


def d_pct(a, b):
    """a as a percentage of b -> scaled percent number (0.2 means 0.2%)."""
    r = d_div(a, b)
    return None if r is None else r * 100


def d_frac(pct):
    """percent value (e.g. 0.2) -> fraction scaled (0.002)."""
    return pct // 100


def d_floor(x, dp):
    if dp >= INT_DP:
        return x
    u = 10 ** (INT_DP - dp)
    return (x // u) * u


def d_ceil(x, dp):
    if dp >= INT_DP:
        return x
    u = 10 ** (INT_DP - dp)
    return -((-x) // u) * u


def d_round(x, dp):
    """round half away from zero"""
    if dp >= INT_DP:
        return x
    u = 10 ** (INT_DP - dp)
    if x >= 0:
        return ((x + u // 2) // u) * u
    return -(((-x) + u // 2) // u) * u


def fm(x, dp=8):
    """Format a scaled int with dp decimals, trailing zeros trimmed."""
    if x is None:
        return ""
    q = d_round(x, dp)
    neg = q < 0
    if neg:
        q = -q
    whole = q // SCALE
    frac = q - whole * SCALE
    digits = INT_DP if dp > INT_DP else dp
    fs = str(frac).rjust(INT_DP, "0")[:digits].rstrip("0")
    s = str(whole) + ("." + fs if fs else "")
    return ("-" + s) if neg else s


def fm_pct(x, dp=4):
    """Format a scaled percent value."""
    return fm(x, dp)


def clamp01(x):
    if x < 0:
        return 0
    if x > SCALE:
        return SCALE
    return x


# ---------------------------------------------------------------- params
class Params:
    def __init__(self, over=None):
        self.raw = {k: v for k, v in (over or {}).items() if v is not None and k in DEFAULTS}
        g = dict(DEFAULTS)
        for k, v in (over or {}).items():
            if v is not None and k in DEFAULTS:
                g[k] = v
        self.target_usd = parse(g["target_usd"])
        self.days = max(1, int(parse(g["days"]) // SCALE))
        self.max_trips_day = max(1, int(parse(g["max_trips_day"]) // SCALE))
        self.max_impact_frac = d_frac(parse(g["max_impact_pct"]))
        self.max_book_share_frac = d_frac(parse(g["max_book_share_pct"]))
        self.participation_frac = d_frac(parse(g["participation_pct"]))
        self.buffer_frac = d_frac(parse(g["cost_buffer_pct"]))
        self.depth_limit = max(1, min(2000, int(g["depth_limit"])))
        self.candidates = max(1, min(200, int(g["candidates"])))
        self.cost_ref_frac = d_frac(parse(g["cost_ref_pct"]))
        self.cap_good_usd = parse(g["cap_good_usd"])
        if not self.target_usd or self.target_usd <= 0:
            self.target_usd = parse(DEFAULTS["target_usd"])
        if self.max_impact_frac <= 0:
            self.max_impact_frac = d_frac(parse(DEFAULTS["max_impact_pct"]))
        if self.max_book_share_frac <= 0:
            self.max_book_share_frac = d_frac(parse(DEFAULTS["max_book_share_pct"]))
        if self.participation_frac <= 0:
            self.participation_frac = d_frac(parse(DEFAULTS["participation_pct"]))
        if self.cost_ref_frac <= 0:
            self.cost_ref_frac = d_frac(parse(DEFAULTS["cost_ref_pct"]))
        if not self.cap_good_usd or self.cap_good_usd <= 0:
            self.cap_good_usd = parse(DEFAULTS["cap_good_usd"])

    def target_quote(self, rate):
        return d_div(self.target_usd, rate)

    @property
    def trips_total_max(self):
        return self.days * self.max_trips_day


# ---------------------------------------------------------------- helpers
def split_pair(p):
    i = p.find("_")
    return (p[:i], p[i + 1:]) if i > 0 else (p, "")


def quote_vol24(tick):
    """Returns (quote_volume, base_volume, basis) of the last 24h.

    YoBit's docs are ambiguous about which of vol / vol_cur is the quote side
    (and in practice feeds disagree), so the pair whose product with `last`
    matches the other is treated as the quote volume."""
    vol = parse(tick.get("vol"))
    vc = parse(tick.get("vol_cur"))
    last = parse(tick.get("last"))
    if vol is None:
        vol = 0
    if vc is None:
        vc = 0
    if vol > 0 and vc > 0 and last and last > 0:
        p1 = d_mul(vc, last)          # vol_cur is base -> vol is quote
        p2 = d_mul(vol, last)         # vol is base -> vol_cur is quote
        tol = parse("0.15")
        if abs(p1 - vol) <= d_mul(vol, tol):
            return vol, vc, "vol"
        if abs(p2 - vc) <= d_mul(vc, tol):
            return vc, vol, "vol_cur"
        return (vol, vc, "vol?") if vol >= p2 else (vc, vol, "vol_cur?")
    return vol, vc, "vol"


def sorted_book(asks, bids, limit=None):
    """Validate and sort: asks ascending, bids descending.  None if broken."""
    if not isinstance(asks, list) or not isinstance(bids, list):
        return None
    a = []
    for lv in asks[:limit] if limit else asks:
        if not isinstance(lv, (list, tuple)) or len(lv) < 2:
            return None
        p, q = parse(lv[0]), parse(lv[1])
        if p is None or q is None or p <= 0 or q < 0:
            return None
        if q > 0:
            a.append((p, q))
    b = []
    for lv in bids[:limit] if limit else bids:
        if not isinstance(lv, (list, tuple)) or len(lv) < 2:
            return None
        p, q = parse(lv[0]), parse(lv[1])
        if p is None or q is None or p <= 0 or q < 0:
            return None
        if q > 0:
            b.append((p, q))
    a.sort(key=lambda x: x[0])
    b.sort(key=lambda x: -x[0])
    if not a or not b:
        return None
    return a, b


def sweep_buy(asks, budget, amt_dp):
    """Spend up to `budget` quote sweeping asks.  Amounts floored to amt_dp."""
    unit = 10 ** (INT_DP - amt_dp) if amt_dp < INT_DP else 1
    spent = 0
    base = 0
    used = []
    remaining = budget
    full = False
    if remaining <= 0:
        return None
    for i, (p, a) in enumerate(asks):
        lot = d_mul(p, unit)
        if remaining < lot:
            full = True      # cannot even afford the smallest lot here
            break
        avail = (a // unit) * unit
        if avail <= 0:
            continue
        want = d_div(remaining, p)
        amt = want if want < avail else avail
        amt = (amt // unit) * unit
        if amt <= 0:
            full = True
            break
        cost = d_mul(p, amt)
        while cost > remaining and amt >= unit:
            amt -= unit
            cost = d_mul(p, amt)
        if cost > remaining or amt <= 0:
            full = True
            break
        spent += cost
        base += amt
        remaining = budget - spent
        used.append((p, amt, cost))
        if i == len(asks) - 1 and remaining >= lot:
            full = False     # ran out of book with budget left
    return {"full": full and spent > 0, "quote": spent, "base": base, "used": used}


def sweep_sell(bids, amount, amt_dp):
    """Sell `amount` base sweeping bids.  Amounts floored to amt_dp."""
    unit = 10 ** (INT_DP - amt_dp) if amt_dp < INT_DP else 1
    remaining = (amount // unit) * unit
    if remaining <= 0:
        return {"full": False, "base": 0, "quote": 0, "used": []}
    base = 0
    quote = 0
    used = []
    for p, a in bids:
        if remaining <= 0:
            break
        avail = (a // unit) * unit
        if avail <= 0:
            continue
        amt = avail if avail < remaining else remaining
        got = d_mul(p, amt)
        quote += got
        base += amt
        remaining -= amt
        used.append((p, amt, got))
    return {"full": remaining <= 0 and base > 0, "base": base, "quote": quote, "used": used}


def round_trip(asks, bids, budget, fee_b, fee_s, amt_dp):
    """One market-buy + market-sell round trip.  None if it cannot fill."""
    b = sweep_buy(asks, budget, amt_dp)
    if not b or not b["full"]:
        return None
    spent = b["quote"]
    base_gross = b["base"]
    fee_buy = d_mul(base_gross, fee_b)
    base_net = d_floor(base_gross - fee_buy, amt_dp)
    s = sweep_sell(bids, base_net, amt_dp)
    if not s or not s["full"]:
        return None
    fee_sell = d_mul(s["quote"], fee_s)
    net_out = s["quote"] - fee_sell
    g = sweep_sell(bids, base_gross, amt_dp)
    if g and g["full"]:
        nofee_out = g["quote"]
    else:
        avg_sell = d_div(s["quote"], s["base"])
        nofee_out = s["quote"] - d_mul(fee_buy, avg_sell)
    total_cost = spent - net_out
    slip_cost = spent - nofee_out
    fee_cost = nofee_out - net_out
    if slip_cost < 0:
        slip_cost = 0
    if fee_cost < 0:
        fee_cost = 0
    return {
        "spent": spent, "base_bought": base_gross, "base_sold": base_net,
        "fee_buy_base": fee_buy, "fee_sell_quote": fee_sell,
        "gross_out": nofee_out, "net_out": net_out,
        "total_cost": total_cost, "slip_cost": slip_cost, "fee_cost": fee_cost,
        "buy_levels": b["used"], "sell_levels": s["used"],
    }


def int_field(v, default):
    """int(v) like JS parseInt: leading integer or default."""
    if not v:
        return default
    try:
        if isinstance(v, str):
            m = re.match(r"^[+-]?\d+", v.strip())
            return int(m.group(0)) if m else default
        return int(v)
    except (TypeError, ValueError):
        return default


def _row(pair, base, quote):
    return {
        "pair": pair, "base": base, "quote": quote, "feasible": False,
        "reasons": [], "flags": [], "reason_text": [],
    }


def _reject(row, code):
    if code not in row["reasons"]:
        row["reasons"].append(code)
        row["reason_text"].append(REASON_TEXT.get(code, code))
    return row


def fit_budget(asks, bids, target_quote, fee_b, fee_s, amt_dp, P, min_quote):
    """Smallest budget >= pace that fills the book and keeps trips <= days*max.

    Starts at ceil(pace) and adds one lot (or 2% of the budget) per retry."""
    a0 = asks[0][0]
    unit = 10 ** (INT_DP - amt_dp) if amt_dp < INT_DP else SCALE
    lot_cost = d_mul(a0, unit)
    if lot_cost <= 0:
        lot_cost = 1
    n = 2 * P.trips_total_max
    pace = -((-target_quote) // n)
    budget = pace if pace > min_quote else min_quote
    rt = None
    for _ in range(25):
        rt = round_trip(asks, bids, budget, fee_b, fee_s, amt_dp)
        if rt is None:
            return None, budget
        trips = -((-target_quote) // (2 * rt["spent"]))
        if trips <= P.trips_total_max:
            return rt, budget
        bump = d_mul(budget, parse("0.02"))
        if bump < lot_cost:
            bump = lot_cost * 2
        budget = budget + bump
    return None, budget


# ---------------------------------------------------------------- evaluate
def evaluate_pair(pair, info, tick, depth, rate, P):
    """Evaluate one market.  Returns a row (all numbers as exact strings)."""
    base, quote = split_pair(pair)
    row = _row(pair, base, quote)
    if not info:
        return _reject(row, "NO_INFO")
    if not tick:
        return _reject(row, "NO_TICKER")
    if not rate or rate <= 0:
        return _reject(row, "NO_RATE")

    dp = int_field(info.get("decimal_places"), 8)
    if dp < 0 or dp > INT_DP:
        dp = 8
    amt_dp = int_field(info.get("amount_decimal_places"), dp)
    if amt_dp < 0 or amt_dp > INT_DP:
        amt_dp = dp
    fee_b_pct = parse(info.get("fee_buyer"))
    if fee_b_pct is None:
        fee_b_pct = parse(info.get("fee"))
    fee_s_pct = parse(info.get("fee_seller"))
    if fee_s_pct is None:
        fee_s_pct = parse(info.get("fee"))
    if fee_b_pct is None or fee_b_pct < 0:
        fee_b_pct = 0
    if fee_s_pct is None or fee_s_pct < 0:
        fee_s_pct = 0
    fee_b = d_frac(fee_b_pct)
    fee_s = d_frac(fee_s_pct)
    min_amount = parse(info.get("min_amount")) or 0
    min_total = parse(info.get("min_total")) or 0
    row["dp"] = dp
    row["amt_dp"] = amt_dp
    row["fee_buy_pct"] = fm_pct(fee_b_pct, 4)
    row["fee_sell_pct"] = fm_pct(fee_s_pct, 4)
    row["rate_usd"] = fm(rate, 8)

    last = parse(tick.get("last"))
    if not last or last <= 0:
        last = parse(tick.get("sell")) or parse(tick.get("avg"))
    if not last or last <= 0:
        return _reject(row, "BAD_TICKER")
    row["last"] = fm(last, max(8, dp))

    qvol, bvol, basis = quote_vol24(tick)
    row["vol_basis"] = basis
    if basis.endswith("?"):
        row["flags"].append("vol-ambiguous")
    row["base_vol24"] = fm(bvol, 6)
    if qvol <= 0:
        row["quote_vol24_usd"] = "0"
        return _reject(row, "NO_VOLUME")
    qvol_usd = d_mul(qvol, rate)
    row["quote_vol24_usd"] = fm(qvol_usd, 4)

    target_quote = P.target_quote(rate)
    our_daily_usd = d_div(P.target_usd, P.days * SCALE)
    part = d_div(our_daily_usd, qvol_usd)       # fraction of market volume we add
    row["participation_pct"] = fm_pct(part * 100, 4) if part is not None else ""
    if part is None or part > P.participation_frac:
        return _reject(row, "THIN_MARKET")

    if not depth:
        return _reject(row, "NO_DEPTH")
    book = sorted_book(depth.get("asks"), depth.get("bids"), P.depth_limit)
    if book is None:
        return _reject(row, "NO_BOOK")
    asks, bids = book
    a0, b0 = asks[0][0], bids[0][0]
    if b0 >= a0:
        return _reject(row, "CROSSED_BOOK")
    mid = (a0 + b0) // 2
    spread_pct = d_pct(a0 - b0, mid)
    row["mid"] = fm(mid, max(8, dp))
    row["spread_pct"] = fm_pct(spread_pct, 4)
    asks_usd = 0
    for p, a in asks:
        asks_usd += d_mul(d_mul(p, a), rate)
    bids_usd = 0
    for p, a in bids:
        bids_usd += d_mul(d_mul(p, a), rate)
    row["asks_usd"] = fm(asks_usd, 4)
    row["bids_usd"] = fm(bids_usd, 4)
    if len(asks) < 5 or len(bids) < 5:
        row["flags"].append("thin-book")
    if spread_pct > P.max_impact_frac * 100:
        row["flags"].append("wide-spread")

    # smallest order the market accepts (quote units)
    min_quote = min_total
    mt = d_mul(min_amount, a0)
    if mt > min_quote:
        min_quote = mt
    pace = d_div(target_quote, 2 * P.days * P.max_trips_day * SCALE)
    budget = pace if pace > min_quote else min_quote
    row["min_order_usd"] = fm(d_mul(min_quote, rate), 6)

    rt, budget = fit_budget(asks, bids, target_quote, fee_b, fee_s, amt_dp, P, min_quote)
    if rt is None:
        return _reject(row, "BOOK_TOO_THIN")
    spent = rt["spent"]
    if spent <= 0:
        return _reject(row, "BOOK_TOO_THIN")
    trips = -((-target_quote) // (2 * spent))
    if trips <= 0:
        trips = 1

    cost_frac = d_div(rt["total_cost"], spent)
    slip_frac = d_div(rt["slip_cost"], spent)
    fee_frac = d_div(rt["fee_cost"], spent)
    if slip_frac > P.max_impact_frac:
        return _reject(row, "TOO_SLIPPERY")
    ask_share = d_div(d_mul(spent, rate), asks_usd)
    sell_usd = d_mul(d_mul(rt["base_sold"], mid), rate)
    bid_share = d_div(sell_usd, bids_usd)
    if ask_share > P.max_book_share_frac or bid_share > P.max_book_share_frac:
        return _reject(row, "BOOK_SHARE")

    q_usd = d_mul(spent, rate)
    volume_total_usd = d_mul(2 * spent * trips, rate)
    fee_drag_usd = d_mul(rt["fee_cost"] * trips, rate)
    slip_drag_usd = d_mul(rt["slip_cost"] * trips, rate)
    drag_usd = fee_drag_usd + slip_drag_usd
    position_usd = q_usd
    capital_floor = position_usd + drag_usd
    capital = capital_floor + d_mul(drag_usd, P.buffer_frac)

    # fee floor for the whole target on this market (both legs, no slippage)
    fee_floor = d_mul(d_div(P.target_usd, 2 * SCALE), fee_b + fee_s)

    # ---- VES score 0..100
    cost_score = clamp01(SCALE - d_div(cost_frac, P.cost_ref_frac))
    impact_score = clamp01(SCALE - d_div(slip_frac, P.max_impact_frac))
    liq_score = clamp01(SCALE - d_div(part, P.participation_frac))
    share_max = ask_share if ask_share > bid_share else bid_share
    depth_score = clamp01(SCALE - d_div(share_max, P.max_book_share_frac))
    cap_score = clamp01(d_div(P.cap_good_usd, capital))
    W = (("cost", "score_cost", 40, cost_score), ("impact", "score_impact", 20, impact_score),
         ("liq", "score_liquidity", 15, liq_score), ("depth", "score_depth", 10, depth_score),
         ("cap", "score_capital", 15, cap_score))
    total_score = 0
    for _, key, w, sc in W:
        row[key] = fm(sc, 4)
        total_score += sc * w
    total_score = (total_score // 100) * 100     # -> scaled 0..100 score
    grade = ("A" if total_score >= GRADE_A * SCALE else "B" if total_score >= GRADE_B * SCALE
             else "C" if total_score >= GRADE_C * SCALE else "D" if total_score >= GRADE_D * SCALE else "F")

    row.update({
        "feasible": True,
        "q_quote": fm(spent, max(8, dp)), "q_base": fm(rt["base_bought"], amt_dp),
        "q_usd": fm(q_usd, 6), "trips_total": trips,
        "trips_day": fm(d_div(trips * SCALE, P.days * SCALE), 4),
        "volume_total_usd": fm(volume_total_usd, 4),
        "cost_trip_quote": fm(rt["total_cost"], max(8, dp)),
        "cost_pct": fm_pct(cost_frac * 100, 4),
        "fee_pct": fm_pct(fee_frac * 100, 4),
        "slip_pct": fm_pct(slip_frac * 100, 4),
        "fee_trip_quote": fm(rt["fee_cost"], max(8, dp)),
        "slip_trip_quote": fm(rt["slip_cost"], max(8, dp)),
        "fee_drag_usd": fm(fee_drag_usd, 4), "slip_drag_usd": fm(slip_drag_usd, 4),
        "drag_usd": fm(drag_usd, 4),
        "position_usd": fm(position_usd, 6),
        "capital_floor_usd": fm(capital_floor, 4),
        "capital_usd": fm(capital, 4),
        "participation_pct": fm_pct(part * 100, 4),
        "ask_share_pct": fm_pct(ask_share * 100, 4),
        "bid_share_pct": fm_pct(bid_share * 100, 4),
        "fee_floor_usd": fm(fee_floor, 4),
        "score_total": fm(total_score, 2), "grade": grade,
        "levels_used": len(rt["buy_levels"]),
    })
    if part > d_mul(P.participation_frac, parse("0.7")):
        row["flags"].append("high-participation")
    if capital > P.cap_good_usd * 2:
        row["flags"].append("capital-heavy")
    # stale ticker (> 1h old)
    upd = tick.get("updated")
    if upd is not None and info.get("_now") is not None:
        pass
    return row


def _sort_key(r):
    return (-parse(r["score_total"]), parse(r["capital_usd"]), r["pair"])


def rank(rows):
    """Feasible rows sorted by VES desc, capital asc, pair."""
    ok = [r for r in rows if r.get("feasible")]
    ok.sort(key=_sort_key)
    return ok


# ---------------------------------------------------------------- rates
def usd_rates(info, ticker):
    """USD value of 1 unit of each quote coin, from ticker bridge pairs."""
    quotes = set()
    for p in info:
        q = split_pair(p)[1]
        if q:
            quotes.add(q)
    rates = {}
    for q in sorted(quotes):
        if q == "usd" or q.startswith("usdt") or q == "usdc":
            rates[q] = SCALE
            continue
        t = ticker.get(q + "_usdt") or ticker.get(q + "_usd")
        if t is not None:
            last = parse(t.get("last"))
            if last and last > 0:
                rates[q] = last
                continue
        t = ticker.get("usdt_" + q)
        if t is not None:
            last = parse(t.get("last"))
            if last and last > 0:
                rates[q] = d_div(SCALE, last)
    # second pass: through btc
    btc = rates.get("btc")
    if btc:
        for q in sorted(quotes):
            if q in rates:
                continue
            t = ticker.get(q + "_btc")
            if t is not None:
                last = parse(t.get("last"))
                if last and last > 0:
                    rates[q] = d_mul(last, btc)
    return rates


def bridge_pairs(info):
    """Ticker pairs needed to value every quote coin in USD."""
    quotes = set(split_pair(p)[1] for p in info)
    out = []
    for q in sorted(quotes):
        if q and q not in ("usd",) and not q.startswith("usdt") and q != "usdc":
            out.append(q + "_usdt")
        if q == "rur":
            out.append("usdt_rur")
    return out


def select_candidates(info, ticker, rates, P):
    """Pairs worth loading depth for, best 24h USD volume first."""
    out = []
    for pair, meta in info.items():
        if meta and int_field(meta.get("hidden"), 0) == 1:
            continue
        q = split_pair(pair)[1]
        rate = rates.get(q)
        if not rate:
            continue
        tk = ticker.get(pair)
        if not tk:
            continue
        qvol, _, _ = quote_vol24(tk)
        if qvol <= 0:
            continue
        out.append((d_mul(qvol, rate), pair))
    out.sort(key=lambda x: (-x[0], x[1]))
    return out


def optimize(dataset, params=None):
    """Full pipeline: rates -> candidates -> evaluate -> rank -> recommend."""
    P = params if isinstance(params, Params) else Params(params)
    info = dataset.get("info") or {}
    ticker = dataset.get("ticker") or {}
    depths = dataset.get("depth") or {}
    rates = usd_rates(info, ticker)
    cands = select_candidates(info, ticker, rates, P)

    # markets below the participation floor are reported as excluded count
    rows = []
    evaluated = 0
    for vol_usd, pair in cands:
        if evaluated >= P.candidates:
            break
        depth = depths.get(pair)
        if not depth:
            continue
        evaluated += 1
        rate = rates.get(split_pair(pair)[1])
        rows.append(evaluate_pair(pair, info.get(pair), ticker.get(pair), depth, rate, P))

    ranked = rank(rows)
    excluded = [r for r in rows if not r.get("feasible")]
    excluded.sort(key=lambda r: r["pair"])

    # fee floor straight from the data (lowest fee any listed pair charges)
    min_fee_b = None
    min_fee_s = None
    for meta in info.values():
        if not meta:
            continue
        fb = parse(meta.get("fee_buyer") if meta.get("fee_buyer") is not None else meta.get("fee"))
        fs = parse(meta.get("fee_seller") if meta.get("fee_seller") is not None else meta.get("fee"))
        if fb is None or fs is None:
            continue
        if min_fee_b is None or fb + fs < min_fee_b + min_fee_s:
            min_fee_b, min_fee_s = fb, fs
    if min_fee_b is None:
        min_fee_b = min_fee_s = 0
    fee_floor_usd = d_mul(d_div(P.target_usd, 2 * SCALE), d_frac(min_fee_b) + d_frac(min_fee_s))

    result = {
        "params": {
            "target_usd": fm(P.target_usd, 2), "days": P.days,
            "max_trips_day": P.max_trips_day,
            "max_impact_pct": fm_pct(P.max_impact_frac * 100, 4),
            "max_book_share_pct": fm_pct(P.max_book_share_frac * 100, 4),
            "participation_pct": fm_pct(P.participation_frac * 100, 4),
            "cost_buffer_pct": fm_pct(P.buffer_frac * 100, 4),
            "candidates": P.candidates, "depth_limit": P.depth_limit,
            "cost_ref_pct": fm_pct(P.cost_ref_frac * 100, 4),
            "cap_good_usd": fm(P.cap_good_usd, 2),
        },
        "stats": {
            "pairs_listed": len(info), "pairs_with_ticker": len(ticker),
            "candidates": min(evaluated, len(cands)), "evaluated": evaluated,
            "feasible": len(ranked), "excluded": len(excluded),
            "min_fee_buyer_pct": fm_pct(min_fee_b, 4), "min_fee_seller_pct": fm_pct(min_fee_s, 4),
            "fee_floor_usd": fm(fee_floor_usd, 4),
            "fee_floor_with_buffer_usd": fm(fee_floor_usd + d_mul(fee_floor_usd, P.buffer_frac), 4),
        },
        "ranked": ranked,
        "excluded": excluded[:40],
        "recommend": recommend(ranked, P, dataset, rates, fee_floor_usd),
    }
    return result


def recommend(ranked, P, dataset, rates, fee_floor_usd):
    out = {"fee_floor_usd": fm(fee_floor_usd, 4), "notes": []}
    if not ranked:
        out["notes"].append("no-feasible-market")
        return out
    best = ranked[0]
    out["best_overall"] = best["pair"]
    by_quote = {}
    for r in ranked:
        q = r["quote"]
        if q not in by_quote:
            by_quote[q] = r["pair"]
    out["best_by_quote"] = by_quote
    out["lowest_capital"] = min(ranked, key=lambda r: (parse(r["capital_usd"]), parse(r["score_total"]) * -1, r["pair"]))["pair"]
    out["lowest_cost"] = min(ranked, key=lambda r: (parse(r["cost_pct"]), parse(r["capital_usd"]), r["pair"]))["pair"]
    out["lowest_slippage"] = min(ranked, key=lambda r: (parse(r["slip_pct"]), parse(r["capital_usd"]), r["pair"]))["pair"]
    out["most_liquid"] = min(ranked, key=lambda r: (-parse(r["quote_vol24_usd"]), r["pair"]))["pair"]
    out["top3"] = [r["pair"] for r in ranked[:3]]
    out["cheaper_than_fee_floor"] = parse(best["capital_usd"]) < fee_floor_usd
    # sensitivity: same top candidates, different max trips/day
    sens = []
    info = dataset.get("info") or {}
    ticker = dataset.get("ticker") or {}
    depths = dataset.get("depth") or {}
    for mt in (2, 5, 10, 20, 50, 100):
        if mt == P.max_trips_day:
            sens.append({"max_trips_day": mt, "best_pair": best["pair"], "capital_usd": best["capital_usd"],
                         "trips_day": best["trips_day"], "position_usd": best["position_usd"]})
            continue
        P2 = Params(dict(P.raw, max_trips_day=mt))
        best2 = None
        for r in ranked[:12]:
            pair = r["pair"]
            row = evaluate_pair(pair, info.get(pair), ticker.get(pair), depths.get(pair),
                                rates.get(split_pair(pair)[1]), P2)
            if row.get("feasible") and (best2 is None or _sort_key(row) < _sort_key(best2)):
                best2 = row
        if best2:
            sens.append({"max_trips_day": mt, "best_pair": best2["pair"], "capital_usd": best2["capital_usd"],
                         "trips_day": best2["trips_day"], "position_usd": best2["position_usd"]})
        else:
            sens.append({"max_trips_day": mt, "best_pair": "", "capital_usd": "", "trips_day": "", "position_usd": ""})
    out["sensitivity"] = sens
    return out


# ---------------------------------------------------------------- simulator
def simulate(info, tick, depth, rate, params=None, budget_quote=None, trips_day=None, days=None, pair="", budget_usd=None):
    """Detailed one-market simulation with optional overrides."""
    P = params if isinstance(params, Params) else Params(params)
    if not info or not tick or not depth or not rate:
        return {"ok": False, "error": "Market data missing for this pair."}
    dp = int_field(info.get("decimal_places"), 8)
    amt_dp = int_field(info.get("amount_decimal_places"), dp)
    fee_b = d_frac(parse(info.get("fee_buyer") if info.get("fee_buyer") is not None else info.get("fee")) or 0)
    fee_s = d_frac(parse(info.get("fee_seller") if info.get("fee_seller") is not None else info.get("fee")) or 0)
    book = sorted_book(depth.get("asks"), depth.get("bids"), P.depth_limit)
    if book is None:
        return {"ok": False, "error": "Order book is empty or invalid."}
    asks, bids = book
    a0 = asks[0][0]
    if bids[0][0] >= a0:
        return {"ok": False, "error": "Order book is crossed."}
    if days:
        P.days = max(1, int(parse(days) // SCALE))
    target_quote = P.target_quote(rate)
    min_quote = parse(info.get("min_total")) or 0
    mt = d_mul(parse(info.get("min_amount")) or 0, a0)
    if mt > min_quote:
        min_quote = mt
    if trips_day:
        P.max_trips_day = max(1, int(parse(trips_day) // SCALE))
    if budget_usd and not budget_quote:
        budget_quote = d_div(parse(budget_usd), rate)
    budget = parse(budget_quote) if budget_quote else None
    if budget is None:
        budget = d_div(target_quote, 2 * P.days * P.max_trips_day * SCALE)
    if budget < min_quote:
        budget = min_quote
    if budget_quote:
        rt = round_trip(asks, bids, budget, fee_b, fee_s, amt_dp) if budget >= 0 else None
    else:
        rt, budget = fit_budget(asks, bids, target_quote, fee_b, fee_s, amt_dp, P, min_quote)
    if rt is None:
        return {"ok": False, "error": "The order book cannot fill this size."}
    spent = rt["spent"]
    trips = -((-target_quote) // (2 * spent))
    if trips <= 0:
        trips = 1
    cost_frac = d_div(rt["total_cost"], spent)
    slip_frac = d_div(rt["slip_cost"], spent)
    fee_frac = d_div(rt["fee_cost"], spent)
    q_usd = d_mul(spent, rate)
    fee_drag = d_mul(rt["fee_cost"] * trips, rate)
    slip_drag = d_mul(rt["slip_cost"] * trips, rate)
    drag = fee_drag + slip_drag
    capital = q_usd + drag + d_mul(drag, P.buffer_frac)
    fills_buy = [{"price": fm(p, dp), "amount": fm(a, amt_dp), "quote": fm(c, dp), "quote_usd": fm(d_mul(c, rate), 6)}
                 for p, a, c in rt["buy_levels"]]
    fills_sell = [{"price": fm(p, dp), "amount": fm(a, amt_dp), "quote": fm(c, dp), "quote_usd": fm(d_mul(c, rate), 6)}
                  for p, a, c in rt["sell_levels"]]
    res = {
        "ok": True,
        "pair": pair,
        "dp": dp, "amt_dp": amt_dp,
        "rate_usd": fm(rate, 8),
        "fee_buy_pct": fm_pct(parse(info.get("fee_buyer") if info.get("fee_buyer") is not None else info.get("fee")) or 0, 4),
        "fee_sell_pct": fm_pct(parse(info.get("fee_seller") if info.get("fee_seller") is not None else info.get("fee")) or 0, 4),
        "mid": fm((a0 + bids[0][0]) // 2, 8),
        "spread_pct": fm_pct(d_pct(a0 - bids[0][0], (a0 + bids[0][0]) // 2), 4),
        "min_order_usd": fm(d_mul(min_quote, rate), 6),
        "budget_quote": fm(budget, 8), "budget_usd": fm(d_mul(budget, rate), 6),
        "q_quote": fm(spent, 8), "q_base": fm(rt["base_bought"], amt_dp), "q_usd": fm(q_usd, 6),
        "base_after_buy_fee": fm(rt["base_sold"], amt_dp),
        "fee_buy_base": fm(rt["fee_buy_base"], amt_dp), "fee_sell_quote": fm(rt["fee_sell_quote"], dp),
        "quote_out": fm(rt["net_out"], dp), "quote_out_usd": fm(d_mul(rt["net_out"], rate), 6),
        "gross_out": fm(rt["gross_out"], dp),
        "cost_trip_quote": fm(rt["total_cost"], dp), "cost_trip_usd": fm(d_mul(rt["total_cost"], rate), 6),
        "cost_pct": fm_pct(cost_frac * 100, 4), "fee_pct": fm_pct(fee_frac * 100, 4),
        "slip_pct": fm_pct(slip_frac * 100, 4),
        "fee_trip_quote": fm(rt["fee_cost"], dp), "slip_trip_quote": fm(rt["slip_cost"], dp),
        "trips_total": trips, "trips_day": fm(d_div(trips * SCALE, P.days * SCALE), 4),
        "volume_total_usd": fm(d_mul(2 * spent * trips, rate), 4),
        "fee_drag_usd": fm(fee_drag, 4), "slip_drag_usd": fm(slip_drag, 4), "drag_usd": fm(drag, 4),
        "position_usd": fm(q_usd, 6), "capital_floor_usd": fm(q_usd + drag, 4),
        "capital_usd": fm(capital, 4),
        "fills_buy": fills_buy, "fills_sell": fills_sell,
    }
    return res


def annual_plan(row, params=None):
    """Month-by-month schedule for a feasible row."""
    P = params if isinstance(params, Params) else Params(params)
    if not row.get("feasible"):
        return None
    target = P.target_usd
    trips_total = int(row["trips_total"])
    cap = parse(row["capital_usd"])
    pos = parse(row["position_usd"])
    fee_drag = parse(row["fee_drag_usd"])
    slip_drag = parse(row["slip_drag_usd"])
    drag = parse(row["drag_usd"])
    crow = d_div(drag, max(1, trips_total) * SCALE)
    months = []
    base_trips = trips_total // 12
    extra = trips_total - base_trips * 12
    base_vol = target // 12
    vol_left = target
    cum_cost = 0
    for m in range(1, 13):
        mt = base_trips + (1 if m <= extra else 0)
        if m == 12:
            month_vol = vol_left
        else:
            month_vol = base_vol if base_vol < vol_left else vol_left
        vol_left -= month_vol
        cost = crow * mt if m < 12 else drag - cum_cost
        cum_cost += cost
        months.append({
            "month": m, "trips": mt, "trips_day": fm(d_div(mt * SCALE, 30 * SCALE), 4),
            "volume_usd": fm(month_vol, 2), "volume_cum_usd": fm(target - vol_left, 2),
            "cost_usd": fm(cost, 4), "cost_cum_usd": fm(cum_cost, 4),
            "equity_end_usd": fm(cap - cum_cost, 4),
            "cushion_usd": fm(cap - cum_cost - pos, 4),
        })
    return {
        "pair": row["pair"], "months": months,
        "capital_usd": fm(cap, 4), "position_usd": fm(pos, 4),
        "fee_drag_usd": fm(fee_drag, 4), "slip_drag_usd": fm(slip_drag, 4), "drag_usd": fm(drag, 4),
        "volume_total_usd": row["volume_total_usd"], "trips_total": trips_total,
        "min_cushion_usd": months[-1]["cushion_usd"],
    }