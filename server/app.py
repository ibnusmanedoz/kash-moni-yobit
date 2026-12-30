#!/usr/bin/env python3
"""
Kash Moni Yobit - a lightweight local app for your YoBit account (via the YoBit API).

Runs a small web server on 127.0.0.1 only and opens a fast, simple page in
your browser. Your API key and secret never leave this computer except as
the signed requests that go to YoBit.

Requirements: Python 3.8+ (standard library only, nothing to pip install).

    python kash_moni_yobit.py              # Windows
    python3 kash_moni_yobit.py             # Linux / Zorin OS
    python kash_moni_yobit.py              # Termux (then open the printed URL)

Options (environment variables):
    YOBIT_DESK_PORT     port to listen on (default 8765)
    YOBIT_DESK_CONFIG   path of the settings file (default ~/.yobit_desk.json)
    YOBIT_DESK_NOBROWSER=1   don't open the browser automatically
"""

import hashlib
import hmac
import json
import os
import re
import secrets
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
import concurrent.futures as cf
from decimal import Decimal, InvalidOperation
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ---------------------------------------------------------------------------
# Volume optimizer engine (server/vol_engine.py). The single-file desktop
# build has no vol_engine.py next to it, so tools/build_desktop.py embeds the
# source here as base64 (replaces the line below).
# ---------------------------------------------------------------------------
_VOL_ENGINE_B64 = ""  # __VOL_ENGINE__
try:
    import vol_engine
except ImportError:  # single-file build: load the embedded copy
    import base64 as _base64
    import types as _types

    vol_engine = _types.ModuleType("vol_engine")
    exec(_base64.b64decode(_VOL_ENGINE_B64).decode("utf-8"), vol_engine.__dict__)

APP_NAME = "Kash Moni Yobit"
VERSION = "2.0"
HOST = "127.0.0.1"
START_PORT = int(os.environ.get("YOBIT_DESK_PORT", "8765"))
CONFIG_PATH = os.environ.get("YOBIT_DESK_CONFIG") or os.path.join(
    os.path.expanduser("~"), ".yobit_desk.json"
)
KNOWN_BASES = ["https://yobit.net", "https://yovip.net"]
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0 Safari/537.36"
)
MAX_NONCE = 2147483646
PAIR_RE = re.compile(r"^[a-z0-9]+_[a-z0-9]+$")
PAIRS_RE = re.compile(r"^[a-z0-9]+_[a-z0-9]+(-[a-z0-9]+_[a-z0-9]+)*$")
COIN_RE = re.compile(r"^[A-Za-z0-9]{1,20}$")

SSL_CTX = ssl.create_default_context()


class ApiError(Exception):
    pass


# --------------------------------------------------------------------------
# Settings (stored as JSON in your home folder)
# --------------------------------------------------------------------------
class Config:
    """Settings file. API keys are kept as named profiles you can switch between."""

    DEFAULTS = {
        "base": KNOWN_BASES[0],
        "save_secret": True,
        "withdrawals_enabled": False,
        "recent_pairs": [],
        "coin_notes": {},
        "pair_ids": {},   # YoBit's internal chart ids, e.g. {"ltc_btc": 1}
        "profiles": {},   # name -> {"key": ..., "secret": ..., "nonce": ...}
        "active": "",
    }

    def __init__(self, path):
        self.path = path
        self.lock = threading.RLock()
        self.data = json.loads(json.dumps(self.DEFAULTS))
        self.secrets = {}  # profile name -> secret, kept in memory
        self.load()

    def load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                stored = json.load(f)
        except FileNotFoundError:
            return
        except Exception as e:  # corrupt file: keep defaults, don't crash
            print("Warning: could not read settings file:", e)
            return
        if not isinstance(stored, dict):
            return
        for k in self.DEFAULTS:
            if k in stored:
                self.data[k] = stored[k]
        profiles = self.data.get("profiles")
        if not isinstance(profiles, dict):
            profiles = {}
        # settings from version 1 had a single key: turn it into a profile
        if not profiles and stored.get("key"):
            profiles["Main"] = {
                "key": stored.get("key", ""),
                "secret": stored.get("secret", ""),
                "nonce": int(stored.get("nonce") or 0),
            }
            self.data["active"] = "Main"
        for name, p in profiles.items():
            p.setdefault("key", "")
            p["nonce"] = int(p.get("nonce") or 0)
            if p.get("secret"):
                self.secrets[name] = p["secret"]
            p.pop("secret", None)
        self.data["profiles"] = profiles
        if self.data.get("active") not in profiles:
            self.data["active"] = next(iter(profiles), "")

    def save(self):
        with self.lock:
            out = json.loads(json.dumps(self.data))
            for name, p in out["profiles"].items():
                p["secret"] = self.secrets.get(name, "") if out.get("save_secret") else ""
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(out, f, indent=2)
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            os.replace(tmp, self.path)

    def profile(self, name=None):
        """The key profile in use, or a specific one by name (for the multi-key bot)."""
        return self.data["profiles"].get(name if name else (self.data.get("active") or ""))

    def get(self, k):
        with self.lock:
            if k in ("key", "nonce"):
                p = self.profile()
                return p.get(k) if p else ("" if k == "key" else 0)
            return self.data.get(k)

    def secret(self, name=None):
        with self.lock:
            return self.secrets.get(name if name else (self.data.get("active") or ""), "")

    def next_nonce(self, name=None):
        with self.lock:
            p = self.profile(name)
            if not p:
                raise ApiError("Add an API key in Settings first.")
            # another copy of the app may have used this key: never go backwards
            n = max(int(p.get("nonce") or 0), self._disk_nonce(p.get("key"))) + 1
            if n > MAX_NONCE:
                raise ApiError(
                    "This API key has used up its nonce range. Create a new "
                    "API key on YoBit and enter it in Settings."
                )
            p["nonce"] = n
            self.save()
            return n

    def _disk_nonce(self, key):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                d = json.load(f)
            best = 0
            for prof in (d.get("profiles") or {}).values():
                if isinstance(prof, dict) and prof.get("key") == key:
                    best = max(best, int(prof.get("nonce") or 0))
            if d.get("key") == key:  # file written by an older version
                best = max(best, int(d.get("nonce") or 0))
            return best
        except Exception:
            return 0

    def bump_nonce_to(self, value, name=None):
        with self.lock:
            p = self.profile(name)
            if p and value > int(p.get("nonce") or 0):
                p["nonce"] = value
                self.save()

    # ---- key profiles ----
    @staticmethod
    def clean_name(name):
        name = " ".join(str(name or "").split())
        if not name or len(name) > 40:
            raise ApiError("Give the key a name (up to 40 characters).")
        return name

    def save_profile(self, name, key, secret, new=False):
        with self.lock:
            name = self.clean_name(name)
            profiles = self.data["profiles"]
            key = str(key or "").strip()
            secret = str(secret or "").strip()
            if name not in profiles:
                if not key:
                    raise ApiError("Enter the API key for the new profile.")
                profiles[name] = {"key": key, "nonce": 0}
            elif new:
                raise ApiError("A key called '%s' already exists." % name)
            elif key and key != profiles[name].get("key"):
                profiles[name]["key"] = key
                profiles[name]["nonce"] = 0  # new key: nonce starts over
            if secret:
                self.secrets[name] = secret
            self.data["active"] = name
            self.save()

    def switch_profile(self, name):
        with self.lock:
            if name not in self.data["profiles"]:
                raise ApiError("No saved key called '%s'." % name)
            self.data["active"] = name
            self.save()

    def rename_profile(self, old, new):
        with self.lock:
            new = self.clean_name(new)
            profiles = self.data["profiles"]
            if old not in profiles:
                raise ApiError("No saved key called '%s'." % old)
            if new != old:
                if new in profiles:
                    raise ApiError("A key called '%s' already exists." % new)
                profiles[new] = profiles.pop(old)
                if old in self.secrets:
                    self.secrets[new] = self.secrets.pop(old)
                if self.data["active"] == old:
                    self.data["active"] = new
                self.save()

    def delete_profile(self, name):
        with self.lock:
            self.data["profiles"].pop(name, None)
            self.secrets.pop(name, None)
            if self.data.get("active") == name:
                self.data["active"] = next(iter(self.data["profiles"]), "")
            self.save()

    def profile_list(self):
        with self.lock:
            out = []
            for name, p in self.data["profiles"].items():
                k = p.get("key", "")
                out.append({
                    "name": name,
                    "key_hint": (k[:4] + "…" + k[-4:]) if len(k) > 8 else "set",
                    "secret_set": bool(self.secrets.get(name)),
                })
            return out

    def add_recent_pair(self, pair):
        with self.lock:
            rp = [p for p in self.data.get("recent_pairs", []) if p != pair]
            rp.insert(0, pair)
            self.data["recent_pairs"] = rp[:20]
            self.save()


# --------------------------------------------------------------------------
# YoBit API client
# --------------------------------------------------------------------------
def _dec_default(o):
    if isinstance(o, Decimal):
        return format(o, "f")
    raise TypeError(type(o).__name__)


class YobitClient:
    def __init__(self, cfg):
        self.cfg = cfg
        self.cache = {}
        self.cache_lock = threading.Lock()
        self.private_lock = threading.Lock()  # nonces must arrive in order

    def base(self):
        return (self.cfg.get("base") or KNOWN_BASES[0]).rstrip("/")

    def _request(self, req, timeout=25):
        host = urllib.parse.urlparse(req.full_url).netloc
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as r:
                raw = r.read()
        except urllib.error.HTTPError as e:
            raw = e.read()
            if not raw.strip().startswith(b"{"):
                raise ApiError(
                    "%s answered HTTP %s. If this keeps happening, switch the "
                    "domain in Settings." % (host, e.code)
                )
        except urllib.error.URLError as e:
            raise ApiError(
                "Cannot reach %s (%s). Check your internet/DNS or switch the "
                "domain in Settings." % (host, e.reason)
            )
        except (TimeoutError, OSError) as e:
            raise ApiError("Connection to %s failed: %s" % (host, e))
        try:
            return json.loads(raw.decode("utf-8"), parse_float=Decimal)
        except ValueError:
            snippet = raw[:300].decode("utf-8", "replace").lower()
            if "<html" in snippet or "cloudflare" in snippet:
                raise ApiError(
                    "%s sent a web page instead of data (probably an anti-bot "
                    "check). Wait a minute or switch the domain in Settings."
                    % host
                )
            raise ApiError("Unexpected reply from %s." % host)

    # ---- public API -------------------------------------------------------
    def public(self, method, pairs="", limit=None, base=None, timeout=None):
        if method not in ("info", "ticker", "depth", "trades"):
            raise ApiError("Unknown public method")
        url = "%s/api/3/%s" % ((base or self.base()).rstrip("/"), method)
        if method != "info":
            if not PAIRS_RE.match(pairs or ""):
                raise ApiError("Invalid pair list")
            url += "/" + pairs
        q = {"ignore_invalid": "1"} if method != "info" else {}
        if limit:
            q["limit"] = str(max(1, min(int(limit), 2000)))
        if q:
            url += "?" + urllib.parse.urlencode(q)
        ttl = 3600 if method == "info" else 2
        now = time.time()
        with self.cache_lock:
            hit = self.cache.get(url)
            if hit and now - hit[0] < ttl:
                return hit[1]
        req = urllib.request.Request(
            url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}
        )
        data = self._request(req, timeout) if timeout else self._request(req)
        if isinstance(data, dict) and data.get("success") == 0:
            raise ApiError(str(data.get("error", "YoBit returned an error")))
        with self.cache_lock:
            self.cache[url] = (now, data)
        return data

    def defi_info(self, pools=""):
        url = "%s/api/defi/info" % self.base()
        if pools:
            if not PAIRS_RE.match(pools):
                raise ApiError("Invalid pool list")
            url += "/" + pools
        now = time.time()
        with self.cache_lock:
            hit = self.cache.get(url)
            if hit and now - hit[0] < 3:
                return hit[1]
        req = urllib.request.Request(
            url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}
        )
        data = self._request(req)
        if isinstance(data, dict) and data.get("success") == 0:
            raise ApiError(str(data.get("error", "YoBit returned an error")))
        with self.cache_lock:
            self.cache[url] = (now, data)
        return data

    # ---- candles (from YoBit's public chart feed, same data as the website chart) ----
    CHART_MODES = (12, 24, 168, 744, 4464)

    def pair_id(self, pair):
        """YoBit's website chart uses a numeric pair id. Read it once from the
        public trade page for that pair and remember it."""
        known = (self.cfg.get("pair_ids") or {}).get(pair)
        if known:
            return int(known)
        base, quote = pair.upper().split("_")
        url = "%s/en/trade/%s/%s" % (self.base(), base, quote)
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/html"})
        try:
            with urllib.request.urlopen(req, timeout=25, context=SSL_CTX) as r:
                html = r.read(400000).decode("utf-8", "replace")
        except Exception:
            raise ApiError("Chart is not available right now.")
        m = re.search(r"pair_id\s*[=:]\s*[\"']?(\d+)", html)
        t = re.search(r"<title>([^<]*)</title>", html, re.I)
        title = (t.group(1) if t else "").lower()
        if not m or ("%s/%s" % (base.lower(), quote.lower())) not in title:
            raise ApiError("YoBit has no chart for this pair.")
        pid = int(m.group(1))
        with self.cfg.lock:
            ids = dict(self.cfg.data.get("pair_ids") or {})
            ids[pair] = pid
            self.cfg.data["pair_ids"] = ids
            self.cfg.save()
        return pid

    def chart(self, pair, mode):
        if not PAIR_RE.match(pair or ""):
            raise ApiError("Invalid pair")
        mode = int(mode or 24)
        if mode not in self.CHART_MODES:
            raise ApiError("Invalid chart range")
        pid = self.pair_id(pair)
        url = "%s/ajax/system_chart.php" % self.base()
        now = time.time()
        key = "chart:%s:%d" % (pair, mode)
        with self.cache_lock:
            hit = self.cache.get(key)
            if hit and now - hit[0] < 30:
                return hit[1]
        body = urllib.parse.urlencode({"method": "chart", "pair_id": pid, "mode": mode}).encode()
        req = urllib.request.Request(url, data=body, method="POST", headers={
            "User-Agent": USER_AGENT, "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
            "X-Requested-With": "XMLHttpRequest"})
        data = self._request(req)
        rows = []
        for c in (data.get("data") if isinstance(data, dict) else None) or []:
            if isinstance(c, list) and len(c) >= 7:
                # [time ms, volume base, volume quote, open, high, low, close]
                rows.append([int(c[0]), c[1], c[2], c[3], c[4], c[5], c[6]])
        out = {"pair": pair, "mode": mode, "candles": rows}
        with self.cache_lock:
            self.cache[key] = (now, out)
        return out

    def pair_list(self):
        info = self.public("info")
        out = {}
        for name, p in (info.get("pairs") or {}).items():
            out[name] = {
                "dp": p.get("decimal_places", 8),
                "min_price": p.get("min_price"),
                "max_price": p.get("max_price"),
                "min_amount": p.get("min_amount"),
                "min_total": p.get("min_total"),
                "fee": p.get("fee"),
                "hidden": p.get("hidden", 0),
            }
        return out

    # ---- trade API --------------------------------------------------------
    def private(self, method, params, _retry=True, profile=None):
        if profile and not self.cfg.profile(profile):
            raise ApiError("No saved key called '%s'." % profile)
        key = ((self.cfg.profile(profile) or {}).get("key") or "").strip()
        secret = (self.cfg.secret(profile) or "").strip()
        if not key or not secret:
            raise ApiError("Add your API key and secret in Settings first.")
        with self.private_lock:
            nonce = self.cfg.next_nonce(profile)
            fields = [("method", method)]
            fields += [(k, str(v)) for k, v in params.items() if v not in (None, "")]
            fields.append(("nonce", str(nonce)))
            body = urllib.parse.urlencode(fields)
            sign = hmac.new(
                secret.encode("utf-8"), body.encode("utf-8"), hashlib.sha512
            ).hexdigest()
            req = urllib.request.Request(
                self.base() + "/tapi/",
                data=body.encode("utf-8"),
                method="POST",
                headers={
                    "Key": key,
                    "Sign": sign,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "User-Agent": USER_AGENT,
                    "Accept": "application/json",
                },
            )
            data = self._request(req)
        if not isinstance(data, dict):
            raise ApiError("Unexpected reply from YoBit.")
        if data.get("success") == 1:
            return data
        err = str(data.get("error", "YoBit returned an error"))
        if "nonce" in err.lower():
            # YoBit has already seen a higher nonce for this key (it was used by
            # another program, or another copy of this app). Jump ahead and retry.
            attempt = 0 if _retry is True else int(_retry)
            m = re.search(r"should send\D*(\d+)", err, re.I)
            nums = [int(m.group(1))] if m else [int(x) for x in re.findall(r"\d{4,}", err)]
            cur = int((self.cfg.profile(profile) or {}).get("nonce") or 0)
            if nums and attempt == 0:
                target = max(nums)
            elif attempt <= 1:
                target = max(cur, int(time.time()))        # what most YoBit tools use
            elif attempt == 2:
                target = max(cur, (cur + MAX_NONCE) // 2)  # last resort, still leaves plenty
            else:
                target = None
            if target is not None and target < MAX_NONCE - 10:
                print("Nonce rejected by YoBit; jumping ahead to %d and retrying." % (target + 1))
                self.cfg.bump_nonce_to(target, profile)
                return self.private(method, params, _retry=attempt + 1, profile=profile)
            raise ApiError(
                "YoBit keeps rejecting this key's nonce (it was used by another app or "
                "bot with very high numbers). Create a new API key on YoBit and add it "
                "in Settings - new keys start fresh."
            )
        raise ApiError(err)


# --------------------------------------------------------------------------
# Input validation for actions that touch your money
# --------------------------------------------------------------------------
def _positive_decimal(v, name):
    try:
        d = Decimal(str(v).strip())
    except (InvalidOperation, ValueError):
        raise ApiError("%s must be a number" % name)
    if not d.is_finite() or d <= 0:
        raise ApiError("%s must be greater than zero" % name)
    return format(d.normalize(), "f")


def _pair(v):
    v = str(v or "").strip().lower()
    if not PAIR_RE.match(v):
        raise ApiError("Pair must look like ltc_btc")
    return v


YOBICODE_RE = re.compile(r"^YOBIT[A-Z0-9]{16,64}$")


def _yobicode(v):
    """Normalise a YoBit code (a 'coupon'). Never include it in an error message."""
    c = "".join(str(v or "").split()).upper()
    if not YOBICODE_RE.match(c):
        raise ApiError(
            "That doesn't look like a YoBit code (it starts with YOBIT and is "
            "made of letters and digits only)."
        )
    return c


def mask_code(c):
    """YOBITUZ0HH...3H01BTC -> 'YOBIT...BTC' style mask for anything shown or logged."""
    c = str(c or "")
    return (c[:5] + "..." + c[-4:]) if len(c) > 12 else "..."


def scrub_code(text, code):
    """Remove a code from text that came back from the network (errors, messages)."""
    if not code:
        return text
    return str(text).replace(code, mask_code(code))


# ------------------------------------------- volume optimizer (server side)
_VOL_CACHE = {}
_VOL_TTL = 20.0
_INT_KEYS = ("days", "max_trips_day", "depth_limit", "candidates")


def vol_params(b):
    """Optimizer params from the page: known keys only, numbers as text, range-checked."""
    b = b if isinstance(b, dict) else {}
    src = b.get("params") if isinstance(b.get("params"), dict) else b
    out = {}
    for k in vol_engine.DEFAULTS:
        v = src.get(k)
        if v is None or v == "":
            continue
        s = str(v).strip()
        if k in _INT_KEYS:
            if not re.match(r"^\d{1,6}$", s):
                raise ApiError("%s must be a whole number" % k.replace("_", " "))
            if int(s) < 1:
                raise ApiError("%s must be at least 1" % k.replace("_", " "))
            out[k] = s
        else:
            if not re.match(r"^\d{1,9}(\.\d{1,6})?$", s):
                raise ApiError("%s must be a positive number" % k.replace("_", " "))
            out[k] = s
    if "target_usd" in out and Decimal(out["target_usd"]) <= 0:
        raise ApiError("Target USD must be greater than zero")
    P = vol_engine.Params(out)
    if P.days < 1:
        raise ApiError("Days must be at least 1")
    return P, out


_VOL_DEAD = {}  # base URL -> time until which we skip it (unreachable domain)


def _vol_public(cl, method, pairs, limit, meta):
    """Public call that tries the configured domain, then the other known one."""
    first = cl.base()
    configured = first
    order = [first] + [x for x in KNOWN_BASES if x != first]
    if _VOL_DEAD.get(first, 0) > time.time() and len(order) > 1:
        order = order[1:] + [first]  # that domain just timed out - go to the other
        first = order[0]
    err = None
    for base in order:
        try:
            data = cl.public(method, pairs, limit, base=base, timeout=12)
            if base != configured:
                meta["base"] = base
            _VOL_DEAD.pop(base, None)
            return data
        except ApiError as e:  # network / 5xx on this domain -> next one
            err = e
            msg = str(e)
            if msg.startswith(("Cannot reach", "Connection to", "answered HTTP")):
                _VOL_DEAD[base] = time.time() + 300
    raise err


def build_vol_dataset(cl, P):
    """info + ticker + depth for the candidate pairs (the optimizer's input)."""
    meta = {"base": cl.base()}
    raw = _vol_public(cl, "info", "", None, meta)
    info = raw.get("pairs") if isinstance(raw, dict) else None
    if not isinstance(info, dict) or not info:
        raise ApiError("YoBit did not return market info.")
    ticker = {}
    _meta_slot = {}
    names = sorted(info)
    chunks = ["-".join(names[i : i + 250]) for i in range(0, len(names), 250)]

    def _tick(chunk):
        try:
            return _vol_public(cl, "ticker", chunk, None, _meta_slot)
        except ApiError:
            return None

    # 9000 pairs need ~36 ticker calls - do them a few at a time so the
    # optimizer answers in ~20 s instead of ~2 minutes.
    with cf.ThreadPoolExecutor(max_workers=6) as ex:
        for t in ex.map(_tick, chunks):
            if isinstance(t, dict):
                for k, v in t.items():
                    if isinstance(v, dict):
                        ticker[k] = v
    rates = vol_engine.usd_rates(info, ticker)
    cands = vol_engine.select_candidates(info, ticker, rates, P)
    top = [p for _, p in cands[: P.candidates]]
    depth = {}

    def _dep(chunk):
        try:
            return _vol_public(cl, "depth", chunk, P.depth_limit, _meta_slot)
        except ApiError:
            return None

    # YoBit answers a multi-pair depth call only up to ~15 pairs (more pairs
    # come back as an error), so ask in chunks of 12, several at a time.
    dchunks = ["-".join(top[i : i + 12]) for i in range(0, len(top), 12)]
    with cf.ThreadPoolExecutor(max_workers=6) as ex:
        for d in ex.map(_dep, dchunks):
            if isinstance(d, dict):
                for k, v in d.items():
                    if isinstance(v, dict):
                        depth[k] = v
    if not ticker or not depth:
        raise ApiError("YoBit did not return market data. Try again in a moment.")
    return {"info": info, "ticker": ticker, "depth": depth}, meta


_REDEEM_MAYBE = (
    " The code may already have been used - check your balance on YoBit before "
    "trying it again, because a code can only be redeemed once."
)

_CREATE_MAYBE = (
    " If YoBit did create the code, the coins have already left your balance - "
    "check YoBit before trying again (a code is shown only once)."
)


def _redeem_err(msg, code):
    """Error text for a redeem attempt: code scrubbed + a warning if the reply was unclear."""
    msg = scrub_code(msg, code)
    if msg.startswith(("Cannot reach", "Connection to", "Unexpected reply")) or \
                "answered HTTP" in msg or "sent a web page" in msg:
            msg += _REDEEM_MAYBE
    return msg


def create_yobicode(cl, currency, amount, cfg, profile=None):
    """Create one YoBit code (CreateYobicode, alias CreateCoupon). The code is
    only returned once - if the reply is lost the coins are already spent, so
    an unclear reply warns to check YoBit before trying again."""
    coin = str(currency or "").strip().upper()
    if not COIN_RE.match(coin):
        raise ApiError("Coin must look like BTC")
    amt = _positive_decimal(amount, "Amount")
    params = build_private_params("CreateYobicode", {"currency": coin, "amount": amt}, cfg)
    try:
        data = cl.private("CreateYobicode", params, profile=profile)
    except ApiError as e:
        msg = str(e)
        if msg.startswith(("Cannot reach", "Connection to", "Unexpected reply")) or \
                    "answered HTTP" in msg or "sent a web page" in msg:
            msg += _CREATE_MAYBE
        raise ApiError(msg)
    r = data.get("return", data) if isinstance(data, dict) else data
    if isinstance(r, dict) and r.get("error"):
        raise ApiError(str(r.get("error")))
    if not isinstance(r, dict):
        raise ApiError("Unexpected reply from YoBit." + _CREATE_MAYBE)
    code = "".join(str(r.get("coupon") or "").split()).upper()
    if not YOBICODE_RE.match(code):
        raise ApiError("YoBit did not return a code." + _CREATE_MAYBE)
    return {
        "ok": True,
        "code": code,
        "currency": coin,
        "amount": amt,
        "trans_id": str(r.get("transID", "")),
        "funds": r.get("funds") if isinstance(r.get("funds"), dict) else None,
    }


def redeem_yobicode(cl, code, profile=None):
    """Redeem one YoBit code (RedeemYobicode). The code never appears in errors."""
    code = _yobicode(code)
    params = build_private_params("RedeemYobicode", {"coupon": code}, None)
    try:
        data = cl.private("RedeemYobicode", params, profile=profile)
    except ApiError as e:
        raise ApiError(_redeem_err(str(e), code))
    r = data.get("return", data) if isinstance(data, dict) else data
    if isinstance(r, dict) and r.get("error"):
        raise ApiError(scrub_code(str(r.get("error")), code))
    if not isinstance(r, dict):
        raise ApiError(_redeem_err("Unexpected reply from YoBit.", code))
    return {
        "ok": True,
        "amount": str(r.get("couponAmount", "")),
        "currency": str(r.get("couponCurrency", "")).upper(),
        "trans_id": str(r.get("transID", "")),
        "funds": r.get("funds") if isinstance(r.get("funds"), dict) else None,
        "code": mask_code(code),
    }


def build_private_params(method, p, cfg):
    """Whitelist of Trade API calls the page may make, with checked params."""
    p = p or {}
    if method == "getInfo":
        return {}
    if method == "Trade":
        t = str(p.get("type", "")).lower()
        if t not in ("buy", "sell"):
            raise ApiError("Type must be buy or sell")
        return {
            "pair": _pair(p.get("pair")),
            "type": t,
            "rate": _positive_decimal(p.get("rate"), "Price"),
            "amount": _positive_decimal(p.get("amount"), "Amount"),
        }
    if method == "ActiveOrders":
        return {"pair": _pair(p["pair"])} if p.get("pair") else {}
    if method in ("OrderInfo", "CancelOrder"):
        oid = str(p.get("order_id", "")).strip()
        if not oid.isdigit():
            raise ApiError("Order ID must be a number")
        return {"order_id": oid}
    if method == "TradeHistory":
        out = {"count": str(max(1, min(int(p.get("count") or 100), 1000))), "order": "DESC"}
        if p.get("pair"):
            out["pair"] = _pair(p["pair"])
        if str(p.get("from") or "").isdigit():
            out["from"] = str(int(p["from"]))  # skip this many newest trades (paging)
        if str(p.get("since") or "").isdigit():
            out["since"] = str(int(p["since"]))  # unix time; per YoBit docs, with "since" only the last week is returned
        return out
    if method == "GetDepositAddress":
        coin = str(p.get("coinName", "")).strip()
        if not COIN_RE.match(coin):
            raise ApiError("Coin must look like BTC")
        return {"coinName": coin.upper(), "need_new": "1" if p.get("need_new") else "0"}
    if method == "WithdrawCoinsToAddress":
        if not cfg.get("withdrawals_enabled"):
            raise ApiError("Withdrawals are switched off in Settings.")
        coin = str(p.get("coinName", "")).strip()
        addr = str(p.get("address", "")).strip()
        if not COIN_RE.match(coin):
            raise ApiError("Coin must look like BTC")
        if not addr or len(addr) > 200 or any(c.isspace() for c in addr):
            raise ApiError("Address looks invalid")
        return {
            "coinName": coin.upper(),
            "amount": _positive_decimal(p.get("amount"), "Amount"),
            "address": addr,
        }
    if method == "CreateYobicode":
        # Docs (https://yovip.net/en/api/): CreateYobicode (alias CreateCoupon),
        # params "currency" + "amount", needs the "withdrawals" privilege; returns
        # coupon, transID, funds. The amount leaves your balance, so the withdrawal
        # safety switch applies.
        if not cfg.get("withdrawals_enabled"):
            raise ApiError(
                "Creating a code takes the coins out of your balance, so switch on "
                "withdrawals in Settings first."
            )
        coin = str(p.get("currency", "")).strip().upper()
        if not COIN_RE.match(coin):
            raise ApiError("Coin must look like BTC")
        return {
            "currency": coin,
            "amount": _positive_decimal(p.get("amount"), "Amount"),
        }
    if method == "RedeemYobicode":
        # Docs (https://yovip.net/en/api/): RedeemYobicode, param "coupon", needs the
        # "deposits" privilege; returns couponAmount, couponCurrency, transID, funds.
        return {"coupon": _yobicode(p.get("coupon"))}
    if method in ("DefiSwapInfo", "DefiSwap"):
        pool = _pair(p.get("pool"))
        pay = str(p.get("PayCurrency", "")).strip().lower()
        if pay not in pool.split("_"):
            raise ApiError("Pay currency must be one of the pool's two coins")
        return {
            "pool": pool,
            "PayCurrency": pay,
            "PayAmount": _positive_decimal(p.get("PayAmount"), "Amount"),
        }
    raise ApiError("Method not allowed: %s" % method)


# --------------------------------------------------------------------------
# Local web server
# --------------------------------------------------------------------------
class App:
    def __init__(self):
        self.cfg = Config(CONFIG_PATH)
        self.client = YobitClient(self.cfg)
        self.token = secrets.token_urlsafe(32)
        self.vol_lock = threading.Lock()
        self.port = None


APP = App()

# Bundled third-party libraries (served at /lib/...), base64-encoded:
#   qrgen.js - qrcode-generator 2.0.4, (c) Kazuhiko Arase, MIT License
#   jsqr.js  - jsQR 1.4.0, (c) Cosmo Wolfe, Apache License 2.0
_LIBS = {}  # __LIBS__
_LIB_CACHE = {}


def _lib(name):
    """Library bytes: embedded in the desktop build, read from web/lib in a dev run."""
    if name not in _LIB_CACHE:
        import base64
        if name in _LIBS:
            _LIB_CACHE[name] = base64.b64decode(_LIBS[name])
        else:
            p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "web", "lib", os.path.basename(name))
            if not os.path.isfile(p):
                return None
            with open(p, "rb") as f:
                _LIB_CACHE[name] = f.read()
    return _LIB_CACHE[name]


class Handler(BaseHTTPRequestHandler):
    server_version = "KashMoniYobit/" + VERSION
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep the console quiet
        pass

    # -- helpers --
    def _allowed_host(self):
        host = (self.headers.get("Host") or "").lower()
        ok = {"127.0.0.1:%d" % APP.port, "localhost:%d" % APP.port}
        return host in ok

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, default=_dec_default).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    # -- routes --
    def do_GET(self):
        if not self._allowed_host():
            return self._send(403, {"error": "forbidden host"})
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            html = PAGE.replace("__TOKEN__", APP.token).replace("__VERSION__", VERSION)
            return self._send(200, html, "text/html; charset=utf-8")
        js = _lib(path[5:]) if path.startswith("/lib/") else None
        if js is not None:
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript; charset=utf-8")
            self.send_header("Content-Length", str(len(js)))
            self.send_header("Cache-Control", "max-age=86400")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(js)
            return
        if path == "/favicon.ico":
            return self._send(204, b"", "image/x-icon")
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._allowed_host():
            return self._send(403, {"error": "forbidden host"})
        origin = self.headers.get("Origin")
        if origin and origin not in (
            "http://127.0.0.1:%d" % APP.port,
            "http://localhost:%d" % APP.port,
        ):
            return self._send(403, {"error": "forbidden origin"})
        tok = self.headers.get("X-Desk-Token", "")
        if not hmac.compare_digest(tok, APP.token):
            return self._send(403, {"error": "Session expired - reload the page."})
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 100000:
                return self._send(413, {"error": "too large"})
            body = json.loads(self.rfile.read(n) or b"{}")
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            return self._send(400, {"error": "bad request"})
        try:
            result = self.route(self.path, body)
            return self._send(200, {"ok": True, "data": result})
        except ApiError as e:
            return self._send(200, {"ok": False, "error": str(e)})
        except Exception as e:  # never leak secrets in tracebacks
            return self._send(200, {"ok": False, "error": "Internal error: %s" % type(e).__name__})

    def route(self, path, b):
        cfg, cl = APP.cfg, APP.client
        if path == "/api/status":
            key = cfg.get("key") or ""
            return {
                "base": cl.base(),
                "known_bases": KNOWN_BASES,
                "key_set": bool(key),
                "key_hint": (key[:4] + "…" + key[-4:]) if len(key) > 8 else "",
                "secret_set": bool(cfg.secret()),
                "profiles": cfg.profile_list(),
                "active": cfg.get("active") or "",
                "save_secret": bool(cfg.get("save_secret")),
                "withdrawals_enabled": bool(cfg.get("withdrawals_enabled")),
                "recent_pairs": cfg.get("recent_pairs") or [],
                "coin_notes": cfg.get("coin_notes") or {},
                "config_path": CONFIG_PATH,
                "nonce": cfg.get("nonce"),
            }
        if path == "/api/settings":
            with cfg.lock:
                if "base" in b:
                    base = str(b["base"]).strip().rstrip("/")
                    if not re.match(r"^https://[a-z0-9.-]+$", base, re.I):
                        raise ApiError("Domain must look like https://yobit.net")
                    cfg.data["base"] = base
                    with cl.cache_lock:
                        cl.cache.clear()
                if "save_secret" in b:
                    cfg.data["save_secret"] = bool(b["save_secret"])
                if "withdrawals_enabled" in b:
                    cfg.data["withdrawals_enabled"] = bool(b["withdrawals_enabled"])
                if b.get("profile_name"):
                    cfg.save_profile(b["profile_name"], b.get("key"), b.get("secret"), bool(b.get("new")))
                if b.get("switch_profile"):
                    cfg.switch_profile(str(b["switch_profile"]))
                if b.get("rename_profile"):
                    cfg.rename_profile(str(b["rename_profile"]), b.get("new_name"))
                if b.get("delete_profile"):
                    cfg.delete_profile(str(b["delete_profile"]))
                cfg.save()
            return self.route("/api/status", {})
        if path == "/api/pairs":
            return cl.pair_list()
        if path == "/api/public":
            return cl.public(str(b.get("method")), str(b.get("pairs", "")).lower(), b.get("limit"))
        if path == "/api/private":
            method = str(b.get("method", ""))
            params = build_private_params(method, b.get("params"), cfg)
            prof = str(b.get("profile") or "") or None   # the bot can sign with any saved key
            res = cl.private(method, params, profile=prof)
            if method == "Trade":
                cfg.add_recent_pair(params["pair"])
            return res.get("return", res)
        if path == "/api/vol/optimize":
            P, raw = vol_params(b)
            key = json.dumps(raw, sort_keys=True)
            now = time.time()
            with APP.vol_lock:
                hit = _VOL_CACHE.get(key)
                if hit and now - hit[0] < _VOL_TTL and not b.get("fresh"):
                    out = dict(hit[1])
                    out["cached"] = True
                    return out
            data, meta = build_vol_dataset(cl, P)
            res = vol_engine.optimize(data, P)
            res["domain"] = meta["base"]
            res["cached"] = False
            with APP.vol_lock:
                _VOL_CACHE[key] = (now, res)
                while len(_VOL_CACHE) > 6:
                    _VOL_CACHE.pop(next(iter(_VOL_CACHE)))
            return res
        if path == "/api/yobicode/redeem":
            prof = str(b.get("profile") or "") or None
            res = redeem_yobicode(cl, b.get("coupon"), profile=prof)
            print("Yobicode redeemed: %s (%s %s)" % (res["code"], res["amount"], res["currency"]))
            return res
        if path == "/api/yobicode/create":
            prof = str(b.get("profile") or "") or None
            res = create_yobicode(cl, b.get("currency"), b.get("amount"), cfg, profile=prof)
            print("Yobicode created: %s %s %s" % (res["amount"], res["currency"], mask_code(res["code"])))
            return res
        if path == "/api/chart":
            return cl.chart(str(b.get("pair", "")).lower(), b.get("mode", 24))
        if path == "/api/defi":
            return cl.defi_info(str(b.get("pools", "")).lower())
        if path == "/api/coinnote":
            coin = str(b.get("coin", "")).strip().upper()
            if not COIN_RE.match(coin):
                raise ApiError("Coin must look like BTC")
            val = str(b.get("min_deposit", "")).strip()
            with cfg.lock:
                notes = dict(cfg.data.get("coin_notes") or {})
                if val:
                    notes[coin] = _positive_decimal(val, "Minimum deposit")
                else:
                    notes.pop(coin, None)
                cfg.data["coin_notes"] = notes
                cfg.save()
            return notes
        if path == "/api/recent":
            cfg.add_recent_pair(_pair(b.get("pair")))
            return cfg.get("recent_pairs")
        raise ApiError("Unknown endpoint")


def _probe(port):
    """Is one of our own apps already answering on this port? Returns its Server header."""
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open("http://127.0.0.1:%d/favicon.ico" % port, timeout=1.5) as r:
            return r.headers.get("Server", "")
    except urllib.error.HTTPError as e:
        return e.headers.get("Server", "") if e.headers else ""
    except Exception:
        return ""


def main():
    server = None
    for port in range(START_PORT, START_PORT + 20):
        try:
            server = ThreadingHTTPServer((HOST, port), Handler)
            APP.port = port
            break
        except OSError:
            sv = _probe(port)
            if "KashMoniYobit" in sv:
                url = "http://127.0.0.1:%d/" % port
                print("%s is already running at %s - opening it." % (APP_NAME, url))
                print("(Running two copies with the same API key causes 'invalid nonce' errors.)")
                if os.environ.get("YOBIT_DESK_NOBROWSER") != "1":
                    _open_browser(url)
                sys.exit(0)
            if "YoBitDesk" in sv:
                print("The old YoBit Desk app is still running on port %d." % port)
                print("Close it first (Ctrl+C in its window, or close that window), then start")
                print("this app again. Two copies using one API key cause 'invalid nonce' errors.")
                sys.exit(1)
            continue
    if not server:
        print("Could not find a free port near %d." % START_PORT)
        sys.exit(1)
    server.daemon_threads = True
    url = "http://127.0.0.1:%d/" % APP.port
    print("=" * 56)
    print(" %s %s is running" % (APP_NAME, VERSION))
    print(" Open:     %s" % url)
    print(" Settings: %s" % CONFIG_PATH)
    print(" Press Ctrl+C here to stop.")
    print("=" * 56)
    if os.environ.get("YOBIT_DESK_NOBROWSER") != "1":
        threading.Timer(0.8, lambda: _open_browser(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()


def _open_browser(url):
    try:
        if "com.termux" in os.environ.get("PREFIX", ""):
            os.system("termux-open-url '%s' >/dev/null 2>&1" % url)
        else:
            webbrowser.open(url)
    except Exception:
        pass


# --------------------------------------------------------------------------
# The page (plain HTML/CSS/JS, no internet libraries needed)
# --------------------------------------------------------------------------
PAGE = r"""__PAGE__"""

if __name__ == "__main__":
    main()
