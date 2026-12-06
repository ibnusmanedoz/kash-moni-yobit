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
from decimal import Decimal, InvalidOperation
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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
    def public(self, method, pairs="", limit=None):
        if method not in ("info", "ticker", "depth", "trades"):
            raise ApiError("Unknown public method")
        url = "%s/api/3/%s" % (self.base(), method)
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
        data = self._request(req)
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
        self.port = None


APP = App()

# Bundled third-party libraries (served at /lib/...), base64-encoded:
#   qrgen.js - qrcode-generator 2.0.4, (c) Kazuhiko Arase, MIT License
#   jsqr.js  - jsQR 1.4.0, (c) Cosmo Wolfe, Apache License 2.0
_LIBS = {
    "qrgen.js": (
        "LyogcXJjb2RlLWdlbmVyYXRvciAyLjAuNCAoYykgMjAwOSBLYXp1aGlrbyBBcmFzZSAtIE1JVCBMaWNlbnNlIC0gaHR0cHM6Ly9naXRodWIuY29tL2thenVoaWtvYXJhc2UvcXJjb2RlLWdlbmVyYXRvciAqLwp2YXIgcXJjb2RlPWZ1bmN0aW9uKCl7dmFyIHQ9ZnVuY3Rpb24odCxyKXt2YXIgZT10LG49Z1tyXSxvPW51bGwsaT0wLGE9bnVsbCx1PVtdLGY9e30sYz1mdW5jdGlvbih0LHIpe289ZnVuY3Rpb24odCl7Zm9yKHZhciByPW5ldyBBcnJheSh0KSxlPTA7ZTx0O2UrPTEpe3JbZV09bmV3IEFycmF5KHQpO2Zvcih2YXIgbj0wO248dDtuKz0xKXJbZV1bbl09bnVsbH1yZXR1cm4gcn0oaT00KmUrMTcpLGwoMCwwKSxsKGktNywwKSxsKDAsaS03KSxzKCksaCgpLGQodCxyKSxlPj03JiZ2KHQpLG51bGw9PWEmJihhPXAoZSxuLHUpKSx3KGEscil9LGw9ZnVuY3Rpb24odCxyKXtmb3IodmFyIGU9LTE7ZTw9NztlKz0xKWlmKCEodCtlPD0tMXx8aTw9dCtlKSlmb3IodmFyIG49LTE7bjw9NztuKz0xKXIrbjw9LTF8fGk8PXIrbnx8KG9bdCtlXVtyK25dPTA8PWUmJmU8PTYmJigwPT1ufHw2PT1uKXx8MDw9biYmbjw9NiYmKDA9PWV8fDY9PWUpfHwyPD1lJiZlPD00JiYyPD1uJiZuPD00KX0saD1mdW5jdGlvbigpe2Zvcih2YXIgdD04O3Q8aS04O3QrPTEpbnVsbD09b1t0XVs2XSYmKG9bdF1bNl09dCUyPT0wKTtmb3IodmFyIHI9ODtyPGktODtyKz0xKW51bGw9PW9bNl1bcl0mJihvWzZdW3JdPXIlMj09MCl9LHM9ZnVuY3Rpb24oKXtmb3IodmFyIHQ9Qi5nZXRQYXR0ZXJuUG9zaXRpb24oZSkscj0wO3I8dC5sZW5ndGg7cis9MSlmb3IodmFyIG49MDtuPHQubGVuZ3RoO24rPTEpe3ZhciBpPXRbcl0sYT10W25dO2lmKG51bGw9PW9baV1bYV0pZm9yKHZhciB1PS0yO3U8PTI7dSs9MSlmb3IodmFyIGY9LTI7Zjw9MjtmKz0xKW9baSt1XVthK2ZdPS0yPT11fHwyPT11fHwtMj09Znx8Mj09Znx8MD09dSYmMD09Zn19LHY9ZnVuY3Rpb24odCl7Zm9yKHZhciByPUIuZ2V0QkNIVHlwZU51bWJlcihlKSxuPTA7bjwxODtuKz0xKXt2YXIgYT0hdCYmMT09KHI+Pm4mMSk7b1tNYXRoLmZsb29yKG4vMyldW24lMytpLTgtM109YX1mb3Iobj0wO248MTg7bis9MSl7YT0hdCYmMT09KHI+Pm4mMSk7b1tuJTMraS04LTNdW01hdGguZmxvb3Iobi8zKV09YX19LGQ9ZnVuY3Rpb24odCxyKXtmb3IodmFyIGU9bjw8M3xyLGE9Qi5nZXRCQ0hUeXBlSW5mbyhlKSx1PTA7dTwxNTt1Kz0xKXt2YXIgZj0hdCYmMT09KGE+PnUmMSk7dTw2P29bdV1bOF09Zjp1PDg/b1t1KzFdWzhdPWY6b1tpLTE1K3VdWzhdPWZ9Zm9yKHU9MDt1PDE1O3UrPTEpe2Y9IXQmJjE9PShhPj51JjEpO3U8OD9vWzhdW2ktdS0xXT1mOnU8OT9vWzhdWzE1LXUtMSsxXT1mOm9bOF1bMTUtdS0xXT1mfW9baS04XVs4XT0hdH0sdz1mdW5jdGlvbih0LHIpe2Zvcih2YXIgZT0tMSxuPWktMSxhPTcsdT0wLGY9Qi5nZXRNYXNrRnVuY3Rpb24ociksYz1pLTE7Yz4wO2MtPTIpZm9yKDY9PWMmJihjLT0xKTs7KXtmb3IodmFyIGc9MDtnPDI7Zys9MSlpZihudWxsPT1vW25dW2MtZ10pe3ZhciBsPSExO3U8dC5sZW5ndGgmJihsPTE9PSh0W3VdPj4+YSYxKSksZihuLGMtZykmJihsPSFsKSxvW25dW2MtZ109bCwtMT09KGEtPTEpJiYodSs9MSxhPTcpfWlmKChuKz1lKTwwfHxpPD1uKXtuLT1lLGU9LWU7YnJlYWt9fX0scD1mdW5jdGlvbih0LHIsZSl7Zm9yKHZhciBuPUEuZ2V0UlNCbG9ja3ModCxyKSxvPWIoKSxpPTA7aTxlLmxlbmd0aDtpKz0xKXt2YXIgYT1lW2ldO28ucHV0KGEuZ2V0TW9kZSgpLDQpLG8ucHV0KGEuZ2V0TGVuZ3RoKCksQi5nZXRMZW5ndGhJbkJpdHMoYS5nZXRNb2RlKCksdCkpLGEud3JpdGUobyl9dmFyIHU9MDtmb3IoaT0wO2k8bi5sZW5ndGg7aSs9MSl1Kz1uW2ldLmRhdGFDb3VudDtpZihvLmdldExlbmd0aEluQml0cygpPjgqdSl0aHJvdyJjb2RlIGxlbmd0aCBvdmVyZmxvdy4gKCIrby5nZXRMZW5ndGhJbkJpdHMoKSsiPiIrOCp1KyIpIjtmb3Ioby5nZXRMZW5ndGhJbkJpdHMoKSs0PD04KnUmJm8ucHV0KDAsNCk7by5nZXRMZW5ndGhJbkJpdHMoKSU4IT0wOylvLnB1dEJpdCghMSk7Zm9yKDshKG8uZ2V0TGVuZ3RoSW5CaXRzKCk+PTgqdXx8KG8ucHV0KDIzNiw4KSxvLmdldExlbmd0aEluQml0cygpPj04KnUpKTspby5wdXQoMTcsOCk7cmV0dXJuIGZ1bmN0aW9uKHQscil7Zm9yKHZhciBlPTAsbj0wLG89MCxpPW5ldyBBcnJheShyLmxlbmd0aCksYT1uZXcgQXJyYXkoci5sZW5ndGgpLHU9MDt1PHIubGVuZ3RoO3UrPTEpe3ZhciBmPXJbdV0uZGF0YUNvdW50LGM9clt1XS50b3RhbENvdW50LWY7bj1NYXRoLm1heChuLGYpLG89TWF0aC5tYXgobyxjKSxpW3VdPW5ldyBBcnJheShmKTtmb3IodmFyIGc9MDtnPGlbdV0ubGVuZ3RoO2crPTEpaVt1XVtnXT0yNTUmdC5nZXRCdWZmZXIoKVtnK2VdO2UrPWY7dmFyIGw9Qi5nZXRFcnJvckNvcnJlY3RQb2x5bm9taWFsKGMpLGg9ayhpW3VdLGwuZ2V0TGVuZ3RoKCktMSkubW9kKGwpO2ZvcihhW3VdPW5ldyBBcnJheShsLmdldExlbmd0aCgpLTEpLGc9MDtnPGFbdV0ubGVuZ3RoO2crPTEpe3ZhciBzPWcraC5nZXRMZW5ndGgoKS1hW3VdLmxlbmd0aDthW3VdW2ddPXM+PTA/aC5nZXRBdChzKTowfX12YXIgdj0wO2ZvcihnPTA7ZzxyLmxlbmd0aDtnKz0xKXYrPXJbZ10udG90YWxDb3VudDt2YXIgZD1uZXcgQXJyYXkodiksdz0wO2ZvcihnPTA7ZzxuO2crPTEpZm9yKHU9MDt1PHIubGVuZ3RoO3UrPTEpZzxpW3VdLmxlbmd0aCYmKGRbd109aVt1XVtnXSx3Kz0xKTtmb3IoZz0wO2c8bztnKz0xKWZvcih1PTA7dTxyLmxlbmd0aDt1Kz0xKWc8YVt1XS5sZW5ndGgmJihkW3ddPWFbdV1bZ10sdys9MSk7cmV0dXJuIGR9KG8sbil9O2YuYWRkRGF0YT1mdW5jdGlvbih0LHIpe3ZhciBlPW51bGw7c3dpdGNoKHI9cnx8IkJ5dGUiKXtjYXNlIk51bWVyaWMiOmU9TSh0KTticmVhaztjYXNlIkFscGhhbnVtZXJpYyI6ZT14KHQpO2JyZWFrO2Nhc2UiQnl0ZSI6ZT1tKHQpO2JyZWFrO2Nhc2UiS2FuamkiOmU9TCh0KTticmVhaztkZWZhdWx0OnRocm93Im1vZGU6IityfXUucHVzaChlKSxhPW51bGx9LGYuaXNEYXJrPWZ1bmN0aW9uKHQscil7aWYodDwwfHxpPD10fHxyPDB8fGk8PXIpdGhyb3cgdCsiLCIrcjtyZXR1cm4gb1t0XVtyXX0sZi5nZXRNb2R1bGVDb3VudD1mdW5jdGlvbigpe3JldHVybiBpfSxmLm1ha2U9ZnVuY3Rpb24oKXtpZihlPDEpe2Zvcih2YXIgdD0xO3Q8NDA7dCsrKXtmb3IodmFyIHI9QS5nZXRSU0Jsb2Nrcyh0LG4pLG89YigpLGk9MDtpPHUubGVuZ3RoO2krKyl7dmFyIGE9dVtpXTtvLnB1dChhLmdldE1vZGUoKSw0KSxvLnB1dChhLmdldExlbmd0aCgpLEIuZ2V0TGVuZ3RoSW5CaXRzKGEuZ2V0TW9kZSgpLHQpKSxhLndyaXRlKG8pfXZhciBnPTA7Zm9yKGk9MDtpPHIubGVuZ3RoO2krKylnKz1yW2ldLmRhdGFDb3VudDtpZihvLmdldExlbmd0aEluQml0cygpPD04KmcpYnJlYWt9ZT10fWMoITEsZnVuY3Rpb24oKXtmb3IodmFyIHQ9MCxyPTAsZT0wO2U8ODtlKz0xKXtjKCEwLGUpO3ZhciBuPUIuZ2V0TG9zdFBvaW50KGYpOygwPT1lfHx0Pm4pJiYodD1uLHI9ZSl9cmV0dXJuIHJ9KCkpfSxmLmNyZWF0ZVRhYmxlVGFnPWZ1bmN0aW9uKHQscil7dD10fHwyO3ZhciBlPSIiO2UrPSc8dGFibGUgc3R5bGU9IicsZSs9IiBib3JkZXItd2lkdGg6IDBweDsgYm9yZGVyLXN0eWxlOiBub25lOyIsZSs9IiBib3JkZXItY29sbGFwc2U6IGNvbGxhcHNlOyIsZSs9IiBwYWRkaW5nOiAwcHg7IG1hcmdpbjogIisocj12b2lkIDA9PT1yPzQqdDpyKSsicHg7IixlKz0nIj4nLGUrPSI8dGJvZHk+Ijtmb3IodmFyIG49MDtuPGYuZ2V0TW9kdWxlQ291bnQoKTtuKz0xKXtlKz0iPHRyPiI7Zm9yKHZhciBvPTA7bzxmLmdldE1vZHVsZUNvdW50KCk7bys9MSllKz0nPHRkIHN0eWxlPSInLGUrPSIgYm9yZGVyLXdpZHRoOiAwcHg7IGJvcmRlci1zdHlsZTogbm9uZTsiLGUrPSIgYm9yZGVyLWNvbGxhcHNlOiBjb2xsYXBzZTsiLGUrPSIgcGFkZGluZzogMHB4OyBtYXJnaW46IDBweDsiLGUrPSIgd2lkdGg6ICIrdCsicHg7IixlKz0iIGhlaWdodDogIit0KyJweDsiLGUrPSIgYmFja2dyb3VuZC1jb2xvcjogIixlKz1mLmlzRGFyayhuLG8pPyIjMDAwMDAwIjoiI2ZmZmZmZiIsZSs9IjsiLGUrPSciLz4nO2UrPSI8L3RyPiJ9cmV0dXJuIGUrPSI8L3Rib2R5PiIsZSs9IjwvdGFibGU+In0sZi5jcmVhdGVTdmdUYWc9ZnVuY3Rpb24odCxyLGUsbil7dmFyIG89e307Im9iamVjdCI9PXR5cGVvZiBhcmd1bWVudHNbMF0mJih0PShvPWFyZ3VtZW50c1swXSkuY2VsbFNpemUscj1vLm1hcmdpbixlPW8uYWx0LG49by50aXRsZSksdD10fHwyLHI9dm9pZCAwPT09cj80KnQ6ciwoZT0ic3RyaW5nIj09dHlwZW9mIGU/e3RleHQ6ZX06ZXx8e30pLnRleHQ9ZS50ZXh0fHxudWxsLGUuaWQ9ZS50ZXh0P2UuaWR8fCJxcmNvZGUtZGVzY3JpcHRpb24iOm51bGwsKG49InN0cmluZyI9PXR5cGVvZiBuP3t0ZXh0Om59Om58fHt9KS50ZXh0PW4udGV4dHx8bnVsbCxuLmlkPW4udGV4dD9uLmlkfHwicXJjb2RlLXRpdGxlIjpudWxsO3ZhciBpLGEsdSxjLGc9Zi5nZXRNb2R1bGVDb3VudCgpKnQrMipyLGw9IiI7Zm9yKGM9ImwiK3QrIiwwIDAsIit0KyIgLSIrdCsiLDAgMCwtIit0KyJ6ICIsbCs9JzxzdmcgdmVyc2lvbj0iMS4xIiB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciJyxsKz1vLnNjYWxhYmxlPyIiOicgd2lkdGg9IicrZysncHgiIGhlaWdodD0iJytnKydweCInLGwrPScgdmlld0JveD0iMCAwICcrZysiICIrZysnIiAnLGwrPScgcHJlc2VydmVBc3BlY3RSYXRpbz0ieE1pbllNaW4gbWVldCInLGwrPW4udGV4dHx8ZS50ZXh0Pycgcm9sZT0iaW1nIiBhcmlhLWxhYmVsbGVkYnk9IicreShbbi5pZCxlLmlkXS5qb2luKCIgIikudHJpbSgpKSsnIic6IiIsbCs9Ij4iLGwrPW4udGV4dD8nPHRpdGxlIGlkPSInK3kobi5pZCkrJyI+Jyt5KG4udGV4dCkrIjwvdGl0bGU+IjoiIixsKz1lLnRleHQ/JzxkZXNjcmlwdGlvbiBpZD0iJyt5KGUuaWQpKyciPicreShlLnRleHQpKyI8L2Rlc2NyaXB0aW9uPiI6IiIsbCs9JzxyZWN0IHdpZHRoPSIxMDAlIiBoZWlnaHQ9IjEwMCUiIGZpbGw9IndoaXRlIiBjeD0iMCIgY3k9IjAiLz4nLGwrPSc8cGF0aCBkPSInLGE9MDthPGYuZ2V0TW9kdWxlQ291bnQoKTthKz0xKWZvcih1PWEqdCtyLGk9MDtpPGYuZ2V0TW9kdWxlQ291bnQoKTtpKz0xKWYuaXNEYXJrKGEsaSkmJihsKz0iTSIrKGkqdCtyKSsiLCIrdStjKTtyZXR1cm4gbCs9JyIgc3Ryb2tlPSJ0cmFuc3BhcmVudCIgZmlsbD0iYmxhY2siLz4nLGwrPSI8L3N2Zz4ifSxmLmNyZWF0ZURhdGFVUkw9ZnVuY3Rpb24odCxyKXt0PXR8fDIscj12b2lkIDA9PT1yPzQqdDpyO3ZhciBlPWYuZ2V0TW9kdWxlQ291bnQoKSp0KzIqcixuPXIsbz1lLXI7cmV0dXJuIEkoZSxlLGZ1bmN0aW9uKHIsZSl7aWYobjw9ciYmcjxvJiZuPD1lJiZlPG8pe3ZhciBpPU1hdGguZmxvb3IoKHItbikvdCksYT1NYXRoLmZsb29yKChlLW4pL3QpO3JldHVybiBmLmlzRGFyayhhLGkpPzA6MX1yZXR1cm4gMX0pfSxmLmNyZWF0ZUltZ1RhZz1mdW5jdGlvbih0LHIsZSl7dD10fHwyLHI9dm9pZCAwPT09cj80KnQ6cjt2YXIgbj1mLmdldE1vZHVsZUNvdW50KCkqdCsyKnIsbz0iIjtyZXR1cm4gbys9IjxpbWciLG8rPScgc3JjPSInLG8rPWYuY3JlYXRlRGF0YVVSTCh0LHIpLG8rPSciJyxvKz0nIHdpZHRoPSInLG8rPW4sbys9JyInLG8rPScgaGVpZ2h0PSInLG8rPW4sbys9JyInLGUmJihvKz0nIGFsdD0iJyxvKz15KGUpLG8rPSciJyksbys9Ii8+In07dmFyIHk9ZnVuY3Rpb24odCl7Zm9yKHZhciByPSIiLGU9MDtlPHQubGVuZ3RoO2UrPTEpe3ZhciBuPXQuY2hhckF0KGUpO3N3aXRjaChuKXtjYXNlIjwiOnIrPSImbHQ7IjticmVhaztjYXNlIj4iOnIrPSImZ3Q7IjticmVhaztjYXNlIiYiOnIrPSImYW1wOyI7YnJlYWs7Y2FzZSciJzpyKz0iJnF1b3Q7IjticmVhaztkZWZhdWx0OnIrPW59fXJldHVybiByfTtyZXR1cm4gZi5jcmVhdGVBU0NJST1mdW5jdGlvbih0LHIpe2lmKCh0PXR8fDEpPDIpcmV0dXJuIGZ1bmN0aW9uKHQpe3Q9dm9pZCAwPT09dD8yOnQ7dmFyIHIsZSxuLG8saSxhPTEqZi5nZXRNb2R1bGVDb3VudCgpKzIqdCx1PXQsYz1hLXQsZz17IuKWiOKWiCI6IuKWiCIsIuKWiCAiOiLiloAiLCIg4paIIjoi4paEIiwiICAiOiIgIn0sbD17IuKWiOKWiCI6IuKWgCIsIuKWiCAiOiLiloAiLCIg4paIIjoiICIsIiAgIjoiICJ9LGg9IiI7Zm9yKHI9MDtyPGE7cis9Mil7Zm9yKG49TWF0aC5mbG9vcigoci11KS8xKSxvPU1hdGguZmxvb3IoKHIrMS11KS8xKSxlPTA7ZTxhO2UrPTEpaT0i4paIIix1PD1lJiZlPGMmJnU8PXImJnI8YyYmZi5pc0RhcmsobixNYXRoLmZsb29yKChlLXUpLzEpKSYmKGk9IiAiKSx1PD1lJiZlPGMmJnU8PXIrMSYmcisxPGMmJmYuaXNEYXJrKG8sTWF0aC5mbG9vcigoZS11KS8xKSk/aSs9IiAiOmkrPSLilogiLGgrPXQ8MSYmcisxPj1jP2xbaV06Z1tpXTtoKz0iXG4ifXJldHVybiBhJTImJnQ+MD9oLnN1YnN0cmluZygwLGgubGVuZ3RoLWEtMSkrQXJyYXkoYSsxKS5qb2luKCLiloAiKTpoLnN1YnN0cmluZygwLGgubGVuZ3RoLTEpfShyKTt0LT0xLHI9dm9pZCAwPT09cj8yKnQ6cjt2YXIgZSxuLG8saSxhPWYuZ2V0TW9kdWxlQ291bnQoKSp0KzIqcix1PXIsYz1hLXIsZz1BcnJheSh0KzEpLmpvaW4oIuKWiOKWiCIpLGw9QXJyYXkodCsxKS5qb2luKCIgICIpLGg9IiIscz0iIjtmb3IoZT0wO2U8YTtlKz0xKXtmb3Iobz1NYXRoLmZsb29yKChlLXUpL3QpLHM9IiIsbj0wO248YTtuKz0xKWk9MSx1PD1uJiZuPGMmJnU8PWUmJmU8YyYmZi5pc0RhcmsobyxNYXRoLmZsb29yKChuLXUpL3QpKSYmKGk9MCkscys9aT9nOmw7Zm9yKG89MDtvPHQ7bys9MSloKz1zKyJcbiJ9cmV0dXJuIGguc3Vic3RyaW5nKDAsaC5sZW5ndGgtMSl9LGYucmVuZGVyVG8yZENvbnRleHQ9ZnVuY3Rpb24odCxyKXtyPXJ8fDI7Zm9yKHZhciBlPWYuZ2V0TW9kdWxlQ291bnQoKSxuPTA7bjxlO24rKylmb3IodmFyIG89MDtvPGU7bysrKXQuZmlsbFN0eWxlPWYuaXNEYXJrKG4sbyk/ImJsYWNrIjoid2hpdGUiLHQuZmlsbFJlY3QobypyLG4qcixyLHIpfSxmfTt0LnN0cmluZ1RvQnl0ZXM9KHQuc3RyaW5nVG9CeXRlc0Z1bmNzPXtkZWZhdWx0OmZ1bmN0aW9uKHQpe2Zvcih2YXIgcj1bXSxlPTA7ZTx0Lmxlbmd0aDtlKz0xKXt2YXIgbj10LmNoYXJDb2RlQXQoZSk7ci5wdXNoKDI1NSZuKX1yZXR1cm4gcn19KS5kZWZhdWx0LHQuY3JlYXRlU3RyaW5nVG9CeXRlcz1mdW5jdGlvbih0LHIpe3ZhciBlPWZ1bmN0aW9uKCl7Zm9yKHZhciBlPVModCksbj1mdW5jdGlvbigpe3ZhciB0PWUucmVhZCgpO2lmKC0xPT10KXRocm93ImVvZiI7cmV0dXJuIHR9LG89MCxpPXt9Ozspe3ZhciBhPWUucmVhZCgpO2lmKC0xPT1hKWJyZWFrO3ZhciB1PW4oKSxmPW4oKTw8OHxuKCk7aVtTdHJpbmcuZnJvbUNoYXJDb2RlKGE8PDh8dSldPWYsbys9MX1pZihvIT1yKXRocm93IG8rIiAhPSAiK3I7cmV0dXJuIGl9KCksbj0iPyIuY2hhckNvZGVBdCgwKTtyZXR1cm4gZnVuY3Rpb24odCl7Zm9yKHZhciByPVtdLG89MDtvPHQubGVuZ3RoO28rPTEpe3ZhciBpPXQuY2hhckNvZGVBdChvKTtpZihpPDEyOClyLnB1c2goaSk7ZWxzZXt2YXIgYT1lW3QuY2hhckF0KG8pXTsibnVtYmVyIj09dHlwZW9mIGE/KDI1NSZhKT09YT9yLnB1c2goYSk6KHIucHVzaChhPj4+OCksci5wdXNoKDI1NSZhKSk6ci5wdXNoKG4pfX1yZXR1cm4gcn19O3ZhciByLGUsbixvLGksYT0xLHU9MixmPTQsYz04LGc9e0w6MSxNOjAsUTozLEg6Mn0sbD0wLGg9MSxzPTIsdj0zLGQ9NCx3PTUscD02LHk9NyxCPShyPVtbXSxbNiwxOF0sWzYsMjJdLFs2LDI2XSxbNiwzMF0sWzYsMzRdLFs2LDIyLDM4XSxbNiwyNCw0Ml0sWzYsMjYsNDZdLFs2LDI4LDUwXSxbNiwzMCw1NF0sWzYsMzIsNThdLFs2LDM0LDYyXSxbNiwyNiw0Niw2Nl0sWzYsMjYsNDgsNzBdLFs2LDI2LDUwLDc0XSxbNiwzMCw1NCw3OF0sWzYsMzAsNTYsODJdLFs2LDMwLDU4LDg2XSxbNiwzNCw2Miw5MF0sWzYsMjgsNTAsNzIsOTRdLFs2LDI2LDUwLDc0LDk4XSxbNiwzMCw1NCw3OCwxMDJdLFs2LDI4LDU0LDgwLDEwNl0sWzYsMzIsNTgsODQsMTEwXSxbNiwzMCw1OCw4NiwxMTRdLFs2LDM0LDYyLDkwLDExOF0sWzYsMjYsNTAsNzQsOTgsMTIyXSxbNiwzMCw1NCw3OCwxMDIsMTI2XSxbNiwyNiw1Miw3OCwxMDQsMTMwXSxbNiwzMCw1Niw4MiwxMDgsMTM0XSxbNiwzNCw2MCw4NiwxMTIsMTM4XSxbNiwzMCw1OCw4NiwxMTQsMTQyXSxbNiwzNCw2Miw5MCwxMTgsMTQ2XSxbNiwzMCw1NCw3OCwxMDIsMTI2LDE1MF0sWzYsMjQsNTAsNzYsMTAyLDEyOCwxNTRdLFs2LDI4LDU0LDgwLDEwNiwxMzIsMTU4XSxbNiwzMiw1OCw4NCwxMTAsMTM2LDE2Ml0sWzYsMjYsNTQsODIsMTEwLDEzOCwxNjZdLFs2LDMwLDU4LDg2LDExNCwxNDIsMTcwXV0sZT0xMzM1LG49Nzk3MyxpPWZ1bmN0aW9uKHQpe2Zvcih2YXIgcj0wOzAhPXQ7KXIrPTEsdD4+Pj0xO3JldHVybiByfSwobz17fSkuZ2V0QkNIVHlwZUluZm89ZnVuY3Rpb24odCl7Zm9yKHZhciByPXQ8PDEwO2kociktaShlKT49MDspcl49ZTw8aShyKS1pKGUpO3JldHVybiAyMTUyMl4odDw8MTB8cil9LG8uZ2V0QkNIVHlwZU51bWJlcj1mdW5jdGlvbih0KXtmb3IodmFyIHI9dDw8MTI7aShyKS1pKG4pPj0wOylyXj1uPDxpKHIpLWkobik7cmV0dXJuIHQ8PDEyfHJ9LG8uZ2V0UGF0dGVyblBvc2l0aW9uPWZ1bmN0aW9uKHQpe3JldHVybiByW3QtMV19LG8uZ2V0TWFza0Z1bmN0aW9uPWZ1bmN0aW9uKHQpe3N3aXRjaCh0KXtjYXNlIGw6cmV0dXJuIGZ1bmN0aW9uKHQscil7cmV0dXJuKHQrciklMj09MH07Y2FzZSBoOnJldHVybiBmdW5jdGlvbih0LHIpe3JldHVybiB0JTI9PTB9O2Nhc2UgczpyZXR1cm4gZnVuY3Rpb24odCxyKXtyZXR1cm4gciUzPT0wfTtjYXNlIHY6cmV0dXJuIGZ1bmN0aW9uKHQscil7cmV0dXJuKHQrciklMz09MH07Y2FzZSBkOnJldHVybiBmdW5jdGlvbih0LHIpe3JldHVybihNYXRoLmZsb29yKHQvMikrTWF0aC5mbG9vcihyLzMpKSUyPT0wfTtjYXNlIHc6cmV0dXJuIGZ1bmN0aW9uKHQscil7cmV0dXJuIHQqciUyK3QqciUzPT0wfTtjYXNlIHA6cmV0dXJuIGZ1bmN0aW9uKHQscil7cmV0dXJuKHQqciUyK3QqciUzKSUyPT0wfTtjYXNlIHk6cmV0dXJuIGZ1bmN0aW9uKHQscil7cmV0dXJuKHQqciUzKyh0K3IpJTIpJTI9PTB9O2RlZmF1bHQ6dGhyb3ciYmFkIG1hc2tQYXR0ZXJuOiIrdH19LG8uZ2V0RXJyb3JDb3JyZWN0UG9seW5vbWlhbD1mdW5jdGlvbih0KXtmb3IodmFyIHI9ayhbMV0sMCksZT0wO2U8dDtlKz0xKXI9ci5tdWx0aXBseShrKFsxLEMuZ2V4cChlKV0sMCkpO3JldHVybiByfSxvLmdldExlbmd0aEluQml0cz1mdW5jdGlvbih0LHIpe2lmKDE8PXImJnI8MTApc3dpdGNoKHQpe2Nhc2UgYTpyZXR1cm4gMTA7Y2FzZSB1OnJldHVybiA5O2Nhc2UgZjpjYXNlIGM6cmV0dXJuIDg7ZGVmYXVsdDp0aHJvdyJtb2RlOiIrdH1lbHNlIGlmKHI8Mjcpc3dpdGNoKHQpe2Nhc2UgYTpyZXR1cm4gMTI7Y2FzZSB1OnJldHVybiAxMTtjYXNlIGY6cmV0dXJuIDE2O2Nhc2UgYzpyZXR1cm4gMTA7ZGVmYXVsdDp0aHJvdyJtb2RlOiIrdH1lbHNle2lmKCEocjw0MSkpdGhyb3cidHlwZToiK3I7c3dpdGNoKHQpe2Nhc2UgYTpyZXR1cm4gMTQ7Y2FzZSB1OnJldHVybiAxMztjYXNlIGY6cmV0dXJuIDE2O2Nhc2UgYzpyZXR1cm4gMTI7ZGVmYXVsdDp0aHJvdyJtb2RlOiIrdH19fSxvLmdldExvc3RQb2ludD1mdW5jdGlvbih0KXtmb3IodmFyIHI9dC5nZXRNb2R1bGVDb3VudCgpLGU9MCxuPTA7bjxyO24rPTEpZm9yKHZhciBvPTA7bzxyO28rPTEpe2Zvcih2YXIgaT0wLGE9dC5pc0RhcmsobixvKSx1PS0xO3U8PTE7dSs9MSlpZighKG4rdTwwfHxyPD1uK3UpKWZvcih2YXIgZj0tMTtmPD0xO2YrPTEpbytmPDB8fHI8PW8rZnx8MD09dSYmMD09Znx8YT09dC5pc0Rhcmsobit1LG8rZikmJihpKz0xKTtpPjUmJihlKz0zK2ktNSl9Zm9yKG49MDtuPHItMTtuKz0xKWZvcihvPTA7bzxyLTE7bys9MSl7dmFyIGM9MDt0LmlzRGFyayhuLG8pJiYoYys9MSksdC5pc0RhcmsobisxLG8pJiYoYys9MSksdC5pc0RhcmsobixvKzEpJiYoYys9MSksdC5pc0RhcmsobisxLG8rMSkmJihjKz0xKSwwIT1jJiY0IT1jfHwoZSs9Myl9Zm9yKG49MDtuPHI7bis9MSlmb3Iobz0wO288ci02O28rPTEpdC5pc0RhcmsobixvKSYmIXQuaXNEYXJrKG4sbysxKSYmdC5pc0RhcmsobixvKzIpJiZ0LmlzRGFyayhuLG8rMykmJnQuaXNEYXJrKG4sbys0KSYmIXQuaXNEYXJrKG4sbys1KSYmdC5pc0RhcmsobixvKzYpJiYoZSs9NDApO2ZvcihvPTA7bzxyO28rPTEpZm9yKG49MDtuPHItNjtuKz0xKXQuaXNEYXJrKG4sbykmJiF0LmlzRGFyayhuKzEsbykmJnQuaXNEYXJrKG4rMixvKSYmdC5pc0RhcmsobiszLG8pJiZ0LmlzRGFyayhuKzQsbykmJiF0LmlzRGFyayhuKzUsbykmJnQuaXNEYXJrKG4rNixvKSYmKGUrPTQwKTt2YXIgZz0wO2ZvcihvPTA7bzxyO28rPTEpZm9yKG49MDtuPHI7bis9MSl0LmlzRGFyayhuLG8pJiYoZys9MSk7cmV0dXJuIGUrPU1hdGguYWJzKDEwMCpnL3Ivci01MCkvNSoxMH0sbyksQz1mdW5jdGlvbigpe2Zvcih2YXIgdD1uZXcgQXJyYXkoMjU2KSxyPW5ldyBBcnJheSgyNTYpLGU9MDtlPDg7ZSs9MSl0W2VdPTE8PGU7Zm9yKGU9ODtlPDI1NjtlKz0xKXRbZV09dFtlLTRdXnRbZS01XV50W2UtNl1edFtlLThdO2ZvcihlPTA7ZTwyNTU7ZSs9MSlyW3RbZV1dPWU7dmFyIG49e2dsb2c6ZnVuY3Rpb24odCl7aWYodDwxKXRocm93Imdsb2coIit0KyIpIjtyZXR1cm4gclt0XX0sZ2V4cDpmdW5jdGlvbihyKXtmb3IoO3I8MDspcis9MjU1O2Zvcig7cj49MjU2OylyLT0yNTU7cmV0dXJuIHRbcl19fTtyZXR1cm4gbn0oKTtmdW5jdGlvbiBrKHQscil7aWYodm9pZCAwPT09dC5sZW5ndGgpdGhyb3cgdC5sZW5ndGgrIi8iK3I7dmFyIGU9ZnVuY3Rpb24oKXtmb3IodmFyIGU9MDtlPHQubGVuZ3RoJiYwPT10W2VdOyllKz0xO2Zvcih2YXIgbj1uZXcgQXJyYXkodC5sZW5ndGgtZStyKSxvPTA7bzx0Lmxlbmd0aC1lO28rPTEpbltvXT10W28rZV07cmV0dXJuIG59KCksbj17Z2V0QXQ6ZnVuY3Rpb24odCl7cmV0dXJuIGVbdF19LGdldExlbmd0aDpmdW5jdGlvbigpe3JldHVybiBlLmxlbmd0aH0sbXVsdGlwbHk6ZnVuY3Rpb24odCl7Zm9yKHZhciByPW5ldyBBcnJheShuLmdldExlbmd0aCgpK3QuZ2V0TGVuZ3RoKCktMSksZT0wO2U8bi5nZXRMZW5ndGgoKTtlKz0xKWZvcih2YXIgbz0wO288dC5nZXRMZW5ndGgoKTtvKz0xKXJbZStvXV49Qy5nZXhwKEMuZ2xvZyhuLmdldEF0KGUpKStDLmdsb2codC5nZXRBdChvKSkpO3JldHVybiBrKHIsMCl9LG1vZDpmdW5jdGlvbih0KXtpZihuLmdldExlbmd0aCgpLXQuZ2V0TGVuZ3RoKCk8MClyZXR1cm4gbjtmb3IodmFyIHI9Qy5nbG9nKG4uZ2V0QXQoMCkpLUMuZ2xvZyh0LmdldEF0KDApKSxlPW5ldyBBcnJheShuLmdldExlbmd0aCgpKSxvPTA7bzxuLmdldExlbmd0aCgpO28rPTEpZVtvXT1uLmdldEF0KG8pO2ZvcihvPTA7bzx0LmdldExlbmd0aCgpO28rPTEpZVtvXV49Qy5nZXhwKEMuZ2xvZyh0LmdldEF0KG8pKStyKTtyZXR1cm4gayhlLDApLm1vZCh0KX19O3JldHVybiBufXZhciBBPWZ1bmN0aW9uKCl7dmFyIHQ9W1sxLDI2LDE5XSxbMSwyNiwxNl0sWzEsMjYsMTNdLFsxLDI2LDldLFsxLDQ0LDM0XSxbMSw0NCwyOF0sWzEsNDQsMjJdLFsxLDQ0LDE2XSxbMSw3MCw1NV0sWzEsNzAsNDRdLFsyLDM1LDE3XSxbMiwzNSwxM10sWzEsMTAwLDgwXSxbMiw1MCwzMl0sWzIsNTAsMjRdLFs0LDI1LDldLFsxLDEzNCwxMDhdLFsyLDY3LDQzXSxbMiwzMywxNSwyLDM0LDE2XSxbMiwzMywxMSwyLDM0LDEyXSxbMiw4Niw2OF0sWzQsNDMsMjddLFs0LDQzLDE5XSxbNCw0MywxNV0sWzIsOTgsNzhdLFs0LDQ5LDMxXSxbMiwzMiwxNCw0LDMzLDE1XSxbNCwzOSwxMywxLDQwLDE0XSxbMiwxMjEsOTddLFsyLDYwLDM4LDIsNjEsMzldLFs0LDQwLDE4LDIsNDEsMTldLFs0LDQwLDE0LDIsNDEsMTVdLFsyLDE0NiwxMTZdLFszLDU4LDM2LDIsNTksMzddLFs0LDM2LDE2LDQsMzcsMTddLFs0LDM2LDEyLDQsMzcsMTNdLFsyLDg2LDY4LDIsODcsNjldLFs0LDY5LDQzLDEsNzAsNDRdLFs2LDQzLDE5LDIsNDQsMjBdLFs2LDQzLDE1LDIsNDQsMTZdLFs0LDEwMSw4MV0sWzEsODAsNTAsNCw4MSw1MV0sWzQsNTAsMjIsNCw1MSwyM10sWzMsMzYsMTIsOCwzNywxM10sWzIsMTE2LDkyLDIsMTE3LDkzXSxbNiw1OCwzNiwyLDU5LDM3XSxbNCw0NiwyMCw2LDQ3LDIxXSxbNyw0MiwxNCw0LDQzLDE1XSxbNCwxMzMsMTA3XSxbOCw1OSwzNywxLDYwLDM4XSxbOCw0NCwyMCw0LDQ1LDIxXSxbMTIsMzMsMTEsNCwzNCwxMl0sWzMsMTQ1LDExNSwxLDE0NiwxMTZdLFs0LDY0LDQwLDUsNjUsNDFdLFsxMSwzNiwxNiw1LDM3LDE3XSxbMTEsMzYsMTIsNSwzNywxM10sWzUsMTA5LDg3LDEsMTEwLDg4XSxbNSw2NSw0MSw1LDY2LDQyXSxbNSw1NCwyNCw3LDU1LDI1XSxbMTEsMzYsMTIsNywzNywxM10sWzUsMTIyLDk4LDEsMTIzLDk5XSxbNyw3Myw0NSwzLDc0LDQ2XSxbMTUsNDMsMTksMiw0NCwyMF0sWzMsNDUsMTUsMTMsNDYsMTZdLFsxLDEzNSwxMDcsNSwxMzYsMTA4XSxbMTAsNzQsNDYsMSw3NSw0N10sWzEsNTAsMjIsMTUsNTEsMjNdLFsyLDQyLDE0LDE3LDQzLDE1XSxbNSwxNTAsMTIwLDEsMTUxLDEyMV0sWzksNjksNDMsNCw3MCw0NF0sWzE3LDUwLDIyLDEsNTEsMjNdLFsyLDQyLDE0LDE5LDQzLDE1XSxbMywxNDEsMTEzLDQsMTQyLDExNF0sWzMsNzAsNDQsMTEsNzEsNDVdLFsxNyw0NywyMSw0LDQ4LDIyXSxbOSwzOSwxMywxNiw0MCwxNF0sWzMsMTM1LDEwNyw1LDEzNiwxMDhdLFszLDY3LDQxLDEzLDY4LDQyXSxbMTUsNTQsMjQsNSw1NSwyNV0sWzE1LDQzLDE1LDEwLDQ0LDE2XSxbNCwxNDQsMTE2LDQsMTQ1LDExN10sWzE3LDY4LDQyXSxbMTcsNTAsMjIsNiw1MSwyM10sWzE5LDQ2LDE2LDYsNDcsMTddLFsyLDEzOSwxMTEsNywxNDAsMTEyXSxbMTcsNzQsNDZdLFs3LDU0LDI0LDE2LDU1LDI1XSxbMzQsMzcsMTNdLFs0LDE1MSwxMjEsNSwxNTIsMTIyXSxbNCw3NSw0NywxNCw3Niw0OF0sWzExLDU0LDI0LDE0LDU1LDI1XSxbMTYsNDUsMTUsMTQsNDYsMTZdLFs2LDE0NywxMTcsNCwxNDgsMTE4XSxbNiw3Myw0NSwxNCw3NCw0Nl0sWzExLDU0LDI0LDE2LDU1LDI1XSxbMzAsNDYsMTYsMiw0NywxN10sWzgsMTMyLDEwNiw0LDEzMywxMDddLFs4LDc1LDQ3LDEzLDc2LDQ4XSxbNyw1NCwyNCwyMiw1NSwyNV0sWzIyLDQ1LDE1LDEzLDQ2LDE2XSxbMTAsMTQyLDExNCwyLDE0MywxMTVdLFsxOSw3NCw0Niw0LDc1LDQ3XSxbMjgsNTAsMjIsNiw1MSwyM10sWzMzLDQ2LDE2LDQsNDcsMTddLFs4LDE1MiwxMjIsNCwxNTMsMTIzXSxbMjIsNzMsNDUsMyw3NCw0Nl0sWzgsNTMsMjMsMjYsNTQsMjRdLFsxMiw0NSwxNSwyOCw0NiwxNl0sWzMsMTQ3LDExNywxMCwxNDgsMTE4XSxbMyw3Myw0NSwyMyw3NCw0Nl0sWzQsNTQsMjQsMzEsNTUsMjVdLFsxMSw0NSwxNSwzMSw0NiwxNl0sWzcsMTQ2LDExNiw3LDE0NywxMTddLFsyMSw3Myw0NSw3LDc0LDQ2XSxbMSw1MywyMywzNyw1NCwyNF0sWzE5LDQ1LDE1LDI2LDQ2LDE2XSxbNSwxNDUsMTE1LDEwLDE0NiwxMTZdLFsxOSw3NSw0NywxMCw3Niw0OF0sWzE1LDU0LDI0LDI1LDU1LDI1XSxbMjMsNDUsMTUsMjUsNDYsMTZdLFsxMywxNDUsMTE1LDMsMTQ2LDExNl0sWzIsNzQsNDYsMjksNzUsNDddLFs0Miw1NCwyNCwxLDU1LDI1XSxbMjMsNDUsMTUsMjgsNDYsMTZdLFsxNywxNDUsMTE1XSxbMTAsNzQsNDYsMjMsNzUsNDddLFsxMCw1NCwyNCwzNSw1NSwyNV0sWzE5LDQ1LDE1LDM1LDQ2LDE2XSxbMTcsMTQ1LDExNSwxLDE0NiwxMTZdLFsxNCw3NCw0NiwyMSw3NSw0N10sWzI5LDU0LDI0LDE5LDU1LDI1XSxbMTEsNDUsMTUsNDYsNDYsMTZdLFsxMywxNDUsMTE1LDYsMTQ2LDExNl0sWzE0LDc0LDQ2LDIzLDc1LDQ3XSxbNDQsNTQsMjQsNyw1NSwyNV0sWzU5LDQ2LDE2LDEsNDcsMTddLFsxMiwxNTEsMTIxLDcsMTUyLDEyMl0sWzEyLDc1LDQ3LDI2LDc2LDQ4XSxbMzksNTQsMjQsMTQsNTUsMjVdLFsyMiw0NSwxNSw0MSw0NiwxNl0sWzYsMTUxLDEyMSwxNCwxNTIsMTIyXSxbNiw3NSw0NywzNCw3Niw0OF0sWzQ2LDU0LDI0LDEwLDU1LDI1XSxbMiw0NSwxNSw2NCw0NiwxNl0sWzE3LDE1MiwxMjIsNCwxNTMsMTIzXSxbMjksNzQsNDYsMTQsNzUsNDddLFs0OSw1NCwyNCwxMCw1NSwyNV0sWzI0LDQ1LDE1LDQ2LDQ2LDE2XSxbNCwxNTIsMTIyLDE4LDE1MywxMjNdLFsxMyw3NCw0NiwzMiw3NSw0N10sWzQ4LDU0LDI0LDE0LDU1LDI1XSxbNDIsNDUsMTUsMzIsNDYsMTZdLFsyMCwxNDcsMTE3LDQsMTQ4LDExOF0sWzQwLDc1LDQ3LDcsNzYsNDhdLFs0Myw1NCwyNCwyMiw1NSwyNV0sWzEwLDQ1LDE1LDY3LDQ2LDE2XSxbMTksMTQ4LDExOCw2LDE0OSwxMTldLFsxOCw3NSw0NywzMSw3Niw0OF0sWzM0LDU0LDI0LDM0LDU1LDI1XSxbMjAsNDUsMTUsNjEsNDYsMTZdXSxyPWZ1bmN0aW9uKHQscil7dmFyIGU9e307cmV0dXJuIGUudG90YWxDb3VudD10LGUuZGF0YUNvdW50PXIsZX0sZT17fTtyZXR1cm4gZS5nZXRSU0Jsb2Nrcz1mdW5jdGlvbihlLG4pe3ZhciBvPWZ1bmN0aW9uKHIsZSl7c3dpdGNoKGUpe2Nhc2UgZy5MOnJldHVybiB0WzQqKHItMSkrMF07Y2FzZSBnLk06cmV0dXJuIHRbNCooci0xKSsxXTtjYXNlIGcuUTpyZXR1cm4gdFs0KihyLTEpKzJdO2Nhc2UgZy5IOnJldHVybiB0WzQqKHItMSkrM107ZGVmYXVsdDpyZXR1cm59fShlLG4pO2lmKHZvaWQgMD09PW8pdGhyb3ciYmFkIHJzIGJsb2NrIEAgdHlwZU51bWJlcjoiK2UrIi9lcnJvckNvcnJlY3Rpb25MZXZlbDoiK247Zm9yKHZhciBpPW8ubGVuZ3RoLzMsYT1bXSx1PTA7dTxpO3UrPTEpZm9yKHZhciBmPW9bMyp1KzBdLGM9b1szKnUrMV0sbD1vWzMqdSsyXSxoPTA7aDxmO2grPTEpYS5wdXNoKHIoYyxsKSk7cmV0dXJuIGF9LGV9KCksYj1mdW5jdGlvbigpe3ZhciB0PVtdLHI9MCxlPXtnZXRCdWZmZXI6ZnVuY3Rpb24oKXtyZXR1cm4gdH0sZ2V0QXQ6ZnVuY3Rpb24ocil7dmFyIGU9TWF0aC5mbG9vcihyLzgpO3JldHVybiAxPT0odFtlXT4+PjctciU4JjEpfSxwdXQ6ZnVuY3Rpb24odCxyKXtmb3IodmFyIG49MDtuPHI7bis9MSllLnB1dEJpdCgxPT0odD4+PnItbi0xJjEpKX0sZ2V0TGVuZ3RoSW5CaXRzOmZ1bmN0aW9uKCl7cmV0dXJuIHJ9LHB1dEJpdDpmdW5jdGlvbihlKXt2YXIgbj1NYXRoLmZsb29yKHIvOCk7dC5sZW5ndGg8PW4mJnQucHVzaCgwKSxlJiYodFtuXXw9MTI4Pj4+ciU4KSxyKz0xfX07cmV0dXJuIGV9LE09ZnVuY3Rpb24odCl7dmFyIHI9YSxlPXQsbj17Z2V0TW9kZTpmdW5jdGlvbigpe3JldHVybiByfSxnZXRMZW5ndGg6ZnVuY3Rpb24odCl7cmV0dXJuIGUubGVuZ3RofSx3cml0ZTpmdW5jdGlvbih0KXtmb3IodmFyIHI9ZSxuPTA7bisyPHIubGVuZ3RoOyl0LnB1dChvKHIuc3Vic3RyaW5nKG4sbiszKSksMTApLG4rPTM7bjxyLmxlbmd0aCYmKHIubGVuZ3RoLW49PTE/dC5wdXQobyhyLnN1YnN0cmluZyhuLG4rMSkpLDQpOnIubGVuZ3RoLW49PTImJnQucHV0KG8oci5zdWJzdHJpbmcobixuKzIpKSw3KSl9fSxvPWZ1bmN0aW9uKHQpe2Zvcih2YXIgcj0wLGU9MDtlPHQubGVuZ3RoO2UrPTEpcj0xMCpyK2kodC5jaGFyQXQoZSkpO3JldHVybiByfSxpPWZ1bmN0aW9uKHQpe2lmKCIwIjw9dCYmdDw9IjkiKXJldHVybiB0LmNoYXJDb2RlQXQoMCktIjAiLmNoYXJDb2RlQXQoMCk7dGhyb3ciaWxsZWdhbCBjaGFyIDoiK3R9O3JldHVybiBufSx4PWZ1bmN0aW9uKHQpe3ZhciByPXUsZT10LG49e2dldE1vZGU6ZnVuY3Rpb24oKXtyZXR1cm4gcn0sZ2V0TGVuZ3RoOmZ1bmN0aW9uKHQpe3JldHVybiBlLmxlbmd0aH0sd3JpdGU6ZnVuY3Rpb24odCl7Zm9yKHZhciByPWUsbj0wO24rMTxyLmxlbmd0aDspdC5wdXQoNDUqbyhyLmNoYXJBdChuKSkrbyhyLmNoYXJBdChuKzEpKSwxMSksbis9MjtuPHIubGVuZ3RoJiZ0LnB1dChvKHIuY2hhckF0KG4pKSw2KX19LG89ZnVuY3Rpb24odCl7aWYoIjAiPD10JiZ0PD0iOSIpcmV0dXJuIHQuY2hhckNvZGVBdCgwKS0iMCIuY2hhckNvZGVBdCgwKTtpZigiQSI8PXQmJnQ8PSJaIilyZXR1cm4gdC5jaGFyQ29kZUF0KDApLSJBIi5jaGFyQ29kZUF0KDApKzEwO3N3aXRjaCh0KXtjYXNlIiAiOnJldHVybiAzNjtjYXNlIiQiOnJldHVybiAzNztjYXNlIiUiOnJldHVybiAzODtjYXNlIioiOnJldHVybiAzOTtjYXNlIisiOnJldHVybiA0MDtjYXNlIi0iOnJldHVybiA0MTtjYXNlIi4iOnJldHVybiA0MjtjYXNlIi8iOnJldHVybiA0MztjYXNlIjoiOnJldHVybiA0NDtkZWZhdWx0OnRocm93ImlsbGVnYWwgY2hhciA6Iit0fX07cmV0dXJuIG59LG09ZnVuY3Rpb24ocil7dmFyIGU9ZixuPXQuc3RyaW5nVG9CeXRlcyhyKSxvPXtnZXRNb2RlOmZ1bmN0aW9uKCl7cmV0dXJuIGV9LGdldExlbmd0aDpmdW5jdGlvbih0KXtyZXR1cm4gbi5sZW5ndGh9LHdyaXRlOmZ1bmN0aW9uKHQpe2Zvcih2YXIgcj0wO3I8bi5sZW5ndGg7cis9MSl0LnB1dChuW3JdLDgpfX07cmV0dXJuIG99LEw9ZnVuY3Rpb24ocil7dmFyIGU9YyxuPXQuc3RyaW5nVG9CeXRlc0Z1bmNzLlNKSVM7aWYoIW4pdGhyb3cic2ppcyBub3Qgc3VwcG9ydGVkLiI7IWZ1bmN0aW9uKCl7dmFyIHQ9bigi5Y+LIik7aWYoMiE9dC5sZW5ndGh8fDM4NzI2IT0odFswXTw8OHx0WzFdKSl0aHJvdyJzamlzIG5vdCBzdXBwb3J0ZWQuIn0oKTt2YXIgbz1uKHIpLGk9e2dldE1vZGU6ZnVuY3Rpb24oKXtyZXR1cm4gZX0sZ2V0TGVuZ3RoOmZ1bmN0aW9uKHQpe3JldHVybn5+KG8ubGVuZ3RoLzIpfSx3cml0ZTpmdW5jdGlvbih0KXtmb3IodmFyIHI9byxlPTA7ZSsxPHIubGVuZ3RoOyl7dmFyIG49KDI1NSZyW2VdKTw8OHwyNTUmcltlKzFdO2lmKDMzMDg4PD1uJiZuPD00MDk1NiluLT0zMzA4ODtlbHNle2lmKCEoNTc0MDg8PW4mJm48PTYwMzUxKSl0aHJvdyJpbGxlZ2FsIGNoYXIgYXQgIisoZSsxKSsiLyIrbjtuLT00OTQ3Mn1uPTE5Mioobj4+PjgmMjU1KSsoMjU1Jm4pLHQucHV0KG4sMTMpLGUrPTJ9aWYoZTxyLmxlbmd0aCl0aHJvdyJpbGxlZ2FsIGNoYXIgYXQgIisoZSsxKX19O3JldHVybiBpfSxEPWZ1bmN0aW9uKCl7dmFyIHQ9W10scj17d3JpdGVCeXRlOmZ1bmN0aW9uKHIpe3QucHVzaCgyNTUmcil9LHdyaXRlU2hvcnQ6ZnVuY3Rpb24odCl7ci53cml0ZUJ5dGUodCksci53cml0ZUJ5dGUodD4+PjgpfSx3cml0ZUJ5dGVzOmZ1bmN0aW9uKHQsZSxuKXtlPWV8fDAsbj1ufHx0Lmxlbmd0aDtmb3IodmFyIG89MDtvPG47bys9MSlyLndyaXRlQnl0ZSh0W28rZV0pfSx3cml0ZVN0cmluZzpmdW5jdGlvbih0KXtmb3IodmFyIGU9MDtlPHQubGVuZ3RoO2UrPTEpci53cml0ZUJ5dGUodC5jaGFyQ29kZUF0KGUpKX0sdG9CeXRlQXJyYXk6ZnVuY3Rpb24oKXtyZXR1cm4gdH0sdG9TdHJpbmc6ZnVuY3Rpb24oKXt2YXIgcj0iIjtyKz0iWyI7Zm9yKHZhciBlPTA7ZTx0Lmxlbmd0aDtlKz0xKWU+MCYmKHIrPSIsIikscis9dFtlXTtyZXR1cm4gcis9Il0ifX07cmV0dXJuIHJ9LFM9ZnVuY3Rpb24odCl7dmFyIHI9dCxlPTAsbj0wLG89MCxpPXtyZWFkOmZ1bmN0aW9uKCl7Zm9yKDtvPDg7KXtpZihlPj1yLmxlbmd0aCl7aWYoMD09bylyZXR1cm4tMTt0aHJvdyJ1bmV4cGVjdGVkIGVuZCBvZiBmaWxlLi8iK299dmFyIHQ9ci5jaGFyQXQoZSk7aWYoZSs9MSwiPSI9PXQpcmV0dXJuIG89MCwtMTt0Lm1hdGNoKC9eXHMkLyl8fChuPW48PDZ8YSh0LmNoYXJDb2RlQXQoMCkpLG8rPTYpfXZhciBpPW4+Pj5vLTgmMjU1O3JldHVybiBvLT04LGl9fSxhPWZ1bmN0aW9uKHQpe2lmKDY1PD10JiZ0PD05MClyZXR1cm4gdC02NTtpZig5Nzw9dCYmdDw9MTIyKXJldHVybiB0LTk3KzI2O2lmKDQ4PD10JiZ0PD01NylyZXR1cm4gdC00OCs1MjtpZig0Mz09dClyZXR1cm4gNjI7aWYoNDc9PXQpcmV0dXJuIDYzO3Rocm93ImM6Iit0fTtyZXR1cm4gaX0sST1mdW5jdGlvbih0LHIsZSl7Zm9yKHZhciBuPWZ1bmN0aW9uKHQscil7dmFyIGU9dCxuPXIsbz1uZXcgQXJyYXkodCpyKSxpPXtzZXRQaXhlbDpmdW5jdGlvbih0LHIsbil7b1tyKmUrdF09bn0sd3JpdGU6ZnVuY3Rpb24odCl7dC53cml0ZVN0cmluZygiR0lGODdhIiksdC53cml0ZVNob3J0KGUpLHQud3JpdGVTaG9ydChuKSx0LndyaXRlQnl0ZSgxMjgpLHQud3JpdGVCeXRlKDApLHQud3JpdGVCeXRlKDApLHQud3JpdGVCeXRlKDApLHQud3JpdGVCeXRlKDApLHQud3JpdGVCeXRlKDApLHQud3JpdGVCeXRlKDI1NSksdC53cml0ZUJ5dGUoMjU1KSx0LndyaXRlQnl0ZSgyNTUpLHQud3JpdGVTdHJpbmcoIiwiKSx0LndyaXRlU2hvcnQoMCksdC53cml0ZVNob3J0KDApLHQud3JpdGVTaG9ydChlKSx0LndyaXRlU2hvcnQobiksdC53cml0ZUJ5dGUoMCk7dmFyIHI9YSgyKTt0LndyaXRlQnl0ZSgyKTtmb3IodmFyIG89MDtyLmxlbmd0aC1vPjI1NTspdC53cml0ZUJ5dGUoMjU1KSx0LndyaXRlQnl0ZXMocixvLDI1NSksbys9MjU1O3Qud3JpdGVCeXRlKHIubGVuZ3RoLW8pLHQud3JpdGVCeXRlcyhyLG8sci5sZW5ndGgtbyksdC53cml0ZUJ5dGUoMCksdC53cml0ZVN0cmluZygiOyIpfX0sYT1mdW5jdGlvbih0KXtmb3IodmFyIHI9MTw8dCxlPTErKDE8PHQpLG49dCsxLGk9dSgpLGE9MDthPHI7YSs9MSlpLmFkZChTdHJpbmcuZnJvbUNoYXJDb2RlKGEpKTtpLmFkZChTdHJpbmcuZnJvbUNoYXJDb2RlKHIpKSxpLmFkZChTdHJpbmcuZnJvbUNoYXJDb2RlKGUpKTt2YXIgZixjLGcsbD1EKCksaD0oZj1sLGM9MCxnPTAse3dyaXRlOmZ1bmN0aW9uKHQscil7aWYodD4+PnIhPTApdGhyb3cibGVuZ3RoIG92ZXIiO2Zvcig7YytyPj04OylmLndyaXRlQnl0ZSgyNTUmKHQ8PGN8ZykpLHItPTgtYyx0Pj4+PTgtYyxnPTAsYz0wO2d8PXQ8PGMsYys9cn0sZmx1c2g6ZnVuY3Rpb24oKXtjPjAmJmYud3JpdGVCeXRlKGcpfX0pO2gud3JpdGUocixuKTt2YXIgcz0wLHY9U3RyaW5nLmZyb21DaGFyQ29kZShvW3NdKTtmb3Iocys9MTtzPG8ubGVuZ3RoOyl7dmFyIGQ9U3RyaW5nLmZyb21DaGFyQ29kZShvW3NdKTtzKz0xLGkuY29udGFpbnModitkKT92Kz1kOihoLndyaXRlKGkuaW5kZXhPZih2KSxuKSxpLnNpemUoKTw0MDk1JiYoaS5zaXplKCk9PTE8PG4mJihuKz0xKSxpLmFkZCh2K2QpKSx2PWQpfXJldHVybiBoLndyaXRlKGkuaW5kZXhPZih2KSxuKSxoLndyaXRlKGUsbiksaC5mbHVzaCgpLGwudG9CeXRlQXJyYXkoKX0sdT1mdW5jdGlvbigpe3ZhciB0PXt9LHI9MCxlPXthZGQ6ZnVuY3Rpb24obil7aWYoZS5jb250YWlucyhuKSl0aHJvdyJkdXAga2V5OiIrbjt0W25dPXIscis9MX0sc2l6ZTpmdW5jdGlvbigpe3JldHVybiByfSxpbmRleE9mOmZ1bmN0aW9uKHIpe3JldHVybiB0W3JdfSxjb250YWluczpmdW5jdGlvbihyKXtyZXR1cm4gdm9pZCAwIT09dFtyXX19O3JldHVybiBlfTtyZXR1cm4gaX0odCxyKSxvPTA7bzxyO28rPTEpZm9yKHZhciBpPTA7aTx0O2krPTEpbi5zZXRQaXhlbChpLG8sZShpLG8pKTt2YXIgYT1EKCk7bi53cml0ZShhKTtmb3IodmFyIHU9ZnVuY3Rpb24oKXt2YXIgdD0wLHI9MCxlPTAsbj0iIixvPXt9LGk9ZnVuY3Rpb24odCl7bis9U3RyaW5nLmZyb21DaGFyQ29kZShhKDYzJnQpKX0sYT1mdW5jdGlvbih0KXtpZih0PDApO2Vsc2V7aWYodDwyNilyZXR1cm4gNjUrdDtpZih0PDUyKXJldHVybiB0LTI2Kzk3O2lmKHQ8NjIpcmV0dXJuIHQtNTIrNDg7aWYoNjI9PXQpcmV0dXJuIDQzO2lmKDYzPT10KXJldHVybiA0N310aHJvdyJuOiIrdH07cmV0dXJuIG8ud3JpdGVCeXRlPWZ1bmN0aW9uKG4pe2Zvcih0PXQ8PDh8MjU1Jm4scis9OCxlKz0xO3I+PTY7KWkodD4+PnItNiksci09Nn0sby5mbHVzaD1mdW5jdGlvbigpe2lmKHI+MCYmKGkodDw8Ni1yKSx0PTAscj0wKSxlJTMhPTApZm9yKHZhciBvPTMtZSUzLGE9MDthPG87YSs9MSluKz0iPSJ9LG8udG9TdHJpbmc9ZnVuY3Rpb24oKXtyZXR1cm4gbn0sb30oKSxmPWEudG9CeXRlQXJyYXkoKSxjPTA7YzxmLmxlbmd0aDtjKz0xKXUud3JpdGVCeXRlKGZbY10pO3JldHVybiB1LmZsdXNoKCksImRhdGE6aW1hZ2UvZ2lmO2Jhc2U2NCwiK3V9O3JldHVybiB0fSgpO3FyY29kZS5zdHJpbmdUb0J5dGVzRnVuY3NbIlVURi04Il09ZnVuY3Rpb24odCl7cmV0dXJuIGZ1bmN0aW9uKHQpe2Zvcih2YXIgcj1bXSxlPTA7ZTx0Lmxlbmd0aDtlKyspe3ZhciBuPXQuY2hhckNvZGVBdChlKTtuPDEyOD9yLnB1c2gobik6bjwyMDQ4P3IucHVzaCgxOTJ8bj4+NiwxMjh8NjMmbik6bjw1NTI5Nnx8bj49NTczNDQ/ci5wdXNoKDIyNHxuPj4xMiwxMjh8bj4+NiY2MywxMjh8NjMmbik6KGUrKyxuPTY1NTM2KygoMTAyMyZuKTw8MTB8MTAyMyZ0LmNoYXJDb2RlQXQoZSkpLHIucHVzaCgyNDB8bj4+MTgsMTI4fG4+PjEyJjYzLDEyOHxuPj42JjYzLDEyOHw2MyZuKSl9cmV0dXJuIHJ9KHQpfSxmdW5jdGlvbih0KXsiZnVuY3Rpb24iPT10eXBlb2YgZGVmaW5lJiZkZWZpbmUuYW1kP2RlZmluZShbXSx0KToib2JqZWN0Ij09dHlwZW9mIGV4cG9ydHMmJihtb2R1bGUuZXhwb3J0cz10KCkpfShmdW5jdGlvbigpe3JldHVybiBxcmNvZGV9KTs="
    ),
    "jsqr.js": (
        "LyoganNRUiAxLjQuMCAoYykgQ29zbW8gV29sZmUgLSBBcGFjaGUgTGljZW5zZSAyLjAgLSBodHRwczovL2dpdGh1Yi5jb20vY296bW8vanNRUiAqLwohZnVuY3Rpb24obyxlKXsib2JqZWN0Ij09dHlwZW9mIGV4cG9ydHMmJiJvYmplY3QiPT10eXBlb2YgbW9kdWxlP21vZHVsZS5leHBvcnRzPWUoKToiZnVuY3Rpb24iPT10eXBlb2YgZGVmaW5lJiZkZWZpbmUuYW1kP2RlZmluZShbXSxlKToib2JqZWN0Ij09dHlwZW9mIGV4cG9ydHM/ZXhwb3J0cy5qc1FSPWUoKTpvLmpzUVI9ZSgpfSgidW5kZWZpbmVkIiE9dHlwZW9mIHNlbGY/c2VsZjp0aGlzLGZ1bmN0aW9uKCl7cmV0dXJuIGZ1bmN0aW9uKG8pe3ZhciBlPXt9O2Z1bmN0aW9uIHIodCl7aWYoZVt0XSlyZXR1cm4gZVt0XS5leHBvcnRzO3ZhciBjPWVbdF09e2k6dCxsOiExLGV4cG9ydHM6e319O3JldHVybiBvW3RdLmNhbGwoYy5leHBvcnRzLGMsYy5leHBvcnRzLHIpLGMubD0hMCxjLmV4cG9ydHN9cmV0dXJuIHIubT1vLHIuYz1lLHIuZD1mdW5jdGlvbihvLGUsdCl7ci5vKG8sZSl8fE9iamVjdC5kZWZpbmVQcm9wZXJ0eShvLGUse2NvbmZpZ3VyYWJsZTohMSxlbnVtZXJhYmxlOiEwLGdldDp0fSl9LHIubj1mdW5jdGlvbihvKXt2YXIgZT1vJiZvLl9fZXNNb2R1bGU/ZnVuY3Rpb24oKXtyZXR1cm4gby5kZWZhdWx0fTpmdW5jdGlvbigpe3JldHVybiBvfTtyZXR1cm4gci5kKGUsImEiLGUpLGV9LHIubz1mdW5jdGlvbihvLGUpe3JldHVybiBPYmplY3QucHJvdG90eXBlLmhhc093blByb3BlcnR5LmNhbGwobyxlKX0sci5wPSIiLHIoci5zPTMpfShbZnVuY3Rpb24obyxlLHIpeyJ1c2Ugc3RyaWN0IjtPYmplY3QuZGVmaW5lUHJvcGVydHkoZSwiX19lc01vZHVsZSIse3ZhbHVlOiEwfSk7dmFyIHQ9ZnVuY3Rpb24oKXtmdW5jdGlvbiBvKG8sZSl7dGhpcy53aWR0aD1lLHRoaXMuaGVpZ2h0PW8ubGVuZ3RoL2UsdGhpcy5kYXRhPW99cmV0dXJuIG8uY3JlYXRlRW1wdHk9ZnVuY3Rpb24oZSxyKXtyZXR1cm4gbmV3IG8obmV3IFVpbnQ4Q2xhbXBlZEFycmF5KGUqciksZSl9LG8ucHJvdG90eXBlLmdldD1mdW5jdGlvbihvLGUpe3JldHVybiEobzwwfHxvPj10aGlzLndpZHRofHxlPDB8fGU+PXRoaXMuaGVpZ2h0KSYmISF0aGlzLmRhdGFbZSp0aGlzLndpZHRoK29dfSxvLnByb3RvdHlwZS5zZXQ9ZnVuY3Rpb24obyxlLHIpe3RoaXMuZGF0YVtlKnRoaXMud2lkdGgrb109cj8xOjB9LG8ucHJvdG90eXBlLnNldFJlZ2lvbj1mdW5jdGlvbihvLGUscix0LGMpe2Zvcih2YXIgcz1lO3M8ZSt0O3MrKylmb3IodmFyIGE9bzthPG8rcjthKyspdGhpcy5zZXQoYSxzLCEhYyl9LG99KCk7ZS5CaXRNYXRyaXg9dH0sZnVuY3Rpb24obyxlLHIpeyJ1c2Ugc3RyaWN0IjtPYmplY3QuZGVmaW5lUHJvcGVydHkoZSwiX19lc01vZHVsZSIse3ZhbHVlOiEwfSk7dmFyIHQ9cigyKTtlLmFkZE9yU3VidHJhY3RHRj1mdW5jdGlvbihvLGUpe3JldHVybiBvXmV9O3ZhciBjPWZ1bmN0aW9uKCl7ZnVuY3Rpb24gbyhvLGUscil7dGhpcy5wcmltaXRpdmU9byx0aGlzLnNpemU9ZSx0aGlzLmdlbmVyYXRvckJhc2U9cix0aGlzLmV4cFRhYmxlPW5ldyBBcnJheSh0aGlzLnNpemUpLHRoaXMubG9nVGFibGU9bmV3IEFycmF5KHRoaXMuc2l6ZSk7Zm9yKHZhciBjPTEscz0wO3M8dGhpcy5zaXplO3MrKyl0aGlzLmV4cFRhYmxlW3NdPWMsKGMqPTIpPj10aGlzLnNpemUmJihjPShjXnRoaXMucHJpbWl0aXZlKSZ0aGlzLnNpemUtMSk7Zm9yKHM9MDtzPHRoaXMuc2l6ZS0xO3MrKyl0aGlzLmxvZ1RhYmxlW3RoaXMuZXhwVGFibGVbc11dPXM7dGhpcy56ZXJvPW5ldyB0LmRlZmF1bHQodGhpcyxVaW50OENsYW1wZWRBcnJheS5mcm9tKFswXSkpLHRoaXMub25lPW5ldyB0LmRlZmF1bHQodGhpcyxVaW50OENsYW1wZWRBcnJheS5mcm9tKFsxXSkpfXJldHVybiBvLnByb3RvdHlwZS5tdWx0aXBseT1mdW5jdGlvbihvLGUpe3JldHVybiAwPT09b3x8MD09PWU/MDp0aGlzLmV4cFRhYmxlWyh0aGlzLmxvZ1RhYmxlW29dK3RoaXMubG9nVGFibGVbZV0pJSh0aGlzLnNpemUtMSldfSxvLnByb3RvdHlwZS5pbnZlcnNlPWZ1bmN0aW9uKG8pe2lmKDA9PT1vKXRocm93IG5ldyBFcnJvcigiQ2FuJ3QgaW52ZXJ0IDAiKTtyZXR1cm4gdGhpcy5leHBUYWJsZVt0aGlzLnNpemUtdGhpcy5sb2dUYWJsZVtvXS0xXX0sby5wcm90b3R5cGUuYnVpbGRNb25vbWlhbD1mdW5jdGlvbihvLGUpe2lmKG88MCl0aHJvdyBuZXcgRXJyb3IoIkludmFsaWQgbW9ub21pYWwgZGVncmVlIGxlc3MgdGhhbiAwIik7aWYoMD09PWUpcmV0dXJuIHRoaXMuemVybzt2YXIgcj1uZXcgVWludDhDbGFtcGVkQXJyYXkobysxKTtyZXR1cm4gclswXT1lLG5ldyB0LmRlZmF1bHQodGhpcyxyKX0sby5wcm90b3R5cGUubG9nPWZ1bmN0aW9uKG8pe2lmKDA9PT1vKXRocm93IG5ldyBFcnJvcigiQ2FuJ3QgdGFrZSBsb2coMCkiKTtyZXR1cm4gdGhpcy5sb2dUYWJsZVtvXX0sby5wcm90b3R5cGUuZXhwPWZ1bmN0aW9uKG8pe3JldHVybiB0aGlzLmV4cFRhYmxlW29dfSxvfSgpO2UuZGVmYXVsdD1jfSxmdW5jdGlvbihvLGUscil7InVzZSBzdHJpY3QiO09iamVjdC5kZWZpbmVQcm9wZXJ0eShlLCJfX2VzTW9kdWxlIix7dmFsdWU6ITB9KTt2YXIgdD1yKDEpLGM9ZnVuY3Rpb24oKXtmdW5jdGlvbiBvKG8sZSl7aWYoMD09PWUubGVuZ3RoKXRocm93IG5ldyBFcnJvcigiTm8gY29lZmZpY2llbnRzLiIpO3RoaXMuZmllbGQ9bzt2YXIgcj1lLmxlbmd0aDtpZihyPjEmJjA9PT1lWzBdKXtmb3IodmFyIHQ9MTt0PHImJjA9PT1lW3RdOyl0Kys7aWYodD09PXIpdGhpcy5jb2VmZmljaWVudHM9by56ZXJvLmNvZWZmaWNpZW50cztlbHNle3RoaXMuY29lZmZpY2llbnRzPW5ldyBVaW50OENsYW1wZWRBcnJheShyLXQpO2Zvcih2YXIgYz0wO2M8dGhpcy5jb2VmZmljaWVudHMubGVuZ3RoO2MrKyl0aGlzLmNvZWZmaWNpZW50c1tjXT1lW3QrY119fWVsc2UgdGhpcy5jb2VmZmljaWVudHM9ZX1yZXR1cm4gby5wcm90b3R5cGUuZGVncmVlPWZ1bmN0aW9uKCl7cmV0dXJuIHRoaXMuY29lZmZpY2llbnRzLmxlbmd0aC0xfSxvLnByb3RvdHlwZS5pc1plcm89ZnVuY3Rpb24oKXtyZXR1cm4gMD09PXRoaXMuY29lZmZpY2llbnRzWzBdfSxvLnByb3RvdHlwZS5nZXRDb2VmZmljaWVudD1mdW5jdGlvbihvKXtyZXR1cm4gdGhpcy5jb2VmZmljaWVudHNbdGhpcy5jb2VmZmljaWVudHMubGVuZ3RoLTEtb119LG8ucHJvdG90eXBlLmFkZE9yU3VidHJhY3Q9ZnVuY3Rpb24oZSl7dmFyIHI7aWYodGhpcy5pc1plcm8oKSlyZXR1cm4gZTtpZihlLmlzWmVybygpKXJldHVybiB0aGlzO3ZhciBjPXRoaXMuY29lZmZpY2llbnRzLHM9ZS5jb2VmZmljaWVudHM7Yy5sZW5ndGg+cy5sZW5ndGgmJihjPShyPVtzLGNdKVswXSxzPXJbMV0pO2Zvcih2YXIgYT1uZXcgVWludDhDbGFtcGVkQXJyYXkocy5sZW5ndGgpLG49cy5sZW5ndGgtYy5sZW5ndGgsZD0wO2Q8bjtkKyspYVtkXT1zW2RdO2ZvcihkPW47ZDxzLmxlbmd0aDtkKyspYVtkXT10LmFkZE9yU3VidHJhY3RHRihjW2Qtbl0sc1tkXSk7cmV0dXJuIG5ldyBvKHRoaXMuZmllbGQsYSl9LG8ucHJvdG90eXBlLm11bHRpcGx5PWZ1bmN0aW9uKGUpe2lmKDA9PT1lKXJldHVybiB0aGlzLmZpZWxkLnplcm87aWYoMT09PWUpcmV0dXJuIHRoaXM7Zm9yKHZhciByPXRoaXMuY29lZmZpY2llbnRzLmxlbmd0aCx0PW5ldyBVaW50OENsYW1wZWRBcnJheShyKSxjPTA7YzxyO2MrKyl0W2NdPXRoaXMuZmllbGQubXVsdGlwbHkodGhpcy5jb2VmZmljaWVudHNbY10sZSk7cmV0dXJuIG5ldyBvKHRoaXMuZmllbGQsdCl9LG8ucHJvdG90eXBlLm11bHRpcGx5UG9seT1mdW5jdGlvbihlKXtpZih0aGlzLmlzWmVybygpfHxlLmlzWmVybygpKXJldHVybiB0aGlzLmZpZWxkLnplcm87Zm9yKHZhciByPXRoaXMuY29lZmZpY2llbnRzLGM9ci5sZW5ndGgscz1lLmNvZWZmaWNpZW50cyxhPXMubGVuZ3RoLG49bmV3IFVpbnQ4Q2xhbXBlZEFycmF5KGMrYS0xKSxkPTA7ZDxjO2QrKylmb3IodmFyIGw9cltkXSxpPTA7aTxhO2krKyluW2QraV09dC5hZGRPclN1YnRyYWN0R0YobltkK2ldLHRoaXMuZmllbGQubXVsdGlwbHkobCxzW2ldKSk7cmV0dXJuIG5ldyBvKHRoaXMuZmllbGQsbil9LG8ucHJvdG90eXBlLm11bHRpcGx5QnlNb25vbWlhbD1mdW5jdGlvbihlLHIpe2lmKGU8MCl0aHJvdyBuZXcgRXJyb3IoIkludmFsaWQgZGVncmVlIGxlc3MgdGhhbiAwIik7aWYoMD09PXIpcmV0dXJuIHRoaXMuZmllbGQuemVybztmb3IodmFyIHQ9dGhpcy5jb2VmZmljaWVudHMubGVuZ3RoLGM9bmV3IFVpbnQ4Q2xhbXBlZEFycmF5KHQrZSkscz0wO3M8dDtzKyspY1tzXT10aGlzLmZpZWxkLm11bHRpcGx5KHRoaXMuY29lZmZpY2llbnRzW3NdLHIpO3JldHVybiBuZXcgbyh0aGlzLmZpZWxkLGMpfSxvLnByb3RvdHlwZS5ldmFsdWF0ZUF0PWZ1bmN0aW9uKG8pe3ZhciBlPTA7aWYoMD09PW8pcmV0dXJuIHRoaXMuZ2V0Q29lZmZpY2llbnQoMCk7dmFyIHI9dGhpcy5jb2VmZmljaWVudHMubGVuZ3RoO2lmKDE9PT1vKXJldHVybiB0aGlzLmNvZWZmaWNpZW50cy5mb3JFYWNoKGZ1bmN0aW9uKG8pe2U9dC5hZGRPclN1YnRyYWN0R0YoZSxvKX0pLGU7ZT10aGlzLmNvZWZmaWNpZW50c1swXTtmb3IodmFyIGM9MTtjPHI7YysrKWU9dC5hZGRPclN1YnRyYWN0R0YodGhpcy5maWVsZC5tdWx0aXBseShvLGUpLHRoaXMuY29lZmZpY2llbnRzW2NdKTtyZXR1cm4gZX0sb30oKTtlLmRlZmF1bHQ9Y30sZnVuY3Rpb24obyxlLHIpeyJ1c2Ugc3RyaWN0IjtPYmplY3QuZGVmaW5lUHJvcGVydHkoZSwiX19lc01vZHVsZSIse3ZhbHVlOiEwfSk7dmFyIHQ9cig0KSxjPXIoNSkscz1yKDExKSxhPXIoMTIpO2Z1bmN0aW9uIG4obyl7dmFyIGU9YS5sb2NhdGUobyk7aWYoIWUpcmV0dXJuIG51bGw7Zm9yKHZhciByPTAsdD1lO3I8dC5sZW5ndGg7cisrKXt2YXIgbj10W3JdLGQ9cy5leHRyYWN0KG8sbiksbD1jLmRlY29kZShkLm1hdHJpeCk7aWYobClyZXR1cm57YmluYXJ5RGF0YTpsLmJ5dGVzLGRhdGE6bC50ZXh0LGNodW5rczpsLmNodW5rcyx2ZXJzaW9uOmwudmVyc2lvbixsb2NhdGlvbjp7dG9wUmlnaHRDb3JuZXI6ZC5tYXBwaW5nRnVuY3Rpb24obi5kaW1lbnNpb24sMCksdG9wTGVmdENvcm5lcjpkLm1hcHBpbmdGdW5jdGlvbigwLDApLGJvdHRvbVJpZ2h0Q29ybmVyOmQubWFwcGluZ0Z1bmN0aW9uKG4uZGltZW5zaW9uLG4uZGltZW5zaW9uKSxib3R0b21MZWZ0Q29ybmVyOmQubWFwcGluZ0Z1bmN0aW9uKDAsbi5kaW1lbnNpb24pLHRvcFJpZ2h0RmluZGVyUGF0dGVybjpuLnRvcFJpZ2h0LHRvcExlZnRGaW5kZXJQYXR0ZXJuOm4udG9wTGVmdCxib3R0b21MZWZ0RmluZGVyUGF0dGVybjpuLmJvdHRvbUxlZnQsYm90dG9tUmlnaHRBbGlnbm1lbnRQYXR0ZXJuOm4uYWxpZ25tZW50UGF0dGVybn19fXJldHVybiBudWxsfXZhciBkPXtpbnZlcnNpb25BdHRlbXB0czoiYXR0ZW1wdEJvdGgifTtmdW5jdGlvbiBsKG8sZSxyLGMpe3ZvaWQgMD09PWMmJihjPXt9KTt2YXIgcz1kO09iamVjdC5rZXlzKHN8fHt9KS5mb3JFYWNoKGZ1bmN0aW9uKG8pe3Nbb109Y1tvXXx8c1tvXX0pO3ZhciBhPSJhdHRlbXB0Qm90aCI9PT1zLmludmVyc2lvbkF0dGVtcHRzfHwiaW52ZXJ0Rmlyc3QiPT09cy5pbnZlcnNpb25BdHRlbXB0cyxsPSJvbmx5SW52ZXJ0Ij09PXMuaW52ZXJzaW9uQXR0ZW1wdHN8fCJpbnZlcnRGaXJzdCI9PT1zLmludmVyc2lvbkF0dGVtcHRzLGk9dC5iaW5hcml6ZShvLGUscixhKSxCPWkuYmluYXJpemVkLGs9aS5pbnZlcnRlZCx1PW4obD9rOkIpO3JldHVybiB1fHwiYXR0ZW1wdEJvdGgiIT09cy5pbnZlcnNpb25BdHRlbXB0cyYmImludmVydEZpcnN0IiE9PXMuaW52ZXJzaW9uQXR0ZW1wdHN8fCh1PW4obD9COmspKSx1fWwuZGVmYXVsdD1sLGUuZGVmYXVsdD1sfSxmdW5jdGlvbihvLGUscil7InVzZSBzdHJpY3QiO09iamVjdC5kZWZpbmVQcm9wZXJ0eShlLCJfX2VzTW9kdWxlIix7dmFsdWU6ITB9KTt2YXIgdD1yKDApO2Z1bmN0aW9uIGMobyxlLHIpe3JldHVybiBvPGU/ZTpvPnI/cjpvfXZhciBzPWZ1bmN0aW9uKCl7ZnVuY3Rpb24gbyhvLGUpe3RoaXMud2lkdGg9byx0aGlzLmRhdGE9bmV3IFVpbnQ4Q2xhbXBlZEFycmF5KG8qZSl9cmV0dXJuIG8ucHJvdG90eXBlLmdldD1mdW5jdGlvbihvLGUpe3JldHVybiB0aGlzLmRhdGFbZSp0aGlzLndpZHRoK29dfSxvLnByb3RvdHlwZS5zZXQ9ZnVuY3Rpb24obyxlLHIpe3RoaXMuZGF0YVtlKnRoaXMud2lkdGgrb109cn0sb30oKTtlLmJpbmFyaXplPWZ1bmN0aW9uKG8sZSxyLGEpe2lmKG8ubGVuZ3RoIT09ZSpyKjQpdGhyb3cgbmV3IEVycm9yKCJNYWxmb3JtZWQgZGF0YSBwYXNzZWQgdG8gYmluYXJpemVyLiIpO2Zvcih2YXIgbj1uZXcgcyhlLHIpLGQ9MDtkPGU7ZCsrKWZvcih2YXIgbD0wO2w8cjtsKyspe3ZhciBpPW9bNCoobCplK2QpKzBdLEI9b1s0KihsKmUrZCkrMV0saz1vWzQqKGwqZStkKSsyXTtuLnNldChkLGwsLjIxMjYqaSsuNzE1MipCKy4wNzIyKmspfWZvcih2YXIgdT1NYXRoLmNlaWwoZS84KSxDPU1hdGguY2VpbChyLzgpLG09bmV3IHModSxDKSxmPTA7ZjxDO2YrKylmb3IodmFyIHc9MDt3PHU7dysrKXt2YXIgUD0wLHY9MS8wLGg9MDtmb3IobD0wO2w8ODtsKyspZm9yKGQ9MDtkPDg7ZCsrKXt2YXIgeT1uLmdldCg4KncrZCw4KmYrbCk7UCs9eSx2PU1hdGgubWluKHYseSksaD1NYXRoLm1heChoLHkpfXZhciBwPVAvTWF0aC5wb3coOCwyKTtpZihoLXY8PTI0JiYocD12LzIsZj4wJiZ3PjApKXt2YXIgYj0obS5nZXQodyxmLTEpKzIqbS5nZXQody0xLGYpK20uZ2V0KHctMSxmLTEpKS80O3Y8YiYmKHA9Yil9bS5zZXQodyxmLHApfXZhciBnPXQuQml0TWF0cml4LmNyZWF0ZUVtcHR5KGUscikseD1udWxsO2ZvcihhJiYoeD10LkJpdE1hdHJpeC5jcmVhdGVFbXB0eShlLHIpKSxmPTA7ZjxDO2YrKylmb3Iodz0wO3c8dTt3Kyspe2Zvcih2YXIgTT1jKHcsMix1LTMpLEw9YyhmLDIsQy0zKSxOPShQPTAsLTIpO048PTI7TisrKWZvcih2YXIgST0tMjtJPD0yO0krKylQKz1tLmdldChNK04sTCtJKTt2YXIgTz1QLzI1O2ZvcihOPTA7Tjw4O04rKylmb3IoST0wO0k8ODtJKyspe2Q9OCp3K04sbD04KmYrSTt2YXIgej1uLmdldChkLGwpO2cuc2V0KGQsbCx6PD1PKSxhJiZ4LnNldChkLGwsISh6PD1PKSl9fXJldHVybiBhP3tiaW5hcml6ZWQ6ZyxpbnZlcnRlZDp4fTp7YmluYXJpemVkOmd9fX0sZnVuY3Rpb24obyxlLHIpeyJ1c2Ugc3RyaWN0IjtPYmplY3QuZGVmaW5lUHJvcGVydHkoZSwiX19lc01vZHVsZSIse3ZhbHVlOiEwfSk7dmFyIHQ9cigwKSxjPXIoNikscz1yKDkpLGE9cigxMCk7ZnVuY3Rpb24gbihvLGUpe2Zvcih2YXIgcj1vXmUsdD0wO3I7KXQrKyxyJj1yLTE7cmV0dXJuIHR9ZnVuY3Rpb24gZChvLGUpe3JldHVybiBlPDwxfG99dmFyIGw9W3tiaXRzOjIxNTIyLGZvcm1hdEluZm86e2Vycm9yQ29ycmVjdGlvbkxldmVsOjEsZGF0YU1hc2s6MH19LHtiaXRzOjIwNzczLGZvcm1hdEluZm86e2Vycm9yQ29ycmVjdGlvbkxldmVsOjEsZGF0YU1hc2s6MX19LHtiaXRzOjI0MTg4LGZvcm1hdEluZm86e2Vycm9yQ29ycmVjdGlvbkxldmVsOjEsZGF0YU1hc2s6Mn19LHtiaXRzOjIzMzcxLGZvcm1hdEluZm86e2Vycm9yQ29ycmVjdGlvbkxldmVsOjEsZGF0YU1hc2s6M319LHtiaXRzOjE3OTEzLGZvcm1hdEluZm86e2Vycm9yQ29ycmVjdGlvbkxldmVsOjEsZGF0YU1hc2s6NH19LHtiaXRzOjE2NTkwLGZvcm1hdEluZm86e2Vycm9yQ29ycmVjdGlvbkxldmVsOjEsZGF0YU1hc2s6NX19LHtiaXRzOjIwMzc1LGZvcm1hdEluZm86e2Vycm9yQ29ycmVjdGlvbkxldmVsOjEsZGF0YU1hc2s6Nn19LHtiaXRzOjE5MTA0LGZvcm1hdEluZm86e2Vycm9yQ29ycmVjdGlvbkxldmVsOjEsZGF0YU1hc2s6N319LHtiaXRzOjMwNjYwLGZvcm1hdEluZm86e2Vycm9yQ29ycmVjdGlvbkxldmVsOjAsZGF0YU1hc2s6MH19LHtiaXRzOjI5NDI3LGZvcm1hdEluZm86e2Vycm9yQ29ycmVjdGlvbkxldmVsOjAsZGF0YU1hc2s6MX19LHtiaXRzOjMyMTcwLGZvcm1hdEluZm86e2Vycm9yQ29ycmVjdGlvbkxldmVsOjAsZGF0YU1hc2s6Mn19LHtiaXRzOjMwODc3LGZvcm1hdEluZm86e2Vycm9yQ29ycmVjdGlvbkxldmVsOjAsZGF0YU1hc2s6M319LHtiaXRzOjI2MTU5LGZvcm1hdEluZm86e2Vycm9yQ29ycmVjdGlvbkxldmVsOjAsZGF0YU1hc2s6NH19LHtiaXRzOjI1MzY4LGZvcm1hdEluZm86e2Vycm9yQ29ycmVjdGlvbkxldmVsOjAsZGF0YU1hc2s6NX19LHtiaXRzOjI3NzEzLGZvcm1hdEluZm86e2Vycm9yQ29ycmVjdGlvbkxldmVsOjAsZGF0YU1hc2s6Nn19LHtiaXRzOjI2OTk4LGZvcm1hdEluZm86e2Vycm9yQ29ycmVjdGlvbkxldmVsOjAsZGF0YU1hc2s6N319LHtiaXRzOjU3NjksZm9ybWF0SW5mbzp7ZXJyb3JDb3JyZWN0aW9uTGV2ZWw6MyxkYXRhTWFzazowfX0se2JpdHM6NTA1NCxmb3JtYXRJbmZvOntlcnJvckNvcnJlY3Rpb25MZXZlbDozLGRhdGFNYXNrOjF9fSx7Yml0czo3Mzk5LGZvcm1hdEluZm86e2Vycm9yQ29ycmVjdGlvbkxldmVsOjMsZGF0YU1hc2s6Mn19LHtiaXRzOjY2MDgsZm9ybWF0SW5mbzp7ZXJyb3JDb3JyZWN0aW9uTGV2ZWw6MyxkYXRhTWFzazozfX0se2JpdHM6MTg5MCxmb3JtYXRJbmZvOntlcnJvckNvcnJlY3Rpb25MZXZlbDozLGRhdGFNYXNrOjR9fSx7Yml0czo1OTcsZm9ybWF0SW5mbzp7ZXJyb3JDb3JyZWN0aW9uTGV2ZWw6MyxkYXRhTWFzazo1fX0se2JpdHM6MzM0MCxmb3JtYXRJbmZvOntlcnJvckNvcnJlY3Rpb25MZXZlbDozLGRhdGFNYXNrOjZ9fSx7Yml0czoyMTA3LGZvcm1hdEluZm86e2Vycm9yQ29ycmVjdGlvbkxldmVsOjMsZGF0YU1hc2s6N319LHtiaXRzOjEzNjYzLGZvcm1hdEluZm86e2Vycm9yQ29ycmVjdGlvbkxldmVsOjIsZGF0YU1hc2s6MH19LHtiaXRzOjEyMzkyLGZvcm1hdEluZm86e2Vycm9yQ29ycmVjdGlvbkxldmVsOjIsZGF0YU1hc2s6MX19LHtiaXRzOjE2MTc3LGZvcm1hdEluZm86e2Vycm9yQ29ycmVjdGlvbkxldmVsOjIsZGF0YU1hc2s6Mn19LHtiaXRzOjE0ODU0LGZvcm1hdEluZm86e2Vycm9yQ29ycmVjdGlvbkxldmVsOjIsZGF0YU1hc2s6M319LHtiaXRzOjkzOTYsZm9ybWF0SW5mbzp7ZXJyb3JDb3JyZWN0aW9uTGV2ZWw6MixkYXRhTWFzazo0fX0se2JpdHM6ODU3OSxmb3JtYXRJbmZvOntlcnJvckNvcnJlY3Rpb25MZXZlbDoyLGRhdGFNYXNrOjV9fSx7Yml0czoxMTk5NCxmb3JtYXRJbmZvOntlcnJvckNvcnJlY3Rpb25MZXZlbDoyLGRhdGFNYXNrOjZ9fSx7Yml0czoxMTI0NSxmb3JtYXRJbmZvOntlcnJvckNvcnJlY3Rpb25MZXZlbDoyLGRhdGFNYXNrOjd9fV0saT1bZnVuY3Rpb24obyl7cmV0dXJuKG8ueStvLngpJTI9PTB9LGZ1bmN0aW9uKG8pe3JldHVybiBvLnklMj09MH0sZnVuY3Rpb24obyl7cmV0dXJuIG8ueCUzPT0wfSxmdW5jdGlvbihvKXtyZXR1cm4oby55K28ueCklMz09MH0sZnVuY3Rpb24obyl7cmV0dXJuKE1hdGguZmxvb3Ioby55LzIpK01hdGguZmxvb3Ioby54LzMpKSUyPT0wfSxmdW5jdGlvbihvKXtyZXR1cm4gby54Km8ueSUyK28ueCpvLnklMz09MH0sZnVuY3Rpb24obyl7cmV0dXJuKG8ueSpvLnglMitvLnkqby54JTMpJTI9PTB9LGZ1bmN0aW9uKG8pe3JldHVybigoby55K28ueCklMitvLnkqby54JTMpJTI9PTB9XTtmdW5jdGlvbiBCKG8sZSxyKXtmb3IodmFyIGM9aVtyLmRhdGFNYXNrXSxzPW8uaGVpZ2h0LGE9ZnVuY3Rpb24obyl7dmFyIGU9MTcrNCpvLnZlcnNpb25OdW1iZXIscj10LkJpdE1hdHJpeC5jcmVhdGVFbXB0eShlLGUpO3Iuc2V0UmVnaW9uKDAsMCw5LDksITApLHIuc2V0UmVnaW9uKGUtOCwwLDgsOSwhMCksci5zZXRSZWdpb24oMCxlLTgsOSw4LCEwKTtmb3IodmFyIGM9MCxzPW8uYWxpZ25tZW50UGF0dGVybkNlbnRlcnM7YzxzLmxlbmd0aDtjKyspZm9yKHZhciBhPXNbY10sbj0wLGQ9by5hbGlnbm1lbnRQYXR0ZXJuQ2VudGVycztuPGQubGVuZ3RoO24rKyl7dmFyIGw9ZFtuXTs2PT09YSYmNj09PWx8fDY9PT1hJiZsPT09ZS03fHxhPT09ZS03JiY2PT09bHx8ci5zZXRSZWdpb24oYS0yLGwtMiw1LDUsITApfXJldHVybiByLnNldFJlZ2lvbig2LDksMSxlLTE3LCEwKSxyLnNldFJlZ2lvbig5LDYsZS0xNywxLCEwKSxvLnZlcnNpb25OdW1iZXI+NiYmKHIuc2V0UmVnaW9uKGUtMTEsMCwzLDYsITApLHIuc2V0UmVnaW9uKDAsZS0xMSw2LDMsITApKSxyfShlKSxuPVtdLGw9MCxCPTAsaz0hMCx1PXMtMTt1PjA7dS09Mil7Nj09PXUmJnUtLTtmb3IodmFyIEM9MDtDPHM7QysrKWZvcih2YXIgbT1rP3MtMS1DOkMsZj0wO2Y8MjtmKyspe3ZhciB3PXUtZjtpZighYS5nZXQodyxtKSl7QisrO3ZhciBQPW8uZ2V0KHcsbSk7Yyh7eTptLHg6d30pJiYoUD0hUCksbD1kKFAsbCksOD09PUImJihuLnB1c2gobCksQj0wLGw9MCl9fWs9IWt9cmV0dXJuIG59ZnVuY3Rpb24gayhvKXt2YXIgZT1mdW5jdGlvbihvKXt2YXIgZT1vLmhlaWdodCxyPU1hdGguZmxvb3IoKGUtMTcpLzQpO2lmKHI8PTYpcmV0dXJuIGEuVkVSU0lPTlNbci0xXTtmb3IodmFyIHQ9MCxjPTU7Yz49MDtjLS0pZm9yKHZhciBzPWUtOTtzPj1lLTExO3MtLSl0PWQoby5nZXQocyxjKSx0KTt2YXIgbD0wO2ZvcihzPTU7cz49MDtzLS0pZm9yKGM9ZS05O2M+PWUtMTE7Yy0tKWw9ZChvLmdldChzLGMpLGwpO2Zvcih2YXIgaSxCPTEvMCxrPTAsdT1hLlZFUlNJT05TO2s8dS5sZW5ndGg7aysrKXt2YXIgQz11W2tdO2lmKEMuaW5mb0JpdHM9PT10fHxDLmluZm9CaXRzPT09bClyZXR1cm4gQzt2YXIgbT1uKHQsQy5pbmZvQml0cyk7bTxCJiYoaT1DLEI9bSksKG09bihsLEMuaW5mb0JpdHMpKTxCJiYoaT1DLEI9bSl9cmV0dXJuIEI8PTM/aTp2b2lkIDB9KG8pO2lmKCFlKXJldHVybiBudWxsO3ZhciByPWZ1bmN0aW9uKG8pe2Zvcih2YXIgZT0wLHI9MDtyPD04O3IrKyk2IT09ciYmKGU9ZChvLmdldChyLDgpLGUpKTtmb3IodmFyIHQ9Nzt0Pj0wO3QtLSk2IT09dCYmKGU9ZChvLmdldCg4LHQpLGUpKTt2YXIgYz1vLmhlaWdodCxzPTA7Zm9yKHQ9Yy0xO3Q+PWMtNzt0LS0pcz1kKG8uZ2V0KDgsdCkscyk7Zm9yKHI9Yy04O3I8YztyKyspcz1kKG8uZ2V0KHIsOCkscyk7Zm9yKHZhciBhPTEvMCxpPW51bGwsQj0wLGs9bDtCPGsubGVuZ3RoO0IrKyl7dmFyIHU9a1tCXSxDPXUuYml0cyxtPXUuZm9ybWF0SW5mbztpZihDPT09ZXx8Qz09PXMpcmV0dXJuIG07dmFyIGY9bihlLEMpO2Y8YSYmKGk9bSxhPWYpLGUhPT1zJiYoZj1uKHMsQykpPGEmJihpPW0sYT1mKX1yZXR1cm4gYTw9Mz9pOm51bGx9KG8pO2lmKCFyKXJldHVybiBudWxsO3ZhciB0PWZ1bmN0aW9uKG8sZSxyKXt2YXIgdD1lLmVycm9yQ29ycmVjdGlvbkxldmVsc1tyXSxjPVtdLHM9MDtpZih0LmVjQmxvY2tzLmZvckVhY2goZnVuY3Rpb24obyl7Zm9yKHZhciBlPTA7ZTxvLm51bUJsb2NrcztlKyspYy5wdXNoKHtudW1EYXRhQ29kZXdvcmRzOm8uZGF0YUNvZGV3b3Jkc1BlckJsb2NrLGNvZGV3b3JkczpbXX0pLHMrPW8uZGF0YUNvZGV3b3Jkc1BlckJsb2NrK3QuZWNDb2Rld29yZHNQZXJCbG9ja30pLG8ubGVuZ3RoPHMpcmV0dXJuIG51bGw7bz1vLnNsaWNlKDAscyk7Zm9yKHZhciBhPXQuZWNCbG9ja3NbMF0uZGF0YUNvZGV3b3Jkc1BlckJsb2NrLG49MDtuPGE7bisrKWZvcih2YXIgZD0wLGw9YztkPGwubGVuZ3RoO2QrKylsW2RdLmNvZGV3b3Jkcy5wdXNoKG8uc2hpZnQoKSk7aWYodC5lY0Jsb2Nrcy5sZW5ndGg+MSl7dmFyIGk9dC5lY0Jsb2Nrc1swXS5udW1CbG9ja3MsQj10LmVjQmxvY2tzWzFdLm51bUJsb2Nrcztmb3Iobj0wO248QjtuKyspY1tpK25dLmNvZGV3b3Jkcy5wdXNoKG8uc2hpZnQoKSl9Zm9yKDtvLmxlbmd0aD4wOylmb3IodmFyIGs9MCx1PWM7azx1Lmxlbmd0aDtrKyspdVtrXS5jb2Rld29yZHMucHVzaChvLnNoaWZ0KCkpO3JldHVybiBjfShCKG8sZSxyKSxlLHIuZXJyb3JDb3JyZWN0aW9uTGV2ZWwpO2lmKCF0KXJldHVybiBudWxsO2Zvcih2YXIgaT10LnJlZHVjZShmdW5jdGlvbihvLGUpe3JldHVybiBvK2UubnVtRGF0YUNvZGV3b3Jkc30sMCksaz1uZXcgVWludDhDbGFtcGVkQXJyYXkoaSksdT0wLEM9MCxtPXQ7QzxtLmxlbmd0aDtDKyspe3ZhciBmPW1bQ10sdz1zLmRlY29kZShmLmNvZGV3b3JkcyxmLmNvZGV3b3Jkcy5sZW5ndGgtZi5udW1EYXRhQ29kZXdvcmRzKTtpZighdylyZXR1cm4gbnVsbDtmb3IodmFyIFA9MDtQPGYubnVtRGF0YUNvZGV3b3JkcztQKyspa1t1KytdPXdbUF19dHJ5e3JldHVybiBjLmRlY29kZShrLGUudmVyc2lvbk51bWJlcil9Y2F0Y2gobyl7cmV0dXJuIG51bGx9fWUuZGVjb2RlPWZ1bmN0aW9uKG8pe2lmKG51bGw9PW8pcmV0dXJuIG51bGw7dmFyIGU9ayhvKTtpZihlKXJldHVybiBlO2Zvcih2YXIgcj0wO3I8by53aWR0aDtyKyspZm9yKHZhciB0PXIrMTt0PG8uaGVpZ2h0O3QrKylvLmdldChyLHQpIT09by5nZXQodCxyKSYmKG8uc2V0KHIsdCwhby5nZXQocix0KSksby5zZXQodCxyLCFvLmdldCh0LHIpKSk7cmV0dXJuIGsobyl9fSxmdW5jdGlvbihvLGUscil7InVzZSBzdHJpY3QiO09iamVjdC5kZWZpbmVQcm9wZXJ0eShlLCJfX2VzTW9kdWxlIix7dmFsdWU6ITB9KTt2YXIgdCxjLHM9cig3KSxhPXIoOCk7ZnVuY3Rpb24gbihvLGUpe2Zvcih2YXIgcj1bXSx0PSIiLGM9WzEwLDEyLDE0XVtlXSxzPW8ucmVhZEJpdHMoYyk7cz49Mzspe2lmKChsPW8ucmVhZEJpdHMoMTApKT49MWUzKXRocm93IG5ldyBFcnJvcigiSW52YWxpZCBudW1lcmljIHZhbHVlIGFib3ZlIDk5OSIpO3ZhciBhPU1hdGguZmxvb3IobC8xMDApLG49TWF0aC5mbG9vcihsLzEwKSUxMCxkPWwlMTA7ci5wdXNoKDQ4K2EsNDgrbiw0OCtkKSx0Kz1hLnRvU3RyaW5nKCkrbi50b1N0cmluZygpK2QudG9TdHJpbmcoKSxzLT0zfWlmKDI9PT1zKXtpZigobD1vLnJlYWRCaXRzKDcpKT49MTAwKXRocm93IG5ldyBFcnJvcigiSW52YWxpZCBudW1lcmljIHZhbHVlIGFib3ZlIDk5Iik7YT1NYXRoLmZsb29yKGwvMTApLG49bCUxMDtyLnB1c2goNDgrYSw0OCtuKSx0Kz1hLnRvU3RyaW5nKCkrbi50b1N0cmluZygpfWVsc2UgaWYoMT09PXMpe3ZhciBsO2lmKChsPW8ucmVhZEJpdHMoNCkpPj0xMCl0aHJvdyBuZXcgRXJyb3IoIkludmFsaWQgbnVtZXJpYyB2YWx1ZSBhYm92ZSA5Iik7ci5wdXNoKDQ4K2wpLHQrPWwudG9TdHJpbmcoKX1yZXR1cm57Ynl0ZXM6cix0ZXh0OnR9fSFmdW5jdGlvbihvKXtvLk51bWVyaWM9Im51bWVyaWMiLG8uQWxwaGFudW1lcmljPSJhbHBoYW51bWVyaWMiLG8uQnl0ZT0iYnl0ZSIsby5LYW5qaT0ia2FuamkiLG8uRUNJPSJlY2kifSh0PWUuTW9kZXx8KGUuTW9kZT17fSkpLGZ1bmN0aW9uKG8pe29bby5UZXJtaW5hdG9yPTBdPSJUZXJtaW5hdG9yIixvW28uTnVtZXJpYz0xXT0iTnVtZXJpYyIsb1tvLkFscGhhbnVtZXJpYz0yXT0iQWxwaGFudW1lcmljIixvW28uQnl0ZT00XT0iQnl0ZSIsb1tvLkthbmppPThdPSJLYW5qaSIsb1tvLkVDST03XT0iRUNJIn0oY3x8KGM9e30pKTt2YXIgZD1bIjAiLCIxIiwiMiIsIjMiLCI0IiwiNSIsIjYiLCI3IiwiOCIsIjkiLCJBIiwiQiIsIkMiLCJEIiwiRSIsIkYiLCJHIiwiSCIsIkkiLCJKIiwiSyIsIkwiLCJNIiwiTiIsIk8iLCJQIiwiUSIsIlIiLCJTIiwiVCIsIlUiLCJWIiwiVyIsIlgiLCJZIiwiWiIsIiAiLCIkIiwiJSIsIioiLCIrIiwiLSIsIi4iLCIvIiwiOiJdO2Z1bmN0aW9uIGwobyxlKXtmb3IodmFyIHI9W10sdD0iIixjPVs5LDExLDEzXVtlXSxzPW8ucmVhZEJpdHMoYyk7cz49Mjspe3ZhciBhPW8ucmVhZEJpdHMoMTEpLG49TWF0aC5mbG9vcihhLzQ1KSxsPWElNDU7ci5wdXNoKGRbbl0uY2hhckNvZGVBdCgwKSxkW2xdLmNoYXJDb2RlQXQoMCkpLHQrPWRbbl0rZFtsXSxzLT0yfWlmKDE9PT1zKXtuPW8ucmVhZEJpdHMoNik7ci5wdXNoKGRbbl0uY2hhckNvZGVBdCgwKSksdCs9ZFtuXX1yZXR1cm57Ynl0ZXM6cix0ZXh0OnR9fWZ1bmN0aW9uIGkobyxlKXtmb3IodmFyIHI9W10sdD0iIixjPVs4LDE2LDE2XVtlXSxzPW8ucmVhZEJpdHMoYyksYT0wO2E8czthKyspe3ZhciBuPW8ucmVhZEJpdHMoOCk7ci5wdXNoKG4pfXRyeXt0Kz1kZWNvZGVVUklDb21wb25lbnQoci5tYXAoZnVuY3Rpb24obyl7cmV0dXJuIiUiKygiMCIrby50b1N0cmluZygxNikpLnN1YnN0cigtMil9KS5qb2luKCIiKSl9Y2F0Y2gobyl7fXJldHVybntieXRlczpyLHRleHQ6dH19ZnVuY3Rpb24gQihvLGUpe2Zvcih2YXIgcj1bXSx0PSIiLGM9WzgsMTAsMTJdW2VdLHM9by5yZWFkQml0cyhjKSxuPTA7bjxzO24rKyl7dmFyIGQ9by5yZWFkQml0cygxMyksbD1NYXRoLmZsb29yKGQvMTkyKTw8OHxkJTE5MjtsKz1sPDc5MzY/MzMwODg6NDk0NzIsci5wdXNoKGw+PjgsMjU1JmwpLHQrPVN0cmluZy5mcm9tQ2hhckNvZGUoYS5zaGlmdEpJU1RhYmxlW2xdKX1yZXR1cm57Ynl0ZXM6cix0ZXh0OnR9fWUuZGVjb2RlPWZ1bmN0aW9uKG8sZSl7Zm9yKHZhciByLGEsZCxrLHU9bmV3IHMuQml0U3RyZWFtKG8pLEM9ZTw9OT8wOmU8PTI2PzE6MixtPXt0ZXh0OiIiLGJ5dGVzOltdLGNodW5rczpbXSx2ZXJzaW9uOmV9O3UuYXZhaWxhYmxlKCk+PTQ7KXt2YXIgZj11LnJlYWRCaXRzKDQpO2lmKGY9PT1jLlRlcm1pbmF0b3IpcmV0dXJuIG07aWYoZj09PWMuRUNJKTA9PT11LnJlYWRCaXRzKDEpP20uY2h1bmtzLnB1c2goe3R5cGU6dC5FQ0ksYXNzaWdubWVudE51bWJlcjp1LnJlYWRCaXRzKDcpfSk6MD09PXUucmVhZEJpdHMoMSk/bS5jaHVua3MucHVzaCh7dHlwZTp0LkVDSSxhc3NpZ25tZW50TnVtYmVyOnUucmVhZEJpdHMoMTQpfSk6MD09PXUucmVhZEJpdHMoMSk/bS5jaHVua3MucHVzaCh7dHlwZTp0LkVDSSxhc3NpZ25tZW50TnVtYmVyOnUucmVhZEJpdHMoMjEpfSk6bS5jaHVua3MucHVzaCh7dHlwZTp0LkVDSSxhc3NpZ25tZW50TnVtYmVyOi0xfSk7ZWxzZSBpZihmPT09Yy5OdW1lcmljKXt2YXIgdz1uKHUsQyk7bS50ZXh0Kz13LnRleHQsKHI9bS5ieXRlcykucHVzaC5hcHBseShyLHcuYnl0ZXMpLG0uY2h1bmtzLnB1c2goe3R5cGU6dC5OdW1lcmljLHRleHQ6dy50ZXh0fSl9ZWxzZSBpZihmPT09Yy5BbHBoYW51bWVyaWMpe3ZhciBQPWwodSxDKTttLnRleHQrPVAudGV4dCwoYT1tLmJ5dGVzKS5wdXNoLmFwcGx5KGEsUC5ieXRlcyksbS5jaHVua3MucHVzaCh7dHlwZTp0LkFscGhhbnVtZXJpYyx0ZXh0OlAudGV4dH0pfWVsc2UgaWYoZj09PWMuQnl0ZSl7dmFyIHY9aSh1LEMpO20udGV4dCs9di50ZXh0LChkPW0uYnl0ZXMpLnB1c2guYXBwbHkoZCx2LmJ5dGVzKSxtLmNodW5rcy5wdXNoKHt0eXBlOnQuQnl0ZSxieXRlczp2LmJ5dGVzLHRleHQ6di50ZXh0fSl9ZWxzZSBpZihmPT09Yy5LYW5qaSl7dmFyIGg9Qih1LEMpO20udGV4dCs9aC50ZXh0LChrPW0uYnl0ZXMpLnB1c2guYXBwbHkoayxoLmJ5dGVzKSxtLmNodW5rcy5wdXNoKHt0eXBlOnQuS2FuamksYnl0ZXM6aC5ieXRlcyx0ZXh0OmgudGV4dH0pfX1pZigwPT09dS5hdmFpbGFibGUoKXx8MD09PXUucmVhZEJpdHModS5hdmFpbGFibGUoKSkpcmV0dXJuIG19fSxmdW5jdGlvbihvLGUscil7InVzZSBzdHJpY3QiO09iamVjdC5kZWZpbmVQcm9wZXJ0eShlLCJfX2VzTW9kdWxlIix7dmFsdWU6ITB9KTt2YXIgdD1mdW5jdGlvbigpe2Z1bmN0aW9uIG8obyl7dGhpcy5ieXRlT2Zmc2V0PTAsdGhpcy5iaXRPZmZzZXQ9MCx0aGlzLmJ5dGVzPW99cmV0dXJuIG8ucHJvdG90eXBlLnJlYWRCaXRzPWZ1bmN0aW9uKG8pe2lmKG88MXx8bz4zMnx8bz50aGlzLmF2YWlsYWJsZSgpKXRocm93IG5ldyBFcnJvcigiQ2Fubm90IHJlYWQgIitvLnRvU3RyaW5nKCkrIiBiaXRzIik7dmFyIGU9MDtpZih0aGlzLmJpdE9mZnNldD4wKXt2YXIgcj04LXRoaXMuYml0T2Zmc2V0LHQ9bzxyP286cixjPTI1NT4+OC10PDwocz1yLXQpO2U9KHRoaXMuYnl0ZXNbdGhpcy5ieXRlT2Zmc2V0XSZjKT4+cyxvLT10LHRoaXMuYml0T2Zmc2V0Kz10LDg9PT10aGlzLmJpdE9mZnNldCYmKHRoaXMuYml0T2Zmc2V0PTAsdGhpcy5ieXRlT2Zmc2V0KyspfWlmKG8+MCl7Zm9yKDtvPj04OyllPWU8PDh8MjU1JnRoaXMuYnl0ZXNbdGhpcy5ieXRlT2Zmc2V0XSx0aGlzLmJ5dGVPZmZzZXQrKyxvLT04O2lmKG8+MCl7dmFyIHM7Yz0yNTU+PihzPTgtbyk8PHM7ZT1lPDxvfCh0aGlzLmJ5dGVzW3RoaXMuYnl0ZU9mZnNldF0mYyk+PnMsdGhpcy5iaXRPZmZzZXQrPW99fXJldHVybiBlfSxvLnByb3RvdHlwZS5hdmFpbGFibGU9ZnVuY3Rpb24oKXtyZXR1cm4gOCoodGhpcy5ieXRlcy5sZW5ndGgtdGhpcy5ieXRlT2Zmc2V0KS10aGlzLmJpdE9mZnNldH0sb30oKTtlLkJpdFN0cmVhbT10fSxmdW5jdGlvbihvLGUscil7InVzZSBzdHJpY3QiO09iamVjdC5kZWZpbmVQcm9wZXJ0eShlLCJfX2VzTW9kdWxlIix7dmFsdWU6ITB9KSxlLnNoaWZ0SklTVGFibGU9ezMyOjMyLDMzOjMzLDM0OjM0LDM1OjM1LDM2OjM2LDM3OjM3LDM4OjM4LDM5OjM5LDQwOjQwLDQxOjQxLDQyOjQyLDQzOjQzLDQ0OjQ0LDQ1OjQ1LDQ2OjQ2LDQ3OjQ3LDQ4OjQ4LDQ5OjQ5LDUwOjUwLDUxOjUxLDUyOjUyLDUzOjUzLDU0OjU0LDU1OjU1LDU2OjU2LDU3OjU3LDU4OjU4LDU5OjU5LDYwOjYwLDYxOjYxLDYyOjYyLDYzOjYzLDY0OjY0LDY1OjY1LDY2OjY2LDY3OjY3LDY4OjY4LDY5OjY5LDcwOjcwLDcxOjcxLDcyOjcyLDczOjczLDc0Ojc0LDc1Ojc1LDc2Ojc2LDc3Ojc3LDc4Ojc4LDc5Ojc5LDgwOjgwLDgxOjgxLDgyOjgyLDgzOjgzLDg0Ojg0LDg1Ojg1LDg2Ojg2LDg3Ojg3LDg4Ojg4LDg5Ojg5LDkwOjkwLDkxOjkxLDkyOjE2NSw5Mzo5Myw5NDo5NCw5NTo5NSw5Njo5Niw5Nzo5Nyw5ODo5OCw5OTo5OSwxMDA6MTAwLDEwMToxMDEsMTAyOjEwMiwxMDM6MTAzLDEwNDoxMDQsMTA1OjEwNSwxMDY6MTA2LDEwNzoxMDcsMTA4OjEwOCwxMDk6MTA5LDExMDoxMTAsMTExOjExMSwxMTI6MTEyLDExMzoxMTMsMTE0OjExNCwxMTU6MTE1LDExNjoxMTYsMTE3OjExNywxMTg6MTE4LDExOToxMTksMTIwOjEyMCwxMjE6MTIxLDEyMjoxMjIsMTIzOjEyMywxMjQ6MTI0LDEyNToxMjUsMTI2OjgyNTQsMzMwODg6MTIyODgsMzMwODk6MTIyODksMzMwOTA6MTIyOTAsMzMwOTE6NjUyOTIsMzMwOTI6NjUyOTQsMzMwOTM6MTI1MzksMzMwOTQ6NjUzMDYsMzMwOTU6NjUzMDcsMzMwOTY6NjUzMTEsMzMwOTc6NjUyODEsMzMwOTg6MTI0NDMsMzMwOTk6MTI0NDQsMzMxMDA6MTgwLDMzMTAxOjY1MzQ0LDMzMTAyOjE2OCwzMzEwMzo2NTM0MiwzMzEwNDo2NTUwNywzMzEwNTo2NTM0MywzMzEwNjoxMjU0MSwzMzEwNzoxMjU0MiwzMzEwODoxMjQ0NSwzMzEwOToxMjQ0NiwzMzExMDoxMjI5MSwzMzExMToyMDE4OSwzMzExMjoxMjI5MywzMzExMzoxMjI5NCwzMzExNDoxMjI5NSwzMzExNToxMjU0MCwzMzExNjo4MjEzLDMzMTE3OjgyMDgsMzMxMTg6NjUyOTUsMzMxMTk6OTIsMzMxMjA6MTIzMTYsMzMxMjE6ODIxNCwzMzEyMjo2NTM3MiwzMzEyMzo4MjMwLDMzMTI0OjgyMjksMzMxMjU6ODIxNiwzMzEyNjo4MjE3LDMzMTI3OjgyMjAsMzMxMjg6ODIyMSwzMzEyOTo2NTI4OCwzMzEzMDo2NTI4OSwzMzEzMToxMjMwOCwzMzEzMjoxMjMwOSwzMzEzMzo2NTMzOSwzMzEzNDo2NTM0MSwzMzEzNTo2NTM3MSwzMzEzNjo2NTM3MywzMzEzNzoxMjI5NiwzMzEzODoxMjI5NywzMzEzOToxMjI5OCwzMzE0MDoxMjI5OSwzMzE0MToxMjMwMCwzMzE0MjoxMjMwMSwzMzE0MzoxMjMwMiwzMzE0NDoxMjMwMywzMzE0NToxMjMwNCwzMzE0NjoxMjMwNSwzMzE0Nzo2NTI5MSwzMzE0ODo4NzIyLDMzMTQ5OjE3NywzMzE1MDoyMTUsMzMxNTI6MjQ3LDMzMTUzOjY1MzA5LDMzMTU0Ojg4MDAsMzMxNTU6NjUzMDgsMzMxNTY6NjUzMTAsMzMxNTc6ODgwNiwzMzE1ODo4ODA3LDMzMTU5Ojg3MzQsMzMxNjA6ODc1NiwzMzE2MTo5Nzk0LDMzMTYyOjk3OTIsMzMxNjM6MTc2LDMzMTY0OjgyNDIsMzMxNjU6ODI0MywzMzE2Njo4NDUxLDMzMTY3OjY1NTA5LDMzMTY4OjY1Mjg0LDMzMTY5OjE2MiwzMzE3MDoxNjMsMzMxNzE6NjUyODUsMzMxNzI6NjUyODMsMzMxNzM6NjUyODYsMzMxNzQ6NjUyOTAsMzMxNzU6NjUzMTIsMzMxNzY6MTY3LDMzMTc3Ojk3MzQsMzMxNzg6OTczMywzMzE3OTo5Njc1LDMzMTgwOjk2NzksMzMxODE6OTY3OCwzMzE4Mjo5NjcxLDMzMTgzOjk2NzAsMzMxODQ6OTYzMywzMzE4NTo5NjMyLDMzMTg2Ojk2NTEsMzMxODc6OTY1MCwzMzE4ODo5NjYxLDMzMTg5Ojk2NjAsMzMxOTA6ODI1MSwzMzE5MToxMjMwNiwzMzE5Mjo4NTk0LDMzMTkzOjg1OTIsMzMxOTQ6ODU5MywzMzE5NTo4NTk1LDMzMTk2OjEyMzA3LDMzMjA4Ojg3MTIsMzMyMDk6ODcxNSwzMzIxMDo4ODM4LDMzMjExOjg4MzksMzMyMTI6ODgzNCwzMzIxMzo4ODM1LDMzMjE0Ojg3NDYsMzMyMTU6ODc0NSwzMzIyNDo4NzQzLDMzMjI1Ojg3NDQsMzMyMjY6MTcyLDMzMjI3Ojg2NTgsMzMyMjg6ODY2MCwzMzIyOTo4NzA0LDMzMjMwOjg3MDcsMzMyNDI6ODczNiwzMzI0Mzo4ODY5LDMzMjQ0Ojg5NzgsMzMyNDU6ODcwNiwzMzI0Njo4NzExLDMzMjQ3Ojg4MDEsMzMyNDg6ODc4NiwzMzI0OTo4ODEwLDMzMjUwOjg4MTEsMzMyNTE6ODczMCwzMzI1Mjo4NzY1LDMzMjUzOjg3MzMsMzMyNTQ6ODc1NywzMzI1NTo4NzQ3LDMzMjU2Ojg3NDgsMzMyNjQ6ODQ5MSwzMzI2NTo4MjQwLDMzMjY2Ojk4MzksMzMyNjc6OTgzNywzMzI2ODo5ODM0LDMzMjY5OjgyMjQsMzMyNzA6ODIyNSwzMzI3MToxODIsMzMyNzY6OTcxMSwzMzM1OTo2NTI5NiwzMzM2MDo2NTI5NywzMzM2MTo2NTI5OCwzMzM2Mjo2NTI5OSwzMzM2Mzo2NTMwMCwzMzM2NDo2NTMwMSwzMzM2NTo2NTMwMiwzMzM2Njo2NTMwMywzMzM2Nzo2NTMwNCwzMzM2ODo2NTMwNSwzMzM3Njo2NTMxMywzMzM3Nzo2NTMxNCwzMzM3ODo2NTMxNSwzMzM3OTo2NTMxNiwzMzM4MDo2NTMxNywzMzM4MTo2NTMxOCwzMzM4Mjo2NTMxOSwzMzM4Mzo2NTMyMCwzMzM4NDo2NTMyMSwzMzM4NTo2NTMyMiwzMzM4Njo2NTMyMywzMzM4Nzo2NTMyNCwzMzM4ODo2NTMyNSwzMzM4OTo2NTMyNiwzMzM5MDo2NTMyNywzMzM5MTo2NTMyOCwzMzM5Mjo2NTMyOSwzMzM5Mzo2NTMzMCwzMzM5NDo2NTMzMSwzMzM5NTo2NTMzMiwzMzM5Njo2NTMzMywzMzM5Nzo2NTMzNCwzMzM5ODo2NTMzNSwzMzM5OTo2NTMzNiwzMzQwMDo2NTMzNywzMzQwMTo2NTMzOCwzMzQwOTo2NTM0NSwzMzQxMDo2NTM0NiwzMzQxMTo2NTM0NywzMzQxMjo2NTM0OCwzMzQxMzo2NTM0OSwzMzQxNDo2NTM1MCwzMzQxNTo2NTM1MSwzMzQxNjo2NTM1MiwzMzQxNzo2NTM1MywzMzQxODo2NTM1NCwzMzQxOTo2NTM1NSwzMzQyMDo2NTM1NiwzMzQyMTo2NTM1NywzMzQyMjo2NTM1OCwzMzQyMzo2NTM1OSwzMzQyNDo2NTM2MCwzMzQyNTo2NTM2MSwzMzQyNjo2NTM2MiwzMzQyNzo2NTM2MywzMzQyODo2NTM2NCwzMzQyOTo2NTM2NSwzMzQzMDo2NTM2NiwzMzQzMTo2NTM2NywzMzQzMjo2NTM2OCwzMzQzMzo2NTM2OSwzMzQzNDo2NTM3MCwzMzQzOToxMjM1MywzMzQ0MDoxMjM1NCwzMzQ0MToxMjM1NSwzMzQ0MjoxMjM1NiwzMzQ0MzoxMjM1NywzMzQ0NDoxMjM1OCwzMzQ0NToxMjM1OSwzMzQ0NjoxMjM2MCwzMzQ0NzoxMjM2MSwzMzQ0ODoxMjM2MiwzMzQ0OToxMjM2MywzMzQ1MDoxMjM2NCwzMzQ1MToxMjM2NSwzMzQ1MjoxMjM2NiwzMzQ1MzoxMjM2NywzMzQ1NDoxMjM2OCwzMzQ1NToxMjM2OSwzMzQ1NjoxMjM3MCwzMzQ1NzoxMjM3MSwzMzQ1ODoxMjM3MiwzMzQ1OToxMjM3MywzMzQ2MDoxMjM3NCwzMzQ2MToxMjM3NSwzMzQ2MjoxMjM3NiwzMzQ2MzoxMjM3NywzMzQ2NDoxMjM3OCwzMzQ2NToxMjM3OSwzMzQ2NjoxMjM4MCwzMzQ2NzoxMjM4MSwzMzQ2ODoxMjM4MiwzMzQ2OToxMjM4MywzMzQ3MDoxMjM4NCwzMzQ3MToxMjM4NSwzMzQ3MjoxMjM4NiwzMzQ3MzoxMjM4NywzMzQ3NDoxMjM4OCwzMzQ3NToxMjM4OSwzMzQ3NjoxMjM5MCwzMzQ3NzoxMjM5MSwzMzQ3ODoxMjM5MiwzMzQ3OToxMjM5MywzMzQ4MDoxMjM5NCwzMzQ4MToxMjM5NSwzMzQ4MjoxMjM5NiwzMzQ4MzoxMjM5NywzMzQ4NDoxMjM5OCwzMzQ4NToxMjM5OSwzMzQ4NjoxMjQwMCwzMzQ4NzoxMjQwMSwzMzQ4ODoxMjQwMiwzMzQ4OToxMjQwMywzMzQ5MDoxMjQwNCwzMzQ5MToxMjQwNSwzMzQ5MjoxMjQwNiwzMzQ5MzoxMjQwNywzMzQ5NDoxMjQwOCwzMzQ5NToxMjQwOSwzMzQ5NjoxMjQxMCwzMzQ5NzoxMjQxMSwzMzQ5ODoxMjQxMiwzMzQ5OToxMjQxMywzMzUwMDoxMjQxNCwzMzUwMToxMjQxNSwzMzUwMjoxMjQxNiwzMzUwMzoxMjQxNywzMzUwNDoxMjQxOCwzMzUwNToxMjQxOSwzMzUwNjoxMjQyMCwzMzUwNzoxMjQyMSwzMzUwODoxMjQyMiwzMzUwOToxMjQyMywzMzUxMDoxMjQyNCwzMzUxMToxMjQyNSwzMzUxMjoxMjQyNiwzMzUxMzoxMjQyNywzMzUxNDoxMjQyOCwzMzUxNToxMjQyOSwzMzUxNjoxMjQzMCwzMzUxNzoxMjQzMSwzMzUxODoxMjQzMiwzMzUxOToxMjQzMywzMzUyMDoxMjQzNCwzMzUyMToxMjQzNSwzMzYwMDoxMjQ0OSwzMzYwMToxMjQ1MCwzMzYwMjoxMjQ1MSwzMzYwMzoxMjQ1MiwzMzYwNDoxMjQ1MywzMzYwNToxMjQ1NCwzMzYwNjoxMjQ1NSwzMzYwNzoxMjQ1NiwzMzYwODoxMjQ1NywzMzYwOToxMjQ1OCwzMzYxMDoxMjQ1OSwzMzYxMToxMjQ2MCwzMzYxMjoxMjQ2MSwzMzYxMzoxMjQ2MiwzMzYxNDoxMjQ2MywzMzYxNToxMjQ2NCwzMzYxNjoxMjQ2NSwzMzYxNzoxMjQ2NiwzMzYxODoxMjQ2NywzMzYxOToxMjQ2OCwzMzYyMDoxMjQ2OSwzMzYyMToxMjQ3MCwzMzYyMjoxMjQ3MSwzMzYyMzoxMjQ3MiwzMzYyNDoxMjQ3MywzMzYyNToxMjQ3NCwzMzYyNjoxMjQ3NSwzMzYyNzoxMjQ3NiwzMzYyODoxMjQ3NywzMzYyOToxMjQ3OCwzMzYzMDoxMjQ3OSwzMzYzMToxMjQ4MCwzMzYzMjoxMjQ4MSwzMzYzMzoxMjQ4MiwzMzYzNDoxMjQ4MywzMzYzNToxMjQ4NCwzMzYzNjoxMjQ4NSwzMzYzNzoxMjQ4NiwzMzYzODoxMjQ4NywzMzYzOToxMjQ4OCwzMzY0MDoxMjQ4OSwzMzY0MToxMjQ5MCwzMzY0MjoxMjQ5MSwzMzY0MzoxMjQ5MiwzMzY0NDoxMjQ5MywzMzY0NToxMjQ5NCwzMzY0NjoxMjQ5NSwzMzY0NzoxMjQ5NiwzMzY0ODoxMjQ5NywzMzY0OToxMjQ5OCwzMzY1MDoxMjQ5OSwzMzY1MToxMjUwMCwzMzY1MjoxMjUwMSwzMzY1MzoxMjUwMiwzMzY1NDoxMjUwMywzMzY1NToxMjUwNCwzMzY1NjoxMjUwNSwzMzY1NzoxMjUwNiwzMzY1ODoxMjUwNywzMzY1OToxMjUwOCwzMzY2MDoxMjUwOSwzMzY2MToxMjUxMCwzMzY2MjoxMjUxMSwzMzY2NDoxMjUxMiwzMzY2NToxMjUxMywzMzY2NjoxMjUxNCwzMzY2NzoxMjUxNSwzMzY2ODoxMjUxNiwzMzY2OToxMjUxNywzMzY3MDoxMjUxOCwzMzY3MToxMjUxOSwzMzY3MjoxMjUyMCwzMzY3MzoxMjUyMSwzMzY3NDoxMjUyMiwzMzY3NToxMjUyMywzMzY3NjoxMjUyNCwzMzY3NzoxMjUyNSwzMzY3ODoxMjUyNiwzMzY3OToxMjUyNywzMzY4MDoxMjUyOCwzMzY4MToxMjUyOSwzMzY4MjoxMjUzMCwzMzY4MzoxMjUzMSwzMzY4NDoxMjUzMiwzMzY4NToxMjUzMywzMzY4NjoxMjUzNCwzMzY5NTo5MTMsMzM2OTY6OTE0LDMzNjk3OjkxNSwzMzY5ODo5MTYsMzM2OTk6OTE3LDMzNzAwOjkxOCwzMzcwMTo5MTksMzM3MDI6OTIwLDMzNzAzOjkyMSwzMzcwNDo5MjIsMzM3MDU6OTIzLDMzNzA2OjkyNCwzMzcwNzo5MjUsMzM3MDg6OTI2LDMzNzA5OjkyNywzMzcxMDo5MjgsMzM3MTE6OTI5LDMzNzEyOjkzMSwzMzcxMzo5MzIsMzM3MTQ6OTMzLDMzNzE1OjkzNCwzMzcxNjo5MzUsMzM3MTc6OTM2LDMzNzE4OjkzNywzMzcyNzo5NDUsMzM3Mjg6OTQ2LDMzNzI5Ojk0NywzMzczMDo5NDgsMzM3MzE6OTQ5LDMzNzMyOjk1MCwzMzczMzo5NTEsMzM3MzQ6OTUyLDMzNzM1Ojk1MywzMzczNjo5NTQsMzM3Mzc6OTU1LDMzNzM4Ojk1NiwzMzczOTo5NTcsMzM3NDA6OTU4LDMzNzQxOjk1OSwzMzc0Mjo5NjAsMzM3NDM6OTYxLDMzNzQ0Ojk2MywzMzc0NTo5NjQsMzM3NDY6OTY1LDMzNzQ3Ojk2NiwzMzc0ODo5NjcsMzM3NDk6OTY4LDMzNzUwOjk2OSwzMzg1NjoxMDQwLDMzODU3OjEwNDEsMzM4NTg6MTA0MiwzMzg1OToxMDQzLDMzODYwOjEwNDQsMzM4NjE6MTA0NSwzMzg2MjoxMDI1LDMzODYzOjEwNDYsMzM4NjQ6MTA0NywzMzg2NToxMDQ4LDMzODY2OjEwNDksMzM4Njc6MTA1MCwzMzg2ODoxMDUxLDMzODY5OjEwNTIsMzM4NzA6MTA1MywzMzg3MToxMDU0LDMzODcyOjEwNTUsMzM4NzM6MTA1NiwzMzg3NDoxMDU3LDMzODc1OjEwNTgsMzM4NzY6MTA1OSwzMzg3NzoxMDYwLDMzODc4OjEwNjEsMzM4Nzk6MTA2MiwzMzg4MDoxMDYzLDMzODgxOjEwNjQsMzM4ODI6MTA2NSwzMzg4MzoxMDY2LDMzODg0OjEwNjcsMzM4ODU6MTA2OCwzMzg4NjoxMDY5LDMzODg3OjEwNzAsMzM4ODg6MTA3MSwzMzkwNDoxMDcyLDMzOTA1OjEwNzMsMzM5MDY6MTA3NCwzMzkwNzoxMDc1LDMzOTA4OjEwNzYsMzM5MDk6MTA3NywzMzkxMDoxMTA1LDMzOTExOjEwNzgsMzM5MTI6MTA3OSwzMzkxMzoxMDgwLDMzOTE0OjEwODEsMzM5MTU6MTA4MiwzMzkxNjoxMDgzLDMzOTE3OjEwODQsMzM5MTg6MTA4NSwzMzkyMDoxMDg2LDMzOTIxOjEwODcsMzM5MjI6MTA4OCwzMzkyMzoxMDg5LDMzOTI0OjEwOTAsMzM5MjU6MTA5MSwzMzkyNjoxMDkyLDMzOTI3OjEwOTMsMzM5Mjg6MTA5NCwzMzkyOToxMDk1LDMzOTMwOjEwOTYsMzM5MzE6MTA5NywzMzkzMjoxMDk4LDMzOTMzOjEwOTksMzM5MzQ6MTEwMCwzMzkzNToxMTAxLDMzOTM2OjExMDIsMzM5Mzc6MTEwMywzMzk1MTo5NDcyLDMzOTUyOjk0NzQsMzM5NTM6OTQ4NCwzMzk1NDo5NDg4LDMzOTU1Ojk0OTYsMzM5NTY6OTQ5MiwzMzk1Nzo5NTAwLDMzOTU4Ojk1MTYsMzM5NTk6OTUwOCwzMzk2MDo5NTI0LDMzOTYxOjk1MzIsMzM5NjI6OTQ3MywzMzk2Mzo5NDc1LDMzOTY0Ojk0ODcsMzM5NjU6OTQ5MSwzMzk2Njo5NDk5LDMzOTY3Ojk0OTUsMzM5Njg6OTUwNywzMzk2OTo5NTIzLDMzOTcwOjk1MTUsMzM5NzE6OTUzMSwzMzk3Mjo5NTQ3LDMzOTczOjk1MDQsMzM5NzQ6OTUxOSwzMzk3NTo5NTEyLDMzOTc2Ojk1MjcsMzM5Nzc6OTUzNSwzMzk3ODo5NTAxLDMzOTc5Ojk1MjAsMzM5ODA6OTUwOSwzMzk4MTo5NTI4LDMzOTgyOjk1MzgsMzQ5NzU6MjAxMjQsMzQ5NzY6MjE3ODIsMzQ5Nzc6MjMwNDMsMzQ5Nzg6Mzg0NjMsMzQ5Nzk6MjE2OTYsMzQ5ODA6MjQ4NTksMzQ5ODE6MjUzODQsMzQ5ODI6MjMwMzAsMzQ5ODM6MzY4OTgsMzQ5ODQ6MzM5MDksMzQ5ODU6MzM1NjQsMzQ5ODY6MzEzMTIsMzQ5ODc6MjQ3NDYsMzQ5ODg6MjU1NjksMzQ5ODk6MjgxOTcsMzQ5OTA6MjYwOTMsMzQ5OTE6MzM4OTQsMzQ5OTI6MzM0NDYsMzQ5OTM6Mzk5MjUsMzQ5OTQ6MjY3NzEsMzQ5OTU6MjIzMTEsMzQ5OTY6MjYwMTcsMzQ5OTc6MjUyMDEsMzQ5OTg6MjM0NTEsMzQ5OTk6MjI5OTIsMzVlMzozNDQyNywzNTAwMTozOTE1NiwzNTAwMjozMjA5OCwzNTAwMzozMjE5MCwzNTAwNDozOTgyMiwzNTAwNToyNTExMCwzNTAwNjozMTkwMywzNTAwNzozNDk5OSwzNTAwODoyMzQzMywzNTAwOToyNDI0NSwzNTAxMDoyNTM1MywzNTAxMToyNjI2MywzNTAxMjoyNjY5NiwzNTAxMzozODM0MywzNTAxNDozODc5NywzNTAxNToyNjQ0NywzNTAxNjoyMDE5NywzNTAxNzoyMDIzNCwzNTAxODoyMDMwMSwzNTAxOToyMDM4MSwzNTAyMDoyMDU1MywzNTAyMToyMjI1OCwzNTAyMjoyMjgzOSwzNTAyMzoyMjk5NiwzNTAyNDoyMzA0MSwzNTAyNToyMzU2MSwzNTAyNjoyNDc5OSwzNTAyNzoyNDg0NywzNTAyODoyNDk0NCwzNTAyOToyNjEzMSwzNTAzMDoyNjg4NSwzNTAzMToyODg1OCwzNTAzMjozMDAzMSwzNTAzMzozMDA2NCwzNTAzNDozMTIyNywzNTAzNTozMjE3MywzNTAzNjozMjIzOSwzNTAzNzozMjk2MywzNTAzODozMzgwNiwzNTAzOTozNDkxNSwzNTA0MDozNTU4NiwzNTA0MTozNjk0OSwzNTA0MjozNjk4NiwzNTA0MzoyMTMwNywzNTA0NDoyMDExNywzNTA0NToyMDEzMywzNTA0NjoyMjQ5NSwzNTA0NzozMjk0NiwzNTA0ODozNzA1NywzNTA0OTozMDk1OSwzNTA1MDoxOTk2OCwzNTA1MToyMjc2OSwzNTA1MjoyODMyMiwzNTA1MzozNjkyMCwzNTA1NDozMTI4MiwzNTA1NTozMzU3NiwzNTA1NjozMzQxOSwzNTA1NzozOTk4MywzNTA1ODoyMDgwMSwzNTA1OToyMTM2MCwzNTA2MDoyMTY5MywzNTA2MToyMTcyOSwzNTA2MjoyMjI0MCwzNTA2MzoyMzAzNSwzNTA2NDoyNDM0MSwzNTA2NTozOTE1NCwzNTA2NjoyODEzOSwzNTA2NzozMjk5NiwzNTA2ODozNDA5MywzNTEzNjozODQ5OCwzNTEzNzozODUxMiwzNTEzODozODU2MCwzNTEzOTozODkwNywzNTE0MDoyMTUxNSwzNTE0MToyMTQ5MSwzNTE0MjoyMzQzMSwzNTE0MzoyODg3OSwzNTE0NDozMjcwMSwzNTE0NTozNjgwMiwzNTE0NjozODYzMiwzNTE0NzoyMTM1OSwzNTE0ODo0MDI4NCwzNTE0OTozMTQxOCwzNTE1MDoxOTk4NSwzNTE1MTozMDg2NywzNTE1MjozMzI3NiwzNTE1MzoyODE5OCwzNTE1NDoyMjA0MCwzNTE1NToyMTc2NCwzNTE1NjoyNzQyMSwzNTE1NzozNDA3NCwzNTE1ODozOTk5NSwzNTE1OToyMzAxMywzNTE2MDoyMTQxNywzNTE2MToyODAwNiwzNTE2MjoyOTkxNiwzNTE2MzozODI4NywzNTE2NDoyMjA4MiwzNTE2NToyMDExMywzNTE2NjozNjkzOSwzNTE2NzozODY0MiwzNTE2ODozMzYxNSwzNTE2OTozOTE4MCwzNTE3MDoyMTQ3MywzNTE3MToyMTk0MiwzNTE3MjoyMzM0NCwzNTE3MzoyNDQzMywzNTE3NDoyNjE0NCwzNTE3NToyNjM1NSwzNTE3NjoyNjYyOCwzNTE3NzoyNzcwNCwzNTE3ODoyNzg5MSwzNTE3OToyNzk0NSwzNTE4MDoyOTc4NywzNTE4MTozMDQwOCwzNTE4MjozMTMxMCwzNTE4MzozODk2NCwzNTE4NDozMzUyMSwzNTE4NTozNDkwNywzNTE4NjozNTQyNCwzNTE4NzozNzYxMywzNTE4ODoyODA4MiwzNTE4OTozMDEyMywzNTE5MDozMDQxMCwzNTE5MTozOTM2NSwzNTE5MjoyNDc0MiwzNTE5MzozNTU4NSwzNTE5NDozNjIzNCwzNTE5NTozODMyMiwzNTE5NjoyNzAyMiwzNTE5NzoyMTQyMSwzNTE5ODoyMDg3MCwzNTIwMDoyMjI5MCwzNTIwMToyMjU3NiwzNTIwMjoyMjg1MiwzNTIwMzoyMzQ3NiwzNTIwNDoyNDMxMCwzNTIwNToyNDYxNiwzNTIwNjoyNTUxMywzNTIwNzoyNTU4OCwzNTIwODoyNzgzOSwzNTIwOToyODQzNiwzNTIxMDoyODgxNCwzNTIxMToyODk0OCwzNTIxMjoyOTAxNywzNTIxMzoyOTE0MSwzNTIxNDoyOTUwMywzNTIxNTozMjI1NywzNTIxNjozMzM5OCwzNTIxNzozMzQ4OSwzNTIxODozNDE5OSwzNTIxOTozNjk2MCwzNTIyMDozNzQ2NywzNTIyMTo0MDIxOSwzNTIyMjoyMjYzMywzNTIyMzoyNjA0NCwzNTIyNDoyNzczOCwzNTIyNToyOTk4OSwzNTIyNjoyMDk4NSwzNTIyNzoyMjgzMCwzNTIyODoyMjg4NSwzNTIyOToyNDQ0OCwzNTIzMDoyNDU0MCwzNTIzMToyNTI3NiwzNTIzMjoyNjEwNiwzNTIzMzoyNzE3OCwzNTIzNDoyNzQzMSwzNTIzNToyNzU3MiwzNTIzNjoyOTU3OSwzNTIzNzozMjcwNSwzNTIzODozNTE1OCwzNTIzOTo0MDIzNiwzNTI0MDo0MDIwNiwzNTI0MTo0MDY0NCwzNTI0MjoyMzcxMywzNTI0MzoyNzc5OCwzNTI0NDozMzY1OSwzNTI0NToyMDc0MCwzNTI0NjoyMzYyNywzNTI0NzoyNTAxNCwzNTI0ODozMzIyMiwzNTI0OToyNjc0MiwzNTI1MDoyOTI4MSwzNTI1MToyMDA1NywzNTI1MjoyMDQ3NCwzNTI1MzoyMTM2OCwzNTI1NDoyNDY4MSwzNTI1NToyODIwMSwzNTI1NjozMTMxMSwzNTI1NzozODg5OSwzNTI1ODoxOTk3OSwzNTI1OToyMTI3MCwzNTI2MDoyMDIwNiwzNTI2MToyMDMwOSwzNTI2MjoyMDI4NSwzNTI2MzoyMDM4NSwzNTI2NDoyMDMzOSwzNTI2NToyMTE1MiwzNTI2NjoyMTQ4NywzNTI2NzoyMjAyNSwzNTI2ODoyMjc5OSwzNTI2OToyMzIzMywzNTI3MDoyMzQ3OCwzNTI3MToyMzUyMSwzNTI3MjozMTE4NSwzNTI3MzoyNjI0NywzNTI3NDoyNjUyNCwzNTI3NToyNjU1MCwzNTI3NjoyNzQ2OCwzNTI3NzoyNzgyNywzNTI3ODoyODc3OSwzNTI3OToyOTYzNCwzNTI4MDozMTExNywzNTI4MTozMTE2NiwzNTI4MjozMTI5MiwzNTI4MzozMTYyMywzNTI4NDozMzQ1NywzNTI4NTozMzQ5OSwzNTI4NjozMzU0MCwzNTI4NzozMzY1NSwzNTI4ODozMzc3NSwzNTI4OTozMzc0NywzNTI5MDozNDY2MiwzNTI5MTozNTUwNiwzNTI5MjoyMjA1NywzNTI5MzozNjAwOCwzNTI5NDozNjgzOCwzNTI5NTozNjk0MiwzNTI5NjozODY4NiwzNTI5NzozNDQ0MiwzNTI5ODoyMDQyMCwzNTI5OToyMzc4NCwzNTMwMDoyNTEwNSwzNTMwMToyOTI3MywzNTMwMjozMDAxMSwzNTMwMzozMzI1MywzNTMwNDozMzQ2OSwzNTMwNTozNDU1OCwzNTMwNjozNjAzMiwzNTMwNzozODU5NywzNTMwODozOTE4NywzNTMwOTozOTM4MSwzNTMxMDoyMDE3MSwzNTMxMToyMDI1MCwzNTMxMjozNTI5OSwzNTMxMzoyMjIzOCwzNTMxNDoyMjYwMiwzNTMxNToyMjczMCwzNTMxNjoyNDMxNSwzNTMxNzoyNDU1NSwzNTMxODoyNDYxOCwzNTMxOToyNDcyNCwzNTMyMDoyNDY3NCwzNTMyMToyNTA0MCwzNTMyMjoyNTEwNiwzNTMyMzoyNTI5NiwzNTMyNDoyNTkxMywzNTM5MjozOTc0NSwzNTM5MzoyNjIxNCwzNTM5NDoyNjgwMCwzNTM5NToyODAyMywzNTM5NjoyODc4NCwzNTM5NzozMDAyOCwzNTM5ODozMDM0MiwzNTM5OTozMjExNywzNTQwMDozMzQ0NSwzNTQwMTozNDgwOSwzNTQwMjozODI4MywzNTQwMzozODU0MiwzNTQwNDozNTk5NywzNTQwNToyMDk3NywzNTQwNjoyMTE4MiwzNTQwNzoyMjgwNiwzNTQwODoyMTY4MywzNTQwOToyMzQ3NSwzNTQxMDoyMzgzMCwzNTQxMToyNDkzNiwzNTQxMjoyNzAxMCwzNTQxMzoyODA3OSwzNTQxNDozMDg2MSwzNTQxNTozMzk5NSwzNTQxNjozNDkwMywzNTQxNzozNTQ0MiwzNTQxODozNzc5OSwzNTQxOTozOTYwOCwzNTQyMDoyODAxMiwzNTQyMTozOTMzNiwzNTQyMjozNDUyMSwzNTQyMzoyMjQzNSwzNTQyNDoyNjYyMywzNTQyNTozNDUxMCwzNTQyNjozNzM5MCwzNTQyNzoyMTEyMywzNTQyODoyMjE1MSwzNTQyOToyMTUwOCwzNTQzMDoyNDI3NSwzNTQzMToyNTMxMywzNTQzMjoyNTc4NSwzNTQzMzoyNjY4NCwzNTQzNDoyNjY4MCwzNTQzNToyNzU3OSwzNTQzNjoyOTU1NCwzNTQzNzozMDkwNiwzNTQzODozMTMzOSwzNTQzOTozNTIyNiwzNTQ0MDozNTI4MiwzNTQ0MTozNjIwMywzNTQ0MjozNjYxMSwzNTQ0MzozNzEwMSwzNTQ0NDozODMwNywzNTQ0NTozODU0OCwzNTQ0NjozODc2MSwzNTQ0NzoyMzM5OCwzNTQ0ODoyMzczMSwzNTQ0OToyNzAwNSwzNTQ1MDozODk4OSwzNTQ1MTozODk5MCwzNTQ1MjoyNTQ5OSwzNTQ1MzozMTUyMCwzNTQ1NDoyNzE3OSwzNTQ1NjoyNzI2MywzNTQ1NzoyNjgwNiwzNTQ1ODozOTk0OSwzNTQ1OToyODUxMSwzNTQ2MDoyMTEwNiwzNTQ2MToyMTkxNywzNTQ2MjoyNDY4OCwzNTQ2MzoyNTMyNCwzNTQ2NDoyNzk2MywzNTQ2NToyODE2NywzNTQ2NjoyODM2OSwzNTQ2NzozMzg4MywzNTQ2ODozNTA4OCwzNTQ2OTozNjY3NiwzNTQ3MDoxOTk4OCwzNTQ3MTozOTk5MywzNTQ3MjoyMTQ5NCwzNTQ3MzoyNjkwNywzNTQ3NDoyNzE5NCwzNTQ3NTozODc4OCwzNTQ3NjoyNjY2NiwzNTQ3NzoyMDgyOCwzNTQ3ODozMTQyNywzNTQ3OTozMzk3MCwzNTQ4MDozNzM0MCwzNTQ4MTozNzc3MiwzNTQ4MjoyMjEwNywzNTQ4Mzo0MDIzMiwzNTQ4NDoyNjY1OCwzNTQ4NTozMzU0MSwzNTQ4NjozMzg0MSwzNTQ4NzozMTkwOSwzNTQ4ODoyMWUzLDM1NDg5OjMzNDc3LDM1NDkwOjI5OTI2LDM1NDkxOjIwMDk0LDM1NDkyOjIwMzU1LDM1NDkzOjIwODk2LDM1NDk0OjIzNTA2LDM1NDk1OjIxMDAyLDM1NDk2OjIxMjA4LDM1NDk3OjIxMjIzLDM1NDk4OjI0MDU5LDM1NDk5OjIxOTE0LDM1NTAwOjIyNTcwLDM1NTAxOjIzMDE0LDM1NTAyOjIzNDM2LDM1NTAzOjIzNDQ4LDM1NTA0OjIzNTE1LDM1NTA1OjI0MTc4LDM1NTA2OjI0MTg1LDM1NTA3OjI0NzM5LDM1NTA4OjI0ODYzLDM1NTA5OjI0OTMxLDM1NTEwOjI1MDIyLDM1NTExOjI1NTYzLDM1NTEyOjI1OTU0LDM1NTEzOjI2NTc3LDM1NTE0OjI2NzA3LDM1NTE1OjI2ODc0LDM1NTE2OjI3NDU0LDM1NTE3OjI3NDc1LDM1NTE4OjI3NzM1LDM1NTE5OjI4NDUwLDM1NTIwOjI4NTY3LDM1NTIxOjI4NDg1LDM1NTIyOjI5ODcyLDM1NTIzOjI5OTc2LDM1NTI0OjMwNDM1LDM1NTI1OjMwNDc1LDM1NTI2OjMxNDg3LDM1NTI3OjMxNjQ5LDM1NTI4OjMxNzc3LDM1NTI5OjMyMjMzLDM1NTMwOjMyNTY2LDM1NTMxOjMyNzUyLDM1NTMyOjMyOTI1LDM1NTMzOjMzMzgyLDM1NTM0OjMzNjk0LDM1NTM1OjM1MjUxLDM1NTM2OjM1NTMyLDM1NTM3OjM2MDExLDM1NTM4OjM2OTk2LDM1NTM5OjM3OTY5LDM1NTQwOjM4MjkxLDM1NTQxOjM4Mjg5LDM1NTQyOjM4MzA2LDM1NTQzOjM4NTAxLDM1NTQ0OjM4ODY3LDM1NTQ1OjM5MjA4LDM1NTQ2OjMzMzA0LDM1NTQ3OjIwMDI0LDM1NTQ4OjIxNTQ3LDM1NTQ5OjIzNzM2LDM1NTUwOjI0MDEyLDM1NTUxOjI5NjA5LDM1NTUyOjMwMjg0LDM1NTUzOjMwNTI0LDM1NTU0OjIzNzIxLDM1NTU1OjMyNzQ3LDM1NTU2OjM2MTA3LDM1NTU3OjM4NTkzLDM1NTU4OjM4OTI5LDM1NTU5OjM4OTk2LDM1NTYwOjM5ZTMsMzU1NjE6MjAyMjUsMzU1NjI6MjAyMzgsMzU1NjM6MjEzNjEsMzU1NjQ6MjE5MTYsMzU1NjU6MjIxMjAsMzU1NjY6MjI1MjIsMzU1Njc6MjI4NTUsMzU1Njg6MjMzMDUsMzU1Njk6MjM0OTIsMzU1NzA6MjM2OTYsMzU1NzE6MjQwNzYsMzU1NzI6MjQxOTAsMzU1NzM6MjQ1MjQsMzU1NzQ6MjU1ODIsMzU1NzU6MjY0MjYsMzU1NzY6MjYwNzEsMzU1Nzc6MjYwODIsMzU1Nzg6MjYzOTksMzU1Nzk6MjY4MjcsMzU1ODA6MjY4MjAsMzU2NDg6MjcyMzEsMzU2NDk6MjQxMTIsMzU2NTA6Mjc1ODksMzU2NTE6Mjc2NzEsMzU2NTI6Mjc3NzMsMzU2NTM6MzAwNzksMzU2NTQ6MzEwNDgsMzU2NTU6MjMzOTUsMzU2NTY6MzEyMzIsMzU2NTc6MzJlMywzNTY1ODoyNDUwOSwzNTY1OTozNTIxNSwzNTY2MDozNTM1MiwzNTY2MTozNjAyMCwzNTY2MjozNjIxNSwzNTY2MzozNjU1NiwzNTY2NDozNjYzNywzNTY2NTozOTEzOCwzNTY2NjozOTQzOCwzNTY2NzozOTc0MCwzNTY2ODoyMDA5NiwzNTY2OToyMDYwNSwzNTY3MDoyMDczNiwzNTY3MToyMjkzMSwzNTY3MjoyMzQ1MiwzNTY3MzoyNTEzNSwzNTY3NDoyNTIxNiwzNTY3NToyNTgzNiwzNTY3NjoyNzQ1MCwzNTY3NzoyOTM0NCwzNTY3ODozMDA5NywzNTY3OTozMTA0NywzNTY4MDozMjY4MSwzNTY4MTozNDgxMSwzNTY4MjozNTUxNiwzNTY4MzozNTY5NiwzNTY4NDoyNTUxNiwzNTY4NTozMzczOCwzNTY4NjozODgxNiwzNTY4NzoyMTUxMywzNTY4ODoyMTUwNywzNTY4OToyMTkzMSwzNTY5MDoyNjcwOCwzNTY5MToyNzIyNCwzNTY5MjozNTQ0MCwzNTY5MzozMDc1OSwzNTY5NDoyNjQ4NSwzNTY5NTo0MDY1MywzNTY5NjoyMTM2NCwzNTY5NzoyMzQ1OCwzNTY5ODozMzA1MCwzNTY5OTozNDM4NCwzNTcwMDozNjg3MCwzNTcwMToxOTk5MiwzNTcwMjoyMDAzNywzNTcwMzoyMDE2NywzNTcwNDoyMDI0MSwzNTcwNToyMTQ1MCwzNTcwNjoyMTU2MCwzNTcwNzoyMzQ3MCwzNTcwODoyNDMzOSwzNTcwOToyNDYxMywzNTcxMDoyNTkzNywzNTcxMjoyNjQyOSwzNTcxMzoyNzcxNCwzNTcxNDoyNzc2MiwzNTcxNToyNzg3NSwzNTcxNjoyODc5MiwzNTcxNzoyOTY5OSwzNTcxODozMTM1MCwzNTcxOTozMTQwNiwzNTcyMDozMTQ5NiwzNTcyMTozMjAyNiwzNTcyMjozMTk5OCwzNTcyMzozMjEwMiwzNTcyNDoyNjA4NywzNTcyNToyOTI3NSwzNTcyNjoyMTQzNSwzNTcyNzoyMzYyMSwzNTcyODoyNDA0MCwzNTcyOToyNTI5OCwzNTczMDoyNTMxMiwzNTczMToyNTM2OSwzNTczMjoyODE5MiwzNTczMzozNDM5NCwzNTczNDozNTM3NywzNTczNTozNjMxNywzNTczNjozNzYyNCwzNTczNzoyODQxNywzNTczODozMTE0MiwzNTczOTozOTc3MCwzNTc0MDoyMDEzNiwzNTc0MToyMDEzOSwzNTc0MjoyMDE0MCwzNTc0MzoyMDM3OSwzNTc0NDoyMDM4NCwzNTc0NToyMDY4OSwzNTc0NjoyMDgwNywzNTc0NzozMTQ3OCwzNTc0ODoyMDg0OSwzNTc0OToyMDk4MiwzNTc1MDoyMTMzMiwzNTc1MToyMTI4MSwzNTc1MjoyMTM3NSwzNTc1MzoyMTQ4MywzNTc1NDoyMTkzMiwzNTc1NToyMjY1OSwzNTc1NjoyMzc3NywzNTc1NzoyNDM3NSwzNTc1ODoyNDM5NCwzNTc1OToyNDYyMywzNTc2MDoyNDY1NiwzNTc2MToyNDY4NSwzNTc2MjoyNTM3NSwzNTc2MzoyNTk0NSwzNTc2NDoyNzIxMSwzNTc2NToyNzg0MSwzNTc2NjoyOTM3OCwzNTc2NzoyOTQyMSwzNTc2ODozMDcwMywzNTc2OTozMzAxNiwzNTc3MDozMzAyOSwzNTc3MTozMzI4OCwzNTc3MjozNDEyNiwzNTc3MzozNzExMSwzNTc3NDozNzg1NywzNTc3NTozODkxMSwzNTc3NjozOTI1NSwzNTc3NzozOTUxNCwzNTc3ODoyMDIwOCwzNTc3OToyMDk1NywzNTc4MDoyMzU5NywzNTc4MToyNjI0MSwzNTc4MjoyNjk4OSwzNTc4MzoyMzYxNiwzNTc4NDoyNjM1NCwzNTc4NToyNjk5NywzNTc4NjoyOTU3NywzNTc4NzoyNjcwNCwzNTc4ODozMTg3MywzNTc4OToyMDY3NywzNTc5MDoyMTIyMCwzNTc5MToyMjM0MywzNTc5MjoyNDA2MiwzNTc5MzozNzY3MCwzNTc5NDoyNjAyMCwzNTc5NToyNzQyNywzNTc5NjoyNzQ1MywzNTc5NzoyOTc0OCwzNTc5ODozMTEwNSwzNTc5OTozMTE2NSwzNTgwMDozMTU2MywzNTgwMTozMjIwMiwzNTgwMjozMzQ2NSwzNTgwMzozMzc0MCwzNTgwNDozNDk0MywzNTgwNTozNTE2NywzNTgwNjozNTY0MSwzNTgwNzozNjgxNywzNTgwODozNzMyOSwzNTgwOToyMTUzNSwzNTgxMDozNzUwNCwzNTgxMToyMDA2MSwzNTgxMjoyMDUzNCwzNTgxMzoyMTQ3NywzNTgxNDoyMTMwNiwzNTgxNToyOTM5OSwzNTgxNjoyOTU5MCwzNTgxNzozMDY5NywzNTgxODozMzUxMCwzNTgxOTozNjUyNywzNTgyMDozOTM2NiwzNTgyMTozOTM2OCwzNTgyMjozOTM3OCwzNTgyMzoyMDg1NSwzNTgyNDoyNDg1OCwzNTgyNTozNDM5OCwzNTgyNjoyMTkzNiwzNTgyNzozMTM1NCwzNTgyODoyMDU5OCwzNTgyOToyMzUwNywzNTgzMDozNjkzNSwzNTgzMTozODUzMywzNTgzMjoyMDAxOCwzNTgzMzoyNzM1NSwzNTgzNDozNzM1MSwzNTgzNToyMzYzMywzNTgzNjoyMzYyNCwzNTkwNDoyNTQ5NiwzNTkwNTozMTM5MSwzNTkwNjoyNzc5NSwzNTkwNzozODc3MiwzNTkwODozNjcwNSwzNTkwOTozMTQwMiwzNTkxMDoyOTA2NiwzNTkxMTozODUzNiwzNTkxMjozMTg3NCwzNTkxMzoyNjY0NywzNTkxNDozMjM2OCwzNTkxNToyNjcwNSwzNTkxNjozNzc0MCwzNTkxNzoyMTIzNCwzNTkxODoyMTUzMSwzNTkxOTozNDIxOSwzNTkyMDozNTM0NywzNTkyMTozMjY3NiwzNTkyMjozNjU1NywzNTkyMzozNzA4OSwzNTkyNDoyMTM1MCwzNTkyNTozNDk1MiwzNTkyNjozMTA0MSwzNTkyNzoyMDQxOCwzNTkyODoyMDY3MCwzNTkyOToyMTAwOSwzNTkzMDoyMDgwNCwzNTkzMToyMTg0MywzNTkzMjoyMjMxNywzNTkzMzoyOTY3NCwzNTkzNDoyMjQxMSwzNTkzNToyMjg2NSwzNTkzNjoyNDQxOCwzNTkzNzoyNDQ1MiwzNTkzODoyNDY5MywzNTkzOToyNDk1MCwzNTk0MDoyNDkzNSwzNTk0MToyNTAwMSwzNTk0MjoyNTUyMiwzNTk0MzoyNTY1OCwzNTk0NDoyNTk2NCwzNTk0NToyNjIyMywzNTk0NjoyNjY5MCwzNTk0NzoyODE3OSwzNTk0ODozMDA1NCwzNTk0OTozMTI5MywzNTk1MDozMTk5NSwzNTk1MTozMjA3NiwzNTk1MjozMjE1MywzNTk1MzozMjMzMSwzNTk1NDozMjYxOSwzNTk1NTozMzU1MCwzNTk1NjozMzYxMCwzNTk1NzozNDUwOSwzNTk1ODozNTMzNiwzNTk1OTozNTQyNywzNTk2MDozNTY4NiwzNTk2MTozNjYwNSwzNTk2MjozODkzOCwzNTk2Mzo0MDMzNSwzNTk2NDozMzQ2NCwzNTk2NTozNjgxNCwzNTk2NjozOTkxMiwzNTk2ODoyMTEyNywzNTk2OToyNTExOSwzNTk3MDoyNTczMSwzNTk3MToyODYwOCwzNTk3MjozODU1MywzNTk3MzoyNjY4OSwzNTk3NDoyMDYyNSwzNTk3NToyNzQyNCwzNTk3NjoyNzc3MCwzNTk3NzoyODUwMCwzNTk3ODozMTM0OCwzNTk3OTozMjA4MCwzNTk4MDozNDg4MCwzNTk4MTozNTM2MywzNTk4MjoyNjM3NiwzNTk4MzoyMDIxNCwzNTk4NDoyMDUzNywzNTk4NToyMDUxOCwzNTk4NjoyMDU4MSwzNTk4NzoyMDg2MCwzNTk4ODoyMTA0OCwzNTk4OToyMTA5MSwzNTk5MDoyMTkyNywzNTk5MToyMjI4NywzNTk5MjoyMjUzMywzNTk5MzoyMzI0NCwzNTk5NDoyNDMxNCwzNTk5NToyNTAxMCwzNTk5NjoyNTA4MCwzNTk5NzoyNTMzMSwzNTk5ODoyNTQ1OCwzNTk5OToyNjkwOCwzNmUzOjI3MTc3LDM2MDAxOjI5MzA5LDM2MDAyOjI5MzU2LDM2MDAzOjI5NDg2LDM2MDA0OjMwNzQwLDM2MDA1OjMwODMxLDM2MDA2OjMyMTIxLDM2MDA3OjMwNDc2LDM2MDA4OjMyOTM3LDM2MDA5OjM1MjExLDM2MDEwOjM1NjA5LDM2MDExOjM2MDY2LDM2MDEyOjM2NTYyLDM2MDEzOjM2OTYzLDM2MDE0OjM3NzQ5LDM2MDE1OjM4NTIyLDM2MDE2OjM4OTk3LDM2MDE3OjM5NDQzLDM2MDE4OjQwNTY4LDM2MDE5OjIwODAzLDM2MDIwOjIxNDA3LDM2MDIxOjIxNDI3LDM2MDIyOjI0MTg3LDM2MDIzOjI0MzU4LDM2MDI0OjI4MTg3LDM2MDI1OjI4MzA0LDM2MDI2OjI5NTcyLDM2MDI3OjI5Njk0LDM2MDI4OjMyMDY3LDM2MDI5OjMzMzM1LDM2MDMwOjM1MzI4LDM2MDMxOjM1NTc4LDM2MDMyOjM4NDgwLDM2MDMzOjIwMDQ2LDM2MDM0OjIwNDkxLDM2MDM1OjIxNDc2LDM2MDM2OjIxNjI4LDM2MDM3OjIyMjY2LDM2MDM4OjIyOTkzLDM2MDM5OjIzMzk2LDM2MDQwOjI0MDQ5LDM2MDQxOjI0MjM1LDM2MDQyOjI0MzU5LDM2MDQzOjI1MTQ0LDM2MDQ0OjI1OTI1LDM2MDQ1OjI2NTQzLDM2MDQ2OjI4MjQ2LDM2MDQ3OjI5MzkyLDM2MDQ4OjMxOTQ2LDM2MDQ5OjM0OTk2LDM2MDUwOjMyOTI5LDM2MDUxOjMyOTkzLDM2MDUyOjMzNzc2LDM2MDUzOjM0MzgyLDM2MDU0OjM1NDYzLDM2MDU1OjM2MzI4LDM2MDU2OjM3NDMxLDM2MDU3OjM4NTk5LDM2MDU4OjM5MDE1LDM2MDU5OjQwNzIzLDM2MDYwOjIwMTE2LDM2MDYxOjIwMTE0LDM2MDYyOjIwMjM3LDM2MDYzOjIxMzIwLDM2MDY0OjIxNTc3LDM2MDY1OjIxNTY2LDM2MDY2OjIzMDg3LDM2MDY3OjI0NDYwLDM2MDY4OjI0NDgxLDM2MDY5OjI0NzM1LDM2MDcwOjI2NzkxLDM2MDcxOjI3Mjc4LDM2MDcyOjI5Nzg2LDM2MDczOjMwODQ5LDM2MDc0OjM1NDg2LDM2MDc1OjM1NDkyLDM2MDc2OjM1NzAzLDM2MDc3OjM3MjY0LDM2MDc4OjIwMDYyLDM2MDc5OjM5ODgxLDM2MDgwOjIwMTMyLDM2MDgxOjIwMzQ4LDM2MDgyOjIwMzk5LDM2MDgzOjIwNTA1LDM2MDg0OjIwNTAyLDM2MDg1OjIwODA5LDM2MDg2OjIwODQ0LDM2MDg3OjIxMTUxLDM2MDg4OjIxMTc3LDM2MDg5OjIxMjQ2LDM2MDkwOjIxNDAyLDM2MDkxOjIxNDc1LDM2MDkyOjIxNTIxLDM2MTYwOjIxNTE4LDM2MTYxOjIxODk3LDM2MTYyOjIyMzUzLDM2MTYzOjIyNDM0LDM2MTY0OjIyOTA5LDM2MTY1OjIzMzgwLDM2MTY2OjIzMzg5LDM2MTY3OjIzNDM5LDM2MTY4OjI0MDM3LDM2MTY5OjI0MDM5LDM2MTcwOjI0MDU1LDM2MTcxOjI0MTg0LDM2MTcyOjI0MTk1LDM2MTczOjI0MjE4LDM2MTc0OjI0MjQ3LDM2MTc1OjI0MzQ0LDM2MTc2OjI0NjU4LDM2MTc3OjI0OTA4LDM2MTc4OjI1MjM5LDM2MTc5OjI1MzA0LDM2MTgwOjI1NTExLDM2MTgxOjI1OTE1LDM2MTgyOjI2MTE0LDM2MTgzOjI2MTc5LDM2MTg0OjI2MzU2LDM2MTg1OjI2NDc3LDM2MTg2OjI2NjU3LDM2MTg3OjI2Nzc1LDM2MTg4OjI3MDgzLDM2MTg5OjI3NzQzLDM2MTkwOjI3OTQ2LDM2MTkxOjI4MDA5LDM2MTkyOjI4MjA3LDM2MTkzOjI4MzE3LDM2MTk0OjMwMDAyLDM2MTk1OjMwMzQzLDM2MTk2OjMwODI4LDM2MTk3OjMxMjk1LDM2MTk4OjMxOTY4LDM2MTk5OjMyMDA1LDM2MjAwOjMyMDI0LDM2MjAxOjMyMDk0LDM2MjAyOjMyMTc3LDM2MjAzOjMyNzg5LDM2MjA0OjMyNzcxLDM2MjA1OjMyOTQzLDM2MjA2OjMyOTQ1LDM2MjA3OjMzMTA4LDM2MjA4OjMzMTY3LDM2MjA5OjMzMzIyLDM2MjEwOjMzNjE4LDM2MjExOjM0ODkyLDM2MjEyOjM0OTEzLDM2MjEzOjM1NjExLDM2MjE0OjM2MDAyLDM2MjE1OjM2MDkyLDM2MjE2OjM3MDY2LDM2MjE3OjM3MjM3LDM2MjE4OjM3NDg5LDM2MjE5OjMwNzgzLDM2MjIwOjM3NjI4LDM2MjIxOjM4MzA4LDM2MjIyOjM4NDc3LDM2MjI0OjM4OTE3LDM2MjI1OjM5MzIxLDM2MjI2OjM5NjQwLDM2MjI3OjQwMjUxLDM2MjI4OjIxMDgzLDM2MjI5OjIxMTYzLDM2MjMwOjIxNDk1LDM2MjMxOjIxNTEyLDM2MjMyOjIyNzQxLDM2MjMzOjI1MzM1LDM2MjM0OjI4NjQwLDM2MjM1OjM1OTQ2LDM2MjM2OjM2NzAzLDM2MjM3OjQwNjMzLDM2MjM4OjIwODExLDM2MjM5OjIxMDUxLDM2MjQwOjIxNTc4LDM2MjQxOjIyMjY5LDM2MjQyOjMxMjk2LDM2MjQzOjM3MjM5LDM2MjQ0OjQwMjg4LDM2MjQ1OjQwNjU4LDM2MjQ2OjI5NTA4LDM2MjQ3OjI4NDI1LDM2MjQ4OjMzMTM2LDM2MjQ5OjI5OTY5LDM2MjUwOjI0NTczLDM2MjUxOjI0Nzk0LDM2MjUyOjM5NTkyLDM2MjUzOjI5NDAzLDM2MjU0OjM2Nzk2LDM2MjU1OjI3NDkyLDM2MjU2OjM4OTE1LDM2MjU3OjIwMTcwLDM2MjU4OjIyMjU2LDM2MjU5OjIyMzcyLDM2MjYwOjIyNzE4LDM2MjYxOjIzMTMwLDM2MjYyOjI0NjgwLDM2MjYzOjI1MDMxLDM2MjY0OjI2MTI3LDM2MjY1OjI2MTE4LDM2MjY2OjI2NjgxLDM2MjY3OjI2ODAxLDM2MjY4OjI4MTUxLDM2MjY5OjMwMTY1LDM2MjcwOjMyMDU4LDM2MjcxOjMzMzkwLDM2MjcyOjM5NzQ2LDM2MjczOjIwMTIzLDM2Mjc0OjIwMzA0LDM2Mjc1OjIxNDQ5LDM2Mjc2OjIxNzY2LDM2Mjc3OjIzOTE5LDM2Mjc4OjI0MDM4LDM2Mjc5OjI0MDQ2LDM2MjgwOjI2NjE5LDM2MjgxOjI3ODAxLDM2MjgyOjI5ODExLDM2MjgzOjMwNzIyLDM2Mjg0OjM1NDA4LDM2Mjg1OjM3NzgyLDM2Mjg2OjM1MDM5LDM2Mjg3OjIyMzUyLDM2Mjg4OjI0MjMxLDM2Mjg5OjI1Mzg3LDM2MjkwOjIwNjYxLDM2MjkxOjIwNjUyLDM2MjkyOjIwODc3LDM2MjkzOjI2MzY4LDM2Mjk0OjIxNzA1LDM2Mjk1OjIyNjIyLDM2Mjk2OjIyOTcxLDM2Mjk3OjIzNDcyLDM2Mjk4OjI0NDI1LDM2Mjk5OjI1MTY1LDM2MzAwOjI1NTA1LDM2MzAxOjI2Njg1LDM2MzAyOjI3NTA3LDM2MzAzOjI4MTY4LDM2MzA0OjI4Nzk3LDM2MzA1OjM3MzE5LDM2MzA2OjI5MzEyLDM2MzA3OjMwNzQxLDM2MzA4OjMwNzU4LDM2MzA5OjMxMDg1LDM2MzEwOjI1OTk4LDM2MzExOjMyMDQ4LDM2MzEyOjMzNzU2LDM2MzEzOjM1MDA5LDM2MzE0OjM2NjE3LDM2MzE1OjM4NTU1LDM2MzE2OjIxMDkyLDM2MzE3OjIyMzEyLDM2MzE4OjI2NDQ4LDM2MzE5OjMyNjE4LDM2MzIwOjM2MDAxLDM2MzIxOjIwOTE2LDM2MzIyOjIyMzM4LDM2MzIzOjM4NDQyLDM2MzI0OjIyNTg2LDM2MzI1OjI3MDE4LDM2MzI2OjMyOTQ4LDM2MzI3OjIxNjgyLDM2MzI4OjIzODIyLDM2MzI5OjIyNTI0LDM2MzMwOjMwODY5LDM2MzMxOjQwNDQyLDM2MzMyOjIwMzE2LDM2MzMzOjIxMDY2LDM2MzM0OjIxNjQzLDM2MzM1OjI1NjYyLDM2MzM2OjI2MTUyLDM2MzM3OjI2Mzg4LDM2MzM4OjI2NjEzLDM2MzM5OjMxMzY0LDM2MzQwOjMxNTc0LDM2MzQxOjMyMDM0LDM2MzQyOjM3Njc5LDM2MzQzOjI2NzE2LDM2MzQ0OjM5ODUzLDM2MzQ1OjMxNTQ1LDM2MzQ2OjIxMjczLDM2MzQ3OjIwODc0LDM2MzQ4OjIxMDQ3LDM2NDE2OjIzNTE5LDM2NDE3OjI1MzM0LDM2NDE4OjI1Nzc0LDM2NDE5OjI1ODMwLDM2NDIwOjI2NDEzLDM2NDIxOjI3NTc4LDM2NDIyOjM0MjE3LDM2NDIzOjM4NjA5LDM2NDI0OjMwMzUyLDM2NDI1OjM5ODk0LDM2NDI2OjI1NDIwLDM2NDI3OjM3NjM4LDM2NDI4OjM5ODUxLDM2NDI5OjMwMzk5LDM2NDMwOjI2MTk0LDM2NDMxOjE5OTc3LDM2NDMyOjIwNjMyLDM2NDMzOjIxNDQyLDM2NDM0OjIzNjY1LDM2NDM1OjI0ODA4LDM2NDM2OjI1NzQ2LDM2NDM3OjI1OTU1LDM2NDM4OjI2NzE5LDM2NDM5OjI5MTU4LDM2NDQwOjI5NjQyLDM2NDQxOjI5OTg3LDM2NDQyOjMxNjM5LDM2NDQzOjMyMzg2LDM2NDQ0OjM0NDUzLDM2NDQ1OjM1NzE1LDM2NDQ2OjM2MDU5LDM2NDQ3OjM3MjQwLDM2NDQ4OjM5MTg0LDM2NDQ5OjI2MDI4LDM2NDUwOjI2MjgzLDM2NDUxOjI3NTMxLDM2NDUyOjIwMTgxLDM2NDUzOjIwMTgwLDM2NDU0OjIwMjgyLDM2NDU1OjIwMzUxLDM2NDU2OjIxMDUwLDM2NDU3OjIxNDk2LDM2NDU4OjIxNDkwLDM2NDU5OjIxOTg3LDM2NDYwOjIyMjM1LDM2NDYxOjIyNzYzLDM2NDYyOjIyOTg3LDM2NDYzOjIyOTg1LDM2NDY0OjIzMDM5LDM2NDY1OjIzMzc2LDM2NDY2OjIzNjI5LDM2NDY3OjI0MDY2LDM2NDY4OjI0MTA3LDM2NDY5OjI0NTM1LDM2NDcwOjI0NjA1LDM2NDcxOjI1MzUxLDM2NDcyOjI1OTAzLDM2NDczOjIzMzg4LDM2NDc0OjI2MDMxLDM2NDc1OjI2MDQ1LDM2NDc2OjI2MDg4LDM2NDc3OjI2NTI1LDM2NDc4OjI3NDkwLDM2NDgwOjI3NTE1LDM2NDgxOjI3NjYzLDM2NDgyOjI5NTA5LDM2NDgzOjMxMDQ5LDM2NDg0OjMxMTY5LDM2NDg1OjMxOTkyLDM2NDg2OjMyMDI1LDM2NDg3OjMyMDQzLDM2NDg4OjMyOTMwLDM2NDg5OjMzMDI2LDM2NDkwOjMzMjY3LDM2NDkxOjM1MjIyLDM2NDkyOjM1NDIyLDM2NDkzOjM1NDMzLDM2NDk0OjM1NDMwLDM2NDk1OjM1NDY4LDM2NDk2OjM1NTY2LDM2NDk3OjM2MDM5LDM2NDk4OjM2MDYwLDM2NDk5OjM4NjA0LDM2NTAwOjM5MTY0LDM2NTAxOjI3NTAzLDM2NTAyOjIwMTA3LDM2NTAzOjIwMjg0LDM2NTA0OjIwMzY1LDM2NTA1OjIwODE2LDM2NTA2OjIzMzgzLDM2NTA3OjIzNTQ2LDM2NTA4OjI0OTA0LDM2NTA5OjI1MzQ1LDM2NTEwOjI2MTc4LDM2NTExOjI3NDI1LDM2NTEyOjI4MzYzLDM2NTEzOjI3ODM1LDM2NTE0OjI5MjQ2LDM2NTE1OjI5ODg1LDM2NTE2OjMwMTY0LDM2NTE3OjMwOTEzLDM2NTE4OjMxMDM0LDM2NTE5OjMyNzgwLDM2NTIwOjMyODE5LDM2NTIxOjMzMjU4LDM2NTIyOjMzOTQwLDM2NTIzOjM2NzY2LDM2NTI0OjI3NzI4LDM2NTI1OjQwNTc1LDM2NTI2OjI0MzM1LDM2NTI3OjM1NjcyLDM2NTI4OjQwMjM1LDM2NTI5OjMxNDgyLDM2NTMwOjM2NjAwLDM2NTMxOjIzNDM3LDM2NTMyOjM4NjM1LDM2NTMzOjE5OTcxLDM2NTM0OjIxNDg5LDM2NTM1OjIyNTE5LDM2NTM2OjIyODMzLDM2NTM3OjIzMjQxLDM2NTM4OjIzNDYwLDM2NTM5OjI0NzEzLDM2NTQwOjI4Mjg3LDM2NTQxOjI4NDIyLDM2NTQyOjMwMTQyLDM2NTQzOjM2MDc0LDM2NTQ0OjIzNDU1LDM2NTQ1OjM0MDQ4LDM2NTQ2OjMxNzEyLDM2NTQ3OjIwNTk0LDM2NTQ4OjI2NjEyLDM2NTQ5OjMzNDM3LDM2NTUwOjIzNjQ5LDM2NTUxOjM0MTIyLDM2NTUyOjMyMjg2LDM2NTUzOjMzMjk0LDM2NTU0OjIwODg5LDM2NTU1OjIzNTU2LDM2NTU2OjI1NDQ4LDM2NTU3OjM2MTk4LDM2NTU4OjI2MDEyLDM2NTU5OjI5MDM4LDM2NTYwOjMxMDM4LDM2NTYxOjMyMDIzLDM2NTYyOjMyNzczLDM2NTYzOjM1NjEzLDM2NTY0OjM2NTU0LDM2NTY1OjM2OTc0LDM2NTY2OjM0NTAzLDM2NTY3OjM3MDM0LDM2NTY4OjIwNTExLDM2NTY5OjIxMjQyLDM2NTcwOjIzNjEwLDM2NTcxOjI2NDUxLDM2NTcyOjI4Nzk2LDM2NTczOjI5MjM3LDM2NTc0OjM3MTk2LDM2NTc1OjM3MzIwLDM2NTc2OjM3Njc1LDM2NTc3OjMzNTA5LDM2NTc4OjIzNDkwLDM2NTc5OjI0MzY5LDM2NTgwOjI0ODI1LDM2NTgxOjIwMDI3LDM2NTgyOjIxNDYyLDM2NTgzOjIzNDMyLDM2NTg0OjI1MTYzLDM2NTg1OjI2NDE3LDM2NTg2OjI3NTMwLDM2NTg3OjI5NDE3LDM2NTg4OjI5NjY0LDM2NTg5OjMxMjc4LDM2NTkwOjMzMTMxLDM2NTkxOjM2MjU5LDM2NTkyOjM3MjAyLDM2NTkzOjM5MzE4LDM2NTk0OjIwNzU0LDM2NTk1OjIxNDYzLDM2NTk2OjIxNjEwLDM2NTk3OjIzNTUxLDM2NTk4OjI1NDgwLDM2NTk5OjI3MTkzLDM2NjAwOjMyMTcyLDM2NjAxOjM4NjU2LDM2NjAyOjIyMjM0LDM2NjAzOjIxNDU0LDM2NjA0OjIxNjA4LDM2NjcyOjIzNDQ3LDM2NjczOjIzNjAxLDM2Njc0OjI0MDMwLDM2Njc1OjIwNDYyLDM2Njc2OjI0ODMzLDM2Njc3OjI1MzQyLDM2Njc4OjI3OTU0LDM2Njc5OjMxMTY4LDM2NjgwOjMxMTc5LDM2NjgxOjMyMDY2LDM2NjgyOjMyMzMzLDM2NjgzOjMyNzIyLDM2Njg0OjMzMjYxLDM2Njg1OjMzMzExLDM2Njg2OjMzOTM2LDM2Njg3OjM0ODg2LDM2Njg4OjM1MTg2LDM2Njg5OjM1NzI4LDM2NjkwOjM2NDY4LDM2NjkxOjM2NjU1LDM2NjkyOjM2OTEzLDM2NjkzOjM3MTk1LDM2Njk0OjM3MjI4LDM2Njk1OjM4NTk4LDM2Njk2OjM3Mjc2LDM2Njk3OjIwMTYwLDM2Njk4OjIwMzAzLDM2Njk5OjIwODA1LDM2NzAwOjIxMzEzLDM2NzAxOjI0NDY3LDM2NzAyOjI1MTAyLDM2NzAzOjI2NTgwLDM2NzA0OjI3NzEzLDM2NzA1OjI4MTcxLDM2NzA2OjI5NTM5LDM2NzA3OjMyMjk0LDM2NzA4OjM3MzI1LDM2NzA5OjM3NTA3LDM2NzEwOjIxNDYwLDM2NzExOjIyODA5LDM2NzEyOjIzNDg3LDM2NzEzOjI4MTEzLDM2NzE0OjMxMDY5LDM2NzE1OjMyMzAyLDM2NzE2OjMxODk5LDM2NzE3OjIyNjU0LDM2NzE4OjI5MDg3LDM2NzE5OjIwOTg2LDM2NzIwOjM0ODk5LDM2NzIxOjM2ODQ4LDM2NzIyOjIwNDI2LDM2NzIzOjIzODAzLDM2NzI0OjI2MTQ5LDM2NzI1OjMwNjM2LDM2NzI2OjMxNDU5LDM2NzI3OjMzMzA4LDM2NzI4OjM5NDIzLDM2NzI5OjIwOTM0LDM2NzMwOjI0NDkwLDM2NzMxOjI2MDkyLDM2NzMyOjI2OTkxLDM2NzMzOjI3NTI5LDM2NzM0OjI4MTQ3LDM2NzM2OjI4MzEwLDM2NzM3OjI4NTE2LDM2NzM4OjMwNDYyLDM2NzM5OjMyMDIwLDM2NzQwOjI0MDMzLDM2NzQxOjM2OTgxLDM2NzQyOjM3MjU1LDM2NzQzOjM4OTE4LDM2NzQ0OjIwOTY2LDM2NzQ1OjIxMDIxLDM2NzQ2OjI1MTUyLDM2NzQ3OjI2MjU3LDM2NzQ4OjI2MzI5LDM2NzQ5OjI4MTg2LDM2NzUwOjI0MjQ2LDM2NzUxOjMyMjEwLDM2NzUyOjMyNjI2LDM2NzUzOjI2MzYwLDM2NzU0OjM0MjIzLDM2NzU1OjM0Mjk1LDM2NzU2OjM1NTc2LDM2NzU3OjIxMTYxLDM2NzU4OjIxNDY1LDM2NzU5OjIyODk5LDM2NzYwOjI0MjA3LDM2NzYxOjI0NDY0LDM2NzYyOjI0NjYxLDM2NzYzOjM3NjA0LDM2NzY0OjM4NTAwLDM2NzY1OjIwNjYzLDM2NzY2OjIwNzY3LDM2NzY3OjIxMjEzLDM2NzY4OjIxMjgwLDM2NzY5OjIxMzE5LDM2NzcwOjIxNDg0LDM2NzcxOjIxNzM2LDM2NzcyOjIxODMwLDM2NzczOjIxODA5LDM2Nzc0OjIyMDM5LDM2Nzc1OjIyODg4LDM2Nzc2OjIyOTc0LDM2Nzc3OjIzMTAwLDM2Nzc4OjIzNDc3LDM2Nzc5OjIzNTU4LDM2NzgwOjIzNTY3LDM2NzgxOjIzNTY5LDM2NzgyOjIzNTc4LDM2NzgzOjI0MTk2LDM2Nzg0OjI0MjAyLDM2Nzg1OjI0Mjg4LDM2Nzg2OjI0NDMyLDM2Nzg3OjI1MjE1LDM2Nzg4OjI1MjIwLDM2Nzg5OjI1MzA3LDM2NzkwOjI1NDg0LDM2NzkxOjI1NDYzLDM2NzkyOjI2MTE5LDM2NzkzOjI2MTI0LDM2Nzk0OjI2MTU3LDM2Nzk1OjI2MjMwLDM2Nzk2OjI2NDk0LDM2Nzk3OjI2Nzg2LDM2Nzk4OjI3MTY3LDM2Nzk5OjI3MTg5LDM2ODAwOjI3ODM2LDM2ODAxOjI4MDQwLDM2ODAyOjI4MTY5LDM2ODAzOjI4MjQ4LDM2ODA0OjI4OTg4LDM2ODA1OjI4OTY2LDM2ODA2OjI5MDMxLDM2ODA3OjMwMTUxLDM2ODA4OjMwNDY1LDM2ODA5OjMwODEzLDM2ODEwOjMwOTc3LDM2ODExOjMxMDc3LDM2ODEyOjMxMjE2LDM2ODEzOjMxNDU2LDM2ODE0OjMxNTA1LDM2ODE1OjMxOTExLDM2ODE2OjMyMDU3LDM2ODE3OjMyOTE4LDM2ODE4OjMzNzUwLDM2ODE5OjMzOTMxLDM2ODIwOjM0MTIxLDM2ODIxOjM0OTA5LDM2ODIyOjM1MDU5LDM2ODIzOjM1MzU5LDM2ODI0OjM1Mzg4LDM2ODI1OjM1NDEyLDM2ODI2OjM1NDQzLDM2ODI3OjM1OTM3LDM2ODI4OjM2MDYyLDM2ODI5OjM3Mjg0LDM2ODMwOjM3NDc4LDM2ODMxOjM3NzU4LDM2ODMyOjM3OTEyLDM2ODMzOjM4NTU2LDM2ODM0OjM4ODA4LDM2ODM1OjE5OTc4LDM2ODM2OjE5OTc2LDM2ODM3OjE5OTk4LDM2ODM4OjIwMDU1LDM2ODM5OjIwODg3LDM2ODQwOjIxMTA0LDM2ODQxOjIyNDc4LDM2ODQyOjIyNTgwLDM2ODQzOjIyNzMyLDM2ODQ0OjIzMzMwLDM2ODQ1OjI0MTIwLDM2ODQ2OjI0NzczLDM2ODQ3OjI1ODU0LDM2ODQ4OjI2NDY1LDM2ODQ5OjI2NDU0LDM2ODUwOjI3OTcyLDM2ODUxOjI5MzY2LDM2ODUyOjMwMDY3LDM2ODUzOjMxMzMxLDM2ODU0OjMzOTc2LDM2ODU1OjM1Njk4LDM2ODU2OjM3MzA0LDM2ODU3OjM3NjY0LDM2ODU4OjIyMDY1LDM2ODU5OjIyNTE2LDM2ODYwOjM5MTY2LDM2OTI4OjI1MzI1LDM2OTI5OjI2ODkzLDM2OTMwOjI3NTQyLDM2OTMxOjI5MTY1LDM2OTMyOjMyMzQwLDM2OTMzOjMyODg3LDM2OTM0OjMzMzk0LDM2OTM1OjM1MzAyLDM2OTM2OjM5MTM1LDM2OTM3OjM0NjQ1LDM2OTM4OjM2Nzg1LDM2OTM5OjIzNjExLDM2OTQwOjIwMjgwLDM2OTQxOjIwNDQ5LDM2OTQyOjIwNDA1LDM2OTQzOjIxNzY3LDM2OTQ0OjIzMDcyLDM2OTQ1OjIzNTE3LDM2OTQ2OjIzNTI5LDM2OTQ3OjI0NTE1LDM2OTQ4OjI0OTEwLDM2OTQ5OjI1MzkxLDM2OTUwOjI2MDMyLDM2OTUxOjI2MTg3LDM2OTUyOjI2ODYyLDM2OTUzOjI3MDM1LDM2OTU0OjI4MDI0LDM2OTU1OjI4MTQ1LDM2OTU2OjMwMDAzLDM2OTU3OjMwMTM3LDM2OTU4OjMwNDk1LDM2OTU5OjMxMDcwLDM2OTYwOjMxMjA2LDM2OTYxOjMyMDUxLDM2OTYyOjMzMjUxLDM2OTYzOjMzNDU1LDM2OTY0OjM0MjE4LDM2OTY1OjM1MjQyLDM2OTY2OjM1Mzg2LDM2OTY3OjM2NTIzLDM2OTY4OjM2NzYzLDM2OTY5OjM2OTE0LDM2OTcwOjM3MzQxLDM2OTcxOjM4NjYzLDM2OTcyOjIwMTU0LDM2OTczOjIwMTYxLDM2OTc0OjIwOTk1LDM2OTc1OjIyNjQ1LDM2OTc2OjIyNzY0LDM2OTc3OjIzNTYzLDM2OTc4OjI5OTc4LDM2OTc5OjIzNjEzLDM2OTgwOjMzMTAyLDM2OTgxOjM1MzM4LDM2OTgyOjM2ODA1LDM2OTgzOjM4NDk5LDM2OTg0OjM4NzY1LDM2OTg1OjMxNTI1LDM2OTg2OjM1NTM1LDM2OTg3OjM4OTIwLDM2OTg4OjM3MjE4LDM2OTg5OjIyMjU5LDM2OTkwOjIxNDE2LDM2OTkyOjM2ODg3LDM2OTkzOjIxNTYxLDM2OTk0OjIyNDAyLDM2OTk1OjI0MTAxLDM2OTk2OjI1NTEyLDM2OTk3OjI3NzAwLDM2OTk4OjI4ODEwLDM2OTk5OjMwNTYxLDM3ZTM6MzE4ODMsMzcwMDE6MzI3MzYsMzcwMDI6MzQ5MjgsMzcwMDM6MzY5MzAsMzcwMDQ6MzcyMDQsMzcwMDU6Mzc2NDgsMzcwMDY6Mzc2NTYsMzcwMDc6Mzg1NDMsMzcwMDg6Mjk3OTAsMzcwMDk6Mzk2MjAsMzcwMTA6MjM4MTUsMzcwMTE6MjM5MTMsMzcwMTI6MjU5NjgsMzcwMTM6MjY1MzAsMzcwMTQ6MzYyNjQsMzcwMTU6Mzg2MTksMzcwMTY6MjU0NTQsMzcwMTc6MjY0NDEsMzcwMTg6MjY5MDUsMzcwMTk6MzM3MzMsMzcwMjA6Mzg5MzUsMzcwMjE6Mzg1OTIsMzcwMjI6MzUwNzAsMzcwMjM6Mjg1NDgsMzcwMjQ6MjU3MjIsMzcwMjU6MjM1NDQsMzcwMjY6MTk5OTAsMzcwMjc6Mjg3MTYsMzcwMjg6MzAwNDUsMzcwMjk6MjYxNTksMzcwMzA6MjA5MzIsMzcwMzE6MjEwNDYsMzcwMzI6MjEyMTgsMzcwMzM6MjI5OTUsMzcwMzQ6MjQ0NDksMzcwMzU6MjQ2MTUsMzcwMzY6MjUxMDQsMzcwMzc6MjU5MTksMzcwMzg6MjU5NzIsMzcwMzk6MjYxNDMsMzcwNDA6MjYyMjgsMzcwNDE6MjY4NjYsMzcwNDI6MjY2NDYsMzcwNDM6Mjc0OTEsMzcwNDQ6MjgxNjUsMzcwNDU6MjkyOTgsMzcwNDY6Mjk5ODMsMzcwNDc6MzA0MjcsMzcwNDg6MzE5MzQsMzcwNDk6MzI4NTQsMzcwNTA6MjI3NjgsMzcwNTE6MzUwNjksMzcwNTI6MzUxOTksMzcwNTM6MzU0ODgsMzcwNTQ6MzU0NzUsMzcwNTU6MzU1MzEsMzcwNTY6MzY4OTMsMzcwNTc6MzcyNjYsMzcwNTg6Mzg3MzgsMzcwNTk6Mzg3NDUsMzcwNjA6MjU5OTMsMzcwNjE6MzEyNDYsMzcwNjI6MzMwMzAsMzcwNjM6Mzg1ODcsMzcwNjQ6MjQxMDksMzcwNjU6MjQ3OTYsMzcwNjY6MjUxMTQsMzcwNjc6MjYwMjEsMzcwNjg6MjYxMzIsMzcwNjk6MjY1MTIsMzcwNzA6MzA3MDcsMzcwNzE6MzEzMDksMzcwNzI6MzE4MjEsMzcwNzM6MzIzMTgsMzcwNzQ6MzMwMzQsMzcwNzU6MzYwMTIsMzcwNzY6MzYxOTYsMzcwNzc6MzYzMjEsMzcwNzg6MzY0NDcsMzcwNzk6MzA4ODksMzcwODA6MjA5OTksMzcwODE6MjUzMDUsMzcwODI6MjU1MDksMzcwODM6MjU2NjYsMzcwODQ6MjUyNDAsMzcwODU6MzUzNzMsMzcwODY6MzEzNjMsMzcwODc6MzE2ODAsMzcwODg6MzU1MDAsMzcwODk6Mzg2MzQsMzcwOTA6MzIxMTgsMzcwOTE6MzMyOTIsMzcwOTI6MzQ2MzMsMzcwOTM6MjAxODUsMzcwOTQ6MjA4MDgsMzcwOTU6MjEzMTUsMzcwOTY6MjEzNDQsMzcwOTc6MjM0NTksMzcwOTg6MjM1NTQsMzcwOTk6MjM1NzQsMzcxMDA6MjQwMjksMzcxMDE6MjUxMjYsMzcxMDI6MjUxNTksMzcxMDM6MjU3NzYsMzcxMDQ6MjY2NDMsMzcxMDU6MjY2NzYsMzcxMDY6Mjc4NDksMzcxMDc6Mjc5NzMsMzcxMDg6Mjc5MjcsMzcxMDk6MjY1NzksMzcxMTA6Mjg1MDgsMzcxMTE6MjkwMDYsMzcxMTI6MjkwNTMsMzcxMTM6MjYwNTksMzcxMTQ6MzEzNTksMzcxMTU6MzE2NjEsMzcxMTY6MzIyMTgsMzcxODQ6MzIzMzAsMzcxODU6MzI2ODAsMzcxODY6MzMxNDYsMzcxODc6MzMzMDcsMzcxODg6MzMzMzcsMzcxODk6MzQyMTQsMzcxOTA6MzU0MzgsMzcxOTE6MzYwNDYsMzcxOTI6MzYzNDEsMzcxOTM6MzY5ODQsMzcxOTQ6MzY5ODMsMzcxOTU6Mzc1NDksMzcxOTY6Mzc1MjEsMzcxOTc6MzgyNzUsMzcxOTg6Mzk4NTQsMzcxOTk6MjEwNjksMzcyMDA6MjE4OTIsMzcyMDE6Mjg0NzIsMzcyMDI6Mjg5ODIsMzcyMDM6MjA4NDAsMzcyMDQ6MzExMDksMzcyMDU6MzIzNDEsMzcyMDY6MzMyMDMsMzcyMDc6MzE5NTAsMzcyMDg6MjIwOTIsMzcyMDk6MjI2MDksMzcyMTA6MjM3MjAsMzcyMTE6MjU1MTQsMzcyMTI6MjYzNjYsMzcyMTM6MjYzNjUsMzcyMTQ6MjY5NzAsMzcyMTU6Mjk0MDEsMzcyMTY6MzAwOTUsMzcyMTc6MzAwOTQsMzcyMTg6MzA5OTAsMzcyMTk6MzEwNjIsMzcyMjA6MzExOTksMzcyMjE6MzE4OTUsMzcyMjI6MzIwMzIsMzcyMjM6MzIwNjgsMzcyMjQ6MzQzMTEsMzcyMjU6MzUzODAsMzcyMjY6Mzg0NTksMzcyMjc6MzY5NjEsMzcyMjg6NDA3MzYsMzcyMjk6MjA3MTEsMzcyMzA6MjExMDksMzcyMzE6MjE0NTIsMzcyMzI6MjE0NzQsMzcyMzM6MjA0ODksMzcyMzQ6MjE5MzAsMzcyMzU6MjI3NjYsMzcyMzY6MjI4NjMsMzcyMzc6MjkyNDUsMzcyMzg6MjM0MzUsMzcyMzk6MjM2NTIsMzcyNDA6MjEyNzcsMzcyNDE6MjQ4MDMsMzcyNDI6MjQ4MTksMzcyNDM6MjU0MzYsMzcyNDQ6MjU0NzUsMzcyNDU6MjU0MDcsMzcyNDY6MjU1MzEsMzcyNDg6MjU4MDUsMzcyNDk6MjYwODksMzcyNTA6MjYzNjEsMzcyNTE6MjQwMzUsMzcyNTI6MjcwODUsMzcyNTM6MjcxMzMsMzcyNTQ6Mjg0MzcsMzcyNTU6MjkxNTcsMzcyNTY6MjAxMDUsMzcyNTc6MzAxODUsMzcyNTg6MzA0NTYsMzcyNTk6MzEzNzksMzcyNjA6MzE5NjcsMzcyNjE6MzIyMDcsMzcyNjI6MzIxNTYsMzcyNjM6MzI4NjUsMzcyNjQ6MzM2MDksMzcyNjU6MzM2MjQsMzcyNjY6MzM5MDAsMzcyNjc6MzM5ODAsMzcyNjg6MzQyOTksMzcyNjk6MzUwMTMsMzcyNzA6MzYyMDgsMzcyNzE6MzY4NjUsMzcyNzI6MzY5NzMsMzcyNzM6Mzc3ODMsMzcyNzQ6Mzg2ODQsMzcyNzU6Mzk0NDIsMzcyNzY6MjA2ODcsMzcyNzc6MjI2NzksMzcyNzg6MjQ5NzQsMzcyNzk6MzMyMzUsMzcyODA6MzQxMDEsMzcyODE6MzYxMDQsMzcyODI6MzY4OTYsMzcyODM6MjA0MTksMzcyODQ6MjA1OTYsMzcyODU6MjEwNjMsMzcyODY6MjEzNjMsMzcyODc6MjQ2ODcsMzcyODg6MjU0MTcsMzcyODk6MjY0NjMsMzcyOTA6MjgyMDQsMzcyOTE6MzYyNzUsMzcyOTI6MzY4OTUsMzcyOTM6MjA0MzksMzcyOTQ6MjM2NDYsMzcyOTU6MzYwNDIsMzcyOTY6MjYwNjMsMzcyOTc6MzIxNTQsMzcyOTg6MjEzMzAsMzcyOTk6MzQ5NjYsMzczMDA6MjA4NTQsMzczMDE6MjU1MzksMzczMDI6MjMzODQsMzczMDM6MjM0MDMsMzczMDQ6MjM1NjIsMzczMDU6MjU2MTMsMzczMDY6MjY0NDksMzczMDc6MzY5NTYsMzczMDg6MjAxODIsMzczMDk6MjI4MTAsMzczMTA6MjI4MjYsMzczMTE6Mjc3NjAsMzczMTI6MzU0MDksMzczMTM6MjE4MjIsMzczMTQ6MjI1NDksMzczMTU6MjI5NDksMzczMTY6MjQ4MTYsMzczMTc6MjUxNzEsMzczMTg6MjY1NjEsMzczMTk6MzMzMzMsMzczMjA6MjY5NjUsMzczMjE6Mzg0NjQsMzczMjI6MzkzNjQsMzczMjM6Mzk0NjQsMzczMjQ6MjAzMDcsMzczMjU6MjI1MzQsMzczMjY6MjM1NTAsMzczMjc6MzI3ODQsMzczMjg6MjM3MjksMzczMjk6MjQxMTEsMzczMzA6MjQ0NTMsMzczMzE6MjQ2MDgsMzczMzI6MjQ5MDcsMzczMzM6MjUxNDAsMzczMzQ6MjYzNjcsMzczMzU6Mjc4ODgsMzczMzY6MjgzODIsMzczMzc6MzI5NzQsMzczMzg6MzMxNTEsMzczMzk6MzM0OTIsMzczNDA6MzQ5NTUsMzczNDE6MzYwMjQsMzczNDI6MzY4NjQsMzczNDM6MzY5MTAsMzczNDQ6Mzg1MzgsMzczNDU6NDA2NjcsMzczNDY6Mzk4OTksMzczNDc6MjAxOTUsMzczNDg6MjE0ODgsMzczNDk6MjI4MjMsMzczNTA6MzE1MzIsMzczNTE6MzcyNjEsMzczNTI6Mzg5ODgsMzczNTM6NDA0NDEsMzczNTQ6MjgzODEsMzczNTU6Mjg3MTEsMzczNTY6MjEzMzEsMzczNTc6MjE4MjgsMzczNTg6MjM0MjksMzczNTk6MjUxNzYsMzczNjA6MjUyNDYsMzczNjE6MjUyOTksMzczNjI6Mjc4MTAsMzczNjM6Mjg2NTUsMzczNjQ6Mjk3MzAsMzczNjU6MzUzNTEsMzczNjY6Mzc5NDQsMzczNjc6Mjg2MDksMzczNjg6MzU1ODIsMzczNjk6MzM1OTIsMzczNzA6MjA5NjcsMzczNzE6MzQ1NTIsMzczNzI6MjE0ODIsMzc0NDA6MjE0ODEsMzc0NDE6MjAyOTQsMzc0NDI6MzY5NDgsMzc0NDM6MzY3ODQsMzc0NDQ6MjI4OTAsMzc0NDU6MzMwNzMsMzc0NDY6MjQwNjEsMzc0NDc6MzE0NjYsMzc0NDg6MzY3OTksMzc0NDk6MjY4NDIsMzc0NTA6MzU4OTUsMzc0NTE6Mjk0MzIsMzc0NTI6NDAwMDgsMzc0NTM6MjcxOTcsMzc0NTQ6MzU1MDQsMzc0NTU6MjAwMjUsMzc0NTY6MjEzMzYsMzc0NTc6MjIwMjIsMzc0NTg6MjIzNzQsMzc0NTk6MjUyODUsMzc0NjA6MjU1MDYsMzc0NjE6MjYwODYsMzc0NjI6Mjc0NzAsMzc0NjM6MjgxMjksMzc0NjQ6MjgyNTEsMzc0NjU6Mjg4NDUsMzc0NjY6MzA3MDEsMzc0Njc6MzE0NzEsMzc0Njg6MzE2NTgsMzc0Njk6MzIxODcsMzc0NzA6MzI4MjksMzc0NzE6MzI5NjYsMzc0NzI6MzQ1MDcsMzc0NzM6MzU0NzcsMzc0NzQ6Mzc3MjMsMzc0NzU6MjIyNDMsMzc0NzY6MjI3MjcsMzc0Nzc6MjQzODIsMzc0Nzg6MjYwMjksMzc0Nzk6MjYyNjIsMzc0ODA6MjcyNjQsMzc0ODE6Mjc1NzMsMzc0ODI6MzAwMDcsMzc0ODM6MzU1MjcsMzc0ODQ6MjA1MTYsMzc0ODU6MzA2OTMsMzc0ODY6MjIzMjAsMzc0ODc6MjQzNDcsMzc0ODg6MjQ2NzcsMzc0ODk6MjYyMzQsMzc0OTA6Mjc3NDQsMzc0OTE6MzAxOTYsMzc0OTI6MzEyNTgsMzc0OTM6MzI2MjIsMzc0OTQ6MzMyNjgsMzc0OTU6MzQ1ODQsMzc0OTY6MzY5MzMsMzc0OTc6MzkzNDcsMzc0OTg6MzE2ODksMzc0OTk6MzAwNDQsMzc1MDA6MzE0ODEsMzc1MDE6MzE1NjksMzc1MDI6MzM5ODgsMzc1MDQ6MzY4ODAsMzc1MDU6MzEyMDksMzc1MDY6MzEzNzgsMzc1MDc6MzM1OTAsMzc1MDg6MjMyNjUsMzc1MDk6MzA1MjgsMzc1MTA6MjAwMTMsMzc1MTE6MjAyMTAsMzc1MTI6MjM0NDksMzc1MTM6MjQ1NDQsMzc1MTQ6MjUyNzcsMzc1MTU6MjYxNzIsMzc1MTY6MjY2MDksMzc1MTc6Mjc4ODAsMzc1MTg6MzQ0MTEsMzc1MTk6MzQ5MzUsMzc1MjA6MzUzODcsMzc1MjE6MzcxOTgsMzc1MjI6Mzc2MTksMzc1MjM6MzkzNzYsMzc1MjQ6MjcxNTksMzc1MjU6Mjg3MTAsMzc1MjY6Mjk0ODIsMzc1Mjc6MzM1MTEsMzc1Mjg6MzM4NzksMzc1Mjk6MzYwMTUsMzc1MzA6MTk5NjksMzc1MzE6MjA4MDYsMzc1MzI6MjA5MzksMzc1MzM6MjE4OTksMzc1MzQ6MjM1NDEsMzc1MzU6MjQwODYsMzc1MzY6MjQxMTUsMzc1Mzc6MjQxOTMsMzc1Mzg6MjQzNDAsMzc1Mzk6MjQzNzMsMzc1NDA6MjQ0MjcsMzc1NDE6MjQ1MDAsMzc1NDI6MjUwNzQsMzc1NDM6MjUzNjEsMzc1NDQ6MjYyNzQsMzc1NDU6MjYzOTcsMzc1NDY6Mjg1MjYsMzc1NDc6MjkyNjYsMzc1NDg6MzAwMTAsMzc1NDk6MzA1MjIsMzc1NTA6MzI4ODQsMzc1NTE6MzMwODEsMzc1NTI6MzMxNDQsMzc1NTM6MzQ2NzgsMzc1NTQ6MzU1MTksMzc1NTU6MzU1NDgsMzc1NTY6MzYyMjksMzc1NTc6MzYzMzksMzc1NTg6Mzc1MzAsMzc1NTk6MzgyNjMsMzc1NjA6Mzg5MTQsMzc1NjE6NDAxNjUsMzc1NjI6MjExODksMzc1NjM6MjU0MzEsMzc1NjQ6MzA0NTIsMzc1NjU6MjYzODksMzc1NjY6Mjc3ODQsMzc1Njc6Mjk2NDUsMzc1Njg6MzYwMzUsMzc1Njk6Mzc4MDYsMzc1NzA6Mzg1MTUsMzc1NzE6Mjc5NDEsMzc1NzI6MjI2ODQsMzc1NzM6MjY4OTQsMzc1NzQ6MjcwODQsMzc1NzU6MzY4NjEsMzc1NzY6Mzc3ODYsMzc1Nzc6MzAxNzEsMzc1Nzg6MzY4OTAsMzc1Nzk6MjI2MTgsMzc1ODA6MjY2MjYsMzc1ODE6MjU1MjQsMzc1ODI6MjcxMzEsMzc1ODM6MjAyOTEsMzc1ODQ6Mjg0NjAsMzc1ODU6MjY1ODQsMzc1ODY6MzY3OTUsMzc1ODc6MzQwODYsMzc1ODg6MzIxODAsMzc1ODk6Mzc3MTYsMzc1OTA6MjY5NDMsMzc1OTE6Mjg1MjgsMzc1OTI6MjIzNzgsMzc1OTM6MjI3NzUsMzc1OTQ6MjMzNDAsMzc1OTU6MzIwNDQsMzc1OTY6MjkyMjYsMzc1OTc6MjE1MTQsMzc1OTg6MzczNDcsMzc1OTk6NDAzNzIsMzc2MDA6MjAxNDEsMzc2MDE6MjAzMDIsMzc2MDI6MjA1NzIsMzc2MDM6MjA1OTcsMzc2MDQ6MjEwNTksMzc2MDU6MzU5OTgsMzc2MDY6MjE1NzYsMzc2MDc6MjI1NjQsMzc2MDg6MjM0NTAsMzc2MDk6MjQwOTMsMzc2MTA6MjQyMTMsMzc2MTE6MjQyMzcsMzc2MTI6MjQzMTEsMzc2MTM6MjQzNTEsMzc2MTQ6MjQ3MTYsMzc2MTU6MjUyNjksMzc2MTY6MjU0MDIsMzc2MTc6MjU1NTIsMzc2MTg6MjY3OTksMzc2MTk6Mjc3MTIsMzc2MjA6MzA4NTUsMzc2MjE6MzExMTgsMzc2MjI6MzEyNDMsMzc2MjM6MzIyMjQsMzc2MjQ6MzMzNTEsMzc2MjU6MzUzMzAsMzc2MjY6MzU1NTgsMzc2Mjc6MzY0MjAsMzc2Mjg6MzY4ODMsMzc2OTY6MzcwNDgsMzc2OTc6MzcxNjUsMzc2OTg6MzczMzYsMzc2OTk6NDA3MTgsMzc3MDA6Mjc4NzcsMzc3MDE6MjU2ODgsMzc3MDI6MjU4MjYsMzc3MDM6MjU5NzMsMzc3MDQ6Mjg0MDQsMzc3MDU6MzAzNDAsMzc3MDY6MzE1MTUsMzc3MDc6MzY5NjksMzc3MDg6Mzc4NDEsMzc3MDk6MjgzNDYsMzc3MTA6MjE3NDYsMzc3MTE6MjQ1MDUsMzc3MTI6MjU3NjQsMzc3MTM6MzY2ODUsMzc3MTQ6MzY4NDUsMzc3MTU6Mzc0NDQsMzc3MTY6MjA4NTYsMzc3MTc6MjI2MzUsMzc3MTg6MjI4MjUsMzc3MTk6MjM2MzcsMzc3MjA6MjQyMTUsMzc3MjE6MjgxNTUsMzc3MjI6MzIzOTksMzc3MjM6Mjk5ODAsMzc3MjQ6MzYwMjgsMzc3MjU6MzY1NzgsMzc3MjY6MzkwMDMsMzc3Mjc6Mjg4NTcsMzc3Mjg6MjAyNTMsMzc3Mjk6Mjc1ODMsMzc3MzA6Mjg1OTMsMzc3MzE6M2U0LDM3NzMyOjM4NjUxLDM3NzMzOjIwODE0LDM3NzM0OjIxNTIwLDM3NzM1OjIyNTgxLDM3NzM2OjIyNjE1LDM3NzM3OjIyOTU2LDM3NzM4OjIzNjQ4LDM3NzM5OjI0NDY2LDM3NzQwOjI2MDA3LDM3NzQxOjI2NDYwLDM3NzQyOjI4MTkzLDM3NzQzOjMwMzMxLDM3NzQ0OjMzNzU5LDM3NzQ1OjM2MDc3LDM3NzQ2OjM2ODg0LDM3NzQ3OjM3MTE3LDM3NzQ4OjM3NzA5LDM3NzQ5OjMwNzU3LDM3NzUwOjMwNzc4LDM3NzUxOjIxMTYyLDM3NzUyOjI0MjMwLDM3NzUzOjIyMzAzLDM3NzU0OjIyOTAwLDM3NzU1OjI0NTk0LDM3NzU2OjIwNDk4LDM3NzU3OjIwODI2LDM3NzU4OjIwOTA4LDM3NzYwOjIwOTQxLDM3NzYxOjIwOTkyLDM3NzYyOjIxNzc2LDM3NzYzOjIyNjEyLDM3NzY0OjIyNjE2LDM3NzY1OjIyODcxLDM3NzY2OjIzNDQ1LDM3NzY3OjIzNzk4LDM3NzY4OjIzOTQ3LDM3NzY5OjI0NzY0LDM3NzcwOjI1MjM3LDM3NzcxOjI1NjQ1LDM3NzcyOjI2NDgxLDM3NzczOjI2NjkxLDM3Nzc0OjI2ODEyLDM3Nzc1OjI2ODQ3LDM3Nzc2OjMwNDIzLDM3Nzc3OjI4MTIwLDM3Nzc4OjI4MjcxLDM3Nzc5OjI4MDU5LDM3NzgwOjI4NzgzLDM3NzgxOjI5MTI4LDM3NzgyOjI0NDAzLDM3NzgzOjMwMTY4LDM3Nzg0OjMxMDk1LDM3Nzg1OjMxNTYxLDM3Nzg2OjMxNTcyLDM3Nzg3OjMxNTcwLDM3Nzg4OjMxOTU4LDM3Nzg5OjMyMTEzLDM3NzkwOjIxMDQwLDM3NzkxOjMzODkxLDM3NzkyOjM0MTUzLDM3NzkzOjM0Mjc2LDM3Nzk0OjM1MzQyLDM3Nzk1OjM1NTg4LDM3Nzk2OjM1OTEwLDM3Nzk3OjM2MzY3LDM3Nzk4OjM2ODY3LDM3Nzk5OjM2ODc5LDM3ODAwOjM3OTEzLDM3ODAxOjM4NTE4LDM3ODAyOjM4OTU3LDM3ODAzOjM5NDcyLDM3ODA0OjM4MzYwLDM3ODA1OjIwNjg1LDM3ODA2OjIxMjA1LDM3ODA3OjIxNTE2LDM3ODA4OjIyNTMwLDM3ODA5OjIzNTY2LDM3ODEwOjI0OTk5LDM3ODExOjI1NzU4LDM3ODEyOjI3OTM0LDM3ODEzOjMwNjQzLDM3ODE0OjMxNDYxLDM3ODE1OjMzMDEyLDM3ODE2OjMzNzk2LDM3ODE3OjM2OTQ3LDM3ODE4OjM3NTA5LDM3ODE5OjIzNzc2LDM3ODIwOjQwMTk5LDM3ODIxOjIxMzExLDM3ODIyOjI0NDcxLDM3ODIzOjI0NDk5LDM3ODI0OjI4MDYwLDM3ODI1OjI5MzA1LDM3ODI2OjMwNTYzLDM3ODI3OjMxMTY3LDM3ODI4OjMxNzE2LDM3ODI5OjI3NjAyLDM3ODMwOjI5NDIwLDM3ODMxOjM1NTAxLDM3ODMyOjI2NjI3LDM3ODMzOjI3MjMzLDM3ODM0OjIwOTg0LDM3ODM1OjMxMzYxLDM3ODM2OjI2OTMyLDM3ODM3OjIzNjI2LDM3ODM4OjQwMTgyLDM3ODM5OjMzNTE1LDM3ODQwOjIzNDkzLDM3ODQxOjM3MTkzLDM3ODQyOjI4NzAyLDM3ODQzOjIyMTM2LDM3ODQ0OjIzNjYzLDM3ODQ1OjI0Nzc1LDM3ODQ2OjI1OTU4LDM3ODQ3OjI3Nzg4LDM3ODQ4OjM1OTMwLDM3ODQ5OjM2OTI5LDM3ODUwOjM4OTMxLDM3ODUxOjIxNTg1LDM3ODUyOjI2MzExLDM3ODUzOjM3Mzg5LDM3ODU0OjIyODU2LDM3ODU1OjM3MDI3LDM3ODU2OjIwODY5LDM3ODU3OjIwMDQ1LDM3ODU4OjIwOTcwLDM3ODU5OjM0MjAxLDM3ODYwOjM1NTk4LDM3ODYxOjI4NzYwLDM3ODYyOjI1NDY2LDM3ODYzOjM3NzA3LDM3ODY0OjI2OTc4LDM3ODY1OjM5MzQ4LDM3ODY2OjMyMjYwLDM3ODY3OjMwMDcxLDM3ODY4OjIxMzM1LDM3ODY5OjI2OTc2LDM3ODcwOjM2NTc1LDM3ODcxOjM4NjI3LDM3ODcyOjI3NzQxLDM3ODczOjIwMTA4LDM3ODc0OjIzNjEyLDM3ODc1OjI0MzM2LDM3ODc2OjM2ODQxLDM3ODc3OjIxMjUwLDM3ODc4OjM2MDQ5LDM3ODc5OjMyOTA1LDM3ODgwOjM0NDI1LDM3ODgxOjI0MzE5LDM3ODgyOjI2MDg1LDM3ODgzOjIwMDgzLDM3ODg0OjIwODM3LDM3OTUyOjIyOTE0LDM3OTUzOjIzNjE1LDM3OTU0OjM4ODk0LDM3OTU1OjIwMjE5LDM3OTU2OjIyOTIyLDM3OTU3OjI0NTI1LDM3OTU4OjM1NDY5LDM3OTU5OjI4NjQxLDM3OTYwOjMxMTUyLDM3OTYxOjMxMDc0LDM3OTYyOjIzNTI3LDM3OTYzOjMzOTA1LDM3OTY0OjI5NDgzLDM3OTY1OjI5MTA1LDM3OTY2OjI0MTgwLDM3OTY3OjI0NTY1LDM3OTY4OjI1NDY3LDM3OTY5OjI1NzU0LDM3OTcwOjI5MTIzLDM3OTcxOjMxODk2LDM3OTcyOjIwMDM1LDM3OTczOjI0MzE2LDM3OTc0OjIwMDQzLDM3OTc1OjIyNDkyLDM3OTc2OjIyMTc4LDM3OTc3OjI0NzQ1LDM3OTc4OjI4NjExLDM3OTc5OjMyMDEzLDM3OTgwOjMzMDIxLDM3OTgxOjMzMDc1LDM3OTgyOjMzMjE1LDM3OTgzOjM2Nzg2LDM3OTg0OjM1MjIzLDM3OTg1OjM0NDY4LDM3OTg2OjI0MDUyLDM3OTg3OjI1MjI2LDM3OTg4OjI1NzczLDM3OTg5OjM1MjA3LDM3OTkwOjI2NDg3LDM3OTkxOjI3ODc0LDM3OTkyOjI3OTY2LDM3OTkzOjI5NzUwLDM3OTk0OjMwNzcyLDM3OTk1OjIzMTEwLDM3OTk2OjMyNjI5LDM3OTk3OjMzNDUzLDM3OTk4OjM5MzQwLDM3OTk5OjIwNDY3LDM4ZTM6MjQyNTksMzgwMDE6MjUzMDksMzgwMDI6MjU0OTAsMzgwMDM6MjU5NDMsMzgwMDQ6MjY0NzksMzgwMDU6MzA0MDMsMzgwMDY6MjkyNjAsMzgwMDc6MzI5NzIsMzgwMDg6MzI5NTQsMzgwMDk6MzY2NDksMzgwMTA6MzcxOTcsMzgwMTE6MjA0OTMsMzgwMTI6MjI1MjEsMzgwMTM6MjMxODYsMzgwMTQ6MjY3NTcsMzgwMTY6MjY5OTUsMzgwMTc6MjkwMjgsMzgwMTg6Mjk0MzcsMzgwMTk6MzYwMjMsMzgwMjA6MjI3NzAsMzgwMjE6MzYwNjQsMzgwMjI6Mzg1MDYsMzgwMjM6MzY4ODksMzgwMjQ6MzQ2ODcsMzgwMjU6MzEyMDQsMzgwMjY6MzA2OTUsMzgwMjc6MzM4MzMsMzgwMjg6MjAyNzEsMzgwMjk6MjEwOTMsMzgwMzA6MjEzMzgsMzgwMzE6MjUyOTMsMzgwMzI6MjY1NzUsMzgwMzM6Mjc4NTAsMzgwMzQ6MzAzMzMsMzgwMzU6MzE2MzYsMzgwMzY6MzE4OTMsMzgwMzc6MzMzMzQsMzgwMzg6MzQxODAsMzgwMzk6MzY4NDMsMzgwNDA6MjYzMzMsMzgwNDE6Mjg0NDgsMzgwNDI6MjkxOTAsMzgwNDM6MzIyODMsMzgwNDQ6MzM3MDcsMzgwNDU6MzkzNjEsMzgwNDY6NDA2MTQsMzgwNDc6MjA5ODksMzgwNDg6MzE2NjUsMzgwNDk6MzA4MzQsMzgwNTA6MzE2NzIsMzgwNTE6MzI5MDMsMzgwNTI6MzE1NjAsMzgwNTM6MjczNjgsMzgwNTQ6MjQxNjEsMzgwNTU6MzI5MDgsMzgwNTY6MzAwMzMsMzgwNTc6MzAwNDgsMzgwNTg6MjA4NDMsMzgwNTk6Mzc0NzQsMzgwNjA6MjgzMDAsMzgwNjE6MzAzMzAsMzgwNjI6MzcyNzEsMzgwNjM6Mzk2NTgsMzgwNjQ6MjAyNDAsMzgwNjU6MzI2MjQsMzgwNjY6MjUyNDQsMzgwNjc6MzE1NjcsMzgwNjg6MzgzMDksMzgwNjk6NDAxNjksMzgwNzA6MjIxMzgsMzgwNzE6MjI2MTcsMzgwNzI6MzQ1MzIsMzgwNzM6Mzg1ODgsMzgwNzQ6MjAyNzYsMzgwNzU6MjEwMjgsMzgwNzY6MjEzMjIsMzgwNzc6MjE0NTMsMzgwNzg6MjE0NjcsMzgwNzk6MjQwNzAsMzgwODA6MjU2NDQsMzgwODE6MjYwMDEsMzgwODI6MjY0OTUsMzgwODM6Mjc3MTAsMzgwODQ6Mjc3MjYsMzgwODU6MjkyNTYsMzgwODY6MjkzNTksMzgwODc6Mjk2NzcsMzgwODg6MzAwMzYsMzgwODk6MzIzMjEsMzgwOTA6MzMzMjQsMzgwOTE6MzQyODEsMzgwOTI6MzYwMDksMzgwOTM6MzE2ODQsMzgwOTQ6MzczMTgsMzgwOTU6MjkwMzMsMzgwOTY6Mzg5MzAsMzgwOTc6MzkxNTEsMzgwOTg6MjU0MDUsMzgwOTk6MjYyMTcsMzgxMDA6MzAwNTgsMzgxMDE6MzA0MzYsMzgxMDI6MzA5MjgsMzgxMDM6MzQxMTUsMzgxMDQ6MzQ1NDIsMzgxMDU6MjEyOTAsMzgxMDY6MjEzMjksMzgxMDc6MjE1NDIsMzgxMDg6MjI5MTUsMzgxMDk6MjQxOTksMzgxMTA6MjQ0NDQsMzgxMTE6MjQ3NTQsMzgxMTI6MjUxNjEsMzgxMTM6MjUyMDksMzgxMTQ6MjUyNTksMzgxMTU6MjZlMywzODExNjoyNzYwNCwzODExNzoyNzg1MiwzODExODozMDEzMCwzODExOTozMDM4MiwzODEyMDozMDg2NSwzODEyMTozMTE5MiwzODEyMjozMjIwMywzODEyMzozMjYzMSwzODEyNDozMjkzMywzODEyNTozNDk4NywzODEyNjozNTUxMywzODEyNzozNjAyNywzODEyODozNjk5MSwzODEyOTozODc1MCwzODEzMDozOTEzMSwzODEzMToyNzE0NywzODEzMjozMTgwMCwzODEzMzoyMDYzMywzODEzNDoyMzYxNCwzODEzNToyNDQ5NCwzODEzNjoyNjUwMywzODEzNzoyNzYwOCwzODEzODoyOTc0OSwzODEzOTozMDQ3MywzODE0MDozMjY1NCwzODIwODo0MDc2MywzODIwOToyNjU3MCwzODIxMDozMTI1NSwzODIxMToyMTMwNSwzODIxMjozMDA5MSwzODIxMzozOTY2MSwzODIxNDoyNDQyMiwzODIxNTozMzE4MSwzODIxNjozMzc3NywzODIxNzozMjkyMCwzODIxODoyNDM4MCwzODIxOToyNDUxNywzODIyMDozMDA1MCwzODIyMTozMTU1OCwzODIyMjozNjkyNCwzODIyMzoyNjcyNywzODIyNDoyMzAxOSwzODIyNToyMzE5NSwzODIyNjozMjAxNiwzODIyNzozMDMzNCwzODIyODozNTYyOCwzODIyOToyMDQ2OSwzODIzMDoyNDQyNiwzODIzMToyNzE2MSwzODIzMjoyNzcwMywzODIzMzoyODQxOCwzODIzNDoyOTkyMiwzODIzNTozMTA4MCwzODIzNjozNDkyMCwzODIzNzozNTQxMywzODIzODozNTk2MSwzODIzOToyNDI4NywzODI0MDoyNTU1MSwzODI0MTozMDE0OSwzODI0MjozMTE4NiwzODI0MzozMzQ5NSwzODI0NDozNzY3MiwzODI0NTozNzYxOCwzODI0NjozMzk0OCwzODI0NzozNDU0MSwzODI0ODozOTk4MSwzODI0OToyMTY5NywzODI1MDoyNDQyOCwzODI1MToyNTk5NiwzODI1MjoyNzk5NiwzODI1MzoyODY5MywzODI1NDozNjAwNywzODI1NTozNjA1MSwzODI1NjozODk3MSwzODI1NzoyNTkzNSwzODI1ODoyOTk0MiwzODI1OToxOTk4MSwzODI2MDoyMDE4NCwzODI2MToyMjQ5NiwzODI2MjoyMjgyNywzODI2MzoyMzE0MiwzODI2NDoyMzUwMCwzODI2NToyMDkwNCwzODI2NjoyNDA2NywzODI2NzoyNDIyMCwzODI2ODoyNDU5OCwzODI2OToyNTIwNiwzODI3MDoyNTk3NSwzODI3MjoyNjAyMywzODI3MzoyNjIyMiwzODI3NDoyODAxNCwzODI3NToyOTIzOCwzODI3NjozMTUyNiwzODI3NzozMzEwNCwzODI3ODozMzE3OCwzODI3OTozMzQzMywzODI4MDozNTY3NiwzODI4MTozNmUzLDM4MjgyOjM2MDcwLDM4MjgzOjM2MjEyLDM4Mjg0OjM4NDI4LDM4Mjg1OjM4NDY4LDM4Mjg2OjIwMzk4LDM4Mjg3OjI1NzcxLDM4Mjg4OjI3NDk0LDM4Mjg5OjMzMzEwLDM4MjkwOjMzODg5LDM4MjkxOjM0MTU0LDM4MjkyOjM3MDk2LDM4MjkzOjIzNTUzLDM4Mjk0OjI2OTYzLDM4Mjk1OjM5MDgwLDM4Mjk2OjMzOTE0LDM4Mjk3OjM0MTM1LDM4Mjk4OjIwMjM5LDM4Mjk5OjIxMTAzLDM4MzAwOjI0NDg5LDM4MzAxOjI0MTMzLDM4MzAyOjI2MzgxLDM4MzAzOjMxMTE5LDM4MzA0OjMzMTQ1LDM4MzA1OjM1MDc5LDM4MzA2OjM1MjA2LDM4MzA3OjI4MTQ5LDM4MzA4OjI0MzQzLDM4MzA5OjI1MTczLDM4MzEwOjI3ODMyLDM4MzExOjIwMTc1LDM4MzEyOjI5Mjg5LDM4MzEzOjM5ODI2LDM4MzE0OjIwOTk4LDM4MzE1OjIxNTYzLDM4MzE2OjIyMTMyLDM4MzE3OjIyNzA3LDM4MzE4OjI0OTk2LDM4MzE5OjI1MTk4LDM4MzIwOjI4OTU0LDM4MzIxOjIyODk0LDM4MzIyOjMxODgxLDM4MzIzOjMxOTY2LDM4MzI0OjMyMDI3LDM4MzI1OjM4NjQwLDM4MzI2OjI1OTkxLDM4MzI3OjMyODYyLDM4MzI4OjE5OTkzLDM4MzI5OjIwMzQxLDM4MzMwOjIwODUzLDM4MzMxOjIyNTkyLDM4MzMyOjI0MTYzLDM4MzMzOjI0MTc5LDM4MzM0OjI0MzMwLDM4MzM1OjI2NTY0LDM4MzM2OjIwMDA2LDM4MzM3OjM0MTA5LDM4MzM4OjM4MjgxLDM4MzM5OjM4NDkxLDM4MzQwOjMxODU5LDM4MzQxOjM4OTEzLDM4MzQyOjIwNzMxLDM4MzQzOjIyNzIxLDM4MzQ0OjMwMjk0LDM4MzQ1OjMwODg3LDM4MzQ2OjIxMDI5LDM4MzQ3OjMwNjI5LDM4MzQ4OjM0MDY1LDM4MzQ5OjMxNjIyLDM4MzUwOjIwNTU5LDM4MzUxOjIyNzkzLDM4MzUyOjI5MjU1LDM4MzUzOjMxNjg3LDM4MzU0OjMyMjMyLDM4MzU1OjM2Nzk0LDM4MzU2OjM2ODIwLDM4MzU3OjM2OTQxLDM4MzU4OjIwNDE1LDM4MzU5OjIxMTkzLDM4MzYwOjIzMDgxLDM4MzYxOjI0MzIxLDM4MzYyOjM4ODI5LDM4MzYzOjIwNDQ1LDM4MzY0OjMzMzAzLDM4MzY1OjM3NjEwLDM4MzY2OjIyMjc1LDM4MzY3OjI1NDI5LDM4MzY4OjI3NDk3LDM4MzY5OjI5OTk1LDM4MzcwOjM1MDM2LDM4MzcxOjM2NjI4LDM4MzcyOjMxMjk4LDM4MzczOjIxMjE1LDM4Mzc0OjIyNjc1LDM4Mzc1OjI0OTE3LDM4Mzc2OjI1MDk4LDM4Mzc3OjI2Mjg2LDM4Mzc4OjI3NTk3LDM4Mzc5OjMxODA3LDM4MzgwOjMzNzY5LDM4MzgxOjIwNTE1LDM4MzgyOjIwNDcyLDM4MzgzOjIxMjUzLDM4Mzg0OjIxNTc0LDM4Mzg1OjIyNTc3LDM4Mzg2OjIyODU3LDM4Mzg3OjIzNDUzLDM4Mzg4OjIzNzkyLDM4Mzg5OjIzNzkxLDM4MzkwOjIzODQ5LDM4MzkxOjI0MjE0LDM4MzkyOjI1MjY1LDM4MzkzOjI1NDQ3LDM4Mzk0OjI1OTE4LDM4Mzk1OjI2MDQxLDM4Mzk2OjI2Mzc5LDM4NDY0OjI3ODYxLDM4NDY1OjI3ODczLDM4NDY2OjI4OTIxLDM4NDY3OjMwNzcwLDM4NDY4OjMyMjk5LDM4NDY5OjMyOTkwLDM4NDcwOjMzNDU5LDM4NDcxOjMzODA0LDM4NDcyOjM0MDI4LDM4NDczOjM0NTYyLDM4NDc0OjM1MDkwLDM4NDc1OjM1MzcwLDM4NDc2OjM1OTE0LDM4NDc3OjM3MDMwLDM4NDc4OjM3NTg2LDM4NDc5OjM5MTY1LDM4NDgwOjQwMTc5LDM4NDgxOjQwMzAwLDM4NDgyOjIwMDQ3LDM4NDgzOjIwMTI5LDM4NDg0OjIwNjIxLDM4NDg1OjIxMDc4LDM4NDg2OjIyMzQ2LDM4NDg3OjIyOTUyLDM4NDg4OjI0MTI1LDM4NDg5OjI0NTM2LDM4NDkwOjI0NTM3LDM4NDkxOjI1MTUxLDM4NDkyOjI2MjkyLDM4NDkzOjI2Mzk1LDM4NDk0OjI2NTc2LDM4NDk1OjI2ODM0LDM4NDk2OjIwODgyLDM4NDk3OjMyMDMzLDM4NDk4OjMyOTM4LDM4NDk5OjMzMTkyLDM4NTAwOjM1NTg0LDM4NTAxOjM1OTgwLDM4NTAyOjM2MDMxLDM4NTAzOjM3NTAyLDM4NTA0OjM4NDUwLDM4NTA1OjIxNTM2LDM4NTA2OjM4OTU2LDM4NTA3OjIxMjcxLDM4NTA4OjIwNjkzLDM4NTA5OjIxMzQwLDM4NTEwOjIyNjk2LDM4NTExOjI1Nzc4LDM4NTEyOjI2NDIwLDM4NTEzOjI5Mjg3LDM4NTE0OjMwNTY2LDM4NTE1OjMxMzAyLDM4NTE2OjM3MzUwLDM4NTE3OjIxMTg3LDM4NTE4OjI3ODA5LDM4NTE5OjI3NTI2LDM4NTIwOjIyNTI4LDM4NTIxOjI0MTQwLDM4NTIyOjIyODY4LDM4NTIzOjI2NDEyLDM4NTI0OjMyNzYzLDM4NTI1OjIwOTYxLDM4NTI2OjMwNDA2LDM4NTI4OjI1NzA1LDM4NTI5OjMwOTUyLDM4NTMwOjM5NzY0LDM4NTMxOjQwNjM1LDM4NTMyOjIyNDc1LDM4NTMzOjIyOTY5LDM4NTM0OjI2MTUxLDM4NTM1OjI2NTIyLDM4NTM2OjI3NTk4LDM4NTM3OjIxNzM3LDM4NTM4OjI3MDk3LDM4NTM5OjI0MTQ5LDM4NTQwOjMzMTgwLDM4NTQxOjI2NTE3LDM4NTQyOjM5ODUwLDM4NTQzOjI2NjIyLDM4NTQ0OjQwMDE4LDM4NTQ1OjI2NzE3LDM4NTQ2OjIwMTM0LDM4NTQ3OjIwNDUxLDM4NTQ4OjIxNDQ4LDM4NTQ5OjI1MjczLDM4NTUwOjI2NDExLDM4NTUxOjI3ODE5LDM4NTUyOjM2ODA0LDM4NTUzOjIwMzk3LDM4NTU0OjMyMzY1LDM4NTU1OjQwNjM5LDM4NTU2OjE5OTc1LDM4NTU3OjI0OTMwLDM4NTU4OjI4Mjg4LDM4NTU5OjI4NDU5LDM4NTYwOjM0MDY3LDM4NTYxOjIxNjE5LDM4NTYyOjI2NDEwLDM4NTYzOjM5NzQ5LDM4NTY0OjI0MDUxLDM4NTY1OjMxNjM3LDM4NTY2OjIzNzI0LDM4NTY3OjIzNDk0LDM4NTY4OjM0NTg4LDM4NTY5OjI4MjM0LDM4NTcwOjM0MDAxLDM4NTcxOjMxMjUyLDM4NTcyOjMzMDMyLDM4NTczOjIyOTM3LDM4NTc0OjMxODg1LDM4NTc1OjI3NjY1LDM4NTc2OjMwNDk2LDM4NTc3OjIxMjA5LDM4NTc4OjIyODE4LDM4NTc5OjI4OTYxLDM4NTgwOjI5Mjc5LDM4NTgxOjMwNjgzLDM4NTgyOjM4Njk1LDM4NTgzOjQwMjg5LDM4NTg0OjI2ODkxLDM4NTg1OjIzMTY3LDM4NTg2OjIzMDY0LDM4NTg3OjIwOTAxLDM4NTg4OjIxNTE3LDM4NTg5OjIxNjI5LDM4NTkwOjI2MTI2LDM4NTkxOjMwNDMxLDM4NTkyOjM2ODU1LDM4NTkzOjM3NTI4LDM4NTk0OjQwMTgwLDM4NTk1OjIzMDE4LDM4NTk2OjI5Mjc3LDM4NTk3OjI4MzU3LDM4NTk4OjIwODEzLDM4NTk5OjI2ODI1LDM4NjAwOjMyMTkxLDM4NjAxOjMyMjM2LDM4NjAyOjM4NzU0LDM4NjAzOjQwNjM0LDM4NjA0OjI1NzIwLDM4NjA1OjI3MTY5LDM4NjA2OjMzNTM4LDM4NjA3OjIyOTE2LDM4NjA4OjIzMzkxLDM4NjA5OjI3NjExLDM4NjEwOjI5NDY3LDM4NjExOjMwNDUwLDM4NjEyOjMyMTc4LDM4NjEzOjMyNzkxLDM4NjE0OjMzOTQ1LDM4NjE1OjIwNzg2LDM4NjE2OjI2NDA4LDM4NjE3OjQwNjY1LDM4NjE4OjMwNDQ2LDM4NjE5OjI2NDY2LDM4NjIwOjIxMjQ3LDM4NjIxOjM5MTczLDM4NjIyOjIzNTg4LDM4NjIzOjI1MTQ3LDM4NjI0OjMxODcwLDM4NjI1OjM2MDE2LDM4NjI2OjIxODM5LDM4NjI3OjI0NzU4LDM4NjI4OjMyMDExLDM4NjI5OjM4MjcyLDM4NjMwOjIxMjQ5LDM4NjMxOjIwMDYzLDM4NjMyOjIwOTE4LDM4NjMzOjIyODEyLDM4NjM0OjI5MjQyLDM4NjM1OjMyODIyLDM4NjM2OjM3MzI2LDM4NjM3OjI0MzU3LDM4NjM4OjMwNjkwLDM4NjM5OjIxMzgwLDM4NjQwOjI0NDQxLDM4NjQxOjMyMDA0LDM4NjQyOjM0MjIwLDM4NjQzOjM1Mzc5LDM4NjQ0OjM2NDkzLDM4NjQ1OjM4NzQyLDM4NjQ2OjI2NjExLDM4NjQ3OjM0MjIyLDM4NjQ4OjM3OTcxLDM4NjQ5OjI0ODQxLDM4NjUwOjI0ODQwLDM4NjUxOjI3ODMzLDM4NjUyOjMwMjkwLDM4NzIwOjM1NTY1LDM4NzIxOjM2NjY0LDM4NzIyOjIxODA3LDM4NzIzOjIwMzA1LDM4NzI0OjIwNzc4LDM4NzI1OjIxMTkxLDM4NzI2OjIxNDUxLDM4NzI3OjIzNDYxLDM4NzI4OjI0MTg5LDM4NzI5OjI0NzM2LDM4NzMwOjI0OTYyLDM4NzMxOjI1NTU4LDM4NzMyOjI2Mzc3LDM4NzMzOjI2NTg2LDM4NzM0OjI4MjYzLDM4NzM1OjI4MDQ0LDM4NzM2OjI5NDk0LDM4NzM3OjI5NDk1LDM4NzM4OjMwMDAxLDM4NzM5OjMxMDU2LDM4NzQwOjM1MDI5LDM4NzQxOjM1NDgwLDM4NzQyOjM2OTM4LDM4NzQzOjM3MDA5LDM4NzQ0OjM3MTA5LDM4NzQ1OjM4NTk2LDM4NzQ2OjM0NzAxLDM4NzQ3OjIyODA1LDM4NzQ4OjIwMTA0LDM4NzQ5OjIwMzEzLDM4NzUwOjE5OTgyLDM4NzUxOjM1NDY1LDM4NzUyOjM2NjcxLDM4NzUzOjM4OTI4LDM4NzU0OjIwNjUzLDM4NzU1OjI0MTg4LDM4NzU2OjIyOTM0LDM4NzU3OjIzNDgxLDM4NzU4OjI0MjQ4LDM4NzU5OjI1NTYyLDM4NzYwOjI1NTk0LDM4NzYxOjI1NzkzLDM4NzYyOjI2MzMyLDM4NzYzOjI2OTU0LDM4NzY0OjI3MDk2LDM4NzY1OjI3OTE1LDM4NzY2OjI4MzQyLDM4NzY3OjI5MDc2LDM4NzY4OjI5OTkyLDM4NzY5OjMxNDA3LDM4NzcwOjMyNjUwLDM4NzcxOjMyNzY4LDM4NzcyOjMzODY1LDM4NzczOjMzOTkzLDM4Nzc0OjM1MjAxLDM4Nzc1OjM1NjE3LDM4Nzc2OjM2MzYyLDM4Nzc3OjM2OTY1LDM4Nzc4OjM4NTI1LDM4Nzc5OjM5MTc4LDM4NzgwOjI0OTU4LDM4NzgxOjI1MjMzLDM4NzgyOjI3NDQyLDM4Nzg0OjI3Nzc5LDM4Nzg1OjI4MDIwLDM4Nzg2OjMyNzE2LDM4Nzg3OjMyNzY0LDM4Nzg4OjI4MDk2LDM4Nzg5OjMyNjQ1LDM4NzkwOjM0NzQ2LDM4NzkxOjM1MDY0LDM4NzkyOjI2NDY5LDM4NzkzOjMzNzEzLDM4Nzk0OjM4OTcyLDM4Nzk1OjM4NjQ3LDM4Nzk2OjI3OTMxLDM4Nzk3OjMyMDk3LDM4Nzk4OjMzODUzLDM4Nzk5OjM3MjI2LDM4ODAwOjIwMDgxLDM4ODAxOjIxMzY1LDM4ODAyOjIzODg4LDM4ODAzOjI3Mzk2LDM4ODA0OjI4NjUxLDM4ODA1OjM0MjUzLDM4ODA2OjM0MzQ5LDM4ODA3OjM1MjM5LDM4ODA4OjIxMDMzLDM4ODA5OjIxNTE5LDM4ODEwOjIzNjUzLDM4ODExOjI2NDQ2LDM4ODEyOjI2NzkyLDM4ODEzOjI5NzAyLDM4ODE0OjI5ODI3LDM4ODE1OjMwMTc4LDM4ODE2OjM1MDIzLDM4ODE3OjM1MDQxLDM4ODE4OjM3MzI0LDM4ODE5OjM4NjI2LDM4ODIwOjM4NTIwLDM4ODIxOjI0NDU5LDM4ODIyOjI5NTc1LDM4ODIzOjMxNDM1LDM4ODI0OjMzODcwLDM4ODI1OjI1NTA0LDM4ODI2OjMwMDUzLDM4ODI3OjIxMTI5LDM4ODI4OjI3OTY5LDM4ODI5OjI4MzE2LDM4ODMwOjI5NzA1LDM4ODMxOjMwMDQxLDM4ODMyOjMwODI3LDM4ODMzOjMxODkwLDM4ODM0OjM4NTM0LDM4ODM1OjMxNDUyLDM4ODM2OjQwODQ1LDM4ODM3OjIwNDA2LDM4ODM4OjI0OTQyLDM4ODM5OjI2MDUzLDM4ODQwOjM0Mzk2LDM4ODQxOjIwMTAyLDM4ODQyOjIwMTQyLDM4ODQzOjIwNjk4LDM4ODQ0OjIwMDAxLDM4ODQ1OjIwOTQwLDM4ODQ2OjIzNTM0LDM4ODQ3OjI2MDA5LDM4ODQ4OjI2NzUzLDM4ODQ5OjI4MDkyLDM4ODUwOjI5NDcxLDM4ODUxOjMwMjc0LDM4ODUyOjMwNjM3LDM4ODUzOjMxMjYwLDM4ODU0OjMxOTc1LDM4ODU1OjMzMzkxLDM4ODU2OjM1NTM4LDM4ODU3OjM2OTg4LDM4ODU4OjM3MzI3LDM4ODU5OjM4NTE3LDM4ODYwOjM4OTM2LDM4ODYxOjIxMTQ3LDM4ODYyOjMyMjA5LDM4ODYzOjIwNTIzLDM4ODY0OjIxNDAwLDM4ODY1OjI2NTE5LDM4ODY2OjI4MTA3LDM4ODY3OjI5MTM2LDM4ODY4OjI5NzQ3LDM4ODY5OjMzMjU2LDM4ODcwOjM2NjUwLDM4ODcxOjM4NTYzLDM4ODcyOjQwMDIzLDM4ODczOjQwNjA3LDM4ODc0OjI5NzkyLDM4ODc1OjIyNTkzLDM4ODc2OjI4MDU3LDM4ODc3OjMyMDQ3LDM4ODc4OjM5MDA2LDM4ODc5OjIwMTk2LDM4ODgwOjIwMjc4LDM4ODgxOjIwMzYzLDM4ODgyOjIwOTE5LDM4ODgzOjIxMTY5LDM4ODg0OjIzOTk0LDM4ODg1OjI0NjA0LDM4ODg2OjI5NjE4LDM4ODg3OjMxMDM2LDM4ODg4OjMzNDkxLDM4ODg5OjM3NDI4LDM4ODkwOjM4NTgzLDM4ODkxOjM4NjQ2LDM4ODkyOjM4NjY2LDM4ODkzOjQwNTk5LDM4ODk0OjQwODAyLDM4ODk1OjI2Mjc4LDM4ODk2OjI3NTA4LDM4ODk3OjIxMDE1LDM4ODk4OjIxMTU1LDM4ODk5OjI4ODcyLDM4OTAwOjM1MDEwLDM4OTAxOjI0MjY1LDM4OTAyOjI0NjUxLDM4OTAzOjI0OTc2LDM4OTA0OjI4NDUxLDM4OTA1OjI5MDAxLDM4OTA2OjMxODA2LDM4OTA3OjMyMjQ0LDM4OTA4OjMyODc5LDM4OTc2OjM0MDMwLDM4OTc3OjM2ODk5LDM4OTc4OjM3Njc2LDM4OTc5OjIxNTcwLDM4OTgwOjM5NzkxLDM4OTgxOjI3MzQ3LDM4OTgyOjI4ODA5LDM4OTgzOjM2MDM0LDM4OTg0OjM2MzM1LDM4OTg1OjM4NzA2LDM4OTg2OjIxMTcyLDM4OTg3OjIzMTA1LDM4OTg4OjI0MjY2LDM4OTg5OjI0MzI0LDM4OTkwOjI2MzkxLDM4OTkxOjI3MDA0LDM4OTkyOjI3MDI4LDM4OTkzOjI4MDEwLDM4OTk0OjI4NDMxLDM4OTk1OjI5MjgyLDM4OTk2OjI5NDM2LDM4OTk3OjMxNzI1LDM4OTk4OjMyNzY5LDM4OTk5OjMyODk0LDM5ZTM6MzQ2MzUsMzkwMDE6MzcwNzAsMzkwMDI6MjA4NDUsMzkwMDM6NDA1OTUsMzkwMDQ6MzExMDgsMzkwMDU6MzI5MDcsMzkwMDY6Mzc2ODIsMzkwMDc6MzU1NDIsMzkwMDg6MjA1MjUsMzkwMDk6MjE2NDQsMzkwMTA6MzU0NDEsMzkwMTE6Mjc0OTgsMzkwMTI6MzYwMzYsMzkwMTM6MzMwMzEsMzkwMTQ6MjQ3ODUsMzkwMTU6MjY1MjgsMzkwMTY6NDA0MzQsMzkwMTc6MjAxMjEsMzkwMTg6MjAxMjAsMzkwMTk6Mzk5NTIsMzkwMjA6MzU0MzUsMzkwMjE6MzQyNDEsMzkwMjI6MzQxNTIsMzkwMjM6MjY4ODAsMzkwMjQ6MjgyODYsMzkwMjU6MzA4NzEsMzkwMjY6MzMxMDksMzkwNzE6MjQzMzIsMzkwNzI6MTk5ODQsMzkwNzM6MTk5ODksMzkwNzQ6MjAwMTAsMzkwNzU6MjAwMTcsMzkwNzY6MjAwMjIsMzkwNzc6MjAwMjgsMzkwNzg6MjAwMzEsMzkwNzk6MjAwMzQsMzkwODA6MjAwNTQsMzkwODE6MjAwNTYsMzkwODI6MjAwOTgsMzkwODM6MjAxMDEsMzkwODQ6MzU5NDcsMzkwODU6MjAxMDYsMzkwODY6MzMyOTgsMzkwODc6MjQzMzMsMzkwODg6MjAxMTAsMzkwODk6MjAxMjYsMzkwOTA6MjAxMjcsMzkwOTE6MjAxMjgsMzkwOTI6MjAxMzAsMzkwOTM6MjAxNDQsMzkwOTQ6MjAxNDcsMzkwOTU6MjAxNTAsMzkwOTY6MjAxNzQsMzkwOTc6MjAxNzMsMzkwOTg6MjAxNjQsMzkwOTk6MjAxNjYsMzkxMDA6MjAxNjIsMzkxMDE6MjAxODMsMzkxMDI6MjAxOTAsMzkxMDM6MjAyMDUsMzkxMDQ6MjAxOTEsMzkxMDU6MjAyMTUsMzkxMDY6MjAyMzMsMzkxMDc6MjAzMTQsMzkxMDg6MjAyNzIsMzkxMDk6MjAzMTUsMzkxMTA6MjAzMTcsMzkxMTE6MjAzMTEsMzkxMTI6MjAyOTUsMzkxMTM6MjAzNDIsMzkxMTQ6MjAzNjAsMzkxMTU6MjAzNjcsMzkxMTY6MjAzNzYsMzkxMTc6MjAzNDcsMzkxMTg6MjAzMjksMzkxMTk6MjAzMzYsMzkxMjA6MjAzNjksMzkxMjE6MjAzMzUsMzkxMjI6MjAzNTgsMzkxMjM6MjAzNzQsMzkxMjQ6MjA3NjAsMzkxMjU6MjA0MzYsMzkxMjY6MjA0NDcsMzkxMjc6MjA0MzAsMzkxMjg6MjA0NDAsMzkxMjk6MjA0NDMsMzkxMzA6MjA0MzMsMzkxMzE6MjA0NDIsMzkxMzI6MjA0MzIsMzkxMzM6MjA0NTIsMzkxMzQ6MjA0NTMsMzkxMzU6MjA1MDYsMzkxMzY6MjA1MjAsMzkxMzc6MjA1MDAsMzkxMzg6MjA1MjIsMzkxMzk6MjA1MTcsMzkxNDA6MjA0ODUsMzkxNDE6MjAyNTIsMzkxNDI6MjA0NzAsMzkxNDM6MjA1MTMsMzkxNDQ6MjA1MjEsMzkxNDU6MjA1MjQsMzkxNDY6MjA0NzgsMzkxNDc6MjA0NjMsMzkxNDg6MjA0OTcsMzkxNDk6MjA0ODYsMzkxNTA6MjA1NDcsMzkxNTE6MjA1NTEsMzkxNTI6MjYzNzEsMzkxNTM6MjA1NjUsMzkxNTQ6MjA1NjAsMzkxNTU6MjA1NTIsMzkxNTY6MjA1NzAsMzkxNTc6MjA1NjYsMzkxNTg6MjA1ODgsMzkxNTk6MjA2MDAsMzkxNjA6MjA2MDgsMzkxNjE6MjA2MzQsMzkxNjI6MjA2MTMsMzkxNjM6MjA2NjAsMzkxNjQ6MjA2NTgsMzkyMzI6MjA2ODEsMzkyMzM6MjA2ODIsMzkyMzQ6MjA2NTksMzkyMzU6MjA2NzQsMzkyMzY6MjA2OTQsMzkyMzc6MjA3MDIsMzkyMzg6MjA3MDksMzkyMzk6MjA3MTcsMzkyNDA6MjA3MDcsMzkyNDE6MjA3MTgsMzkyNDI6MjA3MjksMzkyNDM6MjA3MjUsMzkyNDQ6MjA3NDUsMzkyNDU6MjA3MzcsMzkyNDY6MjA3MzgsMzkyNDc6MjA3NTgsMzkyNDg6MjA3NTcsMzkyNDk6MjA3NTYsMzkyNTA6MjA3NjIsMzkyNTE6MjA3NjksMzkyNTI6MjA3OTQsMzkyNTM6MjA3OTEsMzkyNTQ6MjA3OTYsMzkyNTU6MjA3OTUsMzkyNTY6MjA3OTksMzkyNTc6MjA4MDAsMzkyNTg6MjA4MTgsMzkyNTk6MjA4MTIsMzkyNjA6MjA4MjAsMzkyNjE6MjA4MzQsMzkyNjI6MzE0ODAsMzkyNjM6MjA4NDEsMzkyNjQ6MjA4NDIsMzkyNjU6MjA4NDYsMzkyNjY6MjA4NjQsMzkyNjc6MjA4NjYsMzkyNjg6MjIyMzIsMzkyNjk6MjA4NzYsMzkyNzA6MjA4NzMsMzkyNzE6MjA4NzksMzkyNzI6MjA4ODEsMzkyNzM6MjA4ODMsMzkyNzQ6MjA4ODUsMzkyNzU6MjA4ODYsMzkyNzY6MjA5MDAsMzkyNzc6MjA5MDIsMzkyNzg6MjA4OTgsMzkyNzk6MjA5MDUsMzkyODA6MjA5MDYsMzkyODE6MjA5MDcsMzkyODI6MjA5MTUsMzkyODM6MjA5MTMsMzkyODQ6MjA5MTQsMzkyODU6MjA5MTIsMzkyODY6MjA5MTcsMzkyODc6MjA5MjUsMzkyODg6MjA5MzMsMzkyODk6MjA5MzcsMzkyOTA6MjA5NTUsMzkyOTE6MjA5NjAsMzkyOTI6MzQzODksMzkyOTM6MjA5NjksMzkyOTQ6MjA5NzMsMzkyOTY6MjA5NzYsMzkyOTc6MjA5ODEsMzkyOTg6MjA5OTAsMzkyOTk6MjA5OTYsMzkzMDA6MjEwMDMsMzkzMDE6MjEwMTIsMzkzMDI6MjEwMDYsMzkzMDM6MjEwMzEsMzkzMDQ6MjEwMzQsMzkzMDU6MjEwMzgsMzkzMDY6MjEwNDMsMzkzMDc6MjEwNDksMzkzMDg6MjEwNzEsMzkzMDk6MjEwNjAsMzkzMTA6MjEwNjcsMzkzMTE6MjEwNjgsMzkzMTI6MjEwODYsMzkzMTM6MjEwNzYsMzkzMTQ6MjEwOTgsMzkzMTU6MjExMDgsMzkzMTY6MjEwOTcsMzkzMTc6MjExMDcsMzkzMTg6MjExMTksMzkzMTk6MjExMTcsMzkzMjA6MjExMzMsMzkzMjE6MjExNDAsMzkzMjI6MjExMzgsMzkzMjM6MjExMDUsMzkzMjQ6MjExMjgsMzkzMjU6MjExMzcsMzkzMjY6MzY3NzYsMzkzMjc6MzY3NzUsMzkzMjg6MjExNjQsMzkzMjk6MjExNjUsMzkzMzA6MjExODAsMzkzMzE6MjExNzMsMzkzMzI6MjExODUsMzkzMzM6MjExOTcsMzkzMzQ6MjEyMDcsMzkzMzU6MjEyMTQsMzkzMzY6MjEyMTksMzkzMzc6MjEyMjIsMzkzMzg6MzkxNDksMzkzMzk6MjEyMTYsMzkzNDA6MjEyMzUsMzkzNDE6MjEyMzcsMzkzNDI6MjEyNDAsMzkzNDM6MjEyNDEsMzkzNDQ6MjEyNTQsMzkzNDU6MjEyNTYsMzkzNDY6MzAwMDgsMzkzNDc6MjEyNjEsMzkzNDg6MjEyNjQsMzkzNDk6MjEyNjMsMzkzNTA6MjEyNjksMzkzNTE6MjEyNzQsMzkzNTI6MjEyODMsMzkzNTM6MjEyOTUsMzkzNTQ6MjEyOTcsMzkzNTU6MjEyOTksMzkzNTY6MjEzMDQsMzkzNTc6MjEzMTIsMzkzNTg6MjEzMTgsMzkzNTk6MjEzMTcsMzkzNjA6MTk5OTEsMzkzNjE6MjEzMjEsMzkzNjI6MjEzMjUsMzkzNjM6MjA5NTAsMzkzNjQ6MjEzNDIsMzkzNjU6MjEzNTMsMzkzNjY6MjEzNTgsMzkzNjc6MjI4MDgsMzkzNjg6MjEzNzEsMzkzNjk6MjEzNjcsMzkzNzA6MjEzNzgsMzkzNzE6MjEzOTgsMzkzNzI6MjE0MDgsMzkzNzM6MjE0MTQsMzkzNzQ6MjE0MTMsMzkzNzU6MjE0MjIsMzkzNzY6MjE0MjQsMzkzNzc6MjE0MzAsMzkzNzg6MjE0NDMsMzkzNzk6MzE3NjIsMzkzODA6Mzg2MTcsMzkzODE6MjE0NzEsMzkzODI6MjYzNjQsMzkzODM6MjkxNjYsMzkzODQ6MjE0ODYsMzkzODU6MjE0ODAsMzkzODY6MjE0ODUsMzkzODc6MjE0OTgsMzkzODg6MjE1MDUsMzkzODk6MjE1NjUsMzkzOTA6MjE1NjgsMzkzOTE6MjE1NDgsMzkzOTI6MjE1NDksMzkzOTM6MjE1NjQsMzkzOTQ6MjE1NTAsMzkzOTU6MjE1NTgsMzkzOTY6MjE1NDUsMzkzOTc6MjE1MzMsMzkzOTg6MjE1ODIsMzkzOTk6MjE2NDcsMzk0MDA6MjE2MjEsMzk0MDE6MjE2NDYsMzk0MDI6MjE1OTksMzk0MDM6MjE2MTcsMzk0MDQ6MjE2MjMsMzk0MDU6MjE2MTYsMzk0MDY6MjE2NTAsMzk0MDc6MjE2MjcsMzk0MDg6MjE2MzIsMzk0MDk6MjE2MjIsMzk0MTA6MjE2MzYsMzk0MTE6MjE2NDgsMzk0MTI6MjE2MzgsMzk0MTM6MjE3MDMsMzk0MTQ6MjE2NjYsMzk0MTU6MjE2ODgsMzk0MTY6MjE2NjksMzk0MTc6MjE2NzYsMzk0MTg6MjE3MDAsMzk0MTk6MjE3MDQsMzk0MjA6MjE2NzIsMzk0ODg6MjE2NzUsMzk0ODk6MjE2OTgsMzk0OTA6MjE2NjgsMzk0OTE6MjE2OTQsMzk0OTI6MjE2OTIsMzk0OTM6MjE3MjAsMzk0OTQ6MjE3MzMsMzk0OTU6MjE3MzQsMzk0OTY6MjE3NzUsMzk0OTc6MjE3ODAsMzk0OTg6MjE3NTcsMzk0OTk6MjE3NDIsMzk1MDA6MjE3NDEsMzk1MDE6MjE3NTQsMzk1MDI6MjE3MzAsMzk1MDM6MjE4MTcsMzk1MDQ6MjE4MjQsMzk1MDU6MjE4NTksMzk1MDY6MjE4MzYsMzk1MDc6MjE4MDYsMzk1MDg6MjE4NTIsMzk1MDk6MjE4MjksMzk1MTA6MjE4NDYsMzk1MTE6MjE4NDcsMzk1MTI6MjE4MTYsMzk1MTM6MjE4MTEsMzk1MTQ6MjE4NTMsMzk1MTU6MjE5MTMsMzk1MTY6MjE4ODgsMzk1MTc6MjE2NzksMzk1MTg6MjE4OTgsMzk1MTk6MjE5MTksMzk1MjA6MjE4ODMsMzk1MjE6MjE4ODYsMzk1MjI6MjE5MTIsMzk1MjM6MjE5MTgsMzk1MjQ6MjE5MzQsMzk1MjU6MjE4ODQsMzk1MjY6MjE4OTEsMzk1Mjc6MjE5MjksMzk1Mjg6MjE4OTUsMzk1Mjk6MjE5MjgsMzk1MzA6MjE5NzgsMzk1MzE6MjE5NTcsMzk1MzI6MjE5ODMsMzk1MzM6MjE5NTYsMzk1MzQ6MjE5ODAsMzk1MzU6MjE5ODgsMzk1MzY6MjE5NzIsMzk1Mzc6MjIwMzYsMzk1Mzg6MjIwMDcsMzk1Mzk6MjIwMzgsMzk1NDA6MjIwMTQsMzk1NDE6MjIwMTMsMzk1NDI6MjIwNDMsMzk1NDM6MjIwMDksMzk1NDQ6MjIwOTQsMzk1NDU6MjIwOTYsMzk1NDY6MjkxNTEsMzk1NDc6MjIwNjgsMzk1NDg6MjIwNzAsMzk1NDk6MjIwNjYsMzk1NTA6MjIwNzIsMzk1NTI6MjIxMjMsMzk1NTM6MjIxMTYsMzk1NTQ6MjIwNjMsMzk1NTU6MjIxMjQsMzk1NTY6MjIxMjIsMzk1NTc6MjIxNTAsMzk1NTg6MjIxNDQsMzk1NTk6MjIxNTQsMzk1NjA6MjIxNzYsMzk1NjE6MjIxNjQsMzk1NjI6MjIxNTksMzk1NjM6MjIxODEsMzk1NjQ6MjIxOTAsMzk1NjU6MjIxOTgsMzk1NjY6MjIxOTYsMzk1Njc6MjIyMTAsMzk1Njg6MjIyMDQsMzk1Njk6MjIyMDksMzk1NzA6MjIyMTEsMzk1NzE6MjIyMDgsMzk1NzI6MjIyMTYsMzk1NzM6MjIyMjIsMzk1NzQ6MjIyMjUsMzk1NzU6MjIyMjcsMzk1NzY6MjIyMzEsMzk1Nzc6MjIyNTQsMzk1Nzg6MjIyNjUsMzk1Nzk6MjIyNzIsMzk1ODA6MjIyNzEsMzk1ODE6MjIyNzYsMzk1ODI6MjIyODEsMzk1ODM6MjIyODAsMzk1ODQ6MjIyODMsMzk1ODU6MjIyODUsMzk1ODY6MjIyOTEsMzk1ODc6MjIyOTYsMzk1ODg6MjIyOTQsMzk1ODk6MjE5NTksMzk1OTA6MjIzMDAsMzk1OTE6MjIzMTAsMzk1OTI6MjIzMjcsMzk1OTM6MjIzMjgsMzk1OTQ6MjIzNTAsMzk1OTU6MjIzMzEsMzk1OTY6MjIzMzYsMzk1OTc6MjIzNTEsMzk1OTg6MjIzNzcsMzk1OTk6MjI0NjQsMzk2MDA6MjI0MDgsMzk2MDE6MjIzNjksMzk2MDI6MjIzOTksMzk2MDM6MjI0MDksMzk2MDQ6MjI0MTksMzk2MDU6MjI0MzIsMzk2MDY6MjI0NTEsMzk2MDc6MjI0MzYsMzk2MDg6MjI0NDIsMzk2MDk6MjI0NDgsMzk2MTA6MjI0NjcsMzk2MTE6MjI0NzAsMzk2MTI6MjI0ODQsMzk2MTM6MjI0ODIsMzk2MTQ6MjI0ODMsMzk2MTU6MjI1MzgsMzk2MTY6MjI0ODYsMzk2MTc6MjI0OTksMzk2MTg6MjI1MzksMzk2MTk6MjI1NTMsMzk2MjA6MjI1NTcsMzk2MjE6MjI2NDIsMzk2MjI6MjI1NjEsMzk2MjM6MjI2MjYsMzk2MjQ6MjI2MDMsMzk2MjU6MjI2NDAsMzk2MjY6Mjc1ODQsMzk2Mjc6MjI2MTAsMzk2Mjg6MjI1ODksMzk2Mjk6MjI2NDksMzk2MzA6MjI2NjEsMzk2MzE6MjI3MTMsMzk2MzI6MjI2ODcsMzk2MzM6MjI2OTksMzk2MzQ6MjI3MTQsMzk2MzU6MjI3NTAsMzk2MzY6MjI3MTUsMzk2Mzc6MjI3MTIsMzk2Mzg6MjI3MDIsMzk2Mzk6MjI3MjUsMzk2NDA6MjI3MzksMzk2NDE6MjI3MzcsMzk2NDI6MjI3NDMsMzk2NDM6MjI3NDUsMzk2NDQ6MjI3NDQsMzk2NDU6MjI3NTcsMzk2NDY6MjI3NDgsMzk2NDc6MjI3NTYsMzk2NDg6MjI3NTEsMzk2NDk6MjI3NjcsMzk2NTA6MjI3NzgsMzk2NTE6MjI3NzcsMzk2NTI6MjI3NzksMzk2NTM6MjI3ODAsMzk2NTQ6MjI3ODEsMzk2NTU6MjI3ODYsMzk2NTY6MjI3OTQsMzk2NTc6MjI4MDAsMzk2NTg6MjI4MTEsMzk2NTk6MjY3OTAsMzk2NjA6MjI4MjEsMzk2NjE6MjI4MjgsMzk2NjI6MjI4MjksMzk2NjM6MjI4MzQsMzk2NjQ6MjI4NDAsMzk2NjU6MjI4NDYsMzk2NjY6MzE0NDIsMzk2Njc6MjI4NjksMzk2Njg6MjI4NjQsMzk2Njk6MjI4NjIsMzk2NzA6MjI4NzQsMzk2NzE6MjI4NzIsMzk2NzI6MjI4ODIsMzk2NzM6MjI4ODAsMzk2NzQ6MjI4ODcsMzk2NzU6MjI4OTIsMzk2NzY6MjI4ODksMzk3NDQ6MjI5MDQsMzk3NDU6MjI5MTMsMzk3NDY6MjI5NDEsMzk3NDc6MjAzMTgsMzk3NDg6MjAzOTUsMzk3NDk6MjI5NDcsMzk3NTA6MjI5NjIsMzk3NTE6MjI5ODIsMzk3NTI6MjMwMTYsMzk3NTM6MjMwMDQsMzk3NTQ6MjI5MjUsMzk3NTU6MjMwMDEsMzk3NTY6MjMwMDIsMzk3NTc6MjMwNzcsMzk3NTg6MjMwNzEsMzk3NTk6MjMwNTcsMzk3NjA6MjMwNjgsMzk3NjE6MjMwNDksMzk3NjI6MjMwNjYsMzk3NjM6MjMxMDQsMzk3NjQ6MjMxNDgsMzk3NjU6MjMxMTMsMzk3NjY6MjMwOTMsMzk3Njc6MjMwOTQsMzk3Njg6MjMxMzgsMzk3Njk6MjMxNDYsMzk3NzA6MjMxOTQsMzk3NzE6MjMyMjgsMzk3NzI6MjMyMzAsMzk3NzM6MjMyNDMsMzk3NzQ6MjMyMzQsMzk3NzU6MjMyMjksMzk3NzY6MjMyNjcsMzk3Nzc6MjMyNTUsMzk3Nzg6MjMyNzAsMzk3Nzk6MjMyNzMsMzk3ODA6MjMyNTQsMzk3ODE6MjMyOTAsMzk3ODI6MjMyOTEsMzk3ODM6MjMzMDgsMzk3ODQ6MjMzMDcsMzk3ODU6MjMzMTgsMzk3ODY6MjMzNDYsMzk3ODc6MjMyNDgsMzk3ODg6MjMzMzgsMzk3ODk6MjMzNTAsMzk3OTA6MjMzNTgsMzk3OTE6MjMzNjMsMzk3OTI6MjMzNjUsMzk3OTM6MjMzNjAsMzk3OTQ6MjMzNzcsMzk3OTU6MjMzODEsMzk3OTY6MjMzODYsMzk3OTc6MjMzODcsMzk3OTg6MjMzOTcsMzk3OTk6MjM0MDEsMzk4MDA6MjM0MDgsMzk4MDE6MjM0MTEsMzk4MDI6MjM0MTMsMzk4MDM6MjM0MTYsMzk4MDQ6MjU5OTIsMzk4MDU6MjM0MTgsMzk4MDY6MjM0MjQsMzk4MDg6MjM0MjcsMzk4MDk6MjM0NjIsMzk4MTA6MjM0ODAsMzk4MTE6MjM0OTEsMzk4MTI6MjM0OTUsMzk4MTM6MjM0OTcsMzk4MTQ6MjM1MDgsMzk4MTU6MjM1MDQsMzk4MTY6MjM1MjQsMzk4MTc6MjM1MjYsMzk4MTg6MjM1MjIsMzk4MTk6MjM1MTgsMzk4MjA6MjM1MjUsMzk4MjE6MjM1MzEsMzk4MjI6MjM1MzYsMzk4MjM6MjM1NDIsMzk4MjQ6MjM1MzksMzk4MjU6MjM1NTcsMzk4MjY6MjM1NTksMzk4Mjc6MjM1NjAsMzk4Mjg6MjM1NjUsMzk4Mjk6MjM1NzEsMzk4MzA6MjM1ODQsMzk4MzE6MjM1ODYsMzk4MzI6MjM1OTIsMzk4MzM6MjM2MDgsMzk4MzQ6MjM2MDksMzk4MzU6MjM2MTcsMzk4MzY6MjM2MjIsMzk4Mzc6MjM2MzAsMzk4Mzg6MjM2MzUsMzk4Mzk6MjM2MzIsMzk4NDA6MjM2MzEsMzk4NDE6MjM0MDksMzk4NDI6MjM2NjAsMzk4NDM6MjM2NjIsMzk4NDQ6MjAwNjYsMzk4NDU6MjM2NzAsMzk4NDY6MjM2NzMsMzk4NDc6MjM2OTIsMzk4NDg6MjM2OTcsMzk4NDk6MjM3MDAsMzk4NTA6MjI5MzksMzk4NTE6MjM3MjMsMzk4NTI6MjM3MzksMzk4NTM6MjM3MzQsMzk4NTQ6MjM3NDAsMzk4NTU6MjM3MzUsMzk4NTY6MjM3NDksMzk4NTc6MjM3NDIsMzk4NTg6MjM3NTEsMzk4NTk6MjM3NjksMzk4NjA6MjM3ODUsMzk4NjE6MjM4MDUsMzk4NjI6MjM4MDIsMzk4NjM6MjM3ODksMzk4NjQ6MjM5NDgsMzk4NjU6MjM3ODYsMzk4NjY6MjM4MTksMzk4Njc6MjM4MjksMzk4Njg6MjM4MzEsMzk4Njk6MjM5MDAsMzk4NzA6MjM4MzksMzk4NzE6MjM4MzUsMzk4NzI6MjM4MjUsMzk4NzM6MjM4MjgsMzk4NzQ6MjM4NDIsMzk4NzU6MjM4MzQsMzk4NzY6MjM4MzMsMzk4Nzc6MjM4MzIsMzk4Nzg6MjM4ODQsMzk4Nzk6MjM4OTAsMzk4ODA6MjM4ODYsMzk4ODE6MjM4ODMsMzk4ODI6MjM5MTYsMzk4ODM6MjM5MjMsMzk4ODQ6MjM5MjYsMzk4ODU6MjM5NDMsMzk4ODY6MjM5NDAsMzk4ODc6MjM5MzgsMzk4ODg6MjM5NzAsMzk4ODk6MjM5NjUsMzk4OTA6MjM5ODAsMzk4OTE6MjM5ODIsMzk4OTI6MjM5OTcsMzk4OTM6MjM5NTIsMzk4OTQ6MjM5OTEsMzk4OTU6MjM5OTYsMzk4OTY6MjQwMDksMzk4OTc6MjQwMTMsMzk4OTg6MjQwMTksMzk4OTk6MjQwMTgsMzk5MDA6MjQwMjIsMzk5MDE6MjQwMjcsMzk5MDI6MjQwNDMsMzk5MDM6MjQwNTAsMzk5MDQ6MjQwNTMsMzk5MDU6MjQwNzUsMzk5MDY6MjQwOTAsMzk5MDc6MjQwODksMzk5MDg6MjQwODEsMzk5MDk6MjQwOTEsMzk5MTA6MjQxMTgsMzk5MTE6MjQxMTksMzk5MTI6MjQxMzIsMzk5MTM6MjQxMzEsMzk5MTQ6MjQxMjgsMzk5MTU6MjQxNDIsMzk5MTY6MjQxNTEsMzk5MTc6MjQxNDgsMzk5MTg6MjQxNTksMzk5MTk6MjQxNjIsMzk5MjA6MjQxNjQsMzk5MjE6MjQxMzUsMzk5MjI6MjQxODEsMzk5MjM6MjQxODIsMzk5MjQ6MjQxODYsMzk5MjU6NDA2MzYsMzk5MjY6MjQxOTEsMzk5Mjc6MjQyMjQsMzk5Mjg6MjQyNTcsMzk5Mjk6MjQyNTgsMzk5MzA6MjQyNjQsMzk5MzE6MjQyNzIsMzk5MzI6MjQyNzEsNGU0OjI0Mjc4LDQwMDAxOjI0MjkxLDQwMDAyOjI0Mjg1LDQwMDAzOjI0MjgyLDQwMDA0OjI0MjgzLDQwMDA1OjI0MjkwLDQwMDA2OjI0Mjg5LDQwMDA3OjI0Mjk2LDQwMDA4OjI0Mjk3LDQwMDA5OjI0MzAwLDQwMDEwOjI0MzA1LDQwMDExOjI0MzA3LDQwMDEyOjI0MzA0LDQwMDEzOjI0MzA4LDQwMDE0OjI0MzEyLDQwMDE1OjI0MzE4LDQwMDE2OjI0MzIzLDQwMDE3OjI0MzI5LDQwMDE4OjI0NDEzLDQwMDE5OjI0NDEyLDQwMDIwOjI0MzMxLDQwMDIxOjI0MzM3LDQwMDIyOjI0MzQyLDQwMDIzOjI0MzYxLDQwMDI0OjI0MzY1LDQwMDI1OjI0Mzc2LDQwMDI2OjI0Mzg1LDQwMDI3OjI0MzkyLDQwMDI4OjI0Mzk2LDQwMDI5OjI0Mzk4LDQwMDMwOjI0MzY3LDQwMDMxOjI0NDAxLDQwMDMyOjI0NDA2LDQwMDMzOjI0NDA3LDQwMDM0OjI0NDA5LDQwMDM1OjI0NDE3LDQwMDM2OjI0NDI5LDQwMDM3OjI0NDM1LDQwMDM4OjI0NDM5LDQwMDM5OjI0NDUxLDQwMDQwOjI0NDUwLDQwMDQxOjI0NDQ3LDQwMDQyOjI0NDU4LDQwMDQzOjI0NDU2LDQwMDQ0OjI0NDY1LDQwMDQ1OjI0NDU1LDQwMDQ2OjI0NDc4LDQwMDQ3OjI0NDczLDQwMDQ4OjI0NDcyLDQwMDQ5OjI0NDgwLDQwMDUwOjI0NDg4LDQwMDUxOjI0NDkzLDQwMDUyOjI0NTA4LDQwMDUzOjI0NTM0LDQwMDU0OjI0NTcxLDQwMDU1OjI0NTQ4LDQwMDU2OjI0NTY4LDQwMDU3OjI0NTYxLDQwMDU4OjI0NTQxLDQwMDU5OjI0NzU1LDQwMDYwOjI0NTc1LDQwMDYxOjI0NjA5LDQwMDYyOjI0NjcyLDQwMDY0OjI0NjAxLDQwMDY1OjI0NTkyLDQwMDY2OjI0NjE3LDQwMDY3OjI0NTkwLDQwMDY4OjI0NjI1LDQwMDY5OjI0NjAzLDQwMDcwOjI0NTk3LDQwMDcxOjI0NjE5LDQwMDcyOjI0NjE0LDQwMDczOjI0NTkxLDQwMDc0OjI0NjM0LDQwMDc1OjI0NjY2LDQwMDc2OjI0NjQxLDQwMDc3OjI0NjgyLDQwMDc4OjI0Njk1LDQwMDc5OjI0NjcxLDQwMDgwOjI0NjUwLDQwMDgxOjI0NjQ2LDQwMDgyOjI0NjUzLDQwMDgzOjI0Njc1LDQwMDg0OjI0NjQzLDQwMDg1OjI0Njc2LDQwMDg2OjI0NjQyLDQwMDg3OjI0Njg0LDQwMDg4OjI0NjgzLDQwMDg5OjI0NjY1LDQwMDkwOjI0NzA1LDQwMDkxOjI0NzE3LDQwMDkyOjI0ODA3LDQwMDkzOjI0NzA3LDQwMDk0OjI0NzMwLDQwMDk1OjI0NzA4LDQwMDk2OjI0NzMxLDQwMDk3OjI0NzI2LDQwMDk4OjI0NzI3LDQwMDk5OjI0NzIyLDQwMTAwOjI0NzQzLDQwMTAxOjI0NzE1LDQwMTAyOjI0ODAxLDQwMTAzOjI0NzYwLDQwMTA0OjI0ODAwLDQwMTA1OjI0Nzg3LDQwMTA2OjI0NzU2LDQwMTA3OjI0NTYwLDQwMTA4OjI0NzY1LDQwMTA5OjI0Nzc0LDQwMTEwOjI0NzU3LDQwMTExOjI0NzkyLDQwMTEyOjI0OTA5LDQwMTEzOjI0ODUzLDQwMTE0OjI0ODM4LDQwMTE1OjI0ODIyLDQwMTE2OjI0ODIzLDQwMTE3OjI0ODMyLDQwMTE4OjI0ODIwLDQwMTE5OjI0ODI2LDQwMTIwOjI0ODM1LDQwMTIxOjI0ODY1LDQwMTIyOjI0ODI3LDQwMTIzOjI0ODE3LDQwMTI0OjI0ODQ1LDQwMTI1OjI0ODQ2LDQwMTI2OjI0OTAzLDQwMTI3OjI0ODk0LDQwMTI4OjI0ODcyLDQwMTI5OjI0ODcxLDQwMTMwOjI0OTA2LDQwMTMxOjI0ODk1LDQwMTMyOjI0ODkyLDQwMTMzOjI0ODc2LDQwMTM0OjI0ODg0LDQwMTM1OjI0ODkzLDQwMTM2OjI0ODk4LDQwMTM3OjI0OTAwLDQwMTM4OjI0OTQ3LDQwMTM5OjI0OTUxLDQwMTQwOjI0OTIwLDQwMTQxOjI0OTIxLDQwMTQyOjI0OTIyLDQwMTQzOjI0OTM5LDQwMTQ0OjI0OTQ4LDQwMTQ1OjI0OTQzLDQwMTQ2OjI0OTMzLDQwMTQ3OjI0OTQ1LDQwMTQ4OjI0OTI3LDQwMTQ5OjI0OTI1LDQwMTUwOjI0OTE1LDQwMTUxOjI0OTQ5LDQwMTUyOjI0OTg1LDQwMTUzOjI0OTgyLDQwMTU0OjI0OTY3LDQwMTU1OjI1MDA0LDQwMTU2OjI0OTgwLDQwMTU3OjI0OTg2LDQwMTU4OjI0OTcwLDQwMTU5OjI0OTc3LDQwMTYwOjI1MDAzLDQwMTYxOjI1MDA2LDQwMTYyOjI1MDM2LDQwMTYzOjI1MDM0LDQwMTY0OjI1MDMzLDQwMTY1OjI1MDc5LDQwMTY2OjI1MDMyLDQwMTY3OjI1MDI3LDQwMTY4OjI1MDMwLDQwMTY5OjI1MDE4LDQwMTcwOjI1MDM1LDQwMTcxOjMyNjMzLDQwMTcyOjI1MDM3LDQwMTczOjI1MDYyLDQwMTc0OjI1MDU5LDQwMTc1OjI1MDc4LDQwMTc2OjI1MDgyLDQwMTc3OjI1MDc2LDQwMTc4OjI1MDg3LDQwMTc5OjI1MDg1LDQwMTgwOjI1MDg0LDQwMTgxOjI1MDg2LDQwMTgyOjI1MDg4LDQwMTgzOjI1MDk2LDQwMTg0OjI1MDk3LDQwMTg1OjI1MTAxLDQwMTg2OjI1MTAwLDQwMTg3OjI1MTA4LDQwMTg4OjI1MTE1LDQwMjU2OjI1MTE4LDQwMjU3OjI1MTIxLDQwMjU4OjI1MTMwLDQwMjU5OjI1MTM0LDQwMjYwOjI1MTM2LDQwMjYxOjI1MTM4LDQwMjYyOjI1MTM5LDQwMjYzOjI1MTUzLDQwMjY0OjI1MTY2LDQwMjY1OjI1MTgyLDQwMjY2OjI1MTg3LDQwMjY3OjI1MTc5LDQwMjY4OjI1MTg0LDQwMjY5OjI1MTkyLDQwMjcwOjI1MjEyLDQwMjcxOjI1MjE4LDQwMjcyOjI1MjI1LDQwMjczOjI1MjE0LDQwMjc0OjI1MjM0LDQwMjc1OjI1MjM1LDQwMjc2OjI1MjM4LDQwMjc3OjI1MzAwLDQwMjc4OjI1MjE5LDQwMjc5OjI1MjM2LDQwMjgwOjI1MzAzLDQwMjgxOjI1Mjk3LDQwMjgyOjI1Mjc1LDQwMjgzOjI1Mjk1LDQwMjg0OjI1MzQzLDQwMjg1OjI1Mjg2LDQwMjg2OjI1ODEyLDQwMjg3OjI1Mjg4LDQwMjg4OjI1MzA4LDQwMjg5OjI1MjkyLDQwMjkwOjI1MjkwLDQwMjkxOjI1MjgyLDQwMjkyOjI1Mjg3LDQwMjkzOjI1MjQzLDQwMjk0OjI1Mjg5LDQwMjk1OjI1MzU2LDQwMjk2OjI1MzI2LDQwMjk3OjI1MzI5LDQwMjk4OjI1MzgzLDQwMjk5OjI1MzQ2LDQwMzAwOjI1MzUyLDQwMzAxOjI1MzI3LDQwMzAyOjI1MzMzLDQwMzAzOjI1NDI0LDQwMzA0OjI1NDA2LDQwMzA1OjI1NDIxLDQwMzA2OjI1NjI4LDQwMzA3OjI1NDIzLDQwMzA4OjI1NDk0LDQwMzA5OjI1NDg2LDQwMzEwOjI1NDcyLDQwMzExOjI1NTE1LDQwMzEyOjI1NDYyLDQwMzEzOjI1NTA3LDQwMzE0OjI1NDg3LDQwMzE1OjI1NDgxLDQwMzE2OjI1NTAzLDQwMzE3OjI1NTI1LDQwMzE4OjI1NDUxLDQwMzIwOjI1NDQ5LDQwMzIxOjI1NTM0LDQwMzIyOjI1NTc3LDQwMzIzOjI1NTM2LDQwMzI0OjI1NTQyLDQwMzI1OjI1NTcxLDQwMzI2OjI1NTQ1LDQwMzI3OjI1NTU0LDQwMzI4OjI1NTkwLDQwMzI5OjI1NTQwLDQwMzMwOjI1NjIyLDQwMzMxOjI1NjUyLDQwMzMyOjI1NjA2LDQwMzMzOjI1NjE5LDQwMzM0OjI1NjM4LDQwMzM1OjI1NjU0LDQwMzM2OjI1ODg1LDQwMzM3OjI1NjIzLDQwMzM4OjI1NjQwLDQwMzM5OjI1NjE1LDQwMzQwOjI1NzAzLDQwMzQxOjI1NzExLDQwMzQyOjI1NzE4LDQwMzQzOjI1Njc4LDQwMzQ0OjI1ODk4LDQwMzQ1OjI1NzQ5LDQwMzQ2OjI1NzQ3LDQwMzQ3OjI1NzY1LDQwMzQ4OjI1NzY5LDQwMzQ5OjI1NzM2LDQwMzUwOjI1Nzg4LDQwMzUxOjI1ODE4LDQwMzUyOjI1ODEwLDQwMzUzOjI1Nzk3LDQwMzU0OjI1Nzk5LDQwMzU1OjI1Nzg3LDQwMzU2OjI1ODE2LDQwMzU3OjI1Nzk0LDQwMzU4OjI1ODQxLDQwMzU5OjI1ODMxLDQwMzYwOjMzMjg5LDQwMzYxOjI1ODI0LDQwMzYyOjI1ODI1LDQwMzYzOjI1MjYwLDQwMzY0OjI1ODI3LDQwMzY1OjI1ODM5LDQwMzY2OjI1OTAwLDQwMzY3OjI1ODQ2LDQwMzY4OjI1ODQ0LDQwMzY5OjI1ODQyLDQwMzcwOjI1ODUwLDQwMzcxOjI1ODU2LDQwMzcyOjI1ODUzLDQwMzczOjI1ODgwLDQwMzc0OjI1ODg0LDQwMzc1OjI1ODYxLDQwMzc2OjI1ODkyLDQwMzc3OjI1ODkxLDQwMzc4OjI1ODk5LDQwMzc5OjI1OTA4LDQwMzgwOjI1OTA5LDQwMzgxOjI1OTExLDQwMzgyOjI1OTEwLDQwMzgzOjI1OTEyLDQwMzg0OjMwMDI3LDQwMzg1OjI1OTI4LDQwMzg2OjI1OTQyLDQwMzg3OjI1OTQxLDQwMzg4OjI1OTMzLDQwMzg5OjI1OTQ0LDQwMzkwOjI1OTUwLDQwMzkxOjI1OTQ5LDQwMzkyOjI1OTcwLDQwMzkzOjI1OTc2LDQwMzk0OjI1OTg2LDQwMzk1OjI1OTg3LDQwMzk2OjM1NzIyLDQwMzk3OjI2MDExLDQwMzk4OjI2MDE1LDQwMzk5OjI2MDI3LDQwNDAwOjI2MDM5LDQwNDAxOjI2MDUxLDQwNDAyOjI2MDU0LDQwNDAzOjI2MDQ5LDQwNDA0OjI2MDUyLDQwNDA1OjI2MDYwLDQwNDA2OjI2MDY2LDQwNDA3OjI2MDc1LDQwNDA4OjI2MDczLDQwNDA5OjI2MDgwLDQwNDEwOjI2MDgxLDQwNDExOjI2MDk3LDQwNDEyOjI2NDgyLDQwNDEzOjI2MTIyLDQwNDE0OjI2MTE1LDQwNDE1OjI2MTA3LDQwNDE2OjI2NDgzLDQwNDE3OjI2MTY1LDQwNDE4OjI2MTY2LDQwNDE5OjI2MTY0LDQwNDIwOjI2MTQwLDQwNDIxOjI2MTkxLDQwNDIyOjI2MTgwLDQwNDIzOjI2MTg1LDQwNDI0OjI2MTc3LDQwNDI1OjI2MjA2LDQwNDI2OjI2MjA1LDQwNDI3OjI2MjEyLDQwNDI4OjI2MjE1LDQwNDI5OjI2MjE2LDQwNDMwOjI2MjA3LDQwNDMxOjI2MjEwLDQwNDMyOjI2MjI0LDQwNDMzOjI2MjQzLDQwNDM0OjI2MjQ4LDQwNDM1OjI2MjU0LDQwNDM2OjI2MjQ5LDQwNDM3OjI2MjQ0LDQwNDM4OjI2MjY0LDQwNDM5OjI2MjY5LDQwNDQwOjI2MzA1LDQwNDQxOjI2Mjk3LDQwNDQyOjI2MzEzLDQwNDQzOjI2MzAyLDQwNDQ0OjI2MzAwLDQwNTEyOjI2MzA4LDQwNTEzOjI2Mjk2LDQwNTE0OjI2MzI2LDQwNTE1OjI2MzMwLDQwNTE2OjI2MzM2LDQwNTE3OjI2MTc1LDQwNTE4OjI2MzQyLDQwNTE5OjI2MzQ1LDQwNTIwOjI2MzUyLDQwNTIxOjI2MzU3LDQwNTIyOjI2MzU5LDQwNTIzOjI2MzgzLDQwNTI0OjI2MzkwLDQwNTI1OjI2Mzk4LDQwNTI2OjI2NDA2LDQwNTI3OjI2NDA3LDQwNTI4OjM4NzEyLDQwNTI5OjI2NDE0LDQwNTMwOjI2NDMxLDQwNTMxOjI2NDIyLDQwNTMyOjI2NDMzLDQwNTMzOjI2NDI0LDQwNTM0OjI2NDIzLDQwNTM1OjI2NDM4LDQwNTM2OjI2NDYyLDQwNTM3OjI2NDY0LDQwNTM4OjI2NDU3LDQwNTM5OjI2NDY3LDQwNTQwOjI2NDY4LDQwNTQxOjI2NTA1LDQwNTQyOjI2NDgwLDQwNTQzOjI2NTM3LDQwNTQ0OjI2NDkyLDQwNTQ1OjI2NDc0LDQwNTQ2OjI2NTA4LDQwNTQ3OjI2NTA3LDQwNTQ4OjI2NTM0LDQwNTQ5OjI2NTI5LDQwNTUwOjI2NTAxLDQwNTUxOjI2NTUxLDQwNTUyOjI2NjA3LDQwNTUzOjI2NTQ4LDQwNTU0OjI2NjA0LDQwNTU1OjI2NTQ3LDQwNTU2OjI2NjAxLDQwNTU3OjI2NTUyLDQwNTU4OjI2NTk2LDQwNTU5OjI2NTkwLDQwNTYwOjI2NTg5LDQwNTYxOjI2NTk0LDQwNTYyOjI2NjA2LDQwNTYzOjI2NTUzLDQwNTY0OjI2NTc0LDQwNTY1OjI2NTY2LDQwNTY2OjI2NTk5LDQwNTY3OjI3MjkyLDQwNTY4OjI2NjU0LDQwNTY5OjI2Njk0LDQwNTcwOjI2NjY1LDQwNTcxOjI2Njg4LDQwNTcyOjI2NzAxLDQwNTczOjI2Njc0LDQwNTc0OjI2NzAyLDQwNTc2OjI2ODAzLDQwNTc3OjI2NjY3LDQwNTc4OjI2NzEzLDQwNTc5OjI2NzIzLDQwNTgwOjI2NzQzLDQwNTgxOjI2NzUxLDQwNTgyOjI2NzgzLDQwNTgzOjI2NzY3LDQwNTg0OjI2Nzk3LDQwNTg1OjI2NzcyLDQwNTg2OjI2NzgxLDQwNTg3OjI2Nzc5LDQwNTg4OjI2NzU1LDQwNTg5OjI3MzEwLDQwNTkwOjI2ODA5LDQwNTkxOjI2NzQwLDQwNTkyOjI2ODA1LDQwNTkzOjI2Nzg0LDQwNTk0OjI2ODEwLDQwNTk1OjI2ODk1LDQwNTk2OjI2NzY1LDQwNTk3OjI2NzUwLDQwNTk4OjI2ODgxLDQwNTk5OjI2ODI2LDQwNjAwOjI2ODg4LDQwNjAxOjI2ODQwLDQwNjAyOjI2OTE0LDQwNjAzOjI2OTE4LDQwNjA0OjI2ODQ5LDQwNjA1OjI2ODkyLDQwNjA2OjI2ODI5LDQwNjA3OjI2ODM2LDQwNjA4OjI2ODU1LDQwNjA5OjI2ODM3LDQwNjEwOjI2OTM0LDQwNjExOjI2ODk4LDQwNjEyOjI2ODg0LDQwNjEzOjI2ODM5LDQwNjE0OjI2ODUxLDQwNjE1OjI2OTE3LDQwNjE2OjI2ODczLDQwNjE3OjI2ODQ4LDQwNjE4OjI2ODYzLDQwNjE5OjI2OTIwLDQwNjIwOjI2OTIyLDQwNjIxOjI2OTA2LDQwNjIyOjI2OTE1LDQwNjIzOjI2OTEzLDQwNjI0OjI2ODIyLDQwNjI1OjI3MDAxLDQwNjI2OjI2OTk5LDQwNjI3OjI2OTcyLDQwNjI4OjI3ZTMsNDA2Mjk6MjY5ODcsNDA2MzA6MjY5NjQsNDA2MzE6MjcwMDYsNDA2MzI6MjY5OTAsNDA2MzM6MjY5MzcsNDA2MzQ6MjY5OTYsNDA2MzU6MjY5NDEsNDA2MzY6MjY5NjksNDA2Mzc6MjY5MjgsNDA2Mzg6MjY5NzcsNDA2Mzk6MjY5NzQsNDA2NDA6MjY5NzMsNDA2NDE6MjcwMDksNDA2NDI6MjY5ODYsNDA2NDM6MjcwNTgsNDA2NDQ6MjcwNTQsNDA2NDU6MjcwODgsNDA2NDY6MjcwNzEsNDA2NDc6MjcwNzMsNDA2NDg6MjcwOTEsNDA2NDk6MjcwNzAsNDA2NTA6MjcwODYsNDA2NTE6MjM1MjgsNDA2NTI6MjcwODIsNDA2NTM6MjcxMDEsNDA2NTQ6MjcwNjcsNDA2NTU6MjcwNzUsNDA2NTY6MjcwNDcsNDA2NTc6MjcxODIsNDA2NTg6MjcwMjUsNDA2NTk6MjcwNDAsNDA2NjA6MjcwMzYsNDA2NjE6MjcwMjksNDA2NjI6MjcwNjAsNDA2NjM6MjcxMDIsNDA2NjQ6MjcxMTIsNDA2NjU6MjcxMzgsNDA2NjY6MjcxNjMsNDA2Njc6MjcxMzUsNDA2Njg6Mjc0MDIsNDA2Njk6MjcxMjksNDA2NzA6MjcxMjIsNDA2NzE6MjcxMTEsNDA2NzI6MjcxNDEsNDA2NzM6MjcwNTcsNDA2NzQ6MjcxNjYsNDA2NzU6MjcxMTcsNDA2NzY6MjcxNTYsNDA2Nzc6MjcxMTUsNDA2Nzg6MjcxNDYsNDA2Nzk6MjcxNTQsNDA2ODA6MjczMjksNDA2ODE6MjcxNzEsNDA2ODI6MjcxNTUsNDA2ODM6MjcyMDQsNDA2ODQ6MjcxNDgsNDA2ODU6MjcyNTAsNDA2ODY6MjcxOTAsNDA2ODc6MjcyNTYsNDA2ODg6MjcyMDcsNDA2ODk6MjcyMzQsNDA2OTA6MjcyMjUsNDA2OTE6MjcyMzgsNDA2OTI6MjcyMDgsNDA2OTM6MjcxOTIsNDA2OTQ6MjcxNzAsNDA2OTU6MjcyODAsNDA2OTY6MjcyNzcsNDA2OTc6MjcyOTYsNDA2OTg6MjcyNjgsNDA2OTk6MjcyOTgsNDA3MDA6MjcyOTksNDA3Njg6MjcyODcsNDA3Njk6MzQzMjcsNDA3NzA6MjczMjMsNDA3NzE6MjczMzEsNDA3NzI6MjczMzAsNDA3NzM6MjczMjAsNDA3NzQ6MjczMTUsNDA3NzU6MjczMDgsNDA3NzY6MjczNTgsNDA3Nzc6MjczNDUsNDA3Nzg6MjczNTksNDA3Nzk6MjczMDYsNDA3ODA6MjczNTQsNDA3ODE6MjczNzAsNDA3ODI6MjczODcsNDA3ODM6MjczOTcsNDA3ODQ6MzQzMjYsNDA3ODU6MjczODYsNDA3ODY6Mjc0MTAsNDA3ODc6Mjc0MTQsNDA3ODg6Mzk3MjksNDA3ODk6Mjc0MjMsNDA3OTA6Mjc0NDgsNDA3OTE6Mjc0NDcsNDA3OTI6MzA0MjgsNDA3OTM6Mjc0NDksNDA3OTQ6MzkxNTAsNDA3OTU6Mjc0NjMsNDA3OTY6Mjc0NTksNDA3OTc6Mjc0NjUsNDA3OTg6Mjc0NzIsNDA3OTk6Mjc0ODEsNDA4MDA6Mjc0NzYsNDA4MDE6Mjc0ODMsNDA4MDI6Mjc0ODcsNDA4MDM6Mjc0ODksNDA4MDQ6Mjc1MTIsNDA4MDU6Mjc1MTMsNDA4MDY6Mjc1MTksNDA4MDc6Mjc1MjAsNDA4MDg6Mjc1MjQsNDA4MDk6Mjc1MjMsNDA4MTA6Mjc1MzMsNDA4MTE6Mjc1NDQsNDA4MTI6Mjc1NDEsNDA4MTM6Mjc1NTAsNDA4MTQ6Mjc1NTYsNDA4MTU6Mjc1NjIsNDA4MTY6Mjc1NjMsNDA4MTc6Mjc1NjcsNDA4MTg6Mjc1NzAsNDA4MTk6Mjc1NjksNDA4MjA6Mjc1NzEsNDA4MjE6Mjc1NzUsNDA4MjI6Mjc1ODAsNDA4MjM6Mjc1OTAsNDA4MjQ6Mjc1OTUsNDA4MjU6Mjc2MDMsNDA4MjY6Mjc2MTUsNDA4Mjc6Mjc2MjgsNDA4Mjg6Mjc2MjcsNDA4Mjk6Mjc2MzUsNDA4MzA6Mjc2MzEsNDA4MzI6NDA2MzgsNDA4MzM6Mjc2NTYsNDA4MzQ6Mjc2NjcsNDA4MzU6Mjc2NjgsNDA4MzY6Mjc2NzUsNDA4Mzc6Mjc2ODQsNDA4Mzg6Mjc2ODMsNDA4Mzk6Mjc3NDIsNDA4NDA6Mjc3MzMsNDA4NDE6Mjc3NDYsNDA4NDI6Mjc3NTQsNDA4NDM6Mjc3NzgsNDA4NDQ6Mjc3ODksNDA4NDU6Mjc4MDIsNDA4NDY6Mjc3NzcsNDA4NDc6Mjc4MDMsNDA4NDg6Mjc3NzQsNDA4NDk6Mjc3NTIsNDA4NTA6Mjc3NjMsNDA4NTE6Mjc3OTQsNDA4NTI6Mjc3OTIsNDA4NTM6Mjc4NDQsNDA4NTQ6Mjc4ODksNDA4NTU6Mjc4NTksNDA4NTY6Mjc4MzcsNDA4NTc6Mjc4NjMsNDA4NTg6Mjc4NDUsNDA4NTk6Mjc4NjksNDA4NjA6Mjc4MjIsNDA4NjE6Mjc4MjUsNDA4NjI6Mjc4MzgsNDA4NjM6Mjc4MzQsNDA4NjQ6Mjc4NjcsNDA4NjU6Mjc4ODcsNDA4NjY6Mjc4NjUsNDA4Njc6Mjc4ODIsNDA4Njg6Mjc5MzUsNDA4Njk6MzQ4OTMsNDA4NzA6Mjc5NTgsNDA4NzE6Mjc5NDcsNDA4NzI6Mjc5NjUsNDA4NzM6Mjc5NjAsNDA4NzQ6Mjc5MjksNDA4NzU6Mjc5NTcsNDA4NzY6Mjc5NTUsNDA4Nzc6Mjc5MjIsNDA4Nzg6Mjc5MTYsNDA4Nzk6MjgwMDMsNDA4ODA6MjgwNTEsNDA4ODE6MjgwMDQsNDA4ODI6Mjc5OTQsNDA4ODM6MjgwMjUsNDA4ODQ6Mjc5OTMsNDA4ODU6MjgwNDYsNDA4ODY6MjgwNTMsNDA4ODc6Mjg2NDQsNDA4ODg6MjgwMzcsNDA4ODk6MjgxNTMsNDA4OTA6MjgxODEsNDA4OTE6MjgxNzAsNDA4OTI6MjgwODUsNDA4OTM6MjgxMDMsNDA4OTQ6MjgxMzQsNDA4OTU6MjgwODgsNDA4OTY6MjgxMDIsNDA4OTc6MjgxNDAsNDA4OTg6MjgxMjYsNDA4OTk6MjgxMDgsNDA5MDA6MjgxMzYsNDA5MDE6MjgxMTQsNDA5MDI6MjgxMDEsNDA5MDM6MjgxNTQsNDA5MDQ6MjgxMjEsNDA5MDU6MjgxMzIsNDA5MDY6MjgxMTcsNDA5MDc6MjgxMzgsNDA5MDg6MjgxNDIsNDA5MDk6MjgyMDUsNDA5MTA6MjgyNzAsNDA5MTE6MjgyMDYsNDA5MTI6MjgxODUsNDA5MTM6MjgyNzQsNDA5MTQ6MjgyNTUsNDA5MTU6MjgyMjIsNDA5MTY6MjgxOTUsNDA5MTc6MjgyNjcsNDA5MTg6MjgyMDMsNDA5MTk6MjgyNzgsNDA5MjA6MjgyMzcsNDA5MjE6MjgxOTEsNDA5MjI6MjgyMjcsNDA5MjM6MjgyMTgsNDA5MjQ6MjgyMzgsNDA5MjU6MjgxOTYsNDA5MjY6Mjg0MTUsNDA5Mjc6MjgxODksNDA5Mjg6MjgyMTYsNDA5Mjk6MjgyOTAsNDA5MzA6MjgzMzAsNDA5MzE6MjgzMTIsNDA5MzI6MjgzNjEsNDA5MzM6MjgzNDMsNDA5MzQ6MjgzNzEsNDA5MzU6MjgzNDksNDA5MzY6MjgzMzUsNDA5Mzc6MjgzNTYsNDA5Mzg6MjgzMzgsNDA5Mzk6MjgzNzIsNDA5NDA6MjgzNzMsNDA5NDE6MjgzMDMsNDA5NDI6MjgzMjUsNDA5NDM6MjgzNTQsNDA5NDQ6MjgzMTksNDA5NDU6Mjg0ODEsNDA5NDY6Mjg0MzMsNDA5NDc6Mjg3NDgsNDA5NDg6MjgzOTYsNDA5NDk6Mjg0MDgsNDA5NTA6Mjg0MTQsNDA5NTE6Mjg0NzksNDA5NTI6Mjg0MDIsNDA5NTM6Mjg0NjUsNDA5NTQ6MjgzOTksNDA5NTU6Mjg0NjYsNDA5NTY6MjgzNjQsMTYxOjY1Mzc3LDE2Mjo2NTM3OCwxNjM6NjUzNzksMTY0OjY1MzgwLDE2NTo2NTM4MSwxNjY6NjUzODIsMTY3OjY1MzgzLDE2ODo2NTM4NCwxNjk6NjUzODUsMTcwOjY1Mzg2LDE3MTo2NTM4NywxNzI6NjUzODgsMTczOjY1Mzg5LDE3NDo2NTM5MCwxNzU6NjUzOTEsMTc2OjY1MzkyLDE3Nzo2NTM5MywxNzg6NjUzOTQsMTc5OjY1Mzk1LDE4MDo2NTM5NiwxODE6NjUzOTcsMTgyOjY1Mzk4LDE4Mzo2NTM5OSwxODQ6NjU0MDAsMTg1OjY1NDAxLDE4Njo2NTQwMiwxODc6NjU0MDMsMTg4OjY1NDA0LDE4OTo2NTQwNSwxOTA6NjU0MDYsMTkxOjY1NDA3LDE5Mjo2NTQwOCwxOTM6NjU0MDksMTk0OjY1NDEwLDE5NTo2NTQxMSwxOTY6NjU0MTIsMTk3OjY1NDEzLDE5ODo2NTQxNCwxOTk6NjU0MTUsMjAwOjY1NDE2LDIwMTo2NTQxNywyMDI6NjU0MTgsMjAzOjY1NDE5LDIwNDo2NTQyMCwyMDU6NjU0MjEsMjA2OjY1NDIyLDIwNzo2NTQyMywyMDg6NjU0MjQsMjA5OjY1NDI1LDIxMDo2NTQyNiwyMTE6NjU0MjcsMjEyOjY1NDI4LDIxMzo2NTQyOSwyMTQ6NjU0MzAsMjE1OjY1NDMxLDIxNjo2NTQzMiwyMTc6NjU0MzMsMjE4OjY1NDM0LDIxOTo2NTQzNSwyMjA6NjU0MzYsMjIxOjY1NDM3LDIyMjo2NTQzOCwyMjM6NjU0MzksNTc0MDg6Mjg0NzgsNTc0MDk6Mjg0MzUsNTc0MTA6Mjg0MDcsNTc0MTE6Mjg1NTAsNTc0MTI6Mjg1MzgsNTc0MTM6Mjg1MzYsNTc0MTQ6Mjg1NDUsNTc0MTU6Mjg1NDQsNTc0MTY6Mjg1MjcsNTc0MTc6Mjg1MDcsNTc0MTg6Mjg2NTksNTc0MTk6Mjg1MjUsNTc0MjA6Mjg1NDYsNTc0MjE6Mjg1NDAsNTc0MjI6Mjg1MDQsNTc0MjM6Mjg1NTgsNTc0MjQ6Mjg1NjEsNTc0MjU6Mjg2MTAsNTc0MjY6Mjg1MTgsNTc0Mjc6Mjg1OTUsNTc0Mjg6Mjg1NzksNTc0Mjk6Mjg1NzcsNTc0MzA6Mjg1ODAsNTc0MzE6Mjg2MDEsNTc0MzI6Mjg2MTQsNTc0MzM6Mjg1ODYsNTc0MzQ6Mjg2MzksNTc0MzU6Mjg2MjksNTc0MzY6Mjg2NTIsNTc0Mzc6Mjg2MjgsNTc0Mzg6Mjg2MzIsNTc0Mzk6Mjg2NTcsNTc0NDA6Mjg2NTQsNTc0NDE6Mjg2MzUsNTc0NDI6Mjg2ODEsNTc0NDM6Mjg2ODMsNTc0NDQ6Mjg2NjYsNTc0NDU6Mjg2ODksNTc0NDY6Mjg2NzMsNTc0NDc6Mjg2ODcsNTc0NDg6Mjg2NzAsNTc0NDk6Mjg2OTksNTc0NTA6Mjg2OTgsNTc0NTE6Mjg1MzIsNTc0NTI6Mjg3MDEsNTc0NTM6Mjg2OTYsNTc0NTQ6Mjg3MDMsNTc0NTU6Mjg3MjAsNTc0NTY6Mjg3MzQsNTc0NTc6Mjg3MjIsNTc0NTg6Mjg3NTMsNTc0NTk6Mjg3NzEsNTc0NjA6Mjg4MjUsNTc0NjE6Mjg4MTgsNTc0NjI6Mjg4NDcsNTc0NjM6Mjg5MTMsNTc0NjQ6Mjg4NDQsNTc0NjU6Mjg4NTYsNTc0NjY6Mjg4NTEsNTc0Njc6Mjg4NDYsNTc0Njg6Mjg4OTUsNTc0Njk6Mjg4NzUsNTc0NzA6Mjg4OTMsNTc0NzI6Mjg4ODksNTc0NzM6Mjg5MzcsNTc0NzQ6Mjg5MjUsNTc0NzU6Mjg5NTYsNTc0NzY6Mjg5NTMsNTc0Nzc6MjkwMjksNTc0Nzg6MjkwMTMsNTc0Nzk6MjkwNjQsNTc0ODA6MjkwMzAsNTc0ODE6MjkwMjYsNTc0ODI6MjkwMDQsNTc0ODM6MjkwMTQsNTc0ODQ6MjkwMzYsNTc0ODU6MjkwNzEsNTc0ODY6MjkxNzksNTc0ODc6MjkwNjAsNTc0ODg6MjkwNzcsNTc0ODk6MjkwOTYsNTc0OTA6MjkxMDAsNTc0OTE6MjkxNDMsNTc0OTI6MjkxMTMsNTc0OTM6MjkxMTgsNTc0OTQ6MjkxMzgsNTc0OTU6MjkxMjksNTc0OTY6MjkxNDAsNTc0OTc6MjkxMzQsNTc0OTg6MjkxNTIsNTc0OTk6MjkxNjQsNTc1MDA6MjkxNTksNTc1MDE6MjkxNzMsNTc1MDI6MjkxODAsNTc1MDM6MjkxNzcsNTc1MDQ6MjkxODMsNTc1MDU6MjkxOTcsNTc1MDY6MjkyMDAsNTc1MDc6MjkyMTEsNTc1MDg6MjkyMjQsNTc1MDk6MjkyMjksNTc1MTA6MjkyMjgsNTc1MTE6MjkyMzIsNTc1MTI6MjkyMzQsNTc1MTM6MjkyNDMsNTc1MTQ6MjkyNDQsNTc1MTU6MjkyNDcsNTc1MTY6MjkyNDgsNTc1MTc6MjkyNTQsNTc1MTg6MjkyNTksNTc1MTk6MjkyNzIsNTc1MjA6MjkzMDAsNTc1MjE6MjkzMTAsNTc1MjI6MjkzMTQsNTc1MjM6MjkzMTMsNTc1MjQ6MjkzMTksNTc1MjU6MjkzMzAsNTc1MjY6MjkzMzQsNTc1Mjc6MjkzNDYsNTc1Mjg6MjkzNTEsNTc1Mjk6MjkzNjksNTc1MzA6MjkzNjIsNTc1MzE6MjkzNzksNTc1MzI6MjkzODIsNTc1MzM6MjkzODAsNTc1MzQ6MjkzOTAsNTc1MzU6MjkzOTQsNTc1MzY6Mjk0MTAsNTc1Mzc6Mjk0MDgsNTc1Mzg6Mjk0MDksNTc1Mzk6Mjk0MzMsNTc1NDA6Mjk0MzEsNTc1NDE6MjA0OTUsNTc1NDI6Mjk0NjMsNTc1NDM6Mjk0NTAsNTc1NDQ6Mjk0NjgsNTc1NDU6Mjk0NjIsNTc1NDY6Mjk0NjksNTc1NDc6Mjk0OTIsNTc1NDg6Mjk0ODcsNTc1NDk6Mjk0ODEsNTc1NTA6Mjk0NzcsNTc1NTE6Mjk1MDIsNTc1NTI6Mjk1MTgsNTc1NTM6Mjk1MTksNTc1NTQ6NDA2NjQsNTc1NTU6Mjk1MjcsNTc1NTY6Mjk1NDYsNTc1NTc6Mjk1NDQsNTc1NTg6Mjk1NTIsNTc1NTk6Mjk1NjAsNTc1NjA6Mjk1NTcsNTc1NjE6Mjk1NjMsNTc1NjI6Mjk1NjIsNTc1NjM6Mjk2NDAsNTc1NjQ6Mjk2MTksNTc1NjU6Mjk2NDYsNTc1NjY6Mjk2MjcsNTc1Njc6Mjk2MzIsNTc1Njg6Mjk2NjksNTc1Njk6Mjk2NzgsNTc1NzA6Mjk2NjIsNTc1NzE6Mjk4NTgsNTc1NzI6Mjk3MDEsNTc1NzM6Mjk4MDcsNTc1NzQ6Mjk3MzMsNTc1NzU6Mjk2ODgsNTc1NzY6Mjk3NDYsNTc1Nzc6Mjk3NTQsNTc1Nzg6Mjk3ODEsNTc1Nzk6Mjk3NTksNTc1ODA6Mjk3OTEsNTc1ODE6Mjk3ODUsNTc1ODI6Mjk3NjEsNTc1ODM6Mjk3ODgsNTc1ODQ6Mjk4MDEsNTc1ODU6Mjk4MDgsNTc1ODY6Mjk3OTUsNTc1ODc6Mjk4MDIsNTc1ODg6Mjk4MTQsNTc1ODk6Mjk4MjIsNTc1OTA6Mjk4MzUsNTc1OTE6Mjk4NTQsNTc1OTI6Mjk4NjMsNTc1OTM6Mjk4OTgsNTc1OTQ6Mjk5MDMsNTc1OTU6Mjk5MDgsNTc1OTY6Mjk2ODEsNTc2NjQ6Mjk5MjAsNTc2NjU6Mjk5MjMsNTc2NjY6Mjk5MjcsNTc2Njc6Mjk5MjksNTc2Njg6Mjk5MzQsNTc2Njk6Mjk5MzgsNTc2NzA6Mjk5MzYsNTc2NzE6Mjk5MzcsNTc2NzI6Mjk5NDQsNTc2NzM6Mjk5NDMsNTc2NzQ6Mjk5NTYsNTc2NzU6Mjk5NTUsNTc2NzY6Mjk5NTcsNTc2Nzc6Mjk5NjQsNTc2Nzg6Mjk5NjYsNTc2Nzk6Mjk5NjUsNTc2ODA6Mjk5NzMsNTc2ODE6Mjk5NzEsNTc2ODI6Mjk5ODIsNTc2ODM6Mjk5OTAsNTc2ODQ6Mjk5OTYsNTc2ODU6MzAwMTIsNTc2ODY6MzAwMjAsNTc2ODc6MzAwMjksNTc2ODg6MzAwMjYsNTc2ODk6MzAwMjUsNTc2OTA6MzAwNDMsNTc2OTE6MzAwMjIsNTc2OTI6MzAwNDIsNTc2OTM6MzAwNTcsNTc2OTQ6MzAwNTIsNTc2OTU6MzAwNTUsNTc2OTY6MzAwNTksNTc2OTc6MzAwNjEsNTc2OTg6MzAwNzIsNTc2OTk6MzAwNzAsNTc3MDA6MzAwODYsNTc3MDE6MzAwODcsNTc3MDI6MzAwNjgsNTc3MDM6MzAwOTAsNTc3MDQ6MzAwODksNTc3MDU6MzAwODIsNTc3MDY6MzAxMDAsNTc3MDc6MzAxMDYsNTc3MDg6MzAxMDksNTc3MDk6MzAxMTcsNTc3MTA6MzAxMTUsNTc3MTE6MzAxNDYsNTc3MTI6MzAxMzEsNTc3MTM6MzAxNDcsNTc3MTQ6MzAxMzMsNTc3MTU6MzAxNDEsNTc3MTY6MzAxMzYsNTc3MTc6MzAxNDAsNTc3MTg6MzAxMjksNTc3MTk6MzAxNTcsNTc3MjA6MzAxNTQsNTc3MjE6MzAxNjIsNTc3MjI6MzAxNjksNTc3MjM6MzAxNzksNTc3MjQ6MzAxNzQsNTc3MjU6MzAyMDYsNTc3MjY6MzAyMDcsNTc3Mjg6MzAyMDQsNTc3Mjk6MzAyMDksNTc3MzA6MzAxOTIsNTc3MzE6MzAyMDIsNTc3MzI6MzAxOTQsNTc3MzM6MzAxOTUsNTc3MzQ6MzAyMTksNTc3MzU6MzAyMjEsNTc3MzY6MzAyMTcsNTc3Mzc6MzAyMzksNTc3Mzg6MzAyNDcsNTc3Mzk6MzAyNDAsNTc3NDA6MzAyNDEsNTc3NDE6MzAyNDIsNTc3NDI6MzAyNDQsNTc3NDM6MzAyNjAsNTc3NDQ6MzAyNTYsNTc3NDU6MzAyNjcsNTc3NDY6MzAyNzksNTc3NDc6MzAyODAsNTc3NDg6MzAyNzgsNTc3NDk6MzAzMDAsNTc3NTA6MzAyOTYsNTc3NTE6MzAzMDUsNTc3NTI6MzAzMDYsNTc3NTM6MzAzMTIsNTc3NTQ6MzAzMTMsNTc3NTU6MzAzMTQsNTc3NTY6MzAzMTEsNTc3NTc6MzAzMTYsNTc3NTg6MzAzMjAsNTc3NTk6MzAzMjIsNTc3NjA6MzAzMjYsNTc3NjE6MzAzMjgsNTc3NjI6MzAzMzIsNTc3NjM6MzAzMzYsNTc3NjQ6MzAzMzksNTc3NjU6MzAzNDQsNTc3NjY6MzAzNDcsNTc3Njc6MzAzNTAsNTc3Njg6MzAzNTgsNTc3Njk6MzAzNTUsNTc3NzA6MzAzNjEsNTc3NzE6MzAzNjIsNTc3NzI6MzAzODQsNTc3NzM6MzAzODgsNTc3NzQ6MzAzOTIsNTc3NzU6MzAzOTMsNTc3NzY6MzAzOTQsNTc3Nzc6MzA0MDIsNTc3Nzg6MzA0MTMsNTc3Nzk6MzA0MjIsNTc3ODA6MzA0MTgsNTc3ODE6MzA0MzAsNTc3ODI6MzA0MzMsNTc3ODM6MzA0MzcsNTc3ODQ6MzA0MzksNTc3ODU6MzA0NDIsNTc3ODY6MzQzNTEsNTc3ODc6MzA0NTksNTc3ODg6MzA0NzIsNTc3ODk6MzA0NzEsNTc3OTA6MzA0NjgsNTc3OTE6MzA1MDUsNTc3OTI6MzA1MDAsNTc3OTM6MzA0OTQsNTc3OTQ6MzA1MDEsNTc3OTU6MzA1MDIsNTc3OTY6MzA0OTEsNTc3OTc6MzA1MTksNTc3OTg6MzA1MjAsNTc3OTk6MzA1MzUsNTc4MDA6MzA1NTQsNTc4MDE6MzA1NjgsNTc4MDI6MzA1NzEsNTc4MDM6MzA1NTUsNTc4MDQ6MzA1NjUsNTc4MDU6MzA1OTEsNTc4MDY6MzA1OTAsNTc4MDc6MzA1ODUsNTc4MDg6MzA2MDYsNTc4MDk6MzA2MDMsNTc4MTA6MzA2MDksNTc4MTE6MzA2MjQsNTc4MTI6MzA2MjIsNTc4MTM6MzA2NDAsNTc4MTQ6MzA2NDYsNTc4MTU6MzA2NDksNTc4MTY6MzA2NTUsNTc4MTc6MzA2NTIsNTc4MTg6MzA2NTMsNTc4MTk6MzA2NTEsNTc4MjA6MzA2NjMsNTc4MjE6MzA2NjksNTc4MjI6MzA2NzksNTc4MjM6MzA2ODIsNTc4MjQ6MzA2ODQsNTc4MjU6MzA2OTEsNTc4MjY6MzA3MDIsNTc4Mjc6MzA3MTYsNTc4Mjg6MzA3MzIsNTc4Mjk6MzA3MzgsNTc4MzA6MzEwMTQsNTc4MzE6MzA3NTIsNTc4MzI6MzEwMTgsNTc4MzM6MzA3ODksNTc4MzQ6MzA4NjIsNTc4MzU6MzA4MzYsNTc4MzY6MzA4NTQsNTc4Mzc6MzA4NDQsNTc4Mzg6MzA4NzQsNTc4Mzk6MzA4NjAsNTc4NDA6MzA4ODMsNTc4NDE6MzA5MDEsNTc4NDI6MzA4OTAsNTc4NDM6MzA4OTUsNTc4NDQ6MzA5MjksNTc4NDU6MzA5MTgsNTc4NDY6MzA5MjMsNTc4NDc6MzA5MzIsNTc4NDg6MzA5MTAsNTc4NDk6MzA5MDgsNTc4NTA6MzA5MTcsNTc4NTE6MzA5MjIsNTc4NTI6MzA5NTYsNTc5MjA6MzA5NTEsNTc5MjE6MzA5MzgsNTc5MjI6MzA5NzMsNTc5MjM6MzA5NjQsNTc5MjQ6MzA5ODMsNTc5MjU6MzA5OTQsNTc5MjY6MzA5OTMsNTc5Mjc6MzEwMDEsNTc5Mjg6MzEwMjAsNTc5Mjk6MzEwMTksNTc5MzA6MzEwNDAsNTc5MzE6MzEwNzIsNTc5MzI6MzEwNjMsNTc5MzM6MzEwNzEsNTc5MzQ6MzEwNjYsNTc5MzU6MzEwNjEsNTc5MzY6MzEwNTksNTc5Mzc6MzEwOTgsNTc5Mzg6MzExMDMsNTc5Mzk6MzExMTQsNTc5NDA6MzExMzMsNTc5NDE6MzExNDMsNTc5NDI6NDA3NzksNTc5NDM6MzExNDYsNTc5NDQ6MzExNTAsNTc5NDU6MzExNTUsNTc5NDY6MzExNjEsNTc5NDc6MzExNjIsNTc5NDg6MzExNzcsNTc5NDk6MzExODksNTc5NTA6MzEyMDcsNTc5NTE6MzEyMTIsNTc5NTI6MzEyMDEsNTc5NTM6MzEyMDMsNTc5NTQ6MzEyNDAsNTc5NTU6MzEyNDUsNTc5NTY6MzEyNTYsNTc5NTc6MzEyNTcsNTc5NTg6MzEyNjQsNTc5NTk6MzEyNjMsNTc5NjA6MzExMDQsNTc5NjE6MzEyODEsNTc5NjI6MzEyOTEsNTc5NjM6MzEyOTQsNTc5NjQ6MzEyODcsNTc5NjU6MzEyOTksNTc5NjY6MzEzMTksNTc5Njc6MzEzMDUsNTc5Njg6MzEzMjksNTc5Njk6MzEzMzAsNTc5NzA6MzEzMzcsNTc5NzE6NDA4NjEsNTc5NzI6MzEzNDQsNTc5NzM6MzEzNTMsNTc5NzQ6MzEzNTcsNTc5NzU6MzEzNjgsNTc5NzY6MzEzODMsNTc5Nzc6MzEzODEsNTc5Nzg6MzEzODQsNTc5Nzk6MzEzODIsNTc5ODA6MzE0MDEsNTc5ODE6MzE0MzIsNTc5ODI6MzE0MDgsNTc5ODQ6MzE0MTQsNTc5ODU6MzE0MjksNTc5ODY6MzE0MjgsNTc5ODc6MzE0MjMsNTc5ODg6MzY5OTUsNTc5ODk6MzE0MzEsNTc5OTA6MzE0MzQsNTc5OTE6MzE0MzcsNTc5OTI6MzE0MzksNTc5OTM6MzE0NDUsNTc5OTQ6MzE0NDMsNTc5OTU6MzE0NDksNTc5OTY6MzE0NTAsNTc5OTc6MzE0NTMsNTc5OTg6MzE0NTcsNTc5OTk6MzE0NTgsNThlMzozMTQ2Miw1ODAwMTozMTQ2OSw1ODAwMjozMTQ3Miw1ODAwMzozMTQ5MCw1ODAwNDozMTUwMyw1ODAwNTozMTQ5OCw1ODAwNjozMTQ5NCw1ODAwNzozMTUzOSw1ODAwODozMTUxMiw1ODAwOTozMTUxMyw1ODAxMDozMTUxOCw1ODAxMTozMTU0MSw1ODAxMjozMTUyOCw1ODAxMzozMTU0Miw1ODAxNDozMTU2OCw1ODAxNTozMTYxMCw1ODAxNjozMTQ5Miw1ODAxNzozMTU2NSw1ODAxODozMTQ5OSw1ODAxOTozMTU2NCw1ODAyMDozMTU1Nyw1ODAyMTozMTYwNSw1ODAyMjozMTU4OSw1ODAyMzozMTYwNCw1ODAyNDozMTU5MSw1ODAyNTozMTYwMCw1ODAyNjozMTYwMSw1ODAyNzozMTU5Niw1ODAyODozMTU5OCw1ODAyOTozMTY0NSw1ODAzMDozMTY0MCw1ODAzMTozMTY0Nyw1ODAzMjozMTYyOSw1ODAzMzozMTY0NCw1ODAzNDozMTY0Miw1ODAzNTozMTYyNyw1ODAzNjozMTYzNCw1ODAzNzozMTYzMSw1ODAzODozMTU4MSw1ODAzOTozMTY0MSw1ODA0MDozMTY5MSw1ODA0MTozMTY4MSw1ODA0MjozMTY5Miw1ODA0MzozMTY5NSw1ODA0NDozMTY2OCw1ODA0NTozMTY4Niw1ODA0NjozMTcwOSw1ODA0NzozMTcyMSw1ODA0ODozMTc2MSw1ODA0OTozMTc2NCw1ODA1MDozMTcxOCw1ODA1MTozMTcxNyw1ODA1MjozMTg0MCw1ODA1MzozMTc0NCw1ODA1NDozMTc1MSw1ODA1NTozMTc2Myw1ODA1NjozMTczMSw1ODA1NzozMTczNSw1ODA1ODozMTc2Nyw1ODA1OTozMTc1Nyw1ODA2MDozMTczNCw1ODA2MTozMTc3OSw1ODA2MjozMTc4Myw1ODA2MzozMTc4Niw1ODA2NDozMTc3NSw1ODA2NTozMTc5OSw1ODA2NjozMTc4Nyw1ODA2NzozMTgwNSw1ODA2ODozMTgyMCw1ODA2OTozMTgxMSw1ODA3MDozMTgyOCw1ODA3MTozMTgyMyw1ODA3MjozMTgwOCw1ODA3MzozMTgyNCw1ODA3NDozMTgzMiw1ODA3NTozMTgzOSw1ODA3NjozMTg0NCw1ODA3NzozMTgzMCw1ODA3ODozMTg0NSw1ODA3OTozMTg1Miw1ODA4MDozMTg2MSw1ODA4MTozMTg3NSw1ODA4MjozMTg4OCw1ODA4MzozMTkwOCw1ODA4NDozMTkxNyw1ODA4NTozMTkwNiw1ODA4NjozMTkxNSw1ODA4NzozMTkwNSw1ODA4ODozMTkxMiw1ODA4OTozMTkyMyw1ODA5MDozMTkyMiw1ODA5MTozMTkyMSw1ODA5MjozMTkxOCw1ODA5MzozMTkyOSw1ODA5NDozMTkzMyw1ODA5NTozMTkzNiw1ODA5NjozMTk0MSw1ODA5NzozMTkzOCw1ODA5ODozMTk2MCw1ODA5OTozMTk1NCw1ODEwMDozMTk2NCw1ODEwMTozMTk3MCw1ODEwMjozOTczOSw1ODEwMzozMTk4Myw1ODEwNDozMTk4Niw1ODEwNTozMTk4OCw1ODEwNjozMTk5MCw1ODEwNzozMTk5NCw1ODEwODozMjAwNiw1ODE3NjozMjAwMiw1ODE3NzozMjAyOCw1ODE3ODozMjAyMSw1ODE3OTozMjAxMCw1ODE4MDozMjA2OSw1ODE4MTozMjA3NSw1ODE4MjozMjA0Niw1ODE4MzozMjA1MCw1ODE4NDozMjA2Myw1ODE4NTozMjA1Myw1ODE4NjozMjA3MCw1ODE4NzozMjExNSw1ODE4ODozMjA4Niw1ODE4OTozMjA3OCw1ODE5MDozMjExNCw1ODE5MTozMjEwNCw1ODE5MjozMjExMCw1ODE5MzozMjA3OSw1ODE5NDozMjA5OSw1ODE5NTozMjE0Nyw1ODE5NjozMjEzNyw1ODE5NzozMjA5MSw1ODE5ODozMjE0Myw1ODE5OTozMjEyNSw1ODIwMDozMjE1NSw1ODIwMTozMjE4Niw1ODIwMjozMjE3NCw1ODIwMzozMjE2Myw1ODIwNDozMjE4MSw1ODIwNTozMjE5OSw1ODIwNjozMjE4OSw1ODIwNzozMjE3MSw1ODIwODozMjMxNyw1ODIwOTozMjE2Miw1ODIxMDozMjE3NSw1ODIxMTozMjIyMCw1ODIxMjozMjE4NCw1ODIxMzozMjE1OSw1ODIxNDozMjE3Niw1ODIxNTozMjIxNiw1ODIxNjozMjIyMSw1ODIxNzozMjIyOCw1ODIxODozMjIyMiw1ODIxOTozMjI1MSw1ODIyMDozMjI0Miw1ODIyMTozMjIyNSw1ODIyMjozMjI2MSw1ODIyMzozMjI2Niw1ODIyNDozMjI5MSw1ODIyNTozMjI4OSw1ODIyNjozMjI3NCw1ODIyNzozMjMwNSw1ODIyODozMjI4Nyw1ODIyOTozMjI2NSw1ODIzMDozMjI2Nyw1ODIzMTozMjI5MCw1ODIzMjozMjMyNiw1ODIzMzozMjM1OCw1ODIzNDozMjMxNSw1ODIzNTozMjMwOSw1ODIzNjozMjMxMyw1ODIzNzozMjMyMyw1ODIzODozMjMxMSw1ODI0MDozMjMwNiw1ODI0MTozMjMxNCw1ODI0MjozMjM1OSw1ODI0MzozMjM0OSw1ODI0NDozMjM0Miw1ODI0NTozMjM1MCw1ODI0NjozMjM0NSw1ODI0NzozMjM0Niw1ODI0ODozMjM3Nyw1ODI0OTozMjM2Miw1ODI1MDozMjM2MSw1ODI1MTozMjM4MCw1ODI1MjozMjM3OSw1ODI1MzozMjM4Nyw1ODI1NDozMjIxMyw1ODI1NTozMjM4MSw1ODI1NjozNjc4Miw1ODI1NzozMjM4Myw1ODI1ODozMjM5Miw1ODI1OTozMjM5Myw1ODI2MDozMjM5Niw1ODI2MTozMjQwMiw1ODI2MjozMjQwMCw1ODI2MzozMjQwMyw1ODI2NDozMjQwNCw1ODI2NTozMjQwNiw1ODI2NjozMjM5OCw1ODI2NzozMjQxMSw1ODI2ODozMjQxMiw1ODI2OTozMjU2OCw1ODI3MDozMjU3MCw1ODI3MTozMjU4MSw1ODI3MjozMjU4OCw1ODI3MzozMjU4OSw1ODI3NDozMjU5MCw1ODI3NTozMjU5Miw1ODI3NjozMjU5Myw1ODI3NzozMjU5Nyw1ODI3ODozMjU5Niw1ODI3OTozMjYwMCw1ODI4MDozMjYwNyw1ODI4MTozMjYwOCw1ODI4MjozMjYxNiw1ODI4MzozMjYxNyw1ODI4NDozMjYxNSw1ODI4NTozMjYzMiw1ODI4NjozMjY0Miw1ODI4NzozMjY0Niw1ODI4ODozMjY0Myw1ODI4OTozMjY0OCw1ODI5MDozMjY0Nyw1ODI5MTozMjY1Miw1ODI5MjozMjY2MCw1ODI5MzozMjY3MCw1ODI5NDozMjY2OSw1ODI5NTozMjY2Niw1ODI5NjozMjY3NSw1ODI5NzozMjY4Nyw1ODI5ODozMjY5MCw1ODI5OTozMjY5Nyw1ODMwMDozMjY4Niw1ODMwMTozMjY5NCw1ODMwMjozMjY5Niw1ODMwMzozNTY5Nyw1ODMwNDozMjcwOSw1ODMwNTozMjcxMCw1ODMwNjozMjcxNCw1ODMwNzozMjcyNSw1ODMwODozMjcyNCw1ODMwOTozMjczNyw1ODMxMDozMjc0Miw1ODMxMTozMjc0NSw1ODMxMjozMjc1NSw1ODMxMzozMjc2MSw1ODMxNDozOTEzMiw1ODMxNTozMjc3NCw1ODMxNjozMjc3Miw1ODMxNzozMjc3OSw1ODMxODozMjc4Niw1ODMxOTozMjc5Miw1ODMyMDozMjc5Myw1ODMyMTozMjc5Niw1ODMyMjozMjgwMSw1ODMyMzozMjgwOCw1ODMyNDozMjgzMSw1ODMyNTozMjgyNyw1ODMyNjozMjg0Miw1ODMyNzozMjgzOCw1ODMyODozMjg1MCw1ODMyOTozMjg1Niw1ODMzMDozMjg1OCw1ODMzMTozMjg2Myw1ODMzMjozMjg2Niw1ODMzMzozMjg3Miw1ODMzNDozMjg4Myw1ODMzNTozMjg4Miw1ODMzNjozMjg4MCw1ODMzNzozMjg4Niw1ODMzODozMjg4OSw1ODMzOTozMjg5Myw1ODM0MDozMjg5NSw1ODM0MTozMjkwMCw1ODM0MjozMjkwMiw1ODM0MzozMjkwMSw1ODM0NDozMjkyMyw1ODM0NTozMjkxNSw1ODM0NjozMjkyMiw1ODM0NzozMjk0MSw1ODM0ODoyMDg4MCw1ODM0OTozMjk0MCw1ODM1MDozMjk4Nyw1ODM1MTozMjk5Nyw1ODM1MjozMjk4NSw1ODM1MzozMjk4OSw1ODM1NDozMjk2NCw1ODM1NTozMjk4Niw1ODM1NjozMjk4Miw1ODM1NzozMzAzMyw1ODM1ODozMzAwNyw1ODM1OTozMzAwOSw1ODM2MDozMzA1MSw1ODM2MTozMzA2NSw1ODM2MjozMzA1OSw1ODM2MzozMzA3MSw1ODM2NDozMzA5OSw1ODQzMjozODUzOSw1ODQzMzozMzA5NCw1ODQzNDozMzA4Niw1ODQzNTozMzEwNyw1ODQzNjozMzEwNSw1ODQzNzozMzAyMCw1ODQzODozMzEzNyw1ODQzOTozMzEzNCw1ODQ0MDozMzEyNSw1ODQ0MTozMzEyNiw1ODQ0MjozMzE0MCw1ODQ0MzozMzE1NSw1ODQ0NDozMzE2MCw1ODQ0NTozMzE2Miw1ODQ0NjozMzE1Miw1ODQ0NzozMzE1NCw1ODQ0ODozMzE4NCw1ODQ0OTozMzE3Myw1ODQ1MDozMzE4OCw1ODQ1MTozMzE4Nyw1ODQ1MjozMzExOSw1ODQ1MzozMzE3MSw1ODQ1NDozMzE5Myw1ODQ1NTozMzIwMCw1ODQ1NjozMzIwNSw1ODQ1NzozMzIxNCw1ODQ1ODozMzIwOCw1ODQ1OTozMzIxMyw1ODQ2MDozMzIxNiw1ODQ2MTozMzIxOCw1ODQ2MjozMzIxMCw1ODQ2MzozMzIyNSw1ODQ2NDozMzIyOSw1ODQ2NTozMzIzMyw1ODQ2NjozMzI0MSw1ODQ2NzozMzI0MCw1ODQ2ODozMzIyNCw1ODQ2OTozMzI0Miw1ODQ3MDozMzI0Nyw1ODQ3MTozMzI0OCw1ODQ3MjozMzI1NSw1ODQ3MzozMzI3NCw1ODQ3NDozMzI3NSw1ODQ3NTozMzI3OCw1ODQ3NjozMzI4MSw1ODQ3NzozMzI4Miw1ODQ3ODozMzI4NSw1ODQ3OTozMzI4Nyw1ODQ4MDozMzI5MCw1ODQ4MTozMzI5Myw1ODQ4MjozMzI5Niw1ODQ4MzozMzMwMiw1ODQ4NDozMzMyMSw1ODQ4NTozMzMyMyw1ODQ4NjozMzMzNiw1ODQ4NzozMzMzMSw1ODQ4ODozMzM0NCw1ODQ4OTozMzM2OSw1ODQ5MDozMzM2OCw1ODQ5MTozMzM3Myw1ODQ5MjozMzM3MCw1ODQ5MzozMzM3NSw1ODQ5NDozMzM4MCw1ODQ5NjozMzM3OCw1ODQ5NzozMzM4NCw1ODQ5ODozMzM4Niw1ODQ5OTozMzM4Nyw1ODUwMDozMzMyNiw1ODUwMTozMzM5Myw1ODUwMjozMzM5OSw1ODUwMzozMzQwMCw1ODUwNDozMzQwNiw1ODUwNTozMzQyMSw1ODUwNjozMzQyNiw1ODUwNzozMzQ1MSw1ODUwODozMzQzOSw1ODUwOTozMzQ2Nyw1ODUxMDozMzQ1Miw1ODUxMTozMzUwNSw1ODUxMjozMzUwNyw1ODUxMzozMzUwMyw1ODUxNDozMzQ5MCw1ODUxNTozMzUyNCw1ODUxNjozMzUyMyw1ODUxNzozMzUzMCw1ODUxODozMzY4Myw1ODUxOTozMzUzOSw1ODUyMDozMzUzMSw1ODUyMTozMzUyOSw1ODUyMjozMzUwMiw1ODUyMzozMzU0Miw1ODUyNDozMzUwMCw1ODUyNTozMzU0NSw1ODUyNjozMzQ5Nyw1ODUyNzozMzU4OSw1ODUyODozMzU4OCw1ODUyOTozMzU1OCw1ODUzMDozMzU4Niw1ODUzMTozMzU4NSw1ODUzMjozMzYwMCw1ODUzMzozMzU5Myw1ODUzNDozMzYxNiw1ODUzNTozMzYwNSw1ODUzNjozMzU4Myw1ODUzNzozMzU3OSw1ODUzODozMzU1OSw1ODUzOTozMzU2MCw1ODU0MDozMzY2OSw1ODU0MTozMzY5MCw1ODU0MjozMzcwNiw1ODU0MzozMzY5NSw1ODU0NDozMzY5OCw1ODU0NTozMzY4Niw1ODU0NjozMzU3MSw1ODU0NzozMzY3OCw1ODU0ODozMzY3MSw1ODU0OTozMzY3NCw1ODU1MDozMzY2MCw1ODU1MTozMzcxNyw1ODU1MjozMzY1MSw1ODU1MzozMzY1Myw1ODU1NDozMzY5Niw1ODU1NTozMzY3Myw1ODU1NjozMzcwNCw1ODU1NzozMzc4MCw1ODU1ODozMzgxMSw1ODU1OTozMzc3MSw1ODU2MDozMzc0Miw1ODU2MTozMzc4OSw1ODU2MjozMzc5NSw1ODU2MzozMzc1Miw1ODU2NDozMzgwMyw1ODU2NTozMzcyOSw1ODU2NjozMzc4Myw1ODU2NzozMzc5OSw1ODU2ODozMzc2MCw1ODU2OTozMzc3OCw1ODU3MDozMzgwNSw1ODU3MTozMzgyNiw1ODU3MjozMzgyNCw1ODU3MzozMzcyNSw1ODU3NDozMzg0OCw1ODU3NTozNDA1NCw1ODU3NjozMzc4Nyw1ODU3NzozMzkwMSw1ODU3ODozMzgzNCw1ODU3OTozMzg1Miw1ODU4MDozNDEzOCw1ODU4MTozMzkyNCw1ODU4MjozMzkxMSw1ODU4MzozMzg5OSw1ODU4NDozMzk2NSw1ODU4NTozMzkwMiw1ODU4NjozMzkyMiw1ODU4NzozMzg5Nyw1ODU4ODozMzg2Miw1ODU4OTozMzgzNiw1ODU5MDozMzkwMyw1ODU5MTozMzkxMyw1ODU5MjozMzg0NSw1ODU5MzozMzk5NCw1ODU5NDozMzg5MCw1ODU5NTozMzk3Nyw1ODU5NjozMzk4Myw1ODU5NzozMzk1MSw1ODU5ODozNDAwOSw1ODU5OTozMzk5Nyw1ODYwMDozMzk3OSw1ODYwMTozNDAxMCw1ODYwMjozNGUzLDU4NjAzOjMzOTg1LDU4NjA0OjMzOTkwLDU4NjA1OjM0MDA2LDU4NjA2OjMzOTUzLDU4NjA3OjM0MDgxLDU4NjA4OjM0MDQ3LDU4NjA5OjM0MDM2LDU4NjEwOjM0MDcxLDU4NjExOjM0MDcyLDU4NjEyOjM0MDkyLDU4NjEzOjM0MDc5LDU4NjE0OjM0MDY5LDU4NjE1OjM0MDY4LDU4NjE2OjM0MDQ0LDU4NjE3OjM0MTEyLDU4NjE4OjM0MTQ3LDU4NjE5OjM0MTM2LDU4NjIwOjM0MTIwLDU4Njg4OjM0MTEzLDU4Njg5OjM0MzA2LDU4NjkwOjM0MTIzLDU4NjkxOjM0MTMzLDU4NjkyOjM0MTc2LDU4NjkzOjM0MjEyLDU4Njk0OjM0MTg0LDU4Njk1OjM0MTkzLDU4Njk2OjM0MTg2LDU4Njk3OjM0MjE2LDU4Njk4OjM0MTU3LDU4Njk5OjM0MTk2LDU4NzAwOjM0MjAzLDU4NzAxOjM0MjgyLDU4NzAyOjM0MTgzLDU4NzAzOjM0MjA0LDU4NzA0OjM0MTY3LDU4NzA1OjM0MTc0LDU4NzA2OjM0MTkyLDU4NzA3OjM0MjQ5LDU4NzA4OjM0MjM0LDU4NzA5OjM0MjU1LDU4NzEwOjM0MjMzLDU4NzExOjM0MjU2LDU4NzEyOjM0MjYxLDU4NzEzOjM0MjY5LDU4NzE0OjM0Mjc3LDU4NzE1OjM0MjY4LDU4NzE2OjM0Mjk3LDU4NzE3OjM0MzE0LDU4NzE4OjM0MzIzLDU4NzE5OjM0MzE1LDU4NzIwOjM0MzAyLDU4NzIxOjM0Mjk4LDU4NzIyOjM0MzEwLDU4NzIzOjM0MzM4LDU4NzI0OjM0MzMwLDU4NzI1OjM0MzUyLDU4NzI2OjM0MzY3LDU4NzI3OjM0MzgxLDU4NzI4OjIwMDUzLDU4NzI5OjM0Mzg4LDU4NzMwOjM0Mzk5LDU4NzMxOjM0NDA3LDU4NzMyOjM0NDE3LDU4NzMzOjM0NDUxLDU4NzM0OjM0NDY3LDU4NzM1OjM0NDczLDU4NzM2OjM0NDc0LDU4NzM3OjM0NDQzLDU4NzM4OjM0NDQ0LDU4NzM5OjM0NDg2LDU4NzQwOjM0NDc5LDU4NzQxOjM0NTAwLDU4NzQyOjM0NTAyLDU4NzQzOjM0NDgwLDU4NzQ0OjM0NTA1LDU4NzQ1OjM0ODUxLDU4NzQ2OjM0NDc1LDU4NzQ3OjM0NTE2LDU4NzQ4OjM0NTI2LDU4NzQ5OjM0NTM3LDU4NzUwOjM0NTQwLDU4NzUyOjM0NTI3LDU4NzUzOjM0NTIzLDU4NzU0OjM0NTQzLDU4NzU1OjM0NTc4LDU4NzU2OjM0NTY2LDU4NzU3OjM0NTY4LDU4NzU4OjM0NTYwLDU4NzU5OjM0NTYzLDU4NzYwOjM0NTU1LDU4NzYxOjM0NTc3LDU4NzYyOjM0NTY5LDU4NzYzOjM0NTczLDU4NzY0OjM0NTUzLDU4NzY1OjM0NTcwLDU4NzY2OjM0NjEyLDU4NzY3OjM0NjIzLDU4NzY4OjM0NjE1LDU4NzY5OjM0NjE5LDU4NzcwOjM0NTk3LDU4NzcxOjM0NjAxLDU4NzcyOjM0NTg2LDU4NzczOjM0NjU2LDU4Nzc0OjM0NjU1LDU4Nzc1OjM0NjgwLDU4Nzc2OjM0NjM2LDU4Nzc3OjM0NjM4LDU4Nzc4OjM0Njc2LDU4Nzc5OjM0NjQ3LDU4NzgwOjM0NjY0LDU4NzgxOjM0NjcwLDU4NzgyOjM0NjQ5LDU4NzgzOjM0NjQzLDU4Nzg0OjM0NjU5LDU4Nzg1OjM0NjY2LDU4Nzg2OjM0ODIxLDU4Nzg3OjM0NzIyLDU4Nzg4OjM0NzE5LDU4Nzg5OjM0NjkwLDU4NzkwOjM0NzM1LDU4NzkxOjM0NzYzLDU4NzkyOjM0NzQ5LDU4NzkzOjM0NzUyLDU4Nzk0OjM0NzY4LDU4Nzk1OjM4NjE0LDU4Nzk2OjM0NzMxLDU4Nzk3OjM0NzU2LDU4Nzk4OjM0NzM5LDU4Nzk5OjM0NzU5LDU4ODAwOjM0NzU4LDU4ODAxOjM0NzQ3LDU4ODAyOjM0Nzk5LDU4ODAzOjM0ODAyLDU4ODA0OjM0Nzg0LDU4ODA1OjM0ODMxLDU4ODA2OjM0ODI5LDU4ODA3OjM0ODE0LDU4ODA4OjM0ODA2LDU4ODA5OjM0ODA3LDU4ODEwOjM0ODMwLDU4ODExOjM0NzcwLDU4ODEyOjM0ODMzLDU4ODEzOjM0ODM4LDU4ODE0OjM0ODM3LDU4ODE1OjM0ODUwLDU4ODE2OjM0ODQ5LDU4ODE3OjM0ODY1LDU4ODE4OjM0ODcwLDU4ODE5OjM0ODczLDU4ODIwOjM0ODU1LDU4ODIxOjM0ODc1LDU4ODIyOjM0ODg0LDU4ODIzOjM0ODgyLDU4ODI0OjM0ODk4LDU4ODI1OjM0OTA1LDU4ODI2OjM0OTEwLDU4ODI3OjM0OTE0LDU4ODI4OjM0OTIzLDU4ODI5OjM0OTQ1LDU4ODMwOjM0OTQyLDU4ODMxOjM0OTc0LDU4ODMyOjM0OTMzLDU4ODMzOjM0OTQxLDU4ODM0OjM0OTk3LDU4ODM1OjM0OTMwLDU4ODM2OjM0OTQ2LDU4ODM3OjM0OTY3LDU4ODM4OjM0OTYyLDU4ODM5OjM0OTkwLDU4ODQwOjM0OTY5LDU4ODQxOjM0OTc4LDU4ODQyOjM0OTU3LDU4ODQzOjM0OTgwLDU4ODQ0OjM0OTkyLDU4ODQ1OjM1MDA3LDU4ODQ2OjM0OTkzLDU4ODQ3OjM1MDExLDU4ODQ4OjM1MDEyLDU4ODQ5OjM1MDI4LDU4ODUwOjM1MDMyLDU4ODUxOjM1MDMzLDU4ODUyOjM1MDM3LDU4ODUzOjM1MDY1LDU4ODU0OjM1MDc0LDU4ODU1OjM1MDY4LDU4ODU2OjM1MDYwLDU4ODU3OjM1MDQ4LDU4ODU4OjM1MDU4LDU4ODU5OjM1MDc2LDU4ODYwOjM1MDg0LDU4ODYxOjM1MDgyLDU4ODYyOjM1MDkxLDU4ODYzOjM1MTM5LDU4ODY0OjM1MTAyLDU4ODY1OjM1MTA5LDU4ODY2OjM1MTE0LDU4ODY3OjM1MTE1LDU4ODY4OjM1MTM3LDU4ODY5OjM1MTQwLDU4ODcwOjM1MTMxLDU4ODcxOjM1MTI2LDU4ODcyOjM1MTI4LDU4ODczOjM1MTQ4LDU4ODc0OjM1MTAxLDU4ODc1OjM1MTY4LDU4ODc2OjM1MTY2LDU4OTQ0OjM1MTc0LDU4OTQ1OjM1MTcyLDU4OTQ2OjM1MTgxLDU4OTQ3OjM1MTc4LDU4OTQ4OjM1MTgzLDU4OTQ5OjM1MTg4LDU4OTUwOjM1MTkxLDU4OTUxOjM1MTk4LDU4OTUyOjM1MjAzLDU4OTUzOjM1MjA4LDU4OTU0OjM1MjEwLDU4OTU1OjM1MjE5LDU4OTU2OjM1MjI0LDU4OTU3OjM1MjMzLDU4OTU4OjM1MjQxLDU4OTU5OjM1MjM4LDU4OTYwOjM1MjQ0LDU4OTYxOjM1MjQ3LDU4OTYyOjM1MjUwLDU4OTYzOjM1MjU4LDU4OTY0OjM1MjYxLDU4OTY1OjM1MjYzLDU4OTY2OjM1MjY0LDU4OTY3OjM1MjkwLDU4OTY4OjM1MjkyLDU4OTY5OjM1MjkzLDU4OTcwOjM1MzAzLDU4OTcxOjM1MzE2LDU4OTcyOjM1MzIwLDU4OTczOjM1MzMxLDU4OTc0OjM1MzUwLDU4OTc1OjM1MzQ0LDU4OTc2OjM1MzQwLDU4OTc3OjM1MzU1LDU4OTc4OjM1MzU3LDU4OTc5OjM1MzY1LDU4OTgwOjM1MzgyLDU4OTgxOjM1MzkzLDU4OTgyOjM1NDE5LDU4OTgzOjM1NDEwLDU4OTg0OjM1Mzk4LDU4OTg1OjM1NDAwLDU4OTg2OjM1NDUyLDU4OTg3OjM1NDM3LDU4OTg4OjM1NDM2LDU4OTg5OjM1NDI2LDU4OTkwOjM1NDYxLDU4OTkxOjM1NDU4LDU4OTkyOjM1NDYwLDU4OTkzOjM1NDk2LDU4OTk0OjM1NDg5LDU4OTk1OjM1NDczLDU4OTk2OjM1NDkzLDU4OTk3OjM1NDk0LDU4OTk4OjM1NDgyLDU4OTk5OjM1NDkxLDU5ZTM6MzU1MjQsNTkwMDE6MzU1MzMsNTkwMDI6MzU1MjIsNTkwMDM6MzU1NDYsNTkwMDQ6MzU1NjMsNTkwMDU6MzU1NzEsNTkwMDY6MzU1NTksNTkwMDg6MzU1NTYsNTkwMDk6MzU1NjksNTkwMTA6MzU2MDQsNTkwMTE6MzU1NTIsNTkwMTI6MzU1NTQsNTkwMTM6MzU1NzUsNTkwMTQ6MzU1NTAsNTkwMTU6MzU1NDcsNTkwMTY6MzU1OTYsNTkwMTc6MzU1OTEsNTkwMTg6MzU2MTAsNTkwMTk6MzU1NTMsNTkwMjA6MzU2MDYsNTkwMjE6MzU2MDAsNTkwMjI6MzU2MDcsNTkwMjM6MzU2MTYsNTkwMjQ6MzU2MzUsNTkwMjU6Mzg4MjcsNTkwMjY6MzU2MjIsNTkwMjc6MzU2MjcsNTkwMjg6MzU2NDYsNTkwMjk6MzU2MjQsNTkwMzA6MzU2NDksNTkwMzE6MzU2NjAsNTkwMzI6MzU2NjMsNTkwMzM6MzU2NjIsNTkwMzQ6MzU2NTcsNTkwMzU6MzU2NzAsNTkwMzY6MzU2NzUsNTkwMzc6MzU2NzQsNTkwMzg6MzU2OTEsNTkwMzk6MzU2NzksNTkwNDA6MzU2OTIsNTkwNDE6MzU2OTUsNTkwNDI6MzU3MDAsNTkwNDM6MzU3MDksNTkwNDQ6MzU3MTIsNTkwNDU6MzU3MjQsNTkwNDY6MzU3MjYsNTkwNDc6MzU3MzAsNTkwNDg6MzU3MzEsNTkwNDk6MzU3MzQsNTkwNTA6MzU3MzcsNTkwNTE6MzU3MzgsNTkwNTI6MzU4OTgsNTkwNTM6MzU5MDUsNTkwNTQ6MzU5MDMsNTkwNTU6MzU5MTIsNTkwNTY6MzU5MTYsNTkwNTc6MzU5MTgsNTkwNTg6MzU5MjAsNTkwNTk6MzU5MjUsNTkwNjA6MzU5MzgsNTkwNjE6MzU5NDgsNTkwNjI6MzU5NjAsNTkwNjM6MzU5NjIsNTkwNjQ6MzU5NzAsNTkwNjU6MzU5NzcsNTkwNjY6MzU5NzMsNTkwNjc6MzU5NzgsNTkwNjg6MzU5ODEsNTkwNjk6MzU5ODIsNTkwNzA6MzU5ODgsNTkwNzE6MzU5NjQsNTkwNzI6MzU5OTIsNTkwNzM6MjUxMTcsNTkwNzQ6MzYwMTMsNTkwNzU6MzYwMTAsNTkwNzY6MzYwMjksNTkwNzc6MzYwMTgsNTkwNzg6MzYwMTksNTkwNzk6MzYwMTQsNTkwODA6MzYwMjIsNTkwODE6MzYwNDAsNTkwODI6MzYwMzMsNTkwODM6MzYwNjgsNTkwODQ6MzYwNjcsNTkwODU6MzYwNTgsNTkwODY6MzYwOTMsNTkwODc6MzYwOTAsNTkwODg6MzYwOTEsNTkwODk6MzYxMDAsNTkwOTA6MzYxMDEsNTkwOTE6MzYxMDYsNTkwOTI6MzYxMDMsNTkwOTM6MzYxMTEsNTkwOTQ6MzYxMDksNTkwOTU6MzYxMTIsNTkwOTY6NDA3ODIsNTkwOTc6MzYxMTUsNTkwOTg6MzYwNDUsNTkwOTk6MzYxMTYsNTkxMDA6MzYxMTgsNTkxMDE6MzYxOTksNTkxMDI6MzYyMDUsNTkxMDM6MzYyMDksNTkxMDQ6MzYyMTEsNTkxMDU6MzYyMjUsNTkxMDY6MzYyNDksNTkxMDc6MzYyOTAsNTkxMDg6MzYyODYsNTkxMDk6MzYyODIsNTkxMTA6MzYzMDMsNTkxMTE6MzYzMTQsNTkxMTI6MzYzMTAsNTkxMTM6MzYzMDAsNTkxMTQ6MzYzMTUsNTkxMTU6MzYyOTksNTkxMTY6MzYzMzAsNTkxMTc6MzYzMzEsNTkxMTg6MzYzMTksNTkxMTk6MzYzMjMsNTkxMjA6MzYzNDgsNTkxMjE6MzYzNjAsNTkxMjI6MzYzNjEsNTkxMjM6MzYzNTEsNTkxMjQ6MzYzODEsNTkxMjU6MzYzODIsNTkxMjY6MzYzNjgsNTkxMjc6MzYzODMsNTkxMjg6MzY0MTgsNTkxMjk6MzY0MDUsNTkxMzA6MzY0MDAsNTkxMzE6MzY0MDQsNTkxMzI6MzY0MjYsNTkyMDA6MzY0MjMsNTkyMDE6MzY0MjUsNTkyMDI6MzY0MjgsNTkyMDM6MzY0MzIsNTkyMDQ6MzY0MjQsNTkyMDU6MzY0NDEsNTkyMDY6MzY0NTIsNTkyMDc6MzY0NDgsNTkyMDg6MzYzOTQsNTkyMDk6MzY0NTEsNTkyMTA6MzY0MzcsNTkyMTE6MzY0NzAsNTkyMTI6MzY0NjYsNTkyMTM6MzY0NzYsNTkyMTQ6MzY0ODEsNTkyMTU6MzY0ODcsNTkyMTY6MzY0ODUsNTkyMTc6MzY0ODQsNTkyMTg6MzY0OTEsNTkyMTk6MzY0OTAsNTkyMjA6MzY0OTksNTkyMjE6MzY0OTcsNTkyMjI6MzY1MDAsNTkyMjM6MzY1MDUsNTkyMjQ6MzY1MjIsNTkyMjU6MzY1MTMsNTkyMjY6MzY1MjQsNTkyMjc6MzY1MjgsNTkyMjg6MzY1NTAsNTkyMjk6MzY1MjksNTkyMzA6MzY1NDIsNTkyMzE6MzY1NDksNTkyMzI6MzY1NTIsNTkyMzM6MzY1NTUsNTkyMzQ6MzY1NzEsNTkyMzU6MzY1NzksNTkyMzY6MzY2MDQsNTkyMzc6MzY2MDMsNTkyMzg6MzY1ODcsNTkyMzk6MzY2MDYsNTkyNDA6MzY2MTgsNTkyNDE6MzY2MTMsNTkyNDI6MzY2MjksNTkyNDM6MzY2MjYsNTkyNDQ6MzY2MzMsNTkyNDU6MzY2MjcsNTkyNDY6MzY2MzYsNTkyNDc6MzY2MzksNTkyNDg6MzY2MzUsNTkyNDk6MzY2MjAsNTkyNTA6MzY2NDYsNTkyNTE6MzY2NTksNTkyNTI6MzY2NjcsNTkyNTM6MzY2NjUsNTkyNTQ6MzY2NzcsNTkyNTU6MzY2NzQsNTkyNTY6MzY2NzAsNTkyNTc6MzY2ODQsNTkyNTg6MzY2ODEsNTkyNTk6MzY2NzgsNTkyNjA6MzY2ODYsNTkyNjE6MzY2OTUsNTkyNjI6MzY3MDAsNTkyNjQ6MzY3MDYsNTkyNjU6MzY3MDcsNTkyNjY6MzY3MDgsNTkyNjc6MzY3NjQsNTkyNjg6MzY3NjcsNTkyNjk6MzY3NzEsNTkyNzA6MzY3ODEsNTkyNzE6MzY3ODMsNTkyNzI6MzY3OTEsNTkyNzM6MzY4MjYsNTkyNzQ6MzY4MzcsNTkyNzU6MzY4MzQsNTkyNzY6MzY4NDIsNTkyNzc6MzY4NDcsNTkyNzg6MzY5OTksNTkyNzk6MzY4NTIsNTkyODA6MzY4NjksNTkyODE6MzY4NTcsNTkyODI6MzY4NTgsNTkyODM6MzY4ODEsNTkyODQ6MzY4ODUsNTkyODU6MzY4OTcsNTkyODY6MzY4NzcsNTkyODc6MzY4OTQsNTkyODg6MzY4ODYsNTkyODk6MzY4NzUsNTkyOTA6MzY5MDMsNTkyOTE6MzY5MTgsNTkyOTI6MzY5MTcsNTkyOTM6MzY5MjEsNTkyOTQ6MzY4NTYsNTkyOTU6MzY5NDMsNTkyOTY6MzY5NDQsNTkyOTc6MzY5NDUsNTkyOTg6MzY5NDYsNTkyOTk6MzY4NzgsNTkzMDA6MzY5MzcsNTkzMDE6MzY5MjYsNTkzMDI6MzY5NTAsNTkzMDM6MzY5NTIsNTkzMDQ6MzY5NTgsNTkzMDU6MzY5NjgsNTkzMDY6MzY5NzUsNTkzMDc6MzY5ODIsNTkzMDg6Mzg1NjgsNTkzMDk6MzY5NzgsNTkzMTA6MzY5OTQsNTkzMTE6MzY5ODksNTkzMTI6MzY5OTMsNTkzMTM6MzY5OTIsNTkzMTQ6MzcwMDIsNTkzMTU6MzcwMDEsNTkzMTY6MzcwMDcsNTkzMTc6MzcwMzIsNTkzMTg6MzcwMzksNTkzMTk6MzcwNDEsNTkzMjA6MzcwNDUsNTkzMjE6MzcwOTAsNTkzMjI6MzcwOTIsNTkzMjM6MjUxNjAsNTkzMjQ6MzcwODMsNTkzMjU6MzcxMjIsNTkzMjY6MzcxMzgsNTkzMjc6MzcxNDUsNTkzMjg6MzcxNzAsNTkzMjk6MzcxNjgsNTkzMzA6MzcxOTQsNTkzMzE6MzcyMDYsNTkzMzI6MzcyMDgsNTkzMzM6MzcyMTksNTkzMzQ6MzcyMjEsNTkzMzU6MzcyMjUsNTkzMzY6MzcyMzUsNTkzMzc6MzcyMzQsNTkzMzg6MzcyNTksNTkzMzk6MzcyNTcsNTkzNDA6MzcyNTAsNTkzNDE6MzcyODIsNTkzNDI6MzcyOTEsNTkzNDM6MzcyOTUsNTkzNDQ6MzcyOTAsNTkzNDU6MzczMDEsNTkzNDY6MzczMDAsNTkzNDc6MzczMDYsNTkzNDg6MzczMTIsNTkzNDk6MzczMTMsNTkzNTA6MzczMjEsNTkzNTE6MzczMjMsNTkzNTI6MzczMjgsNTkzNTM6MzczMzQsNTkzNTQ6MzczNDMsNTkzNTU6MzczNDUsNTkzNTY6MzczMzksNTkzNTc6MzczNzIsNTkzNTg6MzczNjUsNTkzNTk6MzczNjYsNTkzNjA6Mzc0MDYsNTkzNjE6MzczNzUsNTkzNjI6MzczOTYsNTkzNjM6Mzc0MjAsNTkzNjQ6MzczOTcsNTkzNjU6MzczOTMsNTkzNjY6Mzc0NzAsNTkzNjc6Mzc0NjMsNTkzNjg6Mzc0NDUsNTkzNjk6Mzc0NDksNTkzNzA6Mzc0NzYsNTkzNzE6Mzc0NDgsNTkzNzI6Mzc1MjUsNTkzNzM6Mzc0MzksNTkzNzQ6Mzc0NTEsNTkzNzU6Mzc0NTYsNTkzNzY6Mzc1MzIsNTkzNzc6Mzc1MjYsNTkzNzg6Mzc1MjMsNTkzNzk6Mzc1MzEsNTkzODA6Mzc0NjYsNTkzODE6Mzc1ODMsNTkzODI6Mzc1NjEsNTkzODM6Mzc1NTksNTkzODQ6Mzc2MDksNTkzODU6Mzc2NDcsNTkzODY6Mzc2MjYsNTkzODc6Mzc3MDAsNTkzODg6Mzc2NzgsNTk0NTY6Mzc2NTcsNTk0NTc6Mzc2NjYsNTk0NTg6Mzc2NTgsNTk0NTk6Mzc2NjcsNTk0NjA6Mzc2OTAsNTk0NjE6Mzc2ODUsNTk0NjI6Mzc2OTEsNTk0NjM6Mzc3MjQsNTk0NjQ6Mzc3MjgsNTk0NjU6Mzc3NTYsNTk0NjY6Mzc3NDIsNTk0Njc6Mzc3MTgsNTk0Njg6Mzc4MDgsNTk0Njk6Mzc4MDQsNTk0NzA6Mzc4MDUsNTk0NzE6Mzc3ODAsNTk0NzI6Mzc4MTcsNTk0NzM6Mzc4NDYsNTk0NzQ6Mzc4NDcsNTk0NzU6Mzc4NjQsNTk0NzY6Mzc4NjEsNTk0Nzc6Mzc4NDgsNTk0Nzg6Mzc4MjcsNTk0Nzk6Mzc4NTMsNTk0ODA6Mzc4NDAsNTk0ODE6Mzc4MzIsNTk0ODI6Mzc4NjAsNTk0ODM6Mzc5MTQsNTk0ODQ6Mzc5MDgsNTk0ODU6Mzc5MDcsNTk0ODY6Mzc4OTEsNTk0ODc6Mzc4OTUsNTk0ODg6Mzc5MDQsNTk0ODk6Mzc5NDIsNTk0OTA6Mzc5MzEsNTk0OTE6Mzc5NDEsNTk0OTI6Mzc5MjEsNTk0OTM6Mzc5NDYsNTk0OTQ6Mzc5NTMsNTk0OTU6Mzc5NzAsNTk0OTY6Mzc5NTYsNTk0OTc6Mzc5NzksNTk0OTg6Mzc5ODQsNTk0OTk6Mzc5ODYsNTk1MDA6Mzc5ODIsNTk1MDE6Mzc5OTQsNTk1MDI6Mzc0MTcsNTk1MDM6MzhlMyw1OTUwNDozODAwNSw1OTUwNTozODAwNyw1OTUwNjozODAxMyw1OTUwNzozNzk3OCw1OTUwODozODAxMiw1OTUwOTozODAxNCw1OTUxMDozODAxNyw1OTUxMTozODAxNSw1OTUxMjozODI3NCw1OTUxMzozODI3OSw1OTUxNDozODI4Miw1OTUxNTozODI5Miw1OTUxNjozODI5NCw1OTUxNzozODI5Niw1OTUxODozODI5Nyw1OTUyMDozODMwNCw1OTUyMTozODMxMiw1OTUyMjozODMxMSw1OTUyMzozODMxNyw1OTUyNDozODMzMiw1OTUyNTozODMzMSw1OTUyNjozODMyOSw1OTUyNzozODMzNCw1OTUyODozODM0Niw1OTUyOToyODY2Miw1OTUzMDozODMzOSw1OTUzMTozODM0OSw1OTUzMjozODM0OCw1OTUzMzozODM1Nyw1OTUzNDozODM1Niw1OTUzNTozODM1OCw1OTUzNjozODM2NCw1OTUzNzozODM2OSw1OTUzODozODM3Myw1OTUzOTozODM3MCw1OTU0MDozODQzMyw1OTU0MTozODQ0MCw1OTU0MjozODQ0Niw1OTU0MzozODQ0Nyw1OTU0NDozODQ2Niw1OTU0NTozODQ3Niw1OTU0NjozODQ3OSw1OTU0NzozODQ3NSw1OTU0ODozODUxOSw1OTU0OTozODQ5Miw1OTU1MDozODQ5NCw1OTU1MTozODQ5Myw1OTU1MjozODQ5NSw1OTU1MzozODUwMiw1OTU1NDozODUxNCw1OTU1NTozODUwOCw1OTU1NjozODU0MSw1OTU1NzozODU1Miw1OTU1ODozODU0OSw1OTU1OTozODU1MSw1OTU2MDozODU3MCw1OTU2MTozODU2Nyw1OTU2MjozODU3Nyw1OTU2MzozODU3OCw1OTU2NDozODU3Niw1OTU2NTozODU4MCw1OTU2NjozODU4Miw1OTU2NzozODU4NCw1OTU2ODozODU4NSw1OTU2OTozODYwNiw1OTU3MDozODYwMyw1OTU3MTozODYwMSw1OTU3MjozODYwNSw1OTU3MzozNTE0OSw1OTU3NDozODYyMCw1OTU3NTozODY2OSw1OTU3NjozODYxMyw1OTU3NzozODY0OSw1OTU3ODozODY2MCw1OTU3OTozODY2Miw1OTU4MDozODY2NCw1OTU4MTozODY3NSw1OTU4MjozODY3MCw1OTU4MzozODY3Myw1OTU4NDozODY3MSw1OTU4NTozODY3OCw1OTU4NjozODY4MSw1OTU4NzozODY5Miw1OTU4ODozODY5OCw1OTU4OTozODcwNCw1OTU5MDozODcxMyw1OTU5MTozODcxNyw1OTU5MjozODcxOCw1OTU5MzozODcyNCw1OTU5NDozODcyNiw1OTU5NTozODcyOCw1OTU5NjozODcyMiw1OTU5NzozODcyOSw1OTU5ODozODc0OCw1OTU5OTozODc1Miw1OTYwMDozODc1Niw1OTYwMTozODc1OCw1OTYwMjozODc2MCw1OTYwMzoyMTIwMiw1OTYwNDozODc2Myw1OTYwNTozODc2OSw1OTYwNjozODc3Nyw1OTYwNzozODc4OSw1OTYwODozODc4MCw1OTYwOTozODc4NSw1OTYxMDozODc3OCw1OTYxMTozODc5MCw1OTYxMjozODc5NSw1OTYxMzozODc5OSw1OTYxNDozODgwMCw1OTYxNTozODgxMiw1OTYxNjozODgyNCw1OTYxNzozODgyMiw1OTYxODozODgxOSw1OTYxOTozODgzNSw1OTYyMDozODgzNiw1OTYyMTozODg1MSw1OTYyMjozODg1NCw1OTYyMzozODg1Niw1OTYyNDozODg1OSw1OTYyNTozODg3Niw1OTYyNjozODg5Myw1OTYyNzo0MDc4Myw1OTYyODozODg5OCw1OTYyOTozMTQ1NSw1OTYzMDozODkwMiw1OTYzMTozODkwMSw1OTYzMjozODkyNyw1OTYzMzozODkyNCw1OTYzNDozODk2OCw1OTYzNTozODk0OCw1OTYzNjozODk0NSw1OTYzNzozODk2Nyw1OTYzODozODk3Myw1OTYzOTozODk4Miw1OTY0MDozODk5MSw1OTY0MTozODk4Nyw1OTY0MjozOTAxOSw1OTY0MzozOTAyMyw1OTY0NDozOTAyNCw1OTcxMjozOTAyNSw1OTcxMzozOTAyOCw1OTcxNDozOTAyNyw1OTcxNTozOTA4Miw1OTcxNjozOTA4Nyw1OTcxNzozOTA4OSw1OTcxODozOTA5NCw1OTcxOTozOTEwOCw1OTcyMDozOTEwNyw1OTcyMTozOTExMCw1OTcyMjozOTE0NSw1OTcyMzozOTE0Nyw1OTcyNDozOTE3MSw1OTcyNTozOTE3Nyw1OTcyNjozOTE4Niw1OTcyNzozOTE4OCw1OTcyODozOTE5Miw1OTcyOTozOTIwMSw1OTczMDozOTE5Nyw1OTczMTozOTE5OCw1OTczMjozOTIwNCw1OTczMzozOTIwMCw1OTczNDozOTIxMiw1OTczNTozOTIxNCw1OTczNjozOTIyOSw1OTczNzozOTIzMCw1OTczODozOTIzNCw1OTczOTozOTI0MSw1OTc0MDozOTIzNyw1OTc0MTozOTI0OCw1OTc0MjozOTI0Myw1OTc0MzozOTI0OSw1OTc0NDozOTI1MCw1OTc0NTozOTI0NCw1OTc0NjozOTI1Myw1OTc0NzozOTMxOSw1OTc0ODozOTMyMCw1OTc0OTozOTMzMyw1OTc1MDozOTM0MSw1OTc1MTozOTM0Miw1OTc1MjozOTM1Niw1OTc1MzozOTM5MSw1OTc1NDozOTM4Nyw1OTc1NTozOTM4OSw1OTc1NjozOTM4NCw1OTc1NzozOTM3Nyw1OTc1ODozOTQwNSw1OTc1OTozOTQwNiw1OTc2MDozOTQwOSw1OTc2MTozOTQxMCw1OTc2MjozOTQxOSw1OTc2MzozOTQxNiw1OTc2NDozOTQyNSw1OTc2NTozOTQzOSw1OTc2NjozOTQyOSw1OTc2NzozOTM5NCw1OTc2ODozOTQ0OSw1OTc2OTozOTQ2Nyw1OTc3MDozOTQ3OSw1OTc3MTozOTQ5Myw1OTc3MjozOTQ5MCw1OTc3MzozOTQ4OCw1OTc3NDozOTQ5MSw1OTc3NjozOTQ4Niw1OTc3NzozOTUwOSw1OTc3ODozOTUwMSw1OTc3OTozOTUxNSw1OTc4MDozOTUxMSw1OTc4MTozOTUxOSw1OTc4MjozOTUyMiw1OTc4MzozOTUyNSw1OTc4NDozOTUyNCw1OTc4NTozOTUyOSw1OTc4NjozOTUzMSw1OTc4NzozOTUzMCw1OTc4ODozOTU5Nyw1OTc4OTozOTYwMCw1OTc5MDozOTYxMiw1OTc5MTozOTYxNiw1OTc5MjozOTYzMSw1OTc5MzozOTYzMyw1OTc5NDozOTYzNSw1OTc5NTozOTYzNiw1OTc5NjozOTY0Niw1OTc5NzozOTY0Nyw1OTc5ODozOTY1MCw1OTc5OTozOTY1MSw1OTgwMDozOTY1NCw1OTgwMTozOTY2Myw1OTgwMjozOTY1OSw1OTgwMzozOTY2Miw1OTgwNDozOTY2OCw1OTgwNTozOTY2NSw1OTgwNjozOTY3MSw1OTgwNzozOTY3NSw1OTgwODozOTY4Niw1OTgwOTozOTcwNCw1OTgxMDozOTcwNiw1OTgxMTozOTcxMSw1OTgxMjozOTcxNCw1OTgxMzozOTcxNSw1OTgxNDozOTcxNyw1OTgxNTozOTcxOSw1OTgxNjozOTcyMCw1OTgxNzozOTcyMSw1OTgxODozOTcyMiw1OTgxOTozOTcyNiw1OTgyMDozOTcyNyw1OTgyMTozOTczMCw1OTgyMjozOTc0OCw1OTgyMzozOTc0Nyw1OTgyNDozOTc1OSw1OTgyNTozOTc1Nyw1OTgyNjozOTc1OCw1OTgyNzozOTc2MSw1OTgyODozOTc2OCw1OTgyOTozOTc5Niw1OTgzMDozOTgyNyw1OTgzMTozOTgxMSw1OTgzMjozOTgyNSw1OTgzMzozOTgzMCw1OTgzNDozOTgzMSw1OTgzNTozOTgzOSw1OTgzNjozOTg0MCw1OTgzNzozOTg0OCw1OTgzODozOTg2MCw1OTgzOTozOTg3Miw1OTg0MDozOTg4Miw1OTg0MTozOTg2NSw1OTg0MjozOTg3OCw1OTg0MzozOTg4Nyw1OTg0NDozOTg4OSw1OTg0NTozOTg5MCw1OTg0NjozOTkwNyw1OTg0NzozOTkwNiw1OTg0ODozOTkwOCw1OTg0OTozOTg5Miw1OTg1MDozOTkwNSw1OTg1MTozOTk5NCw1OTg1MjozOTkyMiw1OTg1MzozOTkyMSw1OTg1NDozOTkyMCw1OTg1NTozOTk1Nyw1OTg1NjozOTk1Niw1OTg1NzozOTk0NSw1OTg1ODozOTk1NSw1OTg1OTozOTk0OCw1OTg2MDozOTk0Miw1OTg2MTozOTk0NCw1OTg2MjozOTk1NCw1OTg2MzozOTk0Niw1OTg2NDozOTk0MCw1OTg2NTozOTk4Miw1OTg2NjozOTk2Myw1OTg2NzozOTk3Myw1OTg2ODozOTk3Miw1OTg2OTozOTk2OSw1OTg3MDozOTk4NCw1OTg3MTo0MDAwNyw1OTg3MjozOTk4Niw1OTg3Mzo0MDAwNiw1OTg3NDozOTk5OCw1OTg3NTo0MDAyNiw1OTg3Njo0MDAzMiw1OTg3Nzo0MDAzOSw1OTg3ODo0MDA1NCw1OTg3OTo0MDA1Niw1OTg4MDo0MDE2Nyw1OTg4MTo0MDE3Miw1OTg4Mjo0MDE3Niw1OTg4Mzo0MDIwMSw1OTg4NDo0MDIwMCw1OTg4NTo0MDE3MSw1OTg4Njo0MDE5NSw1OTg4Nzo0MDE5OCw1OTg4ODo0MDIzNCw1OTg4OTo0MDIzMCw1OTg5MDo0MDM2Nyw1OTg5MTo0MDIyNyw1OTg5Mjo0MDIyMyw1OTg5Mzo0MDI2MCw1OTg5NDo0MDIxMyw1OTg5NTo0MDIxMCw1OTg5Njo0MDI1Nyw1OTg5Nzo0MDI1NSw1OTg5ODo0MDI1NCw1OTg5OTo0MDI2Miw1OTkwMDo0MDI2NCw1OTk2ODo0MDI4NSw1OTk2OTo0MDI4Niw1OTk3MDo0MDI5Miw1OTk3MTo0MDI3Myw1OTk3Mjo0MDI3Miw1OTk3Mzo0MDI4MSw1OTk3NDo0MDMwNiw1OTk3NTo0MDMyOSw1OTk3Njo0MDMyNyw1OTk3Nzo0MDM2Myw1OTk3ODo0MDMwMyw1OTk3OTo0MDMxNCw1OTk4MDo0MDM0Niw1OTk4MTo0MDM1Niw1OTk4Mjo0MDM2MSw1OTk4Mzo0MDM3MCw1OTk4NDo0MDM4OCw1OTk4NTo0MDM4NSw1OTk4Njo0MDM3OSw1OTk4Nzo0MDM3Niw1OTk4ODo0MDM3OCw1OTk4OTo0MDM5MCw1OTk5MDo0MDM5OSw1OTk5MTo0MDM4Niw1OTk5Mjo0MDQwOSw1OTk5Mzo0MDQwMyw1OTk5NDo0MDQ0MCw1OTk5NTo0MDQyMiw1OTk5Njo0MDQyOSw1OTk5Nzo0MDQzMSw1OTk5ODo0MDQ0NSw1OTk5OTo0MDQ3NCw2ZTQ6NDA0NzUsNjAwMDE6NDA0NzgsNjAwMDI6NDA1NjUsNjAwMDM6NDA1NjksNjAwMDQ6NDA1NzMsNjAwMDU6NDA1NzcsNjAwMDY6NDA1ODQsNjAwMDc6NDA1ODcsNjAwMDg6NDA1ODgsNjAwMDk6NDA1OTQsNjAwMTA6NDA1OTcsNjAwMTE6NDA1OTMsNjAwMTI6NDA2MDUsNjAwMTM6NDA2MTMsNjAwMTQ6NDA2MTcsNjAwMTU6NDA2MzIsNjAwMTY6NDA2MTgsNjAwMTc6NDA2MjEsNjAwMTg6Mzg3NTMsNjAwMTk6NDA2NTIsNjAwMjA6NDA2NTQsNjAwMjE6NDA2NTUsNjAwMjI6NDA2NTYsNjAwMjM6NDA2NjAsNjAwMjQ6NDA2NjgsNjAwMjU6NDA2NzAsNjAwMjY6NDA2NjksNjAwMjc6NDA2NzIsNjAwMjg6NDA2NzcsNjAwMjk6NDA2ODAsNjAwMzA6NDA2ODcsNjAwMzI6NDA2OTIsNjAwMzM6NDA2OTQsNjAwMzQ6NDA2OTUsNjAwMzU6NDA2OTcsNjAwMzY6NDA2OTksNjAwMzc6NDA3MDAsNjAwMzg6NDA3MDEsNjAwMzk6NDA3MTEsNjAwNDA6NDA3MTIsNjAwNDE6MzAzOTEsNjAwNDI6NDA3MjUsNjAwNDM6NDA3MzcsNjAwNDQ6NDA3NDgsNjAwNDU6NDA3NjYsNjAwNDY6NDA3NzgsNjAwNDc6NDA3ODYsNjAwNDg6NDA3ODgsNjAwNDk6NDA4MDMsNjAwNTA6NDA3OTksNjAwNTE6NDA4MDAsNjAwNTI6NDA4MDEsNjAwNTM6NDA4MDYsNjAwNTQ6NDA4MDcsNjAwNTU6NDA4MTIsNjAwNTY6NDA4MTAsNjAwNTc6NDA4MjMsNjAwNTg6NDA4MTgsNjAwNTk6NDA4MjIsNjAwNjA6NDA4NTMsNjAwNjE6NDA4NjAsNjAwNjI6NDA4NjQsNjAwNjM6MjI1NzUsNjAwNjQ6MjcwNzksNjAwNjU6MzY5NTMsNjAwNjY6Mjk3OTYsNjAwNjc6MjA5NTYsNjAwNjg6MjkwODF9fSxmdW5jdGlvbihvLGUscil7InVzZSBzdHJpY3QiO09iamVjdC5kZWZpbmVQcm9wZXJ0eShlLCJfX2VzTW9kdWxlIix7dmFsdWU6ITB9KTt2YXIgdD1yKDEpLGM9cigyKTtlLmRlY29kZT1mdW5jdGlvbihvLGUpe3ZhciByPW5ldyBVaW50OENsYW1wZWRBcnJheShvLmxlbmd0aCk7ci5zZXQobyk7Zm9yKHZhciBzPW5ldyB0LmRlZmF1bHQoMjg1LDI1NiwwKSxhPW5ldyBjLmRlZmF1bHQocyxyKSxuPW5ldyBVaW50OENsYW1wZWRBcnJheShlKSxkPSExLGw9MDtsPGU7bCsrKXt2YXIgaT1hLmV2YWx1YXRlQXQocy5leHAobCtzLmdlbmVyYXRvckJhc2UpKTtuW24ubGVuZ3RoLTEtbF09aSwwIT09aSYmKGQ9ITApfWlmKCFkKXJldHVybiByO3ZhciBCPW5ldyBjLmRlZmF1bHQocyxuKSxrPWZ1bmN0aW9uKG8sZSxyLHQpe3ZhciBjO2UuZGVncmVlKCk8ci5kZWdyZWUoKSYmKGU9KGM9W3IsZV0pWzBdLHI9Y1sxXSk7Zm9yKHZhciBzPWUsYT1yLG49by56ZXJvLGQ9by5vbmU7YS5kZWdyZWUoKT49dC8yOyl7dmFyIGw9cyxpPW47aWYobj1kLChzPWEpLmlzWmVybygpKXJldHVybiBudWxsO2E9bDtmb3IodmFyIEI9by56ZXJvLGs9cy5nZXRDb2VmZmljaWVudChzLmRlZ3JlZSgpKSx1PW8uaW52ZXJzZShrKTthLmRlZ3JlZSgpPj1zLmRlZ3JlZSgpJiYhYS5pc1plcm8oKTspe3ZhciBDPWEuZGVncmVlKCktcy5kZWdyZWUoKSxtPW8ubXVsdGlwbHkoYS5nZXRDb2VmZmljaWVudChhLmRlZ3JlZSgpKSx1KTtCPUIuYWRkT3JTdWJ0cmFjdChvLmJ1aWxkTW9ub21pYWwoQyxtKSksYT1hLmFkZE9yU3VidHJhY3Qocy5tdWx0aXBseUJ5TW9ub21pYWwoQyxtKSl9aWYoZD1CLm11bHRpcGx5UG9seShuKS5hZGRPclN1YnRyYWN0KGkpLGEuZGVncmVlKCk+PXMuZGVncmVlKCkpcmV0dXJuIG51bGx9dmFyIGY9ZC5nZXRDb2VmZmljaWVudCgwKTtpZigwPT09ZilyZXR1cm4gbnVsbDt2YXIgdz1vLmludmVyc2UoZik7cmV0dXJuW2QubXVsdGlwbHkodyksYS5tdWx0aXBseSh3KV19KHMscy5idWlsZE1vbm9taWFsKGUsMSksQixlKTtpZihudWxsPT09aylyZXR1cm4gbnVsbDt2YXIgdT1mdW5jdGlvbihvLGUpe3ZhciByPWUuZGVncmVlKCk7aWYoMT09PXIpcmV0dXJuW2UuZ2V0Q29lZmZpY2llbnQoMSldO2Zvcih2YXIgdD1uZXcgQXJyYXkociksYz0wLHM9MTtzPG8uc2l6ZSYmYzxyO3MrKykwPT09ZS5ldmFsdWF0ZUF0KHMpJiYodFtjXT1vLmludmVyc2UocyksYysrKTtyZXR1cm4gYyE9PXI/bnVsbDp0fShzLGtbMF0pO2lmKG51bGw9PXUpcmV0dXJuIG51bGw7Zm9yKHZhciBDPWZ1bmN0aW9uKG8sZSxyKXtmb3IodmFyIGM9ci5sZW5ndGgscz1uZXcgQXJyYXkoYyksYT0wO2E8YzthKyspe2Zvcih2YXIgbj1vLmludmVyc2UoclthXSksZD0xLGw9MDtsPGM7bCsrKWEhPT1sJiYoZD1vLm11bHRpcGx5KGQsdC5hZGRPclN1YnRyYWN0R0YoMSxvLm11bHRpcGx5KHJbbF0sbikpKSk7c1thXT1vLm11bHRpcGx5KGUuZXZhbHVhdGVBdChuKSxvLmludmVyc2UoZCkpLDAhPT1vLmdlbmVyYXRvckJhc2UmJihzW2FdPW8ubXVsdGlwbHkoc1thXSxuKSl9cmV0dXJuIHN9KHMsa1sxXSx1KSxtPTA7bTx1Lmxlbmd0aDttKyspe3ZhciBmPXIubGVuZ3RoLTEtcy5sb2codVttXSk7aWYoZjwwKXJldHVybiBudWxsO3JbZl09dC5hZGRPclN1YnRyYWN0R0YocltmXSxDW21dKX1yZXR1cm4gcn19LGZ1bmN0aW9uKG8sZSxyKXsidXNlIHN0cmljdCI7T2JqZWN0LmRlZmluZVByb3BlcnR5KGUsIl9fZXNNb2R1bGUiLHt2YWx1ZTohMH0pLGUuVkVSU0lPTlM9W3tpbmZvQml0czpudWxsLHZlcnNpb25OdW1iZXI6MSxhbGlnbm1lbnRQYXR0ZXJuQ2VudGVyczpbXSxlcnJvckNvcnJlY3Rpb25MZXZlbHM6W3tlY0NvZGV3b3Jkc1BlckJsb2NrOjcsZWNCbG9ja3M6W3tudW1CbG9ja3M6MSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTl9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MTAsZWNCbG9ja3M6W3tudW1CbG9ja3M6MSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTZ9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MTMsZWNCbG9ja3M6W3tudW1CbG9ja3M6MSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTN9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MTcsZWNCbG9ja3M6W3tudW1CbG9ja3M6MSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6OX1dfV19LHtpbmZvQml0czpudWxsLHZlcnNpb25OdW1iZXI6MixhbGlnbm1lbnRQYXR0ZXJuQ2VudGVyczpbNiwxOF0sZXJyb3JDb3JyZWN0aW9uTGV2ZWxzOlt7ZWNDb2Rld29yZHNQZXJCbG9jazoxMCxlY0Jsb2Nrczpbe251bUJsb2NrczoxLGRhdGFDb2Rld29yZHNQZXJCbG9jazozNH1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoxNixlY0Jsb2Nrczpbe251bUJsb2NrczoxLGRhdGFDb2Rld29yZHNQZXJCbG9jazoyOH1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoyMixlY0Jsb2Nrczpbe251bUJsb2NrczoxLGRhdGFDb2Rld29yZHNQZXJCbG9jazoyMn1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoyOCxlY0Jsb2Nrczpbe251bUJsb2NrczoxLGRhdGFDb2Rld29yZHNQZXJCbG9jazoxNn1dfV19LHtpbmZvQml0czpudWxsLHZlcnNpb25OdW1iZXI6MyxhbGlnbm1lbnRQYXR0ZXJuQ2VudGVyczpbNiwyMl0sZXJyb3JDb3JyZWN0aW9uTGV2ZWxzOlt7ZWNDb2Rld29yZHNQZXJCbG9jazoxNSxlY0Jsb2Nrczpbe251bUJsb2NrczoxLGRhdGFDb2Rld29yZHNQZXJCbG9jazo1NX1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoyNixlY0Jsb2Nrczpbe251bUJsb2NrczoxLGRhdGFDb2Rld29yZHNQZXJCbG9jazo0NH1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoxOCxlY0Jsb2Nrczpbe251bUJsb2NrczoyLGRhdGFDb2Rld29yZHNQZXJCbG9jazoxN31dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoyMixlY0Jsb2Nrczpbe251bUJsb2NrczoyLGRhdGFDb2Rld29yZHNQZXJCbG9jazoxM31dfV19LHtpbmZvQml0czpudWxsLHZlcnNpb25OdW1iZXI6NCxhbGlnbm1lbnRQYXR0ZXJuQ2VudGVyczpbNiwyNl0sZXJyb3JDb3JyZWN0aW9uTGV2ZWxzOlt7ZWNDb2Rld29yZHNQZXJCbG9jazoyMCxlY0Jsb2Nrczpbe251bUJsb2NrczoxLGRhdGFDb2Rld29yZHNQZXJCbG9jazo4MH1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoxOCxlY0Jsb2Nrczpbe251bUJsb2NrczoyLGRhdGFDb2Rld29yZHNQZXJCbG9jazozMn1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoyNixlY0Jsb2Nrczpbe251bUJsb2NrczoyLGRhdGFDb2Rld29yZHNQZXJCbG9jazoyNH1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoxNixlY0Jsb2Nrczpbe251bUJsb2Nrczo0LGRhdGFDb2Rld29yZHNQZXJCbG9jazo5fV19XX0se2luZm9CaXRzOm51bGwsdmVyc2lvbk51bWJlcjo1LGFsaWdubWVudFBhdHRlcm5DZW50ZXJzOls2LDMwXSxlcnJvckNvcnJlY3Rpb25MZXZlbHM6W3tlY0NvZGV3b3Jkc1BlckJsb2NrOjI2LGVjQmxvY2tzOlt7bnVtQmxvY2tzOjEsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjEwOH1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoyNCxlY0Jsb2Nrczpbe251bUJsb2NrczoyLGRhdGFDb2Rld29yZHNQZXJCbG9jazo0M31dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoxOCxlY0Jsb2Nrczpbe251bUJsb2NrczoyLGRhdGFDb2Rld29yZHNQZXJCbG9jazoxNX0se251bUJsb2NrczoyLGRhdGFDb2Rld29yZHNQZXJCbG9jazoxNn1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoyMixlY0Jsb2Nrczpbe251bUJsb2NrczoyLGRhdGFDb2Rld29yZHNQZXJCbG9jazoxMX0se251bUJsb2NrczoyLGRhdGFDb2Rld29yZHNQZXJCbG9jazoxMn1dfV19LHtpbmZvQml0czpudWxsLHZlcnNpb25OdW1iZXI6NixhbGlnbm1lbnRQYXR0ZXJuQ2VudGVyczpbNiwzNF0sZXJyb3JDb3JyZWN0aW9uTGV2ZWxzOlt7ZWNDb2Rld29yZHNQZXJCbG9jazoxOCxlY0Jsb2Nrczpbe251bUJsb2NrczoyLGRhdGFDb2Rld29yZHNQZXJCbG9jazo2OH1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoxNixlY0Jsb2Nrczpbe251bUJsb2Nrczo0LGRhdGFDb2Rld29yZHNQZXJCbG9jazoyN31dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoyNCxlY0Jsb2Nrczpbe251bUJsb2Nrczo0LGRhdGFDb2Rld29yZHNQZXJCbG9jazoxOX1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoyOCxlY0Jsb2Nrczpbe251bUJsb2Nrczo0LGRhdGFDb2Rld29yZHNQZXJCbG9jazoxNX1dfV19LHtpbmZvQml0czozMTg5Mix2ZXJzaW9uTnVtYmVyOjcsYWxpZ25tZW50UGF0dGVybkNlbnRlcnM6WzYsMjIsMzhdLGVycm9yQ29ycmVjdGlvbkxldmVsczpbe2VjQ29kZXdvcmRzUGVyQmxvY2s6MjAsZWNCbG9ja3M6W3tudW1CbG9ja3M6MixkYXRhQ29kZXdvcmRzUGVyQmxvY2s6Nzh9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MTgsZWNCbG9ja3M6W3tudW1CbG9ja3M6NCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MzF9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MTgsZWNCbG9ja3M6W3tudW1CbG9ja3M6MixkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTR9LHtudW1CbG9ja3M6NCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTV9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MjYsZWNCbG9ja3M6W3tudW1CbG9ja3M6NCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTN9LHtudW1CbG9ja3M6MSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTR9XX1dfSx7aW5mb0JpdHM6MzQyMzYsdmVyc2lvbk51bWJlcjo4LGFsaWdubWVudFBhdHRlcm5DZW50ZXJzOls2LDI0LDQyXSxlcnJvckNvcnJlY3Rpb25MZXZlbHM6W3tlY0NvZGV3b3Jkc1BlckJsb2NrOjI0LGVjQmxvY2tzOlt7bnVtQmxvY2tzOjIsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjk3fV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjIyLGVjQmxvY2tzOlt7bnVtQmxvY2tzOjIsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjM4fSx7bnVtQmxvY2tzOjIsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjM5fV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjIyLGVjQmxvY2tzOlt7bnVtQmxvY2tzOjQsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE4fSx7bnVtQmxvY2tzOjIsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE5fV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjI2LGVjQmxvY2tzOlt7bnVtQmxvY2tzOjQsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE0fSx7bnVtQmxvY2tzOjIsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE1fV19XX0se2luZm9CaXRzOjM5NTc3LHZlcnNpb25OdW1iZXI6OSxhbGlnbm1lbnRQYXR0ZXJuQ2VudGVyczpbNiwyNiw0Nl0sZXJyb3JDb3JyZWN0aW9uTGV2ZWxzOlt7ZWNDb2Rld29yZHNQZXJCbG9jazozMCxlY0Jsb2Nrczpbe251bUJsb2NrczoyLGRhdGFDb2Rld29yZHNQZXJCbG9jazoxMTZ9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MjIsZWNCbG9ja3M6W3tudW1CbG9ja3M6MyxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MzZ9LHtudW1CbG9ja3M6MixkYXRhQ29kZXdvcmRzUGVyQmxvY2s6Mzd9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MjAsZWNCbG9ja3M6W3tudW1CbG9ja3M6NCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTZ9LHtudW1CbG9ja3M6NCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTd9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MjQsZWNCbG9ja3M6W3tudW1CbG9ja3M6NCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTJ9LHtudW1CbG9ja3M6NCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTN9XX1dfSx7aW5mb0JpdHM6NDIxOTUsdmVyc2lvbk51bWJlcjoxMCxhbGlnbm1lbnRQYXR0ZXJuQ2VudGVyczpbNiwyOCw1MF0sZXJyb3JDb3JyZWN0aW9uTGV2ZWxzOlt7ZWNDb2Rld29yZHNQZXJCbG9jazoxOCxlY0Jsb2Nrczpbe251bUJsb2NrczoyLGRhdGFDb2Rld29yZHNQZXJCbG9jazo2OH0se251bUJsb2NrczoyLGRhdGFDb2Rld29yZHNQZXJCbG9jazo2OX1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoyNixlY0Jsb2Nrczpbe251bUJsb2Nrczo0LGRhdGFDb2Rld29yZHNQZXJCbG9jazo0M30se251bUJsb2NrczoxLGRhdGFDb2Rld29yZHNQZXJCbG9jazo0NH1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoyNCxlY0Jsb2Nrczpbe251bUJsb2Nrczo2LGRhdGFDb2Rld29yZHNQZXJCbG9jazoxOX0se251bUJsb2NrczoyLGRhdGFDb2Rld29yZHNQZXJCbG9jazoyMH1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoyOCxlY0Jsb2Nrczpbe251bUJsb2Nrczo2LGRhdGFDb2Rld29yZHNQZXJCbG9jazoxNX0se251bUJsb2NrczoyLGRhdGFDb2Rld29yZHNQZXJCbG9jazoxNn1dfV19LHtpbmZvQml0czo0ODExOCx2ZXJzaW9uTnVtYmVyOjExLGFsaWdubWVudFBhdHRlcm5DZW50ZXJzOls2LDMwLDU0XSxlcnJvckNvcnJlY3Rpb25MZXZlbHM6W3tlY0NvZGV3b3Jkc1BlckJsb2NrOjIwLGVjQmxvY2tzOlt7bnVtQmxvY2tzOjQsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjgxfV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjMwLGVjQmxvY2tzOlt7bnVtQmxvY2tzOjEsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjUwfSx7bnVtQmxvY2tzOjQsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjUxfV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjI4LGVjQmxvY2tzOlt7bnVtQmxvY2tzOjQsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjIyfSx7bnVtQmxvY2tzOjQsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjIzfV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjI0LGVjQmxvY2tzOlt7bnVtQmxvY2tzOjMsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjEyfSx7bnVtQmxvY2tzOjgsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjEzfV19XX0se2luZm9CaXRzOjUxMDQyLHZlcnNpb25OdW1iZXI6MTIsYWxpZ25tZW50UGF0dGVybkNlbnRlcnM6WzYsMzIsNThdLGVycm9yQ29ycmVjdGlvbkxldmVsczpbe2VjQ29kZXdvcmRzUGVyQmxvY2s6MjQsZWNCbG9ja3M6W3tudW1CbG9ja3M6MixkYXRhQ29kZXdvcmRzUGVyQmxvY2s6OTJ9LHtudW1CbG9ja3M6MixkYXRhQ29kZXdvcmRzUGVyQmxvY2s6OTN9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MjIsZWNCbG9ja3M6W3tudW1CbG9ja3M6NixkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MzZ9LHtudW1CbG9ja3M6MixkYXRhQ29kZXdvcmRzUGVyQmxvY2s6Mzd9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MjYsZWNCbG9ja3M6W3tudW1CbG9ja3M6NCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MjB9LHtudW1CbG9ja3M6NixkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MjF9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MjgsZWNCbG9ja3M6W3tudW1CbG9ja3M6NyxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTR9LHtudW1CbG9ja3M6NCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTV9XX1dfSx7aW5mb0JpdHM6NTUzNjcsdmVyc2lvbk51bWJlcjoxMyxhbGlnbm1lbnRQYXR0ZXJuQ2VudGVyczpbNiwzNCw2Ml0sZXJyb3JDb3JyZWN0aW9uTGV2ZWxzOlt7ZWNDb2Rld29yZHNQZXJCbG9jazoyNixlY0Jsb2Nrczpbe251bUJsb2Nrczo0LGRhdGFDb2Rld29yZHNQZXJCbG9jazoxMDd9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MjIsZWNCbG9ja3M6W3tudW1CbG9ja3M6OCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6Mzd9LHtudW1CbG9ja3M6MSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6Mzh9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MjQsZWNCbG9ja3M6W3tudW1CbG9ja3M6OCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MjB9LHtudW1CbG9ja3M6NCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MjF9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MjIsZWNCbG9ja3M6W3tudW1CbG9ja3M6MTIsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjExfSx7bnVtQmxvY2tzOjQsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjEyfV19XX0se2luZm9CaXRzOjU4ODkzLHZlcnNpb25OdW1iZXI6MTQsYWxpZ25tZW50UGF0dGVybkNlbnRlcnM6WzYsMjYsNDYsNjZdLGVycm9yQ29ycmVjdGlvbkxldmVsczpbe2VjQ29kZXdvcmRzUGVyQmxvY2s6MzAsZWNCbG9ja3M6W3tudW1CbG9ja3M6MyxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTE1fSx7bnVtQmxvY2tzOjEsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjExNn1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoyNCxlY0Jsb2Nrczpbe251bUJsb2Nrczo0LGRhdGFDb2Rld29yZHNQZXJCbG9jazo0MH0se251bUJsb2Nrczo1LGRhdGFDb2Rld29yZHNQZXJCbG9jazo0MX1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoyMCxlY0Jsb2Nrczpbe251bUJsb2NrczoxMSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTZ9LHtudW1CbG9ja3M6NSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTd9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MjQsZWNCbG9ja3M6W3tudW1CbG9ja3M6MTEsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjEyfSx7bnVtQmxvY2tzOjUsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjEzfV19XX0se2luZm9CaXRzOjYzNzg0LHZlcnNpb25OdW1iZXI6MTUsYWxpZ25tZW50UGF0dGVybkNlbnRlcnM6WzYsMjYsNDgsNzBdLGVycm9yQ29ycmVjdGlvbkxldmVsczpbe2VjQ29kZXdvcmRzUGVyQmxvY2s6MjIsZWNCbG9ja3M6W3tudW1CbG9ja3M6NSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6ODd9LHtudW1CbG9ja3M6MSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6ODh9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MjQsZWNCbG9ja3M6W3tudW1CbG9ja3M6NSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6NDF9LHtudW1CbG9ja3M6NSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6NDJ9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MzAsZWNCbG9ja3M6W3tudW1CbG9ja3M6NSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MjR9LHtudW1CbG9ja3M6NyxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MjV9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MjQsZWNCbG9ja3M6W3tudW1CbG9ja3M6MTEsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjEyfSx7bnVtQmxvY2tzOjcsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjEzfV19XX0se2luZm9CaXRzOjY4NDcyLHZlcnNpb25OdW1iZXI6MTYsYWxpZ25tZW50UGF0dGVybkNlbnRlcnM6WzYsMjYsNTAsNzRdLGVycm9yQ29ycmVjdGlvbkxldmVsczpbe2VjQ29kZXdvcmRzUGVyQmxvY2s6MjQsZWNCbG9ja3M6W3tudW1CbG9ja3M6NSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6OTh9LHtudW1CbG9ja3M6MSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6OTl9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MjgsZWNCbG9ja3M6W3tudW1CbG9ja3M6NyxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6NDV9LHtudW1CbG9ja3M6MyxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6NDZ9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MjQsZWNCbG9ja3M6W3tudW1CbG9ja3M6MTUsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE5fSx7bnVtQmxvY2tzOjIsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjIwfV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjMwLGVjQmxvY2tzOlt7bnVtQmxvY2tzOjMsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE1fSx7bnVtQmxvY2tzOjEzLGRhdGFDb2Rld29yZHNQZXJCbG9jazoxNn1dfV19LHtpbmZvQml0czo3MDc0OSx2ZXJzaW9uTnVtYmVyOjE3LGFsaWdubWVudFBhdHRlcm5DZW50ZXJzOls2LDMwLDU0LDc4XSxlcnJvckNvcnJlY3Rpb25MZXZlbHM6W3tlY0NvZGV3b3Jkc1BlckJsb2NrOjI4LGVjQmxvY2tzOlt7bnVtQmxvY2tzOjEsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjEwN30se251bUJsb2Nrczo1LGRhdGFDb2Rld29yZHNQZXJCbG9jazoxMDh9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MjgsZWNCbG9ja3M6W3tudW1CbG9ja3M6MTAsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjQ2fSx7bnVtQmxvY2tzOjEsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjQ3fV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjI4LGVjQmxvY2tzOlt7bnVtQmxvY2tzOjEsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjIyfSx7bnVtQmxvY2tzOjE1LGRhdGFDb2Rld29yZHNQZXJCbG9jazoyM31dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoyOCxlY0Jsb2Nrczpbe251bUJsb2NrczoyLGRhdGFDb2Rld29yZHNQZXJCbG9jazoxNH0se251bUJsb2NrczoxNyxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTV9XX1dfSx7aW5mb0JpdHM6NzYzMTEsdmVyc2lvbk51bWJlcjoxOCxhbGlnbm1lbnRQYXR0ZXJuQ2VudGVyczpbNiwzMCw1Niw4Ml0sZXJyb3JDb3JyZWN0aW9uTGV2ZWxzOlt7ZWNDb2Rld29yZHNQZXJCbG9jazozMCxlY0Jsb2Nrczpbe251bUJsb2Nrczo1LGRhdGFDb2Rld29yZHNQZXJCbG9jazoxMjB9LHtudW1CbG9ja3M6MSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTIxfV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjI2LGVjQmxvY2tzOlt7bnVtQmxvY2tzOjksZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjQzfSx7bnVtQmxvY2tzOjQsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjQ0fV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjI4LGVjQmxvY2tzOlt7bnVtQmxvY2tzOjE3LGRhdGFDb2Rld29yZHNQZXJCbG9jazoyMn0se251bUJsb2NrczoxLGRhdGFDb2Rld29yZHNQZXJCbG9jazoyM31dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoyOCxlY0Jsb2Nrczpbe251bUJsb2NrczoyLGRhdGFDb2Rld29yZHNQZXJCbG9jazoxNH0se251bUJsb2NrczoxOSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTV9XX1dfSx7aW5mb0JpdHM6NzkxNTQsdmVyc2lvbk51bWJlcjoxOSxhbGlnbm1lbnRQYXR0ZXJuQ2VudGVyczpbNiwzMCw1OCw4Nl0sZXJyb3JDb3JyZWN0aW9uTGV2ZWxzOlt7ZWNDb2Rld29yZHNQZXJCbG9jazoyOCxlY0Jsb2Nrczpbe251bUJsb2NrczozLGRhdGFDb2Rld29yZHNQZXJCbG9jazoxMTN9LHtudW1CbG9ja3M6NCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTE0fV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjI2LGVjQmxvY2tzOlt7bnVtQmxvY2tzOjMsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjQ0fSx7bnVtQmxvY2tzOjExLGRhdGFDb2Rld29yZHNQZXJCbG9jazo0NX1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoyNixlY0Jsb2Nrczpbe251bUJsb2NrczoxNyxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MjF9LHtudW1CbG9ja3M6NCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MjJ9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MjYsZWNCbG9ja3M6W3tudW1CbG9ja3M6OSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTN9LHtudW1CbG9ja3M6MTYsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE0fV19XX0se2luZm9CaXRzOjg0MzkwLHZlcnNpb25OdW1iZXI6MjAsYWxpZ25tZW50UGF0dGVybkNlbnRlcnM6WzYsMzQsNjIsOTBdLGVycm9yQ29ycmVjdGlvbkxldmVsczpbe2VjQ29kZXdvcmRzUGVyQmxvY2s6MjgsZWNCbG9ja3M6W3tudW1CbG9ja3M6MyxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTA3fSx7bnVtQmxvY2tzOjUsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjEwOH1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoyNixlY0Jsb2Nrczpbe251bUJsb2NrczozLGRhdGFDb2Rld29yZHNQZXJCbG9jazo0MX0se251bUJsb2NrczoxMyxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6NDJ9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MzAsZWNCbG9ja3M6W3tudW1CbG9ja3M6MTUsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjI0fSx7bnVtQmxvY2tzOjUsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjI1fV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjI4LGVjQmxvY2tzOlt7bnVtQmxvY2tzOjE1LGRhdGFDb2Rld29yZHNQZXJCbG9jazoxNX0se251bUJsb2NrczoxMCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTZ9XX1dfSx7aW5mb0JpdHM6ODc2ODMsdmVyc2lvbk51bWJlcjoyMSxhbGlnbm1lbnRQYXR0ZXJuQ2VudGVyczpbNiwyOCw1MCw3Miw5NF0sZXJyb3JDb3JyZWN0aW9uTGV2ZWxzOlt7ZWNDb2Rld29yZHNQZXJCbG9jazoyOCxlY0Jsb2Nrczpbe251bUJsb2Nrczo0LGRhdGFDb2Rld29yZHNQZXJCbG9jazoxMTZ9LHtudW1CbG9ja3M6NCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTE3fV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjI2LGVjQmxvY2tzOlt7bnVtQmxvY2tzOjE3LGRhdGFDb2Rld29yZHNQZXJCbG9jazo0Mn1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoyOCxlY0Jsb2Nrczpbe251bUJsb2NrczoxNyxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MjJ9LHtudW1CbG9ja3M6NixkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MjN9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MzAsZWNCbG9ja3M6W3tudW1CbG9ja3M6MTksZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE2fSx7bnVtQmxvY2tzOjYsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE3fV19XX0se2luZm9CaXRzOjkyMzYxLHZlcnNpb25OdW1iZXI6MjIsYWxpZ25tZW50UGF0dGVybkNlbnRlcnM6WzYsMjYsNTAsNzQsOThdLGVycm9yQ29ycmVjdGlvbkxldmVsczpbe2VjQ29kZXdvcmRzUGVyQmxvY2s6MjgsZWNCbG9ja3M6W3tudW1CbG9ja3M6MixkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTExfSx7bnVtQmxvY2tzOjcsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjExMn1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoyOCxlY0Jsb2Nrczpbe251bUJsb2NrczoxNyxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6NDZ9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MzAsZWNCbG9ja3M6W3tudW1CbG9ja3M6NyxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MjR9LHtudW1CbG9ja3M6MTYsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjI1fV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjI0LGVjQmxvY2tzOlt7bnVtQmxvY2tzOjM0LGRhdGFDb2Rld29yZHNQZXJCbG9jazoxM31dfV19LHtpbmZvQml0czo5NjIzNix2ZXJzaW9uTnVtYmVyOjIzLGFsaWdubWVudFBhdHRlcm5DZW50ZXJzOls2LDMwLDU0LDc0LDEwMl0sZXJyb3JDb3JyZWN0aW9uTGV2ZWxzOlt7ZWNDb2Rld29yZHNQZXJCbG9jazozMCxlY0Jsb2Nrczpbe251bUJsb2Nrczo0LGRhdGFDb2Rld29yZHNQZXJCbG9jazoxMjF9LHtudW1CbG9ja3M6NSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTIyfV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjI4LGVjQmxvY2tzOlt7bnVtQmxvY2tzOjQsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjQ3fSx7bnVtQmxvY2tzOjE0LGRhdGFDb2Rld29yZHNQZXJCbG9jazo0OH1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazozMCxlY0Jsb2Nrczpbe251bUJsb2NrczoxMSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MjR9LHtudW1CbG9ja3M6MTQsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjI1fV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjMwLGVjQmxvY2tzOlt7bnVtQmxvY2tzOjE2LGRhdGFDb2Rld29yZHNQZXJCbG9jazoxNX0se251bUJsb2NrczoxNCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTZ9XX1dfSx7aW5mb0JpdHM6MTAyMDg0LHZlcnNpb25OdW1iZXI6MjQsYWxpZ25tZW50UGF0dGVybkNlbnRlcnM6WzYsMjgsNTQsODAsMTA2XSxlcnJvckNvcnJlY3Rpb25MZXZlbHM6W3tlY0NvZGV3b3Jkc1BlckJsb2NrOjMwLGVjQmxvY2tzOlt7bnVtQmxvY2tzOjYsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjExN30se251bUJsb2Nrczo0LGRhdGFDb2Rld29yZHNQZXJCbG9jazoxMTh9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MjgsZWNCbG9ja3M6W3tudW1CbG9ja3M6NixkYXRhQ29kZXdvcmRzUGVyQmxvY2s6NDV9LHtudW1CbG9ja3M6MTQsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjQ2fV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjMwLGVjQmxvY2tzOlt7bnVtQmxvY2tzOjExLGRhdGFDb2Rld29yZHNQZXJCbG9jazoyNH0se251bUJsb2NrczoxNixkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MjV9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MzAsZWNCbG9ja3M6W3tudW1CbG9ja3M6MzAsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE2fSx7bnVtQmxvY2tzOjIsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE3fV19XX0se2luZm9CaXRzOjEwMjg4MSx2ZXJzaW9uTnVtYmVyOjI1LGFsaWdubWVudFBhdHRlcm5DZW50ZXJzOls2LDMyLDU4LDg0LDExMF0sZXJyb3JDb3JyZWN0aW9uTGV2ZWxzOlt7ZWNDb2Rld29yZHNQZXJCbG9jazoyNixlY0Jsb2Nrczpbe251bUJsb2Nrczo4LGRhdGFDb2Rld29yZHNQZXJCbG9jazoxMDZ9LHtudW1CbG9ja3M6NCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTA3fV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjI4LGVjQmxvY2tzOlt7bnVtQmxvY2tzOjgsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjQ3fSx7bnVtQmxvY2tzOjEzLGRhdGFDb2Rld29yZHNQZXJCbG9jazo0OH1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazozMCxlY0Jsb2Nrczpbe251bUJsb2Nrczo3LGRhdGFDb2Rld29yZHNQZXJCbG9jazoyNH0se251bUJsb2NrczoyMixkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MjV9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MzAsZWNCbG9ja3M6W3tudW1CbG9ja3M6MjIsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE1fSx7bnVtQmxvY2tzOjEzLGRhdGFDb2Rld29yZHNQZXJCbG9jazoxNn1dfV19LHtpbmZvQml0czoxMTA1MDcsdmVyc2lvbk51bWJlcjoyNixhbGlnbm1lbnRQYXR0ZXJuQ2VudGVyczpbNiwzMCw1OCw4NiwxMTRdLGVycm9yQ29ycmVjdGlvbkxldmVsczpbe2VjQ29kZXdvcmRzUGVyQmxvY2s6MjgsZWNCbG9ja3M6W3tudW1CbG9ja3M6MTAsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjExNH0se251bUJsb2NrczoyLGRhdGFDb2Rld29yZHNQZXJCbG9jazoxMTV9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MjgsZWNCbG9ja3M6W3tudW1CbG9ja3M6MTksZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjQ2fSx7bnVtQmxvY2tzOjQsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjQ3fV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjI4LGVjQmxvY2tzOlt7bnVtQmxvY2tzOjI4LGRhdGFDb2Rld29yZHNQZXJCbG9jazoyMn0se251bUJsb2Nrczo2LGRhdGFDb2Rld29yZHNQZXJCbG9jazoyM31dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazozMCxlY0Jsb2Nrczpbe251bUJsb2NrczozMyxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTZ9LHtudW1CbG9ja3M6NCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTd9XX1dfSx7aW5mb0JpdHM6MTEwNzM0LHZlcnNpb25OdW1iZXI6MjcsYWxpZ25tZW50UGF0dGVybkNlbnRlcnM6WzYsMzQsNjIsOTAsMTE4XSxlcnJvckNvcnJlY3Rpb25MZXZlbHM6W3tlY0NvZGV3b3Jkc1BlckJsb2NrOjMwLGVjQmxvY2tzOlt7bnVtQmxvY2tzOjgsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjEyMn0se251bUJsb2Nrczo0LGRhdGFDb2Rld29yZHNQZXJCbG9jazoxMjN9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MjgsZWNCbG9ja3M6W3tudW1CbG9ja3M6MjIsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjQ1fSx7bnVtQmxvY2tzOjMsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjQ2fV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjMwLGVjQmxvY2tzOlt7bnVtQmxvY2tzOjgsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjIzfSx7bnVtQmxvY2tzOjI2LGRhdGFDb2Rld29yZHNQZXJCbG9jazoyNH1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazozMCxlY0Jsb2Nrczpbe251bUJsb2NrczoxMixkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTV9LHtudW1CbG9ja3M6MjgsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE2fV19XX0se2luZm9CaXRzOjExNzc4Nix2ZXJzaW9uTnVtYmVyOjI4LGFsaWdubWVudFBhdHRlcm5DZW50ZXJzOls2LDI2LDUwLDc0LDk4LDEyMl0sZXJyb3JDb3JyZWN0aW9uTGV2ZWxzOlt7ZWNDb2Rld29yZHNQZXJCbG9jazozMCxlY0Jsb2Nrczpbe251bUJsb2NrczozLGRhdGFDb2Rld29yZHNQZXJCbG9jazoxMTd9LHtudW1CbG9ja3M6MTAsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjExOH1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoyOCxlY0Jsb2Nrczpbe251bUJsb2NrczozLGRhdGFDb2Rld29yZHNQZXJCbG9jazo0NX0se251bUJsb2NrczoyMyxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6NDZ9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MzAsZWNCbG9ja3M6W3tudW1CbG9ja3M6NCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MjR9LHtudW1CbG9ja3M6MzEsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjI1fV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjMwLGVjQmxvY2tzOlt7bnVtQmxvY2tzOjExLGRhdGFDb2Rld29yZHNQZXJCbG9jazoxNX0se251bUJsb2NrczozMSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTZ9XX1dfSx7aW5mb0JpdHM6MTE5NjE1LHZlcnNpb25OdW1iZXI6MjksYWxpZ25tZW50UGF0dGVybkNlbnRlcnM6WzYsMzAsNTQsNzgsMTAyLDEyNl0sZXJyb3JDb3JyZWN0aW9uTGV2ZWxzOlt7ZWNDb2Rld29yZHNQZXJCbG9jazozMCxlY0Jsb2Nrczpbe251bUJsb2Nrczo3LGRhdGFDb2Rld29yZHNQZXJCbG9jazoxMTZ9LHtudW1CbG9ja3M6NyxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTE3fV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjI4LGVjQmxvY2tzOlt7bnVtQmxvY2tzOjIxLGRhdGFDb2Rld29yZHNQZXJCbG9jazo0NX0se251bUJsb2Nrczo3LGRhdGFDb2Rld29yZHNQZXJCbG9jazo0Nn1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazozMCxlY0Jsb2Nrczpbe251bUJsb2NrczoxLGRhdGFDb2Rld29yZHNQZXJCbG9jazoyM30se251bUJsb2NrczozNyxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MjR9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MzAsZWNCbG9ja3M6W3tudW1CbG9ja3M6MTksZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE1fSx7bnVtQmxvY2tzOjI2LGRhdGFDb2Rld29yZHNQZXJCbG9jazoxNn1dfV19LHtpbmZvQml0czoxMjYzMjUsdmVyc2lvbk51bWJlcjozMCxhbGlnbm1lbnRQYXR0ZXJuQ2VudGVyczpbNiwyNiw1Miw3OCwxMDQsMTMwXSxlcnJvckNvcnJlY3Rpb25MZXZlbHM6W3tlY0NvZGV3b3Jkc1BlckJsb2NrOjMwLGVjQmxvY2tzOlt7bnVtQmxvY2tzOjUsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjExNX0se251bUJsb2NrczoxMCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTE2fV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjI4LGVjQmxvY2tzOlt7bnVtQmxvY2tzOjE5LGRhdGFDb2Rld29yZHNQZXJCbG9jazo0N30se251bUJsb2NrczoxMCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6NDh9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MzAsZWNCbG9ja3M6W3tudW1CbG9ja3M6MTUsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjI0fSx7bnVtQmxvY2tzOjI1LGRhdGFDb2Rld29yZHNQZXJCbG9jazoyNX1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazozMCxlY0Jsb2Nrczpbe251bUJsb2NrczoyMyxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTV9LHtudW1CbG9ja3M6MjUsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE2fV19XX0se2luZm9CaXRzOjEyNzU2OCx2ZXJzaW9uTnVtYmVyOjMxLGFsaWdubWVudFBhdHRlcm5DZW50ZXJzOls2LDMwLDU2LDgyLDEwOCwxMzRdLGVycm9yQ29ycmVjdGlvbkxldmVsczpbe2VjQ29kZXdvcmRzUGVyQmxvY2s6MzAsZWNCbG9ja3M6W3tudW1CbG9ja3M6MTMsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjExNX0se251bUJsb2NrczozLGRhdGFDb2Rld29yZHNQZXJCbG9jazoxMTZ9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MjgsZWNCbG9ja3M6W3tudW1CbG9ja3M6MixkYXRhQ29kZXdvcmRzUGVyQmxvY2s6NDZ9LHtudW1CbG9ja3M6MjksZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjQ3fV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjMwLGVjQmxvY2tzOlt7bnVtQmxvY2tzOjQyLGRhdGFDb2Rld29yZHNQZXJCbG9jazoyNH0se251bUJsb2NrczoxLGRhdGFDb2Rld29yZHNQZXJCbG9jazoyNX1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazozMCxlY0Jsb2Nrczpbe251bUJsb2NrczoyMyxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTV9LHtudW1CbG9ja3M6MjgsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE2fV19XX0se2luZm9CaXRzOjEzMzU4OSx2ZXJzaW9uTnVtYmVyOjMyLGFsaWdubWVudFBhdHRlcm5DZW50ZXJzOls2LDM0LDYwLDg2LDExMiwxMzhdLGVycm9yQ29ycmVjdGlvbkxldmVsczpbe2VjQ29kZXdvcmRzUGVyQmxvY2s6MzAsZWNCbG9ja3M6W3tudW1CbG9ja3M6MTcsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjExNX1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoyOCxlY0Jsb2Nrczpbe251bUJsb2NrczoxMCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6NDZ9LHtudW1CbG9ja3M6MjMsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjQ3fV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjMwLGVjQmxvY2tzOlt7bnVtQmxvY2tzOjEwLGRhdGFDb2Rld29yZHNQZXJCbG9jazoyNH0se251bUJsb2NrczozNSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MjV9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MzAsZWNCbG9ja3M6W3tudW1CbG9ja3M6MTksZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE1fSx7bnVtQmxvY2tzOjM1LGRhdGFDb2Rld29yZHNQZXJCbG9jazoxNn1dfV19LHtpbmZvQml0czoxMzY5NDQsdmVyc2lvbk51bWJlcjozMyxhbGlnbm1lbnRQYXR0ZXJuQ2VudGVyczpbNiwzMCw1OCw4NiwxMTQsMTQyXSxlcnJvckNvcnJlY3Rpb25MZXZlbHM6W3tlY0NvZGV3b3Jkc1BlckJsb2NrOjMwLGVjQmxvY2tzOlt7bnVtQmxvY2tzOjE3LGRhdGFDb2Rld29yZHNQZXJCbG9jazoxMTV9LHtudW1CbG9ja3M6MSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTE2fV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjI4LGVjQmxvY2tzOlt7bnVtQmxvY2tzOjE0LGRhdGFDb2Rld29yZHNQZXJCbG9jazo0Nn0se251bUJsb2NrczoyMSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6NDd9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MzAsZWNCbG9ja3M6W3tudW1CbG9ja3M6MjksZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjI0fSx7bnVtQmxvY2tzOjE5LGRhdGFDb2Rld29yZHNQZXJCbG9jazoyNX1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazozMCxlY0Jsb2Nrczpbe251bUJsb2NrczoxMSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTV9LHtudW1CbG9ja3M6NDYsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE2fV19XX0se2luZm9CaXRzOjE0MTQ5OCx2ZXJzaW9uTnVtYmVyOjM0LGFsaWdubWVudFBhdHRlcm5DZW50ZXJzOls2LDM0LDYyLDkwLDExOCwxNDZdLGVycm9yQ29ycmVjdGlvbkxldmVsczpbe2VjQ29kZXdvcmRzUGVyQmxvY2s6MzAsZWNCbG9ja3M6W3tudW1CbG9ja3M6MTMsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjExNX0se251bUJsb2Nrczo2LGRhdGFDb2Rld29yZHNQZXJCbG9jazoxMTZ9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MjgsZWNCbG9ja3M6W3tudW1CbG9ja3M6MTQsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjQ2fSx7bnVtQmxvY2tzOjIzLGRhdGFDb2Rld29yZHNQZXJCbG9jazo0N31dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazozMCxlY0Jsb2Nrczpbe251bUJsb2Nrczo0NCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MjR9LHtudW1CbG9ja3M6NyxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MjV9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MzAsZWNCbG9ja3M6W3tudW1CbG9ja3M6NTksZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE2fSx7bnVtQmxvY2tzOjEsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE3fV19XX0se2luZm9CaXRzOjE0NTMxMSx2ZXJzaW9uTnVtYmVyOjM1LGFsaWdubWVudFBhdHRlcm5DZW50ZXJzOls2LDMwLDU0LDc4LDEwMiwxMjYsMTUwXSxlcnJvckNvcnJlY3Rpb25MZXZlbHM6W3tlY0NvZGV3b3Jkc1BlckJsb2NrOjMwLGVjQmxvY2tzOlt7bnVtQmxvY2tzOjEyLGRhdGFDb2Rld29yZHNQZXJCbG9jazoxMjF9LHtudW1CbG9ja3M6NyxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTIyfV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjI4LGVjQmxvY2tzOlt7bnVtQmxvY2tzOjEyLGRhdGFDb2Rld29yZHNQZXJCbG9jazo0N30se251bUJsb2NrczoyNixkYXRhQ29kZXdvcmRzUGVyQmxvY2s6NDh9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MzAsZWNCbG9ja3M6W3tudW1CbG9ja3M6MzksZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjI0fSx7bnVtQmxvY2tzOjE0LGRhdGFDb2Rld29yZHNQZXJCbG9jazoyNX1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazozMCxlY0Jsb2Nrczpbe251bUJsb2NrczoyMixkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTV9LHtudW1CbG9ja3M6NDEsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE2fV19XX0se2luZm9CaXRzOjE1MDI4Myx2ZXJzaW9uTnVtYmVyOjM2LGFsaWdubWVudFBhdHRlcm5DZW50ZXJzOls2LDI0LDUwLDc2LDEwMiwxMjgsMTU0XSxlcnJvckNvcnJlY3Rpb25MZXZlbHM6W3tlY0NvZGV3b3Jkc1BlckJsb2NrOjMwLGVjQmxvY2tzOlt7bnVtQmxvY2tzOjYsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjEyMX0se251bUJsb2NrczoxNCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTIyfV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjI4LGVjQmxvY2tzOlt7bnVtQmxvY2tzOjYsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjQ3fSx7bnVtQmxvY2tzOjM0LGRhdGFDb2Rld29yZHNQZXJCbG9jazo0OH1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazozMCxlY0Jsb2Nrczpbe251bUJsb2Nrczo0NixkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MjR9LHtudW1CbG9ja3M6MTAsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjI1fV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjMwLGVjQmxvY2tzOlt7bnVtQmxvY2tzOjIsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE1fSx7bnVtQmxvY2tzOjY0LGRhdGFDb2Rld29yZHNQZXJCbG9jazoxNn1dfV19LHtpbmZvQml0czoxNTI2MjIsdmVyc2lvbk51bWJlcjozNyxhbGlnbm1lbnRQYXR0ZXJuQ2VudGVyczpbNiwyOCw1NCw4MCwxMDYsMTMyLDE1OF0sZXJyb3JDb3JyZWN0aW9uTGV2ZWxzOlt7ZWNDb2Rld29yZHNQZXJCbG9jazozMCxlY0Jsb2Nrczpbe251bUJsb2NrczoxNyxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTIyfSx7bnVtQmxvY2tzOjQsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjEyM31dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoyOCxlY0Jsb2Nrczpbe251bUJsb2NrczoyOSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6NDZ9LHtudW1CbG9ja3M6MTQsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjQ3fV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjMwLGVjQmxvY2tzOlt7bnVtQmxvY2tzOjQ5LGRhdGFDb2Rld29yZHNQZXJCbG9jazoyNH0se251bUJsb2NrczoxMCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MjV9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MzAsZWNCbG9ja3M6W3tudW1CbG9ja3M6MjQsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE1fSx7bnVtQmxvY2tzOjQ2LGRhdGFDb2Rld29yZHNQZXJCbG9jazoxNn1dfV19LHtpbmZvQml0czoxNTgzMDgsdmVyc2lvbk51bWJlcjozOCxhbGlnbm1lbnRQYXR0ZXJuQ2VudGVyczpbNiwzMiw1OCw4NCwxMTAsMTM2LDE2Ml0sZXJyb3JDb3JyZWN0aW9uTGV2ZWxzOlt7ZWNDb2Rld29yZHNQZXJCbG9jazozMCxlY0Jsb2Nrczpbe251bUJsb2Nrczo0LGRhdGFDb2Rld29yZHNQZXJCbG9jazoxMjJ9LHtudW1CbG9ja3M6MTgsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjEyM31dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoyOCxlY0Jsb2Nrczpbe251bUJsb2NrczoxMyxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6NDZ9LHtudW1CbG9ja3M6MzIsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjQ3fV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjMwLGVjQmxvY2tzOlt7bnVtQmxvY2tzOjQ4LGRhdGFDb2Rld29yZHNQZXJCbG9jazoyNH0se251bUJsb2NrczoxNCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MjV9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MzAsZWNCbG9ja3M6W3tudW1CbG9ja3M6NDIsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE1fSx7bnVtQmxvY2tzOjMyLGRhdGFDb2Rld29yZHNQZXJCbG9jazoxNn1dfV19LHtpbmZvQml0czoxNjEwODksdmVyc2lvbk51bWJlcjozOSxhbGlnbm1lbnRQYXR0ZXJuQ2VudGVyczpbNiwyNiw1NCw4MiwxMTAsMTM4LDE2Nl0sZXJyb3JDb3JyZWN0aW9uTGV2ZWxzOlt7ZWNDb2Rld29yZHNQZXJCbG9jazozMCxlY0Jsb2Nrczpbe251bUJsb2NrczoyMCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTE3fSx7bnVtQmxvY2tzOjQsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjExOH1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazoyOCxlY0Jsb2Nrczpbe251bUJsb2Nrczo0MCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6NDd9LHtudW1CbG9ja3M6NyxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6NDh9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MzAsZWNCbG9ja3M6W3tudW1CbG9ja3M6NDMsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjI0fSx7bnVtQmxvY2tzOjIyLGRhdGFDb2Rld29yZHNQZXJCbG9jazoyNX1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazozMCxlY0Jsb2Nrczpbe251bUJsb2NrczoxMCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTV9LHtudW1CbG9ja3M6NjcsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE2fV19XX0se2luZm9CaXRzOjE2NzAxNyx2ZXJzaW9uTnVtYmVyOjQwLGFsaWdubWVudFBhdHRlcm5DZW50ZXJzOls2LDMwLDU4LDg2LDExNCwxNDIsMTcwXSxlcnJvckNvcnJlY3Rpb25MZXZlbHM6W3tlY0NvZGV3b3Jkc1BlckJsb2NrOjMwLGVjQmxvY2tzOlt7bnVtQmxvY2tzOjE5LGRhdGFDb2Rld29yZHNQZXJCbG9jazoxMTh9LHtudW1CbG9ja3M6NixkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTE5fV19LHtlY0NvZGV3b3Jkc1BlckJsb2NrOjI4LGVjQmxvY2tzOlt7bnVtQmxvY2tzOjE4LGRhdGFDb2Rld29yZHNQZXJCbG9jazo0N30se251bUJsb2NrczozMSxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6NDh9XX0se2VjQ29kZXdvcmRzUGVyQmxvY2s6MzAsZWNCbG9ja3M6W3tudW1CbG9ja3M6MzQsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjI0fSx7bnVtQmxvY2tzOjM0LGRhdGFDb2Rld29yZHNQZXJCbG9jazoyNX1dfSx7ZWNDb2Rld29yZHNQZXJCbG9jazozMCxlY0Jsb2Nrczpbe251bUJsb2NrczoyMCxkYXRhQ29kZXdvcmRzUGVyQmxvY2s6MTV9LHtudW1CbG9ja3M6NjEsZGF0YUNvZGV3b3Jkc1BlckJsb2NrOjE2fV19XX1dfSxmdW5jdGlvbihvLGUscil7InVzZSBzdHJpY3QiO09iamVjdC5kZWZpbmVQcm9wZXJ0eShlLCJfX2VzTW9kdWxlIix7dmFsdWU6ITB9KTt2YXIgdD1yKDApO2Z1bmN0aW9uIGMobyxlLHIsdCl7dmFyIGM9by54LWUueCtyLngtdC54LHM9by55LWUueStyLnktdC55O2lmKDA9PT1jJiYwPT09cylyZXR1cm57YTExOmUueC1vLngsYTEyOmUueS1vLnksYTEzOjAsYTIxOnIueC1lLngsYTIyOnIueS1lLnksYTIzOjAsYTMxOm8ueCxhMzI6by55LGEzMzoxfTt2YXIgYT1lLngtci54LG49dC54LXIueCxkPWUueS1yLnksbD10Lnktci55LGk9YSpsLW4qZCxCPShjKmwtbipzKS9pLGs9KGEqcy1jKmQpL2k7cmV0dXJue2ExMTplLngtby54K0IqZS54LGExMjplLnktby55K0IqZS55LGExMzpCLGEyMTp0Lngtby54K2sqdC54LGEyMjp0Lnktby55K2sqdC55LGEyMzprLGEzMTpvLngsYTMyOm8ueSxhMzM6MX19ZS5leHRyYWN0PWZ1bmN0aW9uKG8sZSl7Zm9yKHZhciByLHMsYT1mdW5jdGlvbihvLGUscix0KXt2YXIgcz1jKG8sZSxyLHQpO3JldHVybnthMTE6cy5hMjIqcy5hMzMtcy5hMjMqcy5hMzIsYTEyOnMuYTEzKnMuYTMyLXMuYTEyKnMuYTMzLGExMzpzLmExMipzLmEyMy1zLmExMypzLmEyMixhMjE6cy5hMjMqcy5hMzEtcy5hMjEqcy5hMzMsYTIyOnMuYTExKnMuYTMzLXMuYTEzKnMuYTMxLGEyMzpzLmExMypzLmEyMS1zLmExMSpzLmEyMyxhMzE6cy5hMjEqcy5hMzItcy5hMjIqcy5hMzEsYTMyOnMuYTEyKnMuYTMxLXMuYTExKnMuYTMyLGEzMzpzLmExMSpzLmEyMi1zLmExMipzLmEyMX19KHt4OjMuNSx5OjMuNX0se3g6ZS5kaW1lbnNpb24tMy41LHk6My41fSx7eDplLmRpbWVuc2lvbi02LjUseTplLmRpbWVuc2lvbi02LjV9LHt4OjMuNSx5OmUuZGltZW5zaW9uLTMuNX0pLG49YyhlLnRvcExlZnQsZS50b3BSaWdodCxlLmFsaWdubWVudFBhdHRlcm4sZS5ib3R0b21MZWZ0KSxkPShzPWEse2ExMToocj1uKS5hMTEqcy5hMTErci5hMjEqcy5hMTIrci5hMzEqcy5hMTMsYTEyOnIuYTEyKnMuYTExK3IuYTIyKnMuYTEyK3IuYTMyKnMuYTEzLGExMzpyLmExMypzLmExMStyLmEyMypzLmExMityLmEzMypzLmExMyxhMjE6ci5hMTEqcy5hMjErci5hMjEqcy5hMjIrci5hMzEqcy5hMjMsYTIyOnIuYTEyKnMuYTIxK3IuYTIyKnMuYTIyK3IuYTMyKnMuYTIzLGEyMzpyLmExMypzLmEyMStyLmEyMypzLmEyMityLmEzMypzLmEyMyxhMzE6ci5hMTEqcy5hMzErci5hMjEqcy5hMzIrci5hMzEqcy5hMzMsYTMyOnIuYTEyKnMuYTMxK3IuYTIyKnMuYTMyK3IuYTMyKnMuYTMzLGEzMzpyLmExMypzLmEzMStyLmEyMypzLmEzMityLmEzMypzLmEzM30pLGw9dC5CaXRNYXRyaXguY3JlYXRlRW1wdHkoZS5kaW1lbnNpb24sZS5kaW1lbnNpb24pLGk9ZnVuY3Rpb24obyxlKXt2YXIgcj1kLmExMypvK2QuYTIzKmUrZC5hMzM7cmV0dXJue3g6KGQuYTExKm8rZC5hMjEqZStkLmEzMSkvcix5OihkLmExMipvK2QuYTIyKmUrZC5hMzIpL3J9fSxCPTA7QjxlLmRpbWVuc2lvbjtCKyspZm9yKHZhciBrPTA7azxlLmRpbWVuc2lvbjtrKyspe3ZhciB1PWkoaysuNSxCKy41KTtsLnNldChrLEIsby5nZXQoTWF0aC5mbG9vcih1LngpLE1hdGguZmxvb3IodS55KSkpfXJldHVybnttYXRyaXg6bCxtYXBwaW5nRnVuY3Rpb246aX19fSxmdW5jdGlvbihvLGUscil7InVzZSBzdHJpY3QiO09iamVjdC5kZWZpbmVQcm9wZXJ0eShlLCJfX2VzTW9kdWxlIix7dmFsdWU6ITB9KTt2YXIgdD1mdW5jdGlvbihvLGUpe3JldHVybiBNYXRoLnNxcnQoTWF0aC5wb3coZS54LW8ueCwyKStNYXRoLnBvdyhlLnktby55LDIpKX07ZnVuY3Rpb24gYyhvKXtyZXR1cm4gby5yZWR1Y2UoZnVuY3Rpb24obyxlKXtyZXR1cm4gbytlfSl9ZnVuY3Rpb24gcyhvLGUscixjKXt2YXIgcyxhLG4sZCxsPVt7eDpNYXRoLmZsb29yKG8ueCkseTpNYXRoLmZsb29yKG8ueSl9XSxpPU1hdGguYWJzKGUueS1vLnkpPk1hdGguYWJzKGUueC1vLngpO2k/KHM9TWF0aC5mbG9vcihvLnkpLGE9TWF0aC5mbG9vcihvLngpLG49TWF0aC5mbG9vcihlLnkpLGQ9TWF0aC5mbG9vcihlLngpKToocz1NYXRoLmZsb29yKG8ueCksYT1NYXRoLmZsb29yKG8ueSksbj1NYXRoLmZsb29yKGUueCksZD1NYXRoLmZsb29yKGUueSkpO2Zvcih2YXIgQj1NYXRoLmFicyhuLXMpLGs9TWF0aC5hYnMoZC1hKSx1PU1hdGguZmxvb3IoLUIvMiksQz1zPG4/MTotMSxtPWE8ZD8xOi0xLGY9ITAsdz1zLFA9YTt3IT09bitDO3crPUMpe3ZhciB2PWk/UDp3LGg9aT93OlA7aWYoci5nZXQodixoKSE9PWYmJihmPSFmLGwucHVzaCh7eDp2LHk6aH0pLGwubGVuZ3RoPT09YysxKSlicmVhaztpZigodSs9ayk+MCl7aWYoUD09PWQpYnJlYWs7UCs9bSx1LT1CfX1mb3IodmFyIHk9W10scD0wO3A8YztwKyspbFtwXSYmbFtwKzFdP3kucHVzaCh0KGxbcF0sbFtwKzFdKSk6eS5wdXNoKDApO3JldHVybiB5fWZ1bmN0aW9uIGEobyxlLHIsdCl7dmFyIGMsYT1lLnktby55LG49ZS54LW8ueCxkPXMobyxlLHIsTWF0aC5jZWlsKHQvMikpLGw9cyhvLHt4Om8ueC1uLHk6by55LWF9LHIsTWF0aC5jZWlsKHQvMikpLGk9ZC5zaGlmdCgpK2wuc2hpZnQoKS0xO3JldHVybihjPWwuY29uY2F0KGkpKS5jb25jYXQuYXBwbHkoYyxkKX1mdW5jdGlvbiBuKG8sZSl7dmFyIHI9YyhvKS9jKGUpLHQ9MDtyZXR1cm4gZS5mb3JFYWNoKGZ1bmN0aW9uKGUsYyl7dCs9TWF0aC5wb3cob1tjXS1lKnIsMil9KSx7YXZlcmFnZVNpemU6cixlcnJvcjp0fX1mdW5jdGlvbiBkKG8sZSxyKXt0cnl7dmFyIHQ9YShvLHt4Oi0xLHk6by55fSxyLGUubGVuZ3RoKSxjPWEobyx7eDpvLngseTotMX0scixlLmxlbmd0aCkscz1hKG8se3g6TWF0aC5tYXgoMCxvLngtby55KS0xLHk6TWF0aC5tYXgoMCxvLnktby54KS0xfSxyLGUubGVuZ3RoKSxkPWEobyx7eDpNYXRoLm1pbihyLndpZHRoLG8ueCtvLnkpKzEseTpNYXRoLm1pbihyLmhlaWdodCxvLnkrby54KSsxfSxyLGUubGVuZ3RoKSxsPW4odCxlKSxpPW4oYyxlKSxCPW4ocyxlKSxrPW4oZCxlKSx1PU1hdGguc3FydChsLmVycm9yKmwuZXJyb3IraS5lcnJvcippLmVycm9yK0IuZXJyb3IqQi5lcnJvcitrLmVycm9yKmsuZXJyb3IpLEM9KGwuYXZlcmFnZVNpemUraS5hdmVyYWdlU2l6ZStCLmF2ZXJhZ2VTaXplK2suYXZlcmFnZVNpemUpLzQ7cmV0dXJuIHUrKE1hdGgucG93KGwuYXZlcmFnZVNpemUtQywyKStNYXRoLnBvdyhpLmF2ZXJhZ2VTaXplLUMsMikrTWF0aC5wb3coQi5hdmVyYWdlU2l6ZS1DLDIpK01hdGgucG93KGsuYXZlcmFnZVNpemUtQywyKSkvQ31jYXRjaChvKXtyZXR1cm4gMS8wfX1mdW5jdGlvbiBsKG8sZSl7Zm9yKHZhciByPU1hdGgucm91bmQoZS54KTtvLmdldChyLE1hdGgucm91bmQoZS55KSk7KXItLTtmb3IodmFyIHQ9TWF0aC5yb3VuZChlLngpO28uZ2V0KHQsTWF0aC5yb3VuZChlLnkpKTspdCsrO2Zvcih2YXIgYz0ocit0KS8yLHM9TWF0aC5yb3VuZChlLnkpO28uZ2V0KE1hdGgucm91bmQoYykscyk7KXMtLTtmb3IodmFyIGE9TWF0aC5yb3VuZChlLnkpO28uZ2V0KE1hdGgucm91bmQoYyksYSk7KWErKztyZXR1cm57eDpjLHk6KHMrYSkvMn19ZnVuY3Rpb24gaShvLGUscixzLG4pe3ZhciBsLGksQjt0cnl7bD1mdW5jdGlvbihvLGUscixzKXt2YXIgbj0oYyhhKG8scixzLDUpKS83K2MoYShvLGUscyw1KSkvNytjKGEocixvLHMsNSkpLzcrYyhhKGUsbyxzLDUpKS83KS80O2lmKG48MSl0aHJvdyBuZXcgRXJyb3IoIkludmFsaWQgbW9kdWxlIHNpemUiKTt2YXIgZD1NYXRoLnJvdW5kKHQobyxlKS9uKSxsPU1hdGgucm91bmQodChvLHIpL24pLGk9TWF0aC5mbG9vcigoZCtsKS8yKSs3O3N3aXRjaChpJTQpe2Nhc2UgMDppKys7YnJlYWs7Y2FzZSAyOmktLX1yZXR1cm57ZGltZW5zaW9uOmksbW9kdWxlU2l6ZTpufX0ocyxyLG4sbyksaT1sLmRpbWVuc2lvbixCPWwubW9kdWxlU2l6ZX1jYXRjaChvKXtyZXR1cm4gbnVsbH12YXIgaz1yLngtcy54K24ueCx1PXIueS1zLnkrbi55LEM9KHQocyxuKSt0KHMscikpLzIvQixtPTEtMy9DLGY9e3g6cy54K20qKGstcy54KSx5OnMueSttKih1LXMueSl9LHc9ZS5tYXAoZnVuY3Rpb24oZSl7dmFyIHI9KGUudG9wLnN0YXJ0WCtlLnRvcC5lbmRYK2UuYm90dG9tLnN0YXJ0WCtlLmJvdHRvbS5lbmRYKS80LHM9KGUudG9wLnkrZS5ib3R0b20ueSsxKS8yO2lmKG8uZ2V0KE1hdGguZmxvb3IociksTWF0aC5mbG9vcihzKSkpe3ZhciBhPVtlLnRvcC5lbmRYLWUudG9wLnN0YXJ0WCxlLmJvdHRvbS5lbmRYLWUuYm90dG9tLnN0YXJ0WCxlLmJvdHRvbS55LWUudG9wLnkrMV07YyhhKTtyZXR1cm57eDpyLHk6cyxzY29yZTpkKHt4Ok1hdGguZmxvb3IocikseTpNYXRoLmZsb29yKHMpfSxbMSwxLDFdLG8pK3Qoe3g6cix5OnN9LGYpfX19KS5maWx0ZXIoZnVuY3Rpb24obyl7cmV0dXJuISFvfSkuc29ydChmdW5jdGlvbihvLGUpe3JldHVybiBvLnNjb3JlLWUuc2NvcmV9KTtyZXR1cm57YWxpZ25tZW50UGF0dGVybjpDPj0xNSYmdy5sZW5ndGg/d1swXTpmLGRpbWVuc2lvbjppfX1lLmxvY2F0ZT1mdW5jdGlvbihvKXtmb3IodmFyIGU9W10scj1bXSxzPVtdLGE9W10sbj1mdW5jdGlvbih0KXtmb3IodmFyIG49MCxkPSExLGw9WzAsMCwwLDAsMF0saT1mdW5jdGlvbihlKXt2YXIgcz1vLmdldChlLHQpO2lmKHM9PT1kKW4rKztlbHNle2w9W2xbMV0sbFsyXSxsWzNdLGxbNF0sbl0sbj0xLGQ9czt2YXIgaT1jKGwpLzcsQj1NYXRoLmFicyhsWzBdLWkpPGkmJk1hdGguYWJzKGxbMV0taSk8aSYmTWF0aC5hYnMobFsyXS0zKmkpPDMqaSYmTWF0aC5hYnMobFszXS1pKTxpJiZNYXRoLmFicyhsWzRdLWkpPGkmJiFzLGs9YyhsLnNsaWNlKC0zKSkvMyx1PU1hdGguYWJzKGxbMl0tayk8ayYmTWF0aC5hYnMobFszXS1rKTxrJiZNYXRoLmFicyhsWzRdLWspPGsmJnM7aWYoQil7dmFyIEM9ZS1sWzNdLWxbNF0sbT1DLWxbMl0sZj17c3RhcnRYOm0sZW5kWDpDLHk6dH07KHc9ci5maWx0ZXIoZnVuY3Rpb24obyl7cmV0dXJuIG0+PW8uYm90dG9tLnN0YXJ0WCYmbTw9by5ib3R0b20uZW5kWHx8Qz49by5ib3R0b20uc3RhcnRYJiZtPD1vLmJvdHRvbS5lbmRYfHxtPD1vLmJvdHRvbS5zdGFydFgmJkM+PW8uYm90dG9tLmVuZFgmJmxbMl0vKG8uYm90dG9tLmVuZFgtby5ib3R0b20uc3RhcnRYKTwxLjUmJmxbMl0vKG8uYm90dG9tLmVuZFgtby5ib3R0b20uc3RhcnRYKT4uNX0pKS5sZW5ndGg+MD93WzBdLmJvdHRvbT1mOnIucHVzaCh7dG9wOmYsYm90dG9tOmZ9KX1pZih1KXt2YXIgdyxQPWUtbFs0XSx2PVAtbFszXTtmPXtzdGFydFg6dix5OnQsZW5kWDpQfTsodz1hLmZpbHRlcihmdW5jdGlvbihvKXtyZXR1cm4gdj49by5ib3R0b20uc3RhcnRYJiZ2PD1vLmJvdHRvbS5lbmRYfHxQPj1vLmJvdHRvbS5zdGFydFgmJnY8PW8uYm90dG9tLmVuZFh8fHY8PW8uYm90dG9tLnN0YXJ0WCYmUD49by5ib3R0b20uZW5kWCYmbFsyXS8oby5ib3R0b20uZW5kWC1vLmJvdHRvbS5zdGFydFgpPDEuNSYmbFsyXS8oby5ib3R0b20uZW5kWC1vLmJvdHRvbS5zdGFydFgpPi41fSkpLmxlbmd0aD4wP3dbMF0uYm90dG9tPWY6YS5wdXNoKHt0b3A6Zixib3R0b206Zn0pfX19LEI9LTE7Qjw9by53aWR0aDtCKyspaShCKTtlLnB1c2guYXBwbHkoZSxyLmZpbHRlcihmdW5jdGlvbihvKXtyZXR1cm4gby5ib3R0b20ueSE9PXQmJm8uYm90dG9tLnktby50b3AueT49Mn0pKSxyPXIuZmlsdGVyKGZ1bmN0aW9uKG8pe3JldHVybiBvLmJvdHRvbS55PT09dH0pLHMucHVzaC5hcHBseShzLGEuZmlsdGVyKGZ1bmN0aW9uKG8pe3JldHVybiBvLmJvdHRvbS55IT09dH0pKSxhPWEuZmlsdGVyKGZ1bmN0aW9uKG8pe3JldHVybiBvLmJvdHRvbS55PT09dH0pfSxCPTA7Qjw9by5oZWlnaHQ7QisrKW4oQik7ZS5wdXNoLmFwcGx5KGUsci5maWx0ZXIoZnVuY3Rpb24obyl7cmV0dXJuIG8uYm90dG9tLnktby50b3AueT49Mn0pKSxzLnB1c2guYXBwbHkocyxhKTt2YXIgaz1lLmZpbHRlcihmdW5jdGlvbihvKXtyZXR1cm4gby5ib3R0b20ueS1vLnRvcC55Pj0yfSkubWFwKGZ1bmN0aW9uKGUpe3ZhciByPShlLnRvcC5zdGFydFgrZS50b3AuZW5kWCtlLmJvdHRvbS5zdGFydFgrZS5ib3R0b20uZW5kWCkvNCx0PShlLnRvcC55K2UuYm90dG9tLnkrMSkvMjtpZihvLmdldChNYXRoLnJvdW5kKHIpLE1hdGgucm91bmQodCkpKXt2YXIgcz1bZS50b3AuZW5kWC1lLnRvcC5zdGFydFgsZS5ib3R0b20uZW5kWC1lLmJvdHRvbS5zdGFydFgsZS5ib3R0b20ueS1lLnRvcC55KzFdLGE9YyhzKS9zLmxlbmd0aDtyZXR1cm57c2NvcmU6ZCh7eDpNYXRoLnJvdW5kKHIpLHk6TWF0aC5yb3VuZCh0KX0sWzEsMSwzLDEsMV0sbykseDpyLHk6dCxzaXplOmF9fX0pLmZpbHRlcihmdW5jdGlvbihvKXtyZXR1cm4hIW99KS5zb3J0KGZ1bmN0aW9uKG8sZSl7cmV0dXJuIG8uc2NvcmUtZS5zY29yZX0pLm1hcChmdW5jdGlvbihvLGUscil7aWYoZT40KXJldHVybiBudWxsO3ZhciB0PXIuZmlsdGVyKGZ1bmN0aW9uKG8scil7cmV0dXJuIGUhPT1yfSkubWFwKGZ1bmN0aW9uKGUpe3JldHVybnt4OmUueCx5OmUueSxzY29yZTplLnNjb3JlK01hdGgucG93KGUuc2l6ZS1vLnNpemUsMikvby5zaXplLHNpemU6ZS5zaXplfX0pLnNvcnQoZnVuY3Rpb24obyxlKXtyZXR1cm4gby5zY29yZS1lLnNjb3JlfSk7aWYodC5sZW5ndGg8MilyZXR1cm4gbnVsbDt2YXIgYz1vLnNjb3JlK3RbMF0uc2NvcmUrdFsxXS5zY29yZTtyZXR1cm57cG9pbnRzOltvXS5jb25jYXQodC5zbGljZSgwLDIpKSxzY29yZTpjfX0pLmZpbHRlcihmdW5jdGlvbihvKXtyZXR1cm4hIW99KS5zb3J0KGZ1bmN0aW9uKG8sZSl7cmV0dXJuIG8uc2NvcmUtZS5zY29yZX0pO2lmKDA9PT1rLmxlbmd0aClyZXR1cm4gbnVsbDt2YXIgdT1mdW5jdGlvbihvLGUscil7dmFyIGMscyxhLG4sZCxsLGksQj10KG8sZSksaz10KGUsciksdT10KG8scik7cmV0dXJuIGs+PUImJms+PXU/KGQ9KGM9W2UsbyxyXSlbMF0sbD1jWzFdLGk9Y1syXSk6dT49ayYmdT49Qj8oZD0ocz1bbyxlLHJdKVswXSxsPXNbMV0saT1zWzJdKTooZD0oYT1bbyxyLGVdKVswXSxsPWFbMV0saT1hWzJdKSwoaS54LWwueCkqKGQueS1sLnkpLShpLnktbC55KSooZC54LWwueCk8MCYmKGQ9KG49W2ksZF0pWzBdLGk9blsxXSkse2JvdHRvbUxlZnQ6ZCx0b3BMZWZ0OmwsdG9wUmlnaHQ6aX19KGtbMF0ucG9pbnRzWzBdLGtbMF0ucG9pbnRzWzFdLGtbMF0ucG9pbnRzWzJdKSxDPXUudG9wUmlnaHQsbT11LnRvcExlZnQsZj11LmJvdHRvbUxlZnQsdz1pKG8scyxDLG0sZiksUD1bXTt3JiZQLnB1c2goe2FsaWdubWVudFBhdHRlcm46e3g6dy5hbGlnbm1lbnRQYXR0ZXJuLngseTp3LmFsaWdubWVudFBhdHRlcm4ueX0sYm90dG9tTGVmdDp7eDpmLngseTpmLnl9LGRpbWVuc2lvbjp3LmRpbWVuc2lvbix0b3BMZWZ0Ont4Om0ueCx5Om0ueX0sdG9wUmlnaHQ6e3g6Qy54LHk6Qy55fX0pO3ZhciB2PWwobyxDKSxoPWwobyxtKSx5PWwobyxmKSxwPWkobyxzLHYsaCx5KTtyZXR1cm4gcCYmUC5wdXNoKHthbGlnbm1lbnRQYXR0ZXJuOnt4OnAuYWxpZ25tZW50UGF0dGVybi54LHk6cC5hbGlnbm1lbnRQYXR0ZXJuLnl9LGJvdHRvbUxlZnQ6e3g6eS54LHk6eS55fSx0b3BMZWZ0Ont4OmgueCx5OmgueX0sdG9wUmlnaHQ6e3g6di54LHk6di55fSxkaW1lbnNpb246cC5kaW1lbnNpb259KSwwPT09UC5sZW5ndGg/bnVsbDpQfX1dKS5kZWZhdWx0fSk7"
    ),
}
_LIB_CACHE = {}


def _lib(name):
    if name not in _LIB_CACHE:
        import base64
        _LIB_CACHE[name] = base64.b64decode(_LIBS[name])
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
        if path.startswith("/lib/") and path[5:] in _LIBS:
            js = _lib(path[5:])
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
PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Kash Moni Yobit</title>
<link rel="icon" href="data:image/svg+xml,<svg viewBox='0 0 40 40' xmlns='http://www.w3.org/2000/svg'><defs><linearGradient id='kmg' x1='0' y1='0' x2='1' y2='1'><stop offset='0' stop-color='%232fe39a'/><stop offset='1' stop-color='%231b8fe0'/></linearGradient></defs><rect width='40' height='40' rx='11' fill='url(%23kmg)'/><circle cx='20' cy='20' r='12.6' fill='none' stroke='%2306231a' stroke-opacity='.28' stroke-width='2.2'/><path d='M15.2 12.5v15M15.2 20.6l8.3-8.1M18.4 17.9l5.8 9.6' fill='none' stroke='%2306231a' stroke-width='3.3' stroke-linecap='round' stroke-linejoin='round'/><circle cx='28.6' cy='11.4' r='2.1' fill='%23fff' fill-opacity='.85'/></svg>">
<style>
:root{
  --bg:#0f1216;--panel:#171b21;--panel2:#1e232b;--line:#2a3039;--text:#e6e9ee;
  --muted:#8b94a3;--green:#22c07a;--green-bg:rgba(34,192,122,.12);--red:#f0565b;
  --red-bg:rgba(240,86,91,.12);--accent:#4c8dff;--warn:#f2b84b;
  --mono:ui-monospace,"Cascadia Mono","Consolas","DejaVu Sans Mono",monospace;
}
*{box-sizing:border-box}
html,body{margin:0;background:var(--bg);color:var(--text);
  font:14px/1.45 system-ui,-apple-system,"Segoe UI",Ubuntu,Roboto,sans-serif}
body{overflow-x:hidden}
button,input,select{font:inherit;color:inherit}
header{display:grid;grid-template-columns:auto 1fr auto;align-items:center;gap:8px 18px;padding:8px 18px;
  border-bottom:1px solid var(--line);background:linear-gradient(180deg,#141920,#121619);position:sticky;top:0;z-index:20}
.brand{display:flex;align-items:center;gap:10px;min-width:0}
.logo{width:34px;height:34px;flex:none;filter:drop-shadow(0 2px 8px rgba(47,227,154,.25))}
.logo svg{width:100%;height:100%;display:block}
.bname{font-size:17px;letter-spacing:.2px;white-space:nowrap}
.bname b{font-weight:700;background:linear-gradient(90deg,#2fe39a,#5fb0ff);-webkit-background-clip:text;background-clip:text;color:transparent}
.bname span{font-weight:500;color:var(--text)}
.bname small{color:var(--muted);font-size:11px;margin-left:6px;font-weight:400}
.hright{display:flex;align-items:center;gap:10px;justify-content:flex-end;grid-column:3}
#profSel{width:auto;padding:5px 8px;font-size:12px;border-radius:20px}
.dot{width:8px;height:8px;border-radius:50%;background:var(--muted);display:inline-block;margin-right:6px}
.dot.ok{background:var(--green)}.dot.bad{background:var(--red)}
#conn{font-size:12px;color:var(--muted);display:flex;align-items:center;white-space:nowrap}
nav{grid-column:2;grid-row:1;display:flex;gap:2px;justify-content:center;flex-wrap:wrap}
nav button{display:flex;align-items:center;gap:7px;white-space:nowrap;background:none;border:0;padding:8px 11px;border-radius:8px;
  color:var(--muted);cursor:pointer;font-size:13.5px}
nav button svg{width:17px;height:17px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;flex:none}
nav button:hover{color:var(--text);background:var(--panel2)}
nav button.on{color:#fff;background:rgba(76,141,255,.14);box-shadow:inset 0 0 0 1px rgba(76,141,255,.35)}
nav button.on svg{stroke:#5fb0ff}
@media (max-width:1240px){#conntext{display:none}nav button{padding:8px 9px}}
@media (max-width:1060px){header{grid-template-columns:1fr auto}nav{grid-column:1/-1;grid-row:2;justify-content:flex-start;overflow-x:auto;flex-wrap:nowrap}
  .hright{grid-column:2}}
@media (max-width:680px){
  header{position:sticky;padding:8px 12px;grid-template-columns:1fr auto}
  .bname{font-size:15px}.bname small{display:none}
  nav{position:fixed;left:0;right:0;bottom:0;top:auto;grid-row:auto;z-index:30;background:rgba(20,24,30,.97);backdrop-filter:blur(8px);
    border-top:1px solid var(--line);padding:4px 4px calc(4px + env(safe-area-inset-bottom));gap:0;justify-content:space-between}
  nav{overflow:visible}
  nav button{flex-direction:column;gap:3px;font-size:10px;padding:6px 0;min-width:0;flex:1 1 0;letter-spacing:-.1px}
  nav button span{max-width:100%;overflow:hidden;text-overflow:ellipsis}
  nav button svg{width:21px;height:21px}
  nav button.on{background:none;box-shadow:none}
  main{padding-bottom:84px !important}
  #toasts{bottom:78px !important}
}
main{padding:16px;max-width:1280px;margin:0 auto}
.tab{display:none}.tab.on{display:block}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px;margin-bottom:14px}
.card h2{font-size:13px;margin:0 0 10px;color:var(--muted);font-weight:600;text-transform:uppercase;letter-spacing:.6px;
  display:flex;align-items:center;gap:8px}
.card h2 .sp{flex:1}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end}
label{display:block;font-size:12px;color:var(--muted);margin-bottom:4px}
input,select{background:var(--bg);border:1px solid var(--line);border-radius:7px;padding:8px 10px;outline:none;width:100%}
input:focus,select:focus{border-color:var(--accent)}
input.num{font-family:var(--mono)}
.field{flex:1;min-width:140px}
.btn{background:var(--panel2);border:1px solid var(--line);border-radius:7px;padding:8px 14px;cursor:pointer;white-space:nowrap}
.btn:hover{border-color:#3a424e}.btn:disabled{opacity:.5;cursor:default}
.btn.primary{background:var(--accent);border-color:var(--accent);color:#fff}
.btn.buy{background:var(--green);border-color:var(--green);color:#06150e;font-weight:600}
.btn.sell{background:var(--red);border-color:var(--red);color:#1a0607;font-weight:600}
.btn.sm{padding:4px 9px;font-size:12px}
.btn.ghost{background:none}
.btn.wide{width:100%;margin-top:12px;padding:11px}
.grid-trade>*{min-width:0}
.grid-trade{display:grid;grid-template-columns:minmax(260px,1fr) minmax(300px,380px) minmax(260px,1fr);gap:14px}
.grid-2>*{min-width:0}
.grid-2{display:grid;grid-template-columns:minmax(0,1.4fr) minmax(300px,400px);gap:14px;align-items:start}
@media (max-width:1000px){.grid-trade{grid-template-columns:1fr 1fr}.grid-trade .book{grid-row:span 2}}
@media (max-width:760px){.grid-2{grid-template-columns:1fr}.grid-2 .swapcol{order:-1}}
@media (max-width:680px){.grid-trade{grid-template-columns:1fr}.grid-trade .form{order:-1}.grid-trade .book{grid-row:auto}
  main{padding:10px}}
.stats{display:flex;gap:22px;flex-wrap:wrap;font-family:var(--mono);font-size:13px}
.stats div small{display:block;font-family:system-ui,sans-serif;color:var(--muted);font-size:11px}
.stats .big{font-size:20px;font-weight:600}
table{width:100%;border-collapse:collapse;font-size:13px}
th{color:var(--muted);font-weight:500;text-align:left;font-size:11px;text-transform:uppercase;letter-spacing:.4px;
  padding:6px 8px;border-bottom:1px solid var(--line)}
td{padding:6px 8px;border-bottom:1px solid #1f242c;font-family:var(--mono);white-space:nowrap}
td.t{font-family:inherit}
th.r,td.r{text-align:right}
tr.click{cursor:pointer}tr.click:hover td{background:var(--panel2)}
tr.sel td{background:rgba(76,141,255,.12)}
.book table td{padding:2px 8px;border:0;position:relative}
.book .ask td:first-child{color:var(--red)}.book .bid td:first-child{color:var(--green)}
.book .bar{position:absolute;right:0;top:1px;bottom:1px;z-index:0;opacity:.9}
.book .ask .bar{background:var(--red-bg)}.book .bid .bar{background:var(--green-bg)}
.book td span{position:relative;z-index:1}
.book tr.hl td{background:rgba(242,184,75,.10)}
.spread{text-align:center;padding:6px;font-family:var(--mono);color:var(--muted);border-top:1px solid var(--line);
  border-bottom:1px solid var(--line);margin:4px 0}
.scroll{max-height:340px;overflow:auto}
.book table{table-layout:fixed}.book th:nth-child(1),.book td:nth-child(1){width:38%}
.book td{overflow:hidden;text-overflow:ellipsis}
.seg{display:flex;background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:3px;margin-bottom:12px}
.seg button{flex:1;border:0;background:none;padding:7px;border-radius:6px;cursor:pointer;color:var(--muted);font-weight:600}
.seg button.on.b{background:var(--green);color:#06150e}.seg button.on.s{background:var(--red);color:#1a0607}
.seg button.on.n{background:var(--panel2);color:var(--text)}
.seg.small{margin-bottom:10px}.seg.small button{padding:5px;font-size:12px}
.pct{display:flex;gap:6px;margin:8px 0}.pct button{flex:1}
.kv{display:flex;justify-content:space-between;gap:10px;font-size:12px;color:var(--muted);margin:4px 0}
.kv b{color:var(--text);font-family:var(--mono);font-weight:500;text-align:right}
.up{color:var(--green)}.down{color:var(--red)}.muted{color:var(--muted)}.warn{color:var(--warn)}
.empty{color:var(--muted);text-align:center;padding:18px;font-size:13px}
.note{font-size:12px;color:var(--muted);margin-top:8px}
.warnbox{border:1px solid rgba(242,184,75,.4);background:rgba(242,184,75,.08);color:#f5d394;border-radius:8px;padding:10px;font-size:13px}
.addr{font-family:var(--mono);background:var(--bg);border:1px solid var(--line);border-radius:7px;padding:10px;word-break:break-all;margin-top:8px}
.labelrow{display:flex;justify-content:space-between;align-items:center}
.labelrow .lnk{font-size:12px;color:var(--accent);cursor:pointer;background:none;border:0;padding:0}
.labelrow .lnk.on{color:var(--muted)}
#toasts{position:fixed;right:16px;bottom:16px;display:flex;flex-direction:column;gap:8px;z-index:60;max-width:min(420px,92vw)}
.toast{background:var(--panel2);border:1px solid var(--line);border-left:4px solid var(--accent);padding:10px 12px;border-radius:8px;
  box-shadow:0 6px 24px rgba(0,0,0,.4);font-size:13px}
.toast.err{border-left-color:var(--red)}.toast.ok{border-left-color:var(--green)}
.overlay{position:fixed;inset:0;background:rgba(0,0,0,.6);display:none;align-items:center;justify-content:center;z-index:40;padding:16px}
.overlay.on{display:flex}
.overlay .box{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:18px;width:min(440px,100%);max-height:92vh;overflow:auto}
.overlay h3{margin:0 0 10px;font-size:16px}
.overlay .acts{display:flex;gap:8px;justify-content:flex-end;margin-top:16px}
.check{display:flex;align-items:center;gap:8px;font-size:13px;color:var(--text);margin:8px 0}
.check input{width:auto}
.tag{font-size:11px;padding:2px 6px;border-radius:4px;background:var(--panel2);color:var(--muted);font-family:system-ui}
.live{font-size:11px;color:var(--muted);display:flex;gap:6px;align-items:center;cursor:pointer;text-transform:none;letter-spacing:0;margin:0}
.live input{width:auto}
.chips{display:flex;gap:6px;flex-wrap:wrap;margin-top:8px}
.chip{font-size:12px;padding:3px 9px;border-radius:12px;border:1px solid var(--line);background:var(--bg);cursor:pointer;font-family:var(--mono)}
.chip:hover{border-color:var(--accent)}
.qrwrap{display:flex;gap:16px;align-items:flex-start;flex-wrap:wrap;margin-top:10px}
.qr{background:#fff;border-radius:8px;padding:8px;line-height:0;flex:none}
.qr svg{width:190px;height:190px;display:block}
.qrinfo{flex:1;min-width:220px}
.inline{display:flex;gap:6px}.inline input{flex:1}
#scanVideo{width:100%;border-radius:8px;background:#000;display:block;max-height:60vh}
.bridgecards{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:10px}
.bcard{border:1px solid var(--line);border-radius:9px;padding:12px;cursor:pointer;background:var(--bg)}
.bcard:hover{border-color:#3a424e}.bcard.sel{border-color:var(--accent);background:rgba(76,141,255,.06)}
.bcard .t{font-weight:600;margin-bottom:6px}
.bcard .s{font-size:12px;color:var(--muted);font-family:var(--mono)}
.netb{font-size:10px;padding:1px 5px;border-radius:4px;background:var(--panel2);color:var(--muted);margin-left:4px;vertical-align:middle;font-weight:500}
.pairbtn{display:flex;align-items:center;gap:10px;background:var(--bg);border:1px solid var(--line);border-radius:9px;
  padding:7px 12px;cursor:pointer;min-width:190px;font-size:18px;font-weight:650;color:var(--text)}
.pairbtn:hover{border-color:var(--accent)}
.pairbtn .q{color:var(--muted);font-weight:500;font-size:15px}
.pairbtn svg{width:18px;height:18px;margin-left:auto;fill:none;stroke:var(--muted);stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.overlay .box.pk{width:min(560px,100%);padding:0;display:flex;flex-direction:column;height:min(640px,88vh);overflow:hidden}
.pkhead{display:flex;gap:8px;padding:12px 12px 8px}
.pkhead input{font-size:15px}
.pktabs{display:flex;gap:4px;padding:0 12px 8px;overflow-x:auto;flex:none;border-bottom:1px solid var(--line)}
.pktabs button{background:none;border:1px solid transparent;color:var(--muted);border-radius:7px;padding:5px 10px;cursor:pointer;
  font-weight:600;font-size:12.5px;white-space:nowrap}
.pktabs button:hover{color:var(--text)}
.pktabs button.on{color:var(--text);background:var(--panel2);border-color:var(--line)}
.pktabs .cnt{font-weight:400;color:var(--muted);font-size:11px;margin-left:4px}
.pkcols,.pkrow{display:grid;grid-template-columns:30px 1fr 1fr 1fr;align-items:center;gap:6px;padding:0 12px}
.pkcols{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.4px;padding-top:8px;padding-bottom:6px}
.pkcols .r,.pkrow .r{text-align:right}
.pklist{overflow-y:auto;flex:1}
.pkrow{padding-top:8px;padding-bottom:8px;cursor:pointer;border-bottom:1px solid #1d2229}
.pkrow:hover{background:var(--panel2)}
.pkrow.cur{background:rgba(76,141,255,.10)}
.pkrow .c b{font-size:14px}.pkrow .c span{color:var(--muted);font-size:12px;margin-left:3px}
.pkrow .r{font-family:var(--mono);font-size:13px}
.pkrow .v{color:var(--muted)}
.star{background:none;border:0;color:#5a6270;cursor:pointer;font-size:16px;padding:0;line-height:1}
.star.on{color:var(--warn)}
@media (max-width:680px){.overlay#picker{padding:0;align-items:stretch}.overlay .box.pk{height:100%;max-height:none;border-radius:0;width:100%}
  .pkcols,.pkrow{grid-template-columns:22px minmax(0,1fr) auto auto;gap:12px}.pkrow .r{font-size:12.5px}.pkrow .u{display:none}
  .pkrow .c span{display:none}.pairbtn{min-width:0;width:100%}}
.flip{display:flex;justify-content:center;margin:6px 0}
.flip button{border-radius:50%;width:34px;height:34px;padding:0}
/* ===== Trade page (Binance / Bybit style) ===== */
main{max-width:1640px}
.r{text-align:right}
.tbar{display:flex;align-items:center;gap:10px 22px;flex-wrap:wrap;background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:8px 14px;margin-bottom:10px}
.tbar .pairbtn{min-width:0;font-size:19px;padding:6px 10px;border-color:transparent;background:none}
.tbar .pairbtn:hover{border-color:var(--line);background:var(--bg)}
.star.big{font-size:20px;margin-left:-14px}
.tlast b{font:700 21px var(--mono);display:block;line-height:1.15}
.tlast small{color:var(--muted);font-size:11.5px;font-family:var(--mono)}
.tstats{display:flex;gap:6px 24px;flex-wrap:wrap}
.tstats small{display:block;color:var(--muted);font-size:11px;white-space:nowrap}
.tstats b{font:500 13px var(--mono);white-space:nowrap}
.tgrid{display:grid;grid-template-columns:310px minmax(0,1fr) 330px;grid-template-areas:"book mid side";gap:10px;align-items:start}
.tgrid .card{margin-bottom:10px;padding:10px 12px}
.tbook{grid-area:book}.tmid{grid-area:mid;min-width:0}.tside{grid-area:side;min-width:0}
.thd{display:flex;align-items:center;gap:8px;font-weight:600;font-size:13px;margin-bottom:8px;min-height:24px}
.thd .sp{flex:1}
/* order book */
.tbook{padding:10px 0 !important}
.tbook .thd,.tbook .bcols{padding:0 12px}
.bview{display:flex;gap:2px}
.bview button{background:none;border:1px solid transparent;color:var(--muted);border-radius:5px;padding:1px 6px;cursor:pointer;font-size:13px}
.bview button.on{border-color:var(--line);color:var(--text);background:var(--panel2)}
.bcols,.brow{display:grid;grid-template-columns:1.1fr 1fr 1fr;gap:4px}
.bcols{color:var(--muted);font-size:11px;padding-bottom:4px}
.bside{display:flex;flex-direction:column}
.bside.asks{justify-content:flex-end;min-height:calc(15 * 20px)}
.bside.bids{min-height:calc(15 * 20px)}
.brow{position:relative;height:20px;align-items:center;padding:0 12px;font:12px var(--mono);cursor:pointer;white-space:nowrap}
.brow:hover{background:var(--panel2)}
.brow .bar{position:absolute;top:1px;bottom:1px;right:0;z-index:0}
.brow span{position:relative;z-index:1;overflow:hidden;text-overflow:ellipsis}
.asks .brow span:first-of-type{color:var(--red)}.bids .brow span:first-of-type{color:var(--green)}
.asks .bar{background:var(--red-bg)}.bids .bar{background:var(--green-bg)}
.brow.hl{background:rgba(242,184,75,.14)}
.bmid{display:flex;align-items:baseline;gap:10px;padding:7px 12px;border-top:1px solid var(--line);border-bottom:1px solid var(--line);margin:3px 0}
.bmid b{font:700 17px var(--mono)}.bmid span{color:var(--muted);font-size:11px;margin-left:auto}
.tgrid[data-bv="bids"] .bside.asks,.tgrid[data-bv="asks"] .bside.bids{display:none}
.tgrid[data-bv="bids"] .bside.bids,.tgrid[data-bv="asks"] .bside.asks{min-height:calc(32 * 20px)}
/* chart */
.cranges{display:flex;gap:2px;margin-left:6px}
.cranges button{background:none;border:0;color:var(--muted);padding:3px 8px;border-radius:5px;cursor:pointer;font-size:12px;font-weight:600}
.cranges button.on{color:var(--text);background:var(--panel2)}
#chartInfo{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0;flex:1 1 0;text-align:right}
#chartInfo b{font-weight:500;color:var(--text);font-family:var(--mono)}
.cwrap{position:relative;height:360px;touch-action:pan-y}
.cwrap canvas{display:block;width:100%;height:100%}
.cmsg{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;color:var(--muted);font-size:13px}
/* order form */
.ftabs{display:flex;align-items:center;gap:2px;border-bottom:1px solid var(--line);margin:-2px 0 12px}
.ftabs button[data-ot]{background:none;border:0;color:var(--muted);padding:7px 10px;cursor:pointer;font-weight:600;border-bottom:2px solid transparent;margin-bottom:-1px}
.ftabs button[data-ot].on{color:var(--text);border-bottom-color:var(--warn)}
.ftabs .sp{flex:1}
.fside{display:none;background:var(--bg);border:1px solid var(--line);border-radius:7px;padding:2px}
.fside button{border:0;background:none;color:var(--muted);font-weight:650;padding:5px 14px;border-radius:5px;cursor:pointer}
.fside button.on.b{background:var(--green);color:#06150e}.fside button.on.s{background:var(--red);color:#1a0607}
.fcols{display:grid;grid-template-columns:1fr 1fr;gap:26px}
.fcol{min-width:0}
.favail{display:flex;justify-content:space-between;font-size:12px;color:var(--muted);margin-bottom:8px}
.favail b{color:var(--text);font-family:var(--mono);font-weight:500}
.ig{display:flex;align-items:center;background:var(--bg);border:1px solid var(--line);border-radius:7px;margin-bottom:8px;height:38px;padding:0 10px;gap:8px}
.ig:focus-within{border-color:var(--warn)}
.ig label{margin:0;font-size:12.5px;color:var(--muted);white-space:nowrap}
.ig input{border:0;background:none;padding:0;text-align:right;flex:1;min-width:0;height:100%;font-size:14px}
.ig .u{font-size:12.5px;color:var(--text);white-space:nowrap}
.livebtn{border:1px solid var(--line);background:none;color:var(--muted);font-size:10px;font-weight:700;border-radius:4px;padding:2px 5px;cursor:pointer;letter-spacing:.3px}
.livebtn.on{color:#06150e;background:var(--green);border-color:var(--green)}
.sl{margin:2px 0 10px}
.slider{-webkit-appearance:none;appearance:none;width:100%;height:4px;background:var(--line);border-radius:2px;border:0;padding:0;outline:none}
.slider::-webkit-slider-thumb{-webkit-appearance:none;width:15px;height:15px;border-radius:50%;background:var(--text);border:3px solid var(--panel);box-shadow:0 0 0 1px var(--line);cursor:pointer}
.slider::-moz-range-thumb{width:12px;height:12px;border-radius:50%;background:var(--text);border:2px solid var(--panel);cursor:pointer}
.marks{display:flex;justify-content:space-between;margin-top:5px}
.marks button{background:none;border:0;color:var(--muted);font-size:11px;cursor:pointer;padding:2px 0}
.marks button:hover{color:var(--text)}
.fcol .btn.wide{margin-top:10px;padding:10px;font-size:14px}
.iprev{min-height:20px;margin:4px 0}
.tform .note{margin-top:10px}
/* side: markets + trades */
.tmkts{display:flex;flex-direction:column;height:430px}
.tmkts .mksearch{margin-bottom:6px;padding:6px 10px}
.ttrades{display:flex;flex-direction:column}
.tcols,.trow{display:grid;grid-template-columns:1.1fr 1fr .8fr;gap:4px}
.tcols{color:var(--muted);font-size:11px;padding-bottom:4px}
.tlist{height:300px;overflow-y:auto}
.trow{font:12px var(--mono);height:20px;align-items:center}
/* market lists */
.mktabs{display:flex;gap:2px;overflow-x:auto;flex:none;padding-bottom:6px;border-bottom:1px solid var(--line);scrollbar-width:none}
.mktabs::-webkit-scrollbar{display:none}
.mktabs button{background:none;border:0;color:var(--muted);padding:4px 7px;cursor:pointer;font-weight:650;font-size:12px;border-radius:5px;white-space:nowrap}
.mktabs button.on{color:var(--warn)}
.mktabs button.ext{color:#5fb0ff}
.mklist{overflow-y:auto;flex:1;min-height:0}
.mkcols,.mkrow{display:grid;grid-template-columns:20px minmax(0,1.3fr) 1fr .8fr;gap:6px;align-items:center}
.mklist.big .mkcols,.mklist.big .mkrow{grid-template-columns:26px minmax(0,1.3fr) 1fr 1fr 1fr .9fr}
.mkcols{font-size:11px;color:var(--muted);padding:6px 4px 4px;position:sticky;top:0;background:var(--panel);z-index:1}
.mkrow{font-size:12.5px;padding:4px;cursor:pointer;border-radius:4px}
.mkrow:hover{background:var(--panel2)}
.mkrow.cur{background:rgba(242,184,75,.08)}
.mkrow .c{overflow:hidden;white-space:nowrap;text-overflow:ellipsis}
.mkrow .c b{font-weight:600}.mkrow .c span{color:var(--muted);font-size:11px}
.mkrow .r{font-family:var(--mono)}.mkrow .v{color:var(--muted)}
.mklist.big .mkrow{padding:9px 6px;font-size:13.5px}
.mkmore{display:block;width:100%;margin:8px 0;background:none;border:1px dashed var(--line);border-radius:6px;color:var(--muted);padding:7px;cursor:pointer;font-size:12px}
.mkpage{display:flex;flex-direction:column;height:calc(100vh - 130px);min-height:420px}
.mkhead{display:flex;align-items:center;gap:14px;margin-bottom:10px}
.mkhead h2{font-size:18px;text-transform:none;letter-spacing:0;color:var(--text)}
.mkhead .mksearch{max-width:320px}
.overlay .box.pk{padding:12px}
.overlay .box.pk .mktabs{margin-top:8px}
/* orders panel */
.otabs{display:flex;align-items:center;gap:2px;border-bottom:1px solid var(--line);margin:-2px 0 10px;flex-wrap:wrap}
.otabs button[data-ot]{background:none;border:0;color:var(--muted);padding:8px 10px;cursor:pointer;font-weight:600;border-bottom:2px solid transparent;margin-bottom:-1px;white-space:nowrap}
.otabs button[data-ot].on{color:var(--text);border-bottom-color:var(--warn)}
.otabs button[data-wh]{background:none;border:0;color:var(--muted);padding:8px 10px;cursor:pointer;font-weight:600;border-bottom:2px solid transparent;margin-bottom:-1px;white-space:nowrap}
.otabs button[data-wh].on{color:var(--text);border-bottom-color:var(--warn)}
a.btn{color:var(--text);text-decoration:none;display:inline-block}
.otabs .sp{flex:1}
.otabs .cnt{color:var(--muted);font-weight:500}
.ofil{display:flex;gap:6px;align-items:center;padding:4px 0}
.ofil select{width:auto;padding:4px 8px;font-size:12px}
.ofdates{display:flex;align-items:center;gap:4px}.ofdates input{width:auto;padding:3px 6px;font-size:12px;color-scheme:dark}
@media (max-width:759px){.ofil{flex-wrap:wrap}#wdOn .field{max-width:none !important;flex-basis:100%}}
.oscroll{overflow-x:auto}
.osum{font-size:12.5px;color:var(--muted);margin-bottom:8px}
.osum b{font-family:var(--mono);font-weight:500;color:var(--text)}
.plink{color:var(--text);cursor:pointer;text-decoration:none;border-bottom:1px dotted var(--muted)}
.mseg{display:none}

/* tablet: market list moves into the pair picker */
@media (max-width:1199px){
  .tgrid{grid-template-columns:290px minmax(0,1fr);grid-template-areas:"book mid" "side mid"}
  .tmkts{display:none !important}
  .tlist{height:260px}
}
/* phone: like the Binance / Bybit apps */
@media (max-width:759px){
  .tbar{padding:8px 10px;gap:6px 14px;border-radius:0;margin:-10px -10px 8px;border-left:0;border-right:0}
  .tbar .pairbtn{font-size:17px;padding:4px 6px;width:auto !important}
  .star.big{margin-left:-6px}
  .tlast{margin-left:auto;text-align:right}.tlast b{font-size:18px}
  .tstats{width:100%;gap:14px;overflow-x:auto;flex-wrap:nowrap;scrollbar-width:none}
  .tstats::-webkit-scrollbar{display:none}
  .mseg{display:flex;gap:4px;margin-bottom:8px}
  .mseg button{flex:1;background:var(--panel);border:1px solid var(--line);color:var(--muted);border-radius:7px;padding:7px;font-weight:650;cursor:pointer}
  .mseg button.on{color:var(--text);border-color:var(--warn)}
  .tgrid{grid-template-columns:minmax(0,1.12fr) minmax(0,.88fr);gap:8px;grid-template-areas:"form book"}
  .tmid,.tside{display:contents}
  .tform{grid-area:form}.tchart{grid-area:chart}.ttrades{grid-area:trades}
  .tgrid .card{margin-bottom:0}
  .tgrid[data-mv="trade"] .tchart,.tgrid[data-mv="trade"] .ttrades{display:none}
  .tgrid[data-mv="chart"]{grid-template-columns:minmax(0,1fr);grid-template-areas:"chart"}
  .tchart .thd{flex-wrap:wrap}.tchart #chartInfo{flex-basis:100%;text-align:left;order:3}
  .tgrid[data-mv="chart"] .tbook,.tgrid[data-mv="chart"] .tform,.tgrid[data-mv="chart"] .ttrades{display:none}
  .tgrid[data-mv="trades"]{grid-template-columns:minmax(0,1fr);grid-template-areas:"trades"}
  .tgrid[data-mv="trades"] .tbook,.tgrid[data-mv="trades"] .tform,.tgrid[data-mv="trades"] .tchart{display:none}
  .tlist{height:60vh}
  .cwrap{height:52vh}
  .tform{padding:10px !important}
  .ftabs{flex-wrap:wrap;gap:0}
  .ftabs button[data-ot]{padding:6px 7px;font-size:12.5px}
  .ftabs .tag{display:none}
  .ftabs .sp{display:none}
  .fside{display:flex;width:100%;margin:6px 0 2px}.fside button{flex:1}
  .fcols{grid-template-columns:1fr}
  .fcols[data-show="buy"] .fcol[data-side="sell"],.fcols[data-show="sell"] .fcol[data-side="buy"]{display:none}
  .ig{height:36px;padding:0 8px;gap:5px}.ig label{display:none}.ig input{font-size:13px;text-align:left}.ig .u{font-size:11px;color:var(--muted)}
  .livebtn{padding:2px 3px;font-size:9px}
  .tform .note{display:none}
  .tbook{padding:8px 0 !important}
  .tbook .thd{padding:0 8px;font-size:12px}
  .bcols,.brow{grid-template-columns:1fr 1fr;padding:0 8px}
  .bcols .bt,.brow .bt{display:none}
  .brow{height:21px;font-size:11px}
  .bside.asks,.bside.bids{min-height:calc(8 * 21px)}
  .tgrid[data-bv="bids"] .bside.bids,.tgrid[data-bv="asks"] .bside.asks{min-height:calc(18 * 21px)}
  .bmid{padding:6px 8px}.bmid b{font-size:15px}.bmid span{display:none}
  .tbottom{margin-top:8px}
  .otabs button[data-ot]{padding:7px 7px;font-size:12.5px}
  .ofil{width:100%}
  .mklist.big .mkcols,.mklist.big .mkrow{grid-template-columns:22px minmax(0,1.2fr) 1fr .8fr}
  .mklist.big .mkcols span:nth-child(4),.mklist.big .mkcols span:nth-child(5),.mklist.big .mkrow > div:nth-of-type(3),.mklist.big .mkrow > div:nth-of-type(4){display:none}
  .mkpage{height:calc(100vh - 150px);border-radius:0;margin:-10px -10px 0;border-left:0;border-right:0}
  .mkhead{flex-wrap:wrap}
}
/* bot */
.botgrid{grid-template-columns:minmax(0,1.5fr) minmax(300px,420px)}
.bstep{display:flex;gap:12px;margin-bottom:16px}
.bnum{width:24px;height:24px;border-radius:50%;background:var(--panel2);display:flex;align-items:center;justify-content:center;font-weight:700;font-size:12px;color:var(--warn);flex:none;margin-top:1px}
.bbody{flex:1;min-width:0}
#botPool{max-width:460px}
#botSpotPick .pairbtn{margin-top:2px}
#botDir{max-width:460px;margin-bottom:0}
.bottbl input.bpct{width:62px;padding:4px 6px;text-align:right}
.bottbl tr.off td{opacity:.45}
.bottbl .bnote{font-size:12px;white-space:normal;min-width:120px}
.bottbl .btot td{border-top:1px solid var(--line);border-bottom:0}
#botLog td{white-space:normal}
.waddr{font-family:var(--mono);font-size:11.5px;margin-right:4px}
@media (max-width:760px){.botgrid{grid-template-columns:minmax(0,1fr)}.botgrid .swapcol{order:0}#tab-bot .ig label{display:block}.bstep{gap:8px}}
</style>
</head>
<body>
<header>
  <div class="brand">
    <div class="logo"><svg viewBox="0 0 40 40" aria-hidden="true"><defs><linearGradient id="kmg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#2fe39a"/><stop offset="1" stop-color="#1b8fe0"/></linearGradient></defs><rect width="40" height="40" rx="11" fill="url(#kmg)"/><circle cx="20" cy="20" r="12.6" fill="none" stroke="#06231a" stroke-opacity=".28" stroke-width="2.2"/><path d="M15.2 12.5v15M15.2 20.6l8.3-8.1M18.4 17.9l5.8 9.6" fill="none" stroke="#06231a" stroke-width="3.3" stroke-linecap="round" stroke-linejoin="round"/><circle cx="28.6" cy="11.4" r="2.1" fill="#fff" fill-opacity=".85"/></svg></div>
    <div class="bname"><b>Kash Moni</b> <span>Yobit</span><small>v__VERSION__</small></div>
  </div>
  <div class="hright">
    <div id="conn"><span class="dot" id="conndot"></span><span id="conntext">connecting…</span></div>
    <select id="profSel" title="Switch API key" style="display:none"></select>
  </div>
  <nav id="nav">
    <button data-tab="markets"><svg viewBox="0 0 24 24"><path d="M5 20V11M12 20V4M19 20v-7"/></svg><span>Markets</span></button>
    <button data-tab="trade" class="on"><svg viewBox="0 0 24 24"><path d="M4 4v16h16"/><path d="M8 15l3.5-4 3 2.5L20 7"/></svg><span>Trade</span></button>
    <button data-tab="defi"><svg viewBox="0 0 24 24"><path d="M12 3.5c3.2 4.2 6 7.2 6 10.7a6 6 0 0 1-12 0c0-3.5 2.8-6.5 6-10.7z"/><path d="M9.5 15a2.5 2.5 0 0 0 2.5 2.5"/></svg><span>DeFi</span></button>
    <button data-tab="bridge"><svg viewBox="0 0 24 24"><path d="M3 16.5h18"/><path d="M5 16.5V13a7 7 0 0 1 14 0v3.5"/><path d="M9 16.5v-3M15 16.5v-3M12 16.5v-4"/></svg><span>Bridge</span></button>
    <button data-tab="orders"><svg viewBox="0 0 24 24"><path d="M9 6h11M9 12h11M9 18h11"/><path d="M4 6h.01M4 12h.01M4 18h.01" stroke-width="3"/></svg><span>Orders</span></button>
    <button data-tab="bot"><svg viewBox="0 0 24 24"><rect x="4.5" y="8" width="15" height="11" rx="3"/><path d="M12 4.5V8M9.5 13h.01M14.5 13h.01" stroke-width="2.4"/><path d="M2.5 13v2M21.5 13v2"/></svg><span>Bot</span></button>
    <button data-tab="wallet"><svg viewBox="0 0 24 24"><rect x="3" y="6.5" width="18" height="13" rx="2.5"/><path d="M6 6.5l9-3 1 3"/><path d="M16 13h2.5"/></svg><span>Wallet</span></button>
    <button data-tab="settings"><svg viewBox="0 0 24 24"><path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/></svg><span>Settings</span></button>
  </nav>
</header>

<main>
<datalist id="pairlist"></datalist>
<datalist id="coinlist"></datalist>

<!-- MARKETS -->
<section class="tab" id="tab-markets">
  <div class="card mkpage">
    <div class="mkhead">
      <h2 style="margin:0">Markets</h2>
      <input class="mksearch" data-mk="page" placeholder="Search coin, e.g. doge" autocomplete="off" spellcheck="false">
    </div>
    <div class="mktabs" data-mk="page"></div>
    <div class="mklist big" data-mk="page"><div class="empty">Loading markets…</div></div>
  </div>
</section>

<!-- TRADE -->
<section class="tab on" id="tab-trade">
  <div class="tbar">
    <button class="pairbtn" id="pairBtn" title="Choose a market"><span id="pairBtnTxt">Choose a pair</span><svg viewBox="0 0 24 24"><path d="M6 9l6 6 6-6"/></svg></button>
    <input type="hidden" id="pair">
    <button class="star big" id="favBtn" title="Add to favourites">☆</button>
    <div class="tlast"><b id="tLast">–</b><small id="tLastSub"></small></div>
    <div class="tstats">
      <div><small>24h Change</small><b id="tChg">–</b></div>
      <div><small>24h High</small><b id="tHigh">–</b></div>
      <div><small>24h Low</small><b id="tLow">–</b></div>
      <div><small id="tVolBL">24h Vol</small><b id="tVolB">–</b></div>
      <div><small id="tVolQL">24h Vol</small><b id="tVolQ">–</b></div>
    </div>
  </div>

  <div class="mseg" id="mseg">
    <button data-v="trade" class="on">Trade</button><button data-v="chart">Chart</button><button data-v="trades">Trades</button>
  </div>

  <div class="tgrid" id="tgrid">
    <!-- order book -->
    <div class="card tbook">
      <div class="thd"><span>Order Book</span><span class="sp"></span>
        <div class="bview"><button data-bv="both" class="on" title="Both">◧</button><button data-bv="bids" title="Buy orders">▤</button><button data-bv="asks" title="Sell orders">▥</button></div>
      </div>
      <div class="bcols"><span id="bcP">Price</span><span class="r" id="bcA">Amount</span><span class="r bt" id="bcT">Total</span></div>
      <div class="bside asks" id="asks"></div>
      <div class="bmid" id="bmid"><b id="bLast">–</b><span id="bSpread"></span></div>
      <div class="bside bids" id="bids"></div>
    </div>

    <!-- chart + form -->
    <div class="tmid">
      <div class="card tchart">
        <div class="thd"><span>Chart</span>
          <div class="cranges" id="cranges">
            <button data-m="12">12H</button><button data-m="24" class="on">24H</button><button data-m="168">7D</button><button data-m="744">1M</button><button data-m="4464">6M</button>
          </div>
          <span class="muted" id="chartInfo" style="font-size:11.5px"></span>
        </div>
        <div class="cwrap" id="cwrap"><canvas id="chart"></canvas><div class="cmsg" id="cmsg">Pick a pair</div></div>
      </div>

      <div class="card tform">
        <div class="ftabs">
          <button data-ot="limit" class="on">Limit</button>
          <button data-ot="market">Instant fill <span class="tag">YoBit</span></button>
          <span class="sp"></span>
          <div class="fside" id="fside"><button data-s="buy" class="on b">Buy</button><button data-s="sell" class="s">Sell</button></div>
        </div>
        <div class="fcols" id="fcols"></div>
        <div class="note" id="fnote"></div>
      </div>
    </div>

    <!-- markets + trades -->
    <div class="tside">
      <div class="card tmkts">
        <input class="mksearch" data-mk="side" placeholder="Search" autocomplete="off" spellcheck="false">
        <div class="mktabs" data-mk="side"></div>
        <div class="mklist" data-mk="side"><div class="empty">Loading…</div></div>
      </div>
      <div class="card ttrades">
        <div class="thd"><span>Market Trades</span></div>
        <div class="tcols"><span>Price</span><span class="r">Amount</span><span class="r">Time</span></div>
        <div id="mtrades" class="tlist"></div>
      </div>
    </div>
  </div>

  <div class="card tbottom" id="ordersTrade"></div>
</section>

<!-- ORDERS -->
<section class="tab" id="tab-orders">
  <div class="card" id="ordersPage"></div>
</section>

<!-- DEFI -->
<section class="tab" id="tab-defi">
  <div class="grid-2">
    <div class="card">
      <h2>DeFi pools <span class="sp"></span><button class="btn sm" id="defiRefresh">Refresh</button></h2>
      <div class="row" style="margin-bottom:10px"><div class="field" style="max-width:260px">
        <input id="defiFilter" placeholder="Search pools… e.g. btc"></div></div>
      <div id="defiTable" class="scroll" style="max-height:620px"><div class="empty">Loading…</div></div>
    </div>
    <div class="swapcol"><div class="card" id="defiSwap"></div></div>
  </div>
</section>

<!-- BRIDGE -->
<section class="tab" id="tab-bridge">
  <div class="grid-2">
    <div class="card">
      <h2>Bridge <span class="sp"></span><button class="btn sm" id="bridgeRefresh">Refresh</button></h2>
      <div class="note" style="margin:0 0 12px">Move a coin between networks or wrapped versions (for example USDT ERC20 → TRC20)
        using YoBit's bridge pools.</div>
      <div id="bridgeCards" class="bridgecards"><div class="empty">Loading…</div></div>
    </div>
    <div class="swapcol"><div class="card" id="bridgeSwap"></div></div>
  </div>
</section>

<!-- BOT -->
<section class="tab" id="tab-bot">
  <div class="grid-2 botgrid">
    <div class="card">
      <h2>Multi-key bot</h2>
      <div class="bstep"><div class="bnum">1</div><div class="bbody">
        <label>What to trade</label>
        <div class="seg small" id="botKind"><button data-k="spot" class="n">Spot · Instant fill</button><button data-k="defi" class="n">DeFi / Bridge</button><button data-k="wd" class="n">Batch withdraw</button></div>
        <div id="botSpotPick"><button class="pairbtn" id="botPairBtn"><span id="botPairTxt">Choose a pair</span><svg viewBox="0 0 24 24"><path d="M6 9l6 6 6-6"/></svg></button></div>
        <div id="botPoolPick" style="display:none"><select id="botPool"></select></div>
        <div id="botCoinPick" style="display:none"><input id="botCoin" list="coinlist" placeholder="Coin to withdraw, e.g. USDTTRC20" spellcheck="false" autocomplete="off" style="max-width:320px"></div>
      </div></div>
      <div class="bstep" id="botStepDir"><div class="bnum">2</div><div class="bbody">
        <label>Direction</label>
        <div class="seg" id="botDir"></div>
      </div></div>
      <div class="bstep"><div class="bnum">3</div><div class="bbody">
        <label id="botPctLbl">How much of each account's balance</label>
        <div class="row" style="align-items:center">
          <div class="ig" style="max-width:150px;margin:0"><input class="num" id="botPct" inputmode="decimal"><span class="u">%</span></div>
          <div class="pct" style="margin:0;flex:1;min-width:200px">
            <button class="btn sm" data-bp="25">25%</button><button class="btn sm" data-bp="50">50%</button><button class="btn sm" data-bp="75">75%</button><button class="btn sm" data-bp="100">100%</button>
          </div>
        </div>
        <div class="row" id="botSlipRow" style="margin-top:8px;align-items:center">
          <div class="ig" style="max-width:220px;margin:0"><label>Max price move</label><input class="num" id="botSlip" inputmode="decimal"><span class="u">%</span></div>
          <span class="note" style="margin:0">Each key stops before paying more than this above the best price.</span>
        </div>
      </div></div>
      <div class="bstep"><div class="bnum">4</div><div class="bbody">
        <div class="labelrow"><label>API keys</label><button class="lnk" id="botReload">↻ Refresh balances</button></div>
        <div id="botKeys"></div>
      </div></div>
      <div class="row" style="margin-top:6px">
        <button class="btn primary" id="botRun" style="padding:11px 18px">Run</button>
        <button class="btn" id="botStop" style="display:none">Stop after current key</button>
      </div>
      <div class="note" id="botFootNote">Orders go out one key after another. Before each key, the bot reads the order book again, so a key that comes later never pays more than your max price move. Anything left unfilled is cancelled straight away.</div>
    </div>
    <div class="swapcol"><div class="card">
      <h2>Results <span class="sp"></span><span class="muted" id="botWhen" style="text-transform:none;letter-spacing:0;font-weight:400"></span></h2>
      <div id="botLog"><div class="empty">Results appear here when the bot runs.</div></div>
    </div></div>
  </div>
</section>

<!-- WALLET -->
<section class="tab" id="tab-wallet">
  <div class="card">
    <h2>Assets <span class="sp"></span>
      <label class="live"><input type="checkbox" id="hideZero" checked> hide zero</label>
      <button class="btn sm" id="refreshBal">Refresh</button></h2>
    <div class="row" style="margin-bottom:10px"><div class="field" style="max-width:240px">
      <input id="balFilter" placeholder="Filter coin…"></div></div>
    <div id="balTable"><div class="empty">Press Refresh</div></div>
    <div class="note" id="keyRights"></div>
  </div>
  <div class="card">
    <h2>Deposit</h2>
    <div class="row">
      <div class="field" style="max-width:220px"><label>Coin</label>
        <input id="depCoin" list="coinlist" placeholder="Pick or type, e.g. BTC" spellcheck="false" autocomplete="off"></div>
      <label class="check" style="margin-bottom:9px"><input type="checkbox" id="depNew"> new address</label>
      <button class="btn primary" id="getDep">Get address</button>
    </div>
    <div id="depOut"></div>
    <div class="note">Needs the <b>deposits</b> permission on your API key.</div>
  </div>
  <div class="card" id="wdCard">
    <h2>Withdraw</h2>
    <div id="wdOff" class="warnbox">Withdrawals are switched off. You can turn them on in Settings, but it's safest to
      leave them off and keep the <b>withdrawals</b> permission disabled on your API key.</div>
    <div id="wdOn" style="display:none">
      <div class="row">
        <div class="field" style="max-width:200px"><label>Coin</label>
          <input id="wdCoin" list="coinlist" placeholder="e.g. BTC" spellcheck="false" autocomplete="off"></div>
        <div class="field" style="max-width:300px"><label>Amount <span class="muted" id="wdAvail"></span></label>
          <div class="inline"><input class="num" id="wdAmt" inputmode="decimal" autocomplete="off"><button class="btn" id="wdMax" title="Withdraw everything (fee included)">Max</button></div></div>
      </div>
      <div style="margin-top:10px"><label>Destination address</label>
        <div class="inline"><input class="num" id="wdAddr" spellcheck="false" autocomplete="off">
          <button class="btn" id="scanAddr" title="Scan a QR code">⌗ Scan</button></div></div>
      <div style="margin-top:10px"><label>Type or paste the address again</label>
        <input class="num" id="wdAddr2" spellcheck="false" autocomplete="off"></div>
      <div id="wdCalc" style="margin-top:10px;max-width:520px"></div>
      <button class="btn sell" id="wdBtn" style="margin-top:12px">Withdraw…</button>
      <div class="note">Double-check the network and address. Crypto withdrawals can't be reversed.</div>
    </div>
  </div>
  <div class="card">
    <h2>History <span class="sp"></span><a class="btn sm" id="ybHist" target="_blank" rel="noopener" style="text-transform:none;letter-spacing:0">Full history on YoBit ↗</a></h2>
    <div class="otabs" id="whTabs" style="margin-top:0"><button data-wh="wd" class="on">Withdrawals</button><button data-wh="swap">DeFi &amp; Bridge swaps</button><button data-wh="dep">Deposits</button></div>
    <div id="whBody"></div>
  </div>
</section>

<!-- SETTINGS -->
<section class="tab" id="tab-settings">
  <div class="card">
    <h2>Connection</h2>
    <div class="row">
      <div class="field" style="max-width:280px"><label>YoBit domain</label>
        <select id="base"></select></div>
      <div class="field" style="max-width:280px;display:none" id="customWrap"><label>Custom domain</label>
        <input id="customBase" placeholder="https://…"></div>
      <button class="btn" id="saveBase">Save</button>
      <button class="btn" id="testConn">Test connection</button>
    </div>
    <div class="note">If one domain is blocked on your network, switch to the other.</div>
  </div>
  <div class="card">
    <h2>API keys</h2>
    <div id="profList"><div class="empty">No keys saved yet</div></div>
    <h2 style="margin-top:18px">Add a key / update a key</h2>
    <div class="row">
      <div class="field" style="max-width:220px"><label>Name</label><input id="profName" maxlength="40" placeholder="e.g. Main" autocomplete="off"></div>
      <div class="field"><label>API key</label><input class="num" id="apiKey" autocomplete="off" spellcheck="false" placeholder="leave empty to keep current"></div>
    </div>
    <div class="row" style="margin-top:10px">
      <div class="field"><label>API secret</label><input class="num" id="apiSecret" type="password" autocomplete="off" spellcheck="false" placeholder="leave empty to keep current"></div>
    </div>
    <label class="check"><input type="checkbox" id="saveSecret"> Remember secrets on this computer
      <span class="muted">(otherwise you re-enter them each time you start the app)</span></label>
    <div class="row">
      <button class="btn primary" id="saveKeys">Save key</button>
      <button class="btn ghost" id="newKeyForm">+ New key</button>
    </div>
    <div class="note">Using a name that already exists updates that key; a new name adds another key. Each key keeps its own
      nonce counter. Create keys on YoBit under <b>API keys</b> and give each only the rights it needs:
      <b>info</b> to view, <b>trade</b> to place/cancel orders and swap, <b>deposits</b> for addresses.
      Leave <b>withdrawals</b> off unless you really need it.</div>
  </div>
  <div class="card">
    <h2>Withdrawals</h2>
    <label class="check"><input type="checkbox" id="wdEnable"> Show the withdraw form in the Wallet tab</label>
    <div class="note">Your key also needs the <b>withdrawals</b> permission for this to work.</div>
  </div>
  <div class="card">
    <h2>About</h2>
    <div class="note" id="about" style="margin:0"></div>
  </div>
</section>
</main>

<div class="overlay" id="modal"><div class="box"><h3 id="mTitle"></h3><div id="mBody"></div>
  <div class="acts"><button class="btn" id="mNo">Cancel</button><button class="btn primary" id="mYes">Confirm</button></div></div></div>

<div class="overlay" id="scanner"><div class="box">
  <h3>Scan address QR code</h3>
  <video id="scanVideo" playsinline muted></video>
  <div class="note" id="scanMsg">Point the camera at the QR code.</div>
  <div class="acts" style="justify-content:space-between">
    <label class="btn" style="margin:0;color:var(--text);font-size:14px">From image…
      <input type="file" id="scanFile" accept="image/*" style="display:none"></label>
    <button class="btn" id="scanClose">Close</button>
  </div>
</div></div>
<div class="overlay" id="picker"><div class="box pk">
  <div class="pkhead">
    <input class="mksearch" data-mk="picker" placeholder="Search coin, e.g. doge" autocomplete="off" spellcheck="false">
    <button class="btn" id="pkClose">✕</button>
  </div>
  <div class="mktabs" data-mk="picker"></div>
  <div class="mklist" data-mk="picker"></div>
</div></div>
<div id="toasts"></div>

<script src="/lib/qrgen.js"></script>
<script>
"use strict";
const TOKEN = "__TOKEN__";
const $ = (id) => document.getElementById(id);
const S = { status:null, pairs:{}, pair:"", side:"buy", mode:"limit", funds:{}, fundsAll:{}, book:null,
  liveTimer:null, priceAuto:true, pools:{}, coins:[] };

// ---------- helpers ----------
async function call(path, body){
  let r;
  try{
    r = await fetch(path, {method:"POST", headers:{"Content-Type":"application/json","X-Desk-Token":TOKEN},
      body: JSON.stringify(body||{})});
  }catch(e){ throw new Error("The Kash Moni Yobit program isn't running. Start it again and reload."); }
  let j; try{ j = await r.json(); }catch(e){ throw new Error("Bad reply from local server"); }
  if(!j.ok) throw new Error(j.error || "Error");
  return j.data;
}
const pub = (method, pairs, limit) => call("/api/public", {method, pairs, limit});
const priv = (method, params) => call("/api/private", {method, params});

function esc(s){ return String(s==null?"":s).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }
function num(x){ const n = Number(x); return isFinite(n) ? n : 0; }
function fmt(x, dp){
  if(x===undefined||x===null||x==="") return "–";
  const n = Number(x); if(!isFinite(n)) return esc(x);
  dp = dp==null ? 8 : dp;
  let s = n.toFixed(dp);
  if(s.indexOf(".")>=0) s = s.replace(/0+$/,"").replace(/\.$/,"");
  return s;
}
function fmtVol(x){ const n=num(x); if(n>=1e6) return (n/1e6).toFixed(2)+"M"; if(n>=1e3) return (n/1e3).toFixed(2)+"K"; return fmt(n,4); }
function floorTo(n, dp){ const f = Math.pow(10, dp); return Math.floor(n*f + 1e-9)/f; }
function ts(t){ if(!t) return "–"; const d = new Date(Number(t)*1000);
  const p = (v)=>String(v).padStart(2,"0");
  return d.getFullYear()+"-"+p(d.getMonth()+1)+"-"+p(d.getDate())+" "+p(d.getHours())+":"+p(d.getMinutes())+":"+p(d.getSeconds()); }
function toast(msg, kind){
  const el = document.createElement("div"); el.className = "toast "+(kind||""); el.textContent = msg;
  $("toasts").appendChild(el); setTimeout(()=>el.remove(), kind==="err"?8000:5000);
}
function confirmBox(title, html, yesLabel, yesClass){
  return new Promise(res=>{
    $("mTitle").textContent = title; $("mBody").innerHTML = html;
    const y = $("mYes"); y.textContent = yesLabel||"Confirm"; y.className = "btn "+(yesClass||"primary");
    $("modal").classList.add("on");
    const done = (v)=>{ $("modal").classList.remove("on"); y.onclick=null; $("mNo").onclick=null; res(v); };
    y.onclick = ()=>done(true); $("mNo").onclick = ()=>done(false);
  });
}
function store(k, v){ try{ localStorage.setItem("yd_"+k, v); }catch(e){} }
function load(k){ try{ return localStorage.getItem("yd_"+k); }catch(e){ return null; } }
function splitPair(p){ const i = p.indexOf("_"); return [p.slice(0,i), p.slice(i+1)]; }
function setConn(ok, text){ $("conndot").className = "dot "+(ok===true?"ok":ok===false?"bad":""); $("conntext").textContent = text; }
function kv(k, v, cls){ return "<div class='kv'><span>"+k+"</span><b"+(cls?" class='"+cls+"'":"")+">"+v+"</b></div>"; }
const NET_RE = /erc20|trc20|bep20|bsc/i;
function coinLabel(c, algo){
  const up = String(c).toUpperCase();
  const net = algo && NET_RE.test(algo) ? algo.toUpperCase() : "";
  const name = net && up.length > net.length && up.endsWith(net) ? up.slice(0, -net.length) : up;
  return esc(name) + (net ? "<span class='netb'>"+esc(net)+"</span>" : "");
}

// ---------- tabs ----------
document.querySelectorAll("#nav button").forEach(b=>b.addEventListener("click", ()=>showTab(b.dataset.tab)));
function showTab(name){
  document.querySelectorAll("#nav button").forEach(b=>b.classList.toggle("on", b.dataset.tab===name));
  document.querySelectorAll(".tab").forEach(t=>t.classList.toggle("on", t.id==="tab-"+name));
  store("tab", name);
  const keyed = S.status && S.status.key_set;
  if(name==="wallet"){ if(keyed) loadBalances(); renderWalletHist(); }
  if((name==="defi"||name==="bridge") && keyed) loadBalances(true);
  if(name==="defi"||name==="bridge") loadPools();
  if(name==="markets"){ renderMkTabs("page"); renderMk("page"); loadAllTickers(); }
  if(name==="trade"){ renderAllMk(); if(window.innerWidth>=1200) loadAllTickers(); requestAnimationFrame(drawChart); }
  if(name==="orders"){ OR.refresh("full"); }
  if(name==="bot"){ renderBot(); botLoadBalances(); if(BOT.kind==="spot") botLoadBook(); else loadPools().then(renderBot); }
}

// ---------- status / settings ----------
async function refreshStatus(){
  S.status = await call("/api/status");
  const st = S.status;
  const sel = $("base"); sel.innerHTML = "";
  st.known_bases.concat(["custom"]).forEach(b=>{ const o=document.createElement("option"); o.value=b; o.textContent=b==="custom"?"Custom…":b; sel.appendChild(o); });
  if(st.known_bases.indexOf(st.base)>=0){ sel.value = st.base; $("customWrap").style.display="none"; }
  else { sel.value = "custom"; $("customBase").value = st.base; $("customWrap").style.display=""; }
  $("saveSecret").checked = st.save_secret;
  renderProfiles();
  $("wdEnable").checked = st.withdrawals_enabled;
  $("wdOff").style.display = st.withdrawals_enabled ? "none" : "";
  $("wdOn").style.display = st.withdrawals_enabled ? "" : "none";
  $("about").innerHTML = "Settings file: <span style='font-family:var(--mono)'>"+esc(st.config_path)+"</span><br>Domain: "+esc(st.base)+" · last nonce "+esc(st.nonce)+
    "<br>Includes qrcode-generator (MIT, Kazuhiko Arase) and jsQR (Apache 2.0, Cosmo Wolfe).";
  renderRecent();
}
$("base").addEventListener("change", ()=>{ $("customWrap").style.display = $("base").value==="custom" ? "" : "none"; });
$("saveBase").onclick = async ()=>{
  const v = $("base").value==="custom" ? $("customBase").value.trim() : $("base").value;
  try{ await call("/api/settings", {base:v}); await refreshStatus(); toast("Domain saved: "+v, "ok"); loadPairs(); if(S.pair) refreshMarket(); }
  catch(e){ toast(e.message, "err"); }
};
$("testConn").onclick = async ()=>{
  try{
    const t = await pub("ticker", "btc_usdt");
    let msg = "Market data OK (BTC/USDT last "+fmt(t.btc_usdt && t.btc_usdt.last, 2)+")";
    if(S.status.key_set){ const i = await priv("getInfo", {}); msg += " · API key OK"; showRights(i.rights); }
    setConn(true, "connected · "+S.status.base.replace("https://","")); toast(msg, "ok");
  }catch(e){ setConn(false, "error"); toast(e.message, "err"); }
};
function renderProfiles(){
  const st = S.status, list = st.profiles || [];
  $("profList").innerHTML = list.length ? "<table><thead><tr><th>Name</th><th>Key</th><th>Secret</th><th></th></tr></thead>"+
    list.map(p=>{ const on = p.name===st.active;
      return "<tr"+(on?" class='sel'":"")+"><td class='t'><b>"+esc(p.name)+"</b>"+(on?" <span class='tag' style='color:var(--green)'>in use</span>":"")+"</td>"+
        "<td>"+esc(p.key_hint)+"</td><td class='t'>"+(p.secret_set?"<span class='up'>set</span>":"<span class='down'>missing</span>")+"</td>"+
        "<td class='r'>"+(on?"":"<button class='btn sm' data-use='"+esc(p.name)+"'>Use</button> ")+
        "<button class='btn sm' data-edit='"+esc(p.name)+"'>Edit</button> <button class='btn sm' data-ren='"+esc(p.name)+"'>Rename</button> "+
        "<button class='btn sm' data-del='"+esc(p.name)+"'>Delete</button></td></tr>"; }).join("")+"</table>"
    : "<div class='empty'>No keys saved yet. Market data works without one.</div>";
  $("profList").querySelectorAll("[data-use]").forEach(b=>b.onclick=()=>switchProfile(b.dataset.use));
  $("profList").querySelectorAll("[data-edit]").forEach(b=>b.onclick=()=>{ $("profName").value = b.dataset.edit; $("apiKey").value=""; $("apiSecret").value=""; $("apiSecret").focus(); });
  $("profList").querySelectorAll("[data-ren]").forEach(b=>b.onclick=async ()=>{
    const ok = await confirmBox("Rename key", "<label>New name</label><input id='renInput' maxlength='40' value='"+esc(b.dataset.ren)+"'>", "Rename");
    if(!ok) return;
    try{ await call("/api/settings", {rename_profile:b.dataset.ren, new_name:$("renInput").value}); await refreshStatus(); toast("Renamed", "ok"); }
    catch(e){ toast(e.message, "err"); }
  });
  $("profList").querySelectorAll("[data-del]").forEach(b=>b.onclick=async ()=>{
    if(!await confirmBox("Delete key '"+b.dataset.del+"'?", "<p class='muted'>The key and its secret are removed from this computer. It stays valid on YoBit until you delete it there.</p>", "Delete", "sell")) return;
    try{ const wasActive = b.dataset.del===S.status.active; await call("/api/settings", {delete_profile:b.dataset.del}); await refreshStatus();
      toast("Key deleted", "ok"); if(wasActive) afterKeyChange(); }
    catch(e){ toast(e.message, "err"); }
  });
  if(!$("profName").value) $("profName").value = st.active || (list.length ? "" : "Main");
  const sel = $("profSel");
  sel.style.display = list.length > 1 ? "" : "none";
  sel.innerHTML = list.map(p=>"<option value='"+esc(p.name)+"'"+(p.name===st.active?" selected":"")+">🔑 "+esc(p.name)+"</option>").join("");
}
$("profSel").onchange = ()=>switchProfile($("profSel").value);
async function switchProfile(name){
  try{ await call("/api/settings", {switch_profile:name}); await refreshStatus(); toast("Now using key: "+name, "ok"); afterKeyChange(); }
  catch(e){ toast(e.message, "err"); }
}
function afterKeyChange(){
  S.funds = {}; S.fundsAll = {}; OR.open = {}; OR.trades = {}; OR.tradesAt = 0; renderBalances(); updateForms(); $("keyRights").innerHTML = "";
  $("depOut").innerHTML = ""; renderWalletHist();
  if(S.status.key_set){ loadBalances(true); OR.refresh("full"); } else OR.renderAll();
}
$("newKeyForm").onclick = ()=>{ $("profName").value = ""; $("apiKey").value = ""; $("apiSecret").value = ""; $("profName").focus(); };
$("saveKeys").onclick = async ()=>{
  const name = $("profName").value.trim(), key = $("apiKey").value.trim(), secret = $("apiSecret").value.trim();
  if(!name){ toast("Give the key a name", "err"); return; }
  const existing = (S.status.profiles||[]).some(p=>p.name===name);
  if(!existing && (!key || !secret)){ toast("A new key needs both the API key and the secret", "err"); return; }
  try{
    const changedActive = name!==S.status.active || !!key;
    await call("/api/settings", {profile_name:name, key, secret, save_secret:$("saveSecret").checked});
    $("apiKey").value = ""; $("apiSecret").value = "";
    await refreshStatus(); toast(existing ? "Key '"+name+"' updated" : "Key '"+name+"' added and in use", "ok");
    if(changedActive || secret) afterKeyChange();
  }catch(e){ toast(e.message, "err"); }
};
$("saveSecret").onchange = async ()=>{ try{ await call("/api/settings", {save_secret:$("saveSecret").checked}); await refreshStatus(); }catch(e){ toast(e.message,"err"); } };
$("wdEnable").onchange = async ()=>{
  try{ await call("/api/settings", {withdrawals_enabled:$("wdEnable").checked}); await refreshStatus(); }catch(e){ toast(e.message,"err"); }
};

// ---------- pairs & coins ----------
async function loadPairs(){
  try{
    S.pairs = await call("/api/pairs");
    const dl = $("pairlist"); dl.innerHTML = "";
    const names = Object.keys(S.pairs).sort();
    const frag = document.createDocumentFragment();
    names.forEach(n=>{ const o=document.createElement("option"); o.value=n; o.label=prettyPair(n); frag.appendChild(o); });
    dl.appendChild(frag);
    buildCoinList();
    setConn(true, "connected · "+S.status.base.replace("https://","")+" · "+names.length+" pairs");
    if(T.pair) buildForm();
  }catch(e){ setConn(false, "offline"); toast(e.message, "err"); }
}
function buildCoinList(){
  const set = new Set();
  Object.keys(S.pairs).forEach(p=>splitPair(p).forEach(c=>set.add(c)));
  Object.keys(S.pools).forEach(p=>splitPair(p).forEach(c=>set.add(c)));
  Object.keys(S.fundsAll).forEach(c=>set.add(c));
  const held = (c)=>num(S.fundsAll[c])>0 || num(S.funds[c])>0;
  S.coins = Array.from(set).sort((a,b)=> (held(b)-held(a)) || a.localeCompare(b));
  const dl = $("coinlist"); dl.innerHTML = "";
  const frag = document.createDocumentFragment();
  S.coins.forEach(c=>{ const o=document.createElement("option"); o.value=c.toUpperCase();
    if(held(c)) o.label = "balance "+fmt(S.funds[c]||0); frag.appendChild(o); });
  dl.appendChild(frag);
}

// =====================================================================
// MARKETS: one list used by the Markets tab, the Trade side panel and the
// pair picker. Prices come from YoBit's public ticker, fetched in batches.
// =====================================================================
const MK_TABS = [["fav","★"],["top","Top"],["usdt","USDT"],["btc","BTC"],["eth","ETH"],["doge","DOGE"],["yo","YO"],["waves","W"],["usd","USD"],["rur","RUR"]];
const MK_PRIO = {usdt:0, btc:1, eth:2, doge:3, yo:4, usd:5, waves:6, rur:7};
const MK = { tick:{}, at:0, loading:null, views:{}, timer:null };
function prettyPair(p){ const [b,q] = splitPair(p); return b.toUpperCase()+" / "+q.toUpperCase(); }
function favs(){ try{ return JSON.parse(load("favs")||"[]"); }catch(e){ return []; } }
function toggleFav(p){ const f = favs(), i = f.indexOf(p); if(i>=0) f.splice(i,1); else f.push(p); store("favs", JSON.stringify(f)); }
const quoteOf = (p)=>splitPair(p)[1];
function inTab(p, tab){ const q = quoteOf(p); return tab==="usdt" ? q.indexOf("usdt")===0 : q===tab; }
function lastOf(p){ const t = MK.tick[p] || (T.pair===p && T.tick); return t ? num(t.last) : 0; }
// value of 1 unit of a coin in USDT (for sorting "Top" and estimating balances)
function usdRate(c){
  if(!c) return 0; c = c.toLowerCase();
  if(c.indexOf("usdt")===0 || c==="usd" || c==="usdc") return 1;
  if(c==="rur"){ const r = lastOf("usdt_rur"); return r ? 1/r : 0; }
  if(lastOf(c+"_usdt")) return lastOf(c+"_usdt");
  if(lastOf(c+"_btc") && lastOf("btc_usdt")) return lastOf(c+"_btc")*lastOf("btc_usdt");
  if(lastOf(c+"_eth") && lastOf("eth_usdt")) return lastOf(c+"_eth")*lastOf("eth_usdt");
  if(lastOf(c+"_doge") && lastOf("doge_usdt")) return lastOf(c+"_doge")*lastOf("doge_usdt");
  if(lastOf(c+"_rur") && lastOf("usdt_rur")) return lastOf(c+"_rur")/lastOf("usdt_rur");
  return 0;
}
function fmtUsd(v){ v = num(v); if(!v) return "–"; if(v>=1e9) return "$"+(v/1e9).toFixed(2)+"B"; if(v>=1e6) return "$"+(v/1e6).toFixed(2)+"M"; if(v>=1e3) return "$"+(v/1e3).toFixed(1)+"K"; return "$"+v.toFixed(v<1?4:2); }
async function loadAllTickers(force){
  if(MK.loading) return MK.loading;
  if(!force && Date.now()-MK.at < 90000) return;
  const names = Object.keys(S.pairs); if(!names.length) return;
  const f = favs();
  names.sort((a,b)=> ((f.indexOf(a)>=0?-1:0)-(f.indexOf(b)>=0?-1:0)) || ((MK_PRIO[quoteOf(a)]??9)-(MK_PRIO[quoteOf(b)]??9)));
  const chunks = []; for(let i=0;i<names.length;i+=250) chunks.push(names.slice(i,i+250));
  let idx = 0;
  const worker = async ()=>{ while(idx<chunks.length){ const c = chunks[idx++];
    try{ const r = await pub("ticker", c.join("-")); for(const p in r) MK.tick[p] = r[p]; }catch(e){} scheduleMkRender(); } };
  MK.loading = Promise.all([worker(),worker(),worker(),worker()]).then(()=>{ MK.at = Date.now(); })
    .finally(()=>{ MK.loading = null; scheduleMkRender(); });
  return MK.loading;
}
function mkView(name){
  if(!MK.views[name]) MK.views[name] = {tab: load("mk_"+name) || (favs().length ? "fav" : "usdt"), term:"", more:false};
  return MK.views[name];
}
function mkPairs(v){
  const term = v.term.trim().toLowerCase().replace(/[\s\/_-]+/g,"_");
  const all = Object.keys(S.pairs);
  const active = (p)=> MK.tick[p] && num(MK.tick[p].vol)>0 ? 1 : 0;
  const usd = (p)=> MK.tick[p] ? num(MK.tick[p].vol)*usdRate(quoteOf(p)) : -1;
  let list;
  if(term) list = all.filter(p=>{ const b = splitPair(p)[0]; return b.indexOf(term)===0 || p.indexOf(term)===0 || (term.length>=3 && b.indexOf(term)>=0); });
  else if(v.tab==="fav") list = favs().filter(p=>S.pairs[p]);
  else if(v.tab==="top") list = all.filter(active);
  else list = all.filter(p=>inTab(p, v.tab));
  list.sort((a,b)=> (active(b)-active(a)) || (usd(b)-usd(a)) || a.localeCompare(b));
  if(v.tab==="top" && !term) list = list.slice(0, 150);
  return {list, nActive: list.filter(active).length};
}
function mkRoot(name){ return document.querySelector(".mklist[data-mk='"+name+"']"); }
function mkVisible(name){
  if(name==="picker") return $("picker").classList.contains("on");
  if(name==="page") return $("tab-markets").classList.contains("on");
  if(name==="side") return $("tab-trade").classList.contains("on") && window.innerWidth>=1200;
  return false;
}
function renderMkTabs(name){
  const v = mkView(name), bar = document.querySelector(".mktabs[data-mk='"+name+"']"); if(!bar) return;
  bar.innerHTML = MK_TABS.map(([id,l])=>"<button data-t='"+id+"' class='"+(v.tab===id && !v.term?"on":"")+"'>"+l+"</button>").join("")+
    "<button data-go='defi' class='ext'>DeFi</button><button data-go='bridge' class='ext'>Bridge</button>";
  bar.querySelectorAll("[data-t]").forEach(b=>b.onclick=()=>{ v.tab = b.dataset.t; v.term=""; v.more=false; store("mk_"+name, v.tab);
    const s = document.querySelector(".mksearch[data-mk='"+name+"']"); if(s) s.value="";
    renderMkTabs(name); renderMk(name); const r = mkRoot(name); if(r) r.scrollTop = 0; });
  bar.querySelectorAll("[data-go]").forEach(b=>b.onclick=()=>{ closePicker(); showTab(b.dataset.go); });
}
function renderMk(name){
  const root = mkRoot(name); if(!root) return;
  const v = mkView(name), big = name==="page";
  if(!Object.keys(S.pairs).length){ root.innerHTML = "<div class='empty'>Loading markets…</div>"; return; }
  const {list, nActive} = mkPairs(v), f = favs();
  const showN = (v.term || v.more || v.tab==="fav") ? Math.min(list.length, 400) : nActive;
  if(!list.length){ root.innerHTML = "<div class='empty'>"+(v.term ? "No coin matches “"+esc(v.term)+"”" : v.tab==="fav" ? "No favourites yet — tap ☆ next to a pair" : "No pairs")+"</div>"; return; }
  const head = "<div class='mkcols'><span></span><span>Pair</span><span class='r'>Last price</span>"+(big?"<span class='r'>24h High</span><span class='r'>24h Low</span>":"")+"<span class='r'>24h Vol</span></div>";
  const rows = list.slice(0, Math.max(showN, MK.loading && !nActive ? 60 : 0)).map(p=>{
    const [b,q] = splitPair(p), t = MK.tick[p], on = f.indexOf(p)>=0;
    return "<div class='mkrow"+(p===T.pair?" cur":"")+"' data-p='"+esc(p)+"'><button class='star"+(on?" on":"")+"' data-star='"+esc(p)+"'>"+(on?"★":"☆")+"</button>"+
      "<div class='c'><b>"+esc(b.toUpperCase())+"</b><span>/"+esc(q.toUpperCase())+"</span></div>"+
      "<div class='r'>"+(t?fmt(t.last):"<span class='muted'>…</span>")+"</div>"+
      (big ? "<div class='r muted'>"+(t?fmt(t.high):"")+"</div><div class='r muted'>"+(t?fmt(t.low):"")+"</div>" : "")+
      "<div class='r v' title='"+(t?fmt(t.vol,2)+" "+esc(q.toUpperCase()):"")+"'>"+(t ? (usdRate(q) ? fmtUsd(num(t.vol)*usdRate(q)) : fmtVol(t.vol)) : "")+"</div></div>";
  }).join("");
  const hidden = list.length - showN;
  const more = hidden>0 ? "<button class='mkmore'>"+(MK.loading ? "Loading prices… " : "")+"Show "+hidden+" inactive pairs</button>" : (MK.loading ? "<div class='empty'>Loading prices…</div>" : "");
  const st = root.scrollTop;
  root.innerHTML = head + rows + more; root.scrollTop = st;
  root.querySelectorAll(".mkrow").forEach(r=>r.onclick=(e)=>{
    if(e.target.dataset.star){ e.stopPropagation(); toggleFav(e.target.dataset.star); renderAllMk(); updateFavBtn(); return; }
    const forBot = S.pickFor==="bot"; closePicker();
    if(forBot) botSetPair(r.dataset.p); else openPair(r.dataset.p);
  });
  const mb = root.querySelector(".mkmore"); if(mb) mb.onclick = ()=>{ v.more = true; renderMk(name); };
}
function renderAllMk(){ ["page","side","picker"].forEach(n=>{ if(mkVisible(n)){ renderMkTabs(n); renderMk(n); } }); }
function scheduleMkRender(){ clearTimeout(MK.timer); MK.timer = setTimeout(renderAllMk, 250); }
document.querySelectorAll(".mksearch").forEach(inp=>{
  const name = inp.dataset.mk;
  inp.addEventListener("input", ()=>{ mkView(name).term = inp.value; renderMkTabs(name); renderMk(name); });
  inp.addEventListener("keydown", e=>{ if(e.key==="Enter"){ const r = mkRoot(name).querySelector(".mkrow"); if(r) r.click(); } });
});
function openPicker(){
  if(!Object.keys(S.pairs).length){ toast("Still loading the list of pairs…"); return; }
  $("picker").classList.add("on"); const s = document.querySelector(".mksearch[data-mk='picker']"); s.value = ""; mkView("picker").term = "";
  renderMkTabs("picker"); renderMk("picker"); loadAllTickers();
  if(window.innerWidth > 760) setTimeout(()=>s.focus(), 30);
}
function closePicker(){ $("picker").classList.remove("on"); S.pickFor = null; }
$("pkClose").onclick = closePicker;
$("picker").addEventListener("click", e=>{ if(e.target.id==="picker") closePicker(); });
document.addEventListener("keydown", e=>{ if(e.key==="Escape" && $("picker").classList.contains("on")) closePicker(); });
function renderRecent(){}  // (recent pairs now live in the market lists)

// =====================================================================
// TRADE
// =====================================================================
const T = { pair:"", tick:null, book:null, prevLast:null, side: load("side")==="sell" ? "sell" : "buy",
  otype: load("otype")==="market" ? "market" : "limit", bview:"both", mview:"trade",
  live:{buy:true, sell:true}, hlSide:"buy", cmode: Number(load("cmode"))||24, candles:null, ch24:null, ch24At:0, timer:null, ctimer:null };
function openPair(p){ $("pair").value = p; selectPair(); showTab("trade"); }
$("pairBtn").onclick = openPicker;
$("favBtn").onclick = ()=>{ if(!T.pair) return; toggleFav(T.pair); updateFavBtn(); renderAllMk(); };
function updateFavBtn(){ const on = T.pair && favs().indexOf(T.pair)>=0; $("favBtn").textContent = on ? "★" : "☆"; $("favBtn").classList.toggle("on", !!on); }
const pairFee = ()=> num((S.pairs[T.pair]||{}).fee || 0.2)/100;
const BQ = ()=> T.pair ? splitPair(T.pair).map(x=>x.toUpperCase()) : ["",""];

async function selectPair(){
  const p = $("pair").value.trim().toLowerCase().replace("/","_").replace("-","_");
  if(!/^[a-z0-9]+_[a-z0-9]+$/.test(p)){ toast("Pair should look like btc_usdt", "err"); return; }
  if(Object.keys(S.pairs).length && !S.pairs[p]){ toast("YoBit has no pair "+p, "err"); return; }
  const changed = p!==T.pair;
  T.pair = p; store("pair", p);
  const [B,Q] = BQ();
  $("pairBtnTxt").innerHTML = esc(B)+" <span class='q'>/ "+esc(Q)+"</span>";
  $("bcP").textContent = "Price("+Q+")"; $("bcA").textContent = "Amount("+B+")"; $("bcT").textContent = "Total("+Q+")";
  $("tVolBL").textContent = "24h Vol("+B+")"; $("tVolQL").textContent = "24h Vol("+Q+")";
  updateFavBtn();
  if(changed){ T.tick = null; T.book = null; T.prevLast = null; T.candles = null; T.ch24 = null; T.live = {buy:true, sell:true}; buildForm();
    $("tLast").textContent = "–"; $("tChg").textContent = "–"; ["asks","bids","mtrades"].forEach(id=>$(id).innerHTML = ""); }
  call("/api/recent", {pair:p}).then(rp=>{ S.status.recent_pairs = rp; }).catch(()=>{});
  renderAllMk();
  await refreshMarket();
  loadChart();
  if(S.status.key_set){ loadBalances(true); OR.refresh("quick"); }
  startLive();
}
function startLive(){
  clearInterval(T.timer); clearInterval(T.ctimer);
  const on = ()=> T.pair && document.visibilityState==="visible" && $("tab-trade").classList.contains("on") && !$("modal").classList.contains("on");
  T.timer = setInterval(()=>{ if(on()) refreshMarket(); }, 5000);
  T.ctimer = setInterval(()=>{ if(on()) loadChart(true); }, 60000);
}
async function refreshMarket(){
  if(!T.pair) return;
  const p = T.pair;
  try{
    const [t, d, tr] = await Promise.all([pub("ticker", p), pub("depth", p, T.otype==="market" ? 2000 : 150), pub("trades", p, 60)]);
    if(p!==T.pair) return;
    T.tick = t[p] || null; if(T.tick) MK.tick[p] = T.tick;
    T.book = d[p] || {asks:[], bids:[]};
    renderTicker(); renderBook(); renderTrades(tr[p]); updateForms();
  }catch(e){ toast(e.message, "err"); }
}
function chgClass(v){ return v>0 ? "up" : v<0 ? "down" : ""; }
function renderTicker(){
  const t = T.tick, [B,Q] = BQ();
  if(!t){ $("tLast").textContent = "–"; return; }
  const last = num(t.last), dir = T.prevLast==null ? (T.ch24||0) : last - T.prevLast;
  if(T.prevLast==null || last!==T.prevLast) T.lastDir = dir>0 ? "up" : dir<0 ? "down" : (T.lastDir||"");
  T.prevLast = last;
  $("tLast").textContent = fmt(t.last); $("tLast").className = T.lastDir||"";
  const r = usdRate(Q.toLowerCase());
  $("tLastSub").textContent = r && r!==1 ? "≈ $"+fmt(last*r, last*r>=1?2:6) : (Q==="USD" ? "YoBit USD" : "");
  $("tHigh").textContent = fmt(t.high); $("tLow").textContent = fmt(t.low);
  $("tVolB").textContent = fmtVol(t.vol_cur); $("tVolQ").textContent = fmtVol(t.vol);
  if(T.ch24!=null){ $("tChg").textContent = (T.ch24>0?"+":"")+T.ch24.toFixed(2)+"%"; $("tChg").className = chgClass(T.ch24); }
  document.title = fmt(t.last)+" "+B+"/"+Q+" · Kash Moni Yobit";
}
// ---- order book ----
document.querySelectorAll(".bview button").forEach(b=>b.onclick=()=>{ T.bview = b.dataset.bv;
  document.querySelectorAll(".bview button").forEach(x=>x.classList.toggle("on", x===b));
  $("tgrid").dataset.bv = T.bview; renderBook(); });
function bookRows(){ const mob = window.innerWidth < 760; const n = mob ? 8 : 15; return T.bview==="both" ? n : n*2+2; }
function renderBook(){
  const bk = T.book; if(!bk) return;
  const n = bookRows(), asks = (bk.asks||[]).slice(0,n), bids = (bk.bids||[]).slice(0,n);
  let cum = 0; const aCum = asks.map(r=>cum += num(r[0])*num(r[1])); cum = 0; const bCum = bids.map(r=>cum += num(r[0])*num(r[1]));
  const max = Math.max(1e-18, aCum[aCum.length-1]||0, bCum[bCum.length-1]||0);
  const row = (r, i, cumv, cls)=>"<div class='brow' data-i='"+i+"' data-p='"+esc(r[0])+"' data-a='"+esc(r[1])+"'><div class='bar' style='width:"+Math.min(100,cumv/max*100).toFixed(1)+"%'></div>"+
    "<span>"+fmt(r[0])+"</span><span class='r'>"+fmt(r[1])+"</span><span class='r bt'>"+fmt(num(r[0])*num(r[1]),6)+"</span></div>";
  $("asks").innerHTML = asks.map((r,i)=>row(r,i,aCum[i],"ask")).reverse().join("") || "<div class='empty'>no sell orders</div>";
  $("bids").innerHTML = bids.map((r,i)=>row(r,i,bCum[i],"bid")).join("") || "<div class='empty'>no buy orders</div>";
  const t = T.tick;
  $("bLast").textContent = t ? fmt(t.last) : "–"; $("bLast").className = T.lastDir||"";
  $("bLast").insertAdjacentHTML("beforeend", T.lastDir==="up" ? " ↑" : T.lastDir==="down" ? " ↓" : "");
  if(asks.length && bids.length){ const sp = num(asks[0][0])-num(bids[0][0]); $("bSpread").textContent = "spread "+(sp/num(asks[0][0])*100).toFixed(2)+"%"; }
  else $("bSpread").textContent = "";
  document.querySelectorAll(".brow").forEach(el=>el.onclick=()=>{
    if(T.otype!=="limit") setOtype("limit");
    ["buy","sell"].forEach(s=>{ T.live[s] = false; const i = $(s+"_price"); if(i){ i.value = el.dataset.p; } });
    updateLiveBtns(); updateForms();
  });
  highlightSweep();
}
function renderTrades(list){
  list = list || [];
  $("mtrades").innerHTML = list.length ? list.map(t=>"<div class='trow'><span class='"+(t.type==="bid"?"up":"down")+"'>"+fmt(t.price)+"</span><span class='r'>"+fmt(t.amount)+"</span><span class='r muted'>"+ts(t.timestamp).slice(11)+"</span></div>").join("")
    : "<div class='empty'>no recent trades</div>";
}
// ---- mobile view switch ----
document.querySelectorAll("#mseg button").forEach(b=>b.onclick=()=>{ T.mview = b.dataset.v;
  document.querySelectorAll("#mseg button").forEach(x=>x.classList.toggle("on", x===b));
  $("tgrid").dataset.mv = T.mview; if(T.mview==="chart") requestAnimationFrame(drawChart); renderBook(); });
$("tgrid").dataset.mv = "trade"; $("tgrid").dataset.bv = "both";

// ---- order forms (Binance-style: buy and sell side by side) ----
function setOtype(o){ T.otype = o; store("otype", o);
  document.querySelectorAll(".ftabs [data-ot]").forEach(b=>b.classList.toggle("on", b.dataset.ot===o));
  buildForm(); if(o==="market") refreshMarket(); else highlightSweep(); }
document.querySelectorAll(".ftabs [data-ot]").forEach(b=>b.onclick=()=>setOtype(b.dataset.ot));
function setSide(s){ T.side = s; store("side", s); $("fcols").dataset.show = s;
  document.querySelectorAll("#fside button").forEach(b=>b.classList.toggle("on", b.dataset.s===s)); T.hlSide = s; highlightSweep(); }
document.querySelectorAll("#fside button").forEach(b=>b.onclick=()=>setSide(b.dataset.s));
function sliderHtml(id){ return "<div class='sl'><input type='range' class='slider' id='"+id+"' min='0' max='100' step='1' value='0'>"+
  "<div class='marks'>"+[0,25,50,75,100].map(v=>"<button data-sl='"+id+"' data-v='"+v+"'>"+v+"%</button>").join("")+"</div></div>"; }
function buildForm(){
  const [B,Q] = BQ(), feePct = (pairFee()*100).toFixed(2).replace(/\.?0+$/,"");
  const col = (s)=>{
    const buy = s==="buy", verb = buy ? "Buy" : "Sell";
    if(T.otype==="limit") return "<div class='fcol' data-side='"+s+"'>"+
      "<div class='favail'><span>Available</span><b id='"+s+"_avail'>–</b></div>"+
      "<div class='ig'><label>Price</label><input class='num' id='"+s+"_price' inputmode='decimal' autocomplete='off' placeholder='Price'><span class='u'>"+esc(Q)+"</span>"+
        "<button class='livebtn' id='"+s+"_live' title='Follow the best "+(buy?"ask":"bid")+" price'>LIVE</button></div>"+
      "<div class='ig'><label>Amount</label><input class='num' id='"+s+"_amt' inputmode='decimal' autocomplete='off' placeholder='Amount'><span class='u'>"+esc(B)+"</span></div>"+
      sliderHtml(s+"_sl")+
      "<div class='ig'><label>Total</label><input class='num' id='"+s+"_total' inputmode='decimal' autocomplete='off' placeholder='Total'><span class='u'>"+esc(Q)+"</span></div>"+
      "<div class='kv'><span>Fee ("+feePct+"%)</span><b id='"+s+"_fee'>–</b></div>"+
      "<div class='kv'><span>"+(buy?"Total + fee":"You receive")+"</span><b id='"+s+"_tf'>–</b></div>"+
      "<button class='btn "+s+" wide' id='"+s+"_go'>"+verb+" "+esc(B)+"</button></div>";
    return "<div class='fcol' data-side='"+s+"'>"+
      "<div class='favail'><span>Available</span><b id='"+s+"_avail'>–</b></div>"+
      "<div class='ig'><label>"+(buy?"Spend":"Sell")+"</label><input class='num' id='"+s+"_isp' inputmode='decimal' autocomplete='off' placeholder='"+(buy?"Spend":"Sell")+"'><span class='u'>"+esc(buy?Q:B)+"</span></div>"+
      sliderHtml(s+"_isl")+
      "<div class='ig'><label>Max price move</label><input class='num' id='"+s+"_islip' inputmode='decimal' value='"+esc(load("slip")||"3")+"'><span class='u'>%</span></div>"+
      "<label class='check'><input type='checkbox' id='"+s+"_iauto' checked> Cancel anything left unfilled</label>"+
      "<div class='iprev' id='"+s+"_iprev'></div>"+
      "<button class='btn "+s+" wide' id='"+s+"_igo'>"+verb+" "+esc(B)+" now</button></div>";
  };
  $("fcols").innerHTML = col("buy") + col("sell");
  $("fcols").dataset.show = T.side;
  $("fnote").innerHTML = T.otype==="limit"
    ? "Price follows the best market price (LIVE) until you type your own or tap a price in the order book."
    : "Instant fill combines the next orders in the book into <b>one</b> order up to your amount, so it fills now instead of waiting. Matching orders are highlighted in the book.";
  ["buy","sell"].forEach(s=>{
    if(T.otype==="limit"){
      $(s+"_price").addEventListener("input", ()=>{ T.live[s] = false; updateLiveBtns(); calcLimit(s, "price"); });
      $(s+"_amt").addEventListener("input", ()=>{ $(s+"_sl").value = 0; calcLimit(s, "amt"); });
      $(s+"_total").addEventListener("input", ()=>calcLimit(s, "total"));
      $(s+"_sl").addEventListener("input", ()=>applySlider(s, num($(s+"_sl").value)));
      $(s+"_live").onclick = ()=>{ T.live[s] = true; updateLiveBtns(); updateForms(); };
      $(s+"_go").onclick = ()=>placeLimit(s);
    } else {
      $(s+"_isp").addEventListener("input", ()=>{ T.hlSide = s; $(s+"_isl").value = 0; updateInstant(s); });
      $(s+"_isl").addEventListener("input", ()=>applySlider(s, num($(s+"_isl").value)));
      $(s+"_islip").addEventListener("input", ()=>{ store("slip", $(s+"_islip").value); updateInstant(s); });
      $(s+"_igo").onclick = ()=>placeInstant(s);
    }
  });
  document.querySelectorAll(".marks button").forEach(b=>b.onclick=()=>{ const sl = $(b.dataset.sl); sl.value = b.dataset.v;
    applySlider(b.dataset.sl.split("_")[0], num(b.dataset.v)); });
  updateLiveBtns(); updateForms();
}
function updateLiveBtns(){ ["buy","sell"].forEach(s=>{ const b = $(s+"_live"); if(b) b.classList.toggle("on", !!T.live[s]); }); }
function bestPrice(side){ if(!T.book) return null; const l = side==="buy" ? (T.book.asks||[])[0] : (T.book.bids||[])[0]; return l ? l[0] : null; }
function availOf(s){ const [b,q] = T.pair ? splitPair(T.pair) : ["",""]; return num(S.funds[s==="buy" ? q : b]); }
function updateAvail(){ updateForms(); }
function updateForms(){
  if(!T.pair) return;
  const [B,Q] = BQ(), keyed = S.status && S.status.key_set;
  ["buy","sell"].forEach(s=>{
    const a = $(s+"_avail"); if(a) a.textContent = keyed ? fmt(availOf(s))+" "+(s==="buy"?Q:B) : "add API key";
    if(T.otype==="limit"){ if(T.live[s]){ const p = bestPrice(s); if(p!=null && $(s+"_price")){ $(s+"_price").value = fmt(p); calcLimit(s, "price"); } } }
    else updateInstant(s);
  });
}
function calcLimit(s, src){
  const f = pairFee(), pr = num($(s+"_price").value);
  let amt = num($(s+"_amt").value), tot = num($(s+"_total").value);
  if(src==="total"){ amt = pr>0 ? floorTo(tot/pr, 8) : 0; $(s+"_amt").value = amt ? fmt(amt) : ""; }
  else { tot = pr*amt; $(s+"_total").value = tot ? fmt(tot) : ""; }
  const [B,Q] = BQ(), fee = tot*f;
  $(s+"_fee").textContent = tot ? fmt(fee)+" "+Q : "–";
  $(s+"_tf").textContent = tot ? fmt(s==="buy" ? tot+fee : tot-fee)+" "+Q : "–";
}
function applySlider(s, pct){
  const f = pairFee(), av = availOf(s);
  if(!(av>0)){ toast(S.status.key_set ? "No balance available" : "Add your API key in Settings", "err"); return; }
  if(T.otype==="limit"){
    const pr = num($(s+"_price").value);
    if(s==="buy" && !(pr>0)){ toast("Enter a price first", "err"); return; }
    const amt = s==="buy" ? floorTo(av*pct/100/(pr*(1+f)), 8) : floorTo(av*pct/100, 8);
    $(s+"_amt").value = amt ? fmt(amt) : ""; calcLimit(s, "amt");
  } else { $(s+"_isp").value = pct ? fmt(floorTo(av*pct/100, 8)) : ""; T.hlSide = s; updateInstant(s); }
}
async function placeLimit(s){
  if(!T.pair){ toast("Pick a pair first", "err"); return; }
  if(!S.status.key_set){ toast("Add your API key in Settings", "err"); return; }
  const rate = $(s+"_price").value.trim(), amount = $(s+"_amt").value.trim(), [B,Q] = BQ(), m = S.pairs[T.pair]||{}, f = pairFee();
  if(!(num(rate)>0) || !(num(amount)>0)){ toast("Enter price and amount", "err"); return; }
  if(m.min_amount && num(amount) < num(m.min_amount)){ toast("Amount is below the minimum "+fmt(m.min_amount)+" "+B, "err"); return; }
  const ask = num(bestPrice("buy")), bid = num(bestPrice("sell")), tot = num(rate)*num(amount);
  let warn = "";
  if(s==="buy" && ask && num(rate) > ask*1.05) warn = "Your price is more than 5% above the lowest ask ("+fmt(ask)+").";
  if(s==="sell" && bid && num(rate) < bid*0.95) warn = "Your price is more than 5% below the highest bid ("+fmt(bid)+").";
  const html = kv("Pair", esc(B+"/"+Q)) + kv("Side", s.toUpperCase(), s==="buy"?"up":"down") + kv("Type", "Limit") +
    kv("Price", esc(rate)+" "+Q) + kv("Amount", esc(amount)+" "+B) + kv("Total", fmt(tot)+" "+Q) +
    kv(s==="buy"?"Total + fee":"You receive", fmt(s==="buy" ? tot*(1+f) : tot*(1-f))+" "+Q) +
    (warn ? "<div class='warnbox' style='margin-top:10px'>"+esc(warn)+"</div>" : "");
  if(!await confirmBox((s==="buy"?"Buy ":"Sell ")+B+"?", html, s==="buy"?"Place buy":"Place sell", s)) return;
  const btn = $(s+"_go"); btn.disabled = true;
  try{
    const r = await priv("Trade", {pair:T.pair, type:s, rate, amount});
    ologAdd({id:r.order_id, pair:T.pair, side:s, rate, amount, kind:"limit", received:r.received, remains:r.remains});
    toast(num(r.remains)>0 ? "Order placed · filled "+fmt(r.received)+" "+B+", waiting "+fmt(r.remains) : "Filled "+fmt(r.received)+" "+B, "ok");
    if(r.funds){ S.funds = r.funds; }
    $(s+"_amt").value = ""; $(s+"_total").value = ""; $(s+"_sl").value = 0; calcLimit(s, "amt");
    loadBalances(true); OR.refresh("quick"); refreshMarket();
  }catch(e){ toast(e.message, "err"); }
  finally{ btn.disabled = false; }
}
// ---- instant fill (YoBit: combine the next orders into one) ----
function planSweep(side, budget, book, slipPct, feePct){
  const lv = side==="buy" ? (book.asks||[]) : (book.bids||[]);
  if(!lv.length || !(budget>0)) return null;
  const f = Math.max(0, feePct)/100, p0 = num(lv[0][0]);
  const limit = side==="buy" ? p0*(1+slipPct/100) : p0*(1-slipPct/100);
  let cum = 0, best = null, bookShort = true;
  for(let i=0;i<lv.length;i++){
    const p = num(lv[i][0]);
    if(side==="buy" ? p>limit : p<limit) break;
    cum += num(lv[i][1]);
    if(side==="buy"){
      const afford = budget/(p*(1+f)), amt = floorTo(Math.min(cum, afford), 8);
      if(!best || amt > best.amount) best = {amount:amt, price:lv[i][0], idx:i};
      if(afford <= cum){ bookShort = false; break; }
    } else {
      best = {amount:floorTo(Math.min(cum, budget), 8), price:lv[i][0], idx:i};
      if(cum >= budget){ bookShort = false; break; }
    }
  }
  if(!best || !(best.amount>0)) return null;
  let left = best.amount, value = 0, used = 0;
  for(let i=0;i<=best.idx && left>1e-12;i++){ const take = Math.min(left, num(lv[i][1])); value += take*num(lv[i][0]); left -= take; used++; }
  Object.assign(best, {levels:used, value, avg:value/best.amount, best:p0, impact:Math.abs(value/best.amount/p0-1)*100,
    receive: side==="buy" ? best.amount : value*(1-f), cost: side==="buy" ? value*(1+f) : null, bookShort});
  return best;
}
function sweepPlan(s){ if(!T.pair || !T.book || !$(s+"_isp")) return null;
  return planSweep(s, num($(s+"_isp").value), T.book, Math.max(0.1, num($(s+"_islip").value)||3), pairFee()*100); }
function highlightSweep(){
  document.querySelectorAll(".brow.hl").forEach(r=>r.classList.remove("hl"));
  if(T.otype!=="market") return;
  const plan = sweepPlan(T.hlSide); if(!plan) return;
  document.querySelectorAll((T.hlSide==="buy" ? "#asks" : "#bids")+" .brow").forEach(r=>{ if(Number(r.dataset.i) <= plan.idx) r.classList.add("hl"); });
}
function updateInstant(s){
  const el = $(s+"_iprev"); if(!el) return;
  const [B,Q] = BQ(), plan = sweepPlan(s), m = S.pairs[T.pair]||{};
  if(!num($(s+"_isp").value)){ el.innerHTML = ""; highlightSweep(); return; }
  if(!plan){ el.innerHTML = "<span class='down'>No orders within the allowed price move.</span>"; highlightSweep(); return; }
  let h = kv("Orders combined", plan.levels) + kv("Average price", fmt(plan.avg)) + kv("Worst price", fmt(plan.price)) +
    kv("Price move", plan.impact.toFixed(2)+"%", plan.impact>1?"warn":"") +
    (s==="buy" ? kv("You pay incl. fee", fmt(plan.cost)+" "+Q) + kv("You get", fmt(plan.receive)+" "+B, "up")
               : kv("You sell", fmt(plan.amount)+" "+B) + kv("You get after fee", fmt(plan.receive)+" "+Q, "up"));
  if(plan.bookShort) h += "<div class='warn' style='margin-top:4px;font-size:12px'>Not enough orders within the limit — fills what's there. Raise the max price move to go deeper.</div>";
  if(m.min_amount && plan.amount < num(m.min_amount)) h += "<div class='down' style='font-size:12px'>Below the pair minimum of "+fmt(m.min_amount)+" "+B+".</div>";
  el.innerHTML = h; highlightSweep();
}
async function placeInstant(s){
  if(!T.pair){ toast("Pick a pair first", "err"); return; }
  if(!S.status.key_set){ toast("Add your API key in Settings", "err"); return; }
  const btn = $(s+"_igo"); btn.disabled = true;
  try{
    const d = await pub("depth", T.pair, 2000); T.book = d[T.pair] || T.book; T.hlSide = s; renderBook();
    const plan = sweepPlan(s), [B,Q] = BQ(), m = S.pairs[T.pair]||{};
    if(!plan){ toast("Nothing to fill within the allowed price move", "err"); return; }
    if(m.min_amount && plan.amount < num(m.min_amount)){ toast("Amount is below the pair minimum "+fmt(m.min_amount)+" "+B, "err"); return; }
    const auto = $(s+"_iauto").checked;
    const html = kv("Pair", esc(B+"/"+Q)) + kv("Side", s.toUpperCase(), s==="buy"?"up":"down") + kv("Orders combined", plan.levels) +
      kv("Amount", fmt(plan.amount)+" "+B) + kv("Average price", fmt(plan.avg)+" "+Q) + kv("Limit (worst) price", fmt(plan.price)+" "+Q) +
      kv("Price move", plan.impact.toFixed(2)+"%", plan.impact>1?"warn":"") +
      kv("You get ≈", s==="buy" ? fmt(plan.receive)+" "+B : fmt(plan.receive)+" "+Q, "up") +
      "<div class='note'>Sent as one order at the worst price, so it matches all "+plan.levels+" orders at their own better prices."+(auto?" Anything left unfilled is cancelled right away.":"")+"</div>";
    if(!await confirmBox((s==="buy"?"Buy ":"Sell ")+B+" now?", html, "Fill now", s)) return;
    const r = await priv("Trade", {pair:T.pair, type:s, rate:String(plan.price), amount:fmt(plan.amount)});
    let msg = "Filled "+fmt(r.received)+" "+B, status = null;
    if(num(r.remains)>0 && r.order_id && auto){
      try{ await priv("CancelOrder", {order_id:String(r.order_id)}); msg += " · cancelled unfilled "+fmt(r.remains)+" "+B; status = 3; }
      catch(e){ msg += " · couldn't cancel the leftover ("+e.message+")"; }
    } else if(num(r.remains)>0) msg += " · "+fmt(r.remains)+" "+B+" still waiting";
    ologAdd({id:r.order_id, pair:T.pair, side:s, rate:String(plan.price), amount:fmt(plan.amount), kind:"instant", received:r.received, remains:r.remains, status});
    toast(msg, "ok"); $(s+"_isp").value = ""; $(s+"_isl").value = 0; updateInstant(s);
    await loadBalances(true); OR.refresh("quick"); refreshMarket();
  }catch(e){ toast(e.message, "err"); }
  finally{ btn.disabled = false; }
}

// =====================================================================
// CHART (YoBit's own candles, drawn on a canvas — no internet libraries)
// =====================================================================
const CH = { hover:-1, my:null };
document.querySelectorAll("#cranges button").forEach(b=>{ b.classList.toggle("on", Number(b.dataset.m)===T.cmode);
  b.onclick = ()=>{ T.cmode = Number(b.dataset.m); store("cmode", T.cmode); document.querySelectorAll("#cranges button").forEach(x=>x.classList.toggle("on", x===b)); T.candles = null; loadChart(); }; });
async function loadChart(quiet){
  if(!T.pair) return;
  const p = T.pair, mode = T.cmode;
  if(!quiet && !T.candles) $("cmsg").textContent = "Loading chart…", $("cmsg").style.display = "";
  try{
    const r = await call("/api/chart", {pair:p, mode});
    if(p!==T.pair || mode!==T.cmode) return;
    T.candles = (r.candles||[]).map(k=>[k[0], num(k[1]), num(k[2]), num(k[3]), num(k[4]), num(k[5]), num(k[6])]);
    $("cmsg").style.display = T.candles.length ? "none" : ""; if(!T.candles.length) $("cmsg").textContent = "No trades in this period";
    if(mode===24) setCh24(T.candles);
    else if(Date.now()-T.ch24At > 60000) call("/api/chart", {pair:p, mode:24}).then(x=>{ if(p===T.pair) setCh24((x.candles||[]).map(k=>[k[0],0,0,num(k[3]),0,0,num(k[6])])); }).catch(()=>{});
    drawChart();
  }catch(e){ if(p===T.pair){ T.candles = null; drawChart(); $("cmsg").textContent = e.message; $("cmsg").style.display = ""; } }
}
function setCh24(c){
  T.ch24At = Date.now();
  if(!c.length){ T.ch24 = null; return; }
  const open = c[0][3], last = T.tick ? num(T.tick.last) : c[c.length-1][6];
  T.ch24 = open ? (last/open-1)*100 : null; renderTicker();
}
function niceStep(range, n){ const raw = range/n, mag = Math.pow(10, Math.floor(Math.log10(raw))), r = raw/mag; return (r<1.5?1:r<3?2:r<7?5:10)*mag; }
function axisDp(step){ return Math.max(0, Math.min(8, -Math.floor(Math.log10(step)) + (step/Math.pow(10,Math.floor(Math.log10(step)))<2?1:0))); }
function tlabel(ms, mode){ const d = new Date(ms), p = (v)=>String(v).padStart(2,"0");
  return mode<=24 ? p(d.getHours())+":"+p(d.getMinutes()) : mode<=744 ? p(d.getDate())+"/"+p(d.getMonth()+1)+(mode<=168?" "+p(d.getHours())+"h":"") : p(d.getDate())+" "+["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"][d.getMonth()]; }
function drawChart(){
  const cv = $("chart"), wrap = $("cwrap"), W = wrap.clientWidth, H = wrap.clientHeight;
  if(!W || !H) return;
  const dpr = window.devicePixelRatio || 1;
  if(cv.width !== Math.round(W*dpr) || cv.height !== Math.round(H*dpr)){ cv.width = Math.round(W*dpr); cv.height = Math.round(H*dpr); cv.style.width = W+"px"; cv.style.height = H+"px"; }
  const c = cv.getContext("2d"); c.setTransform(dpr,0,0,dpr,0,0); c.clearRect(0,0,W,H);
  const d = T.candles; if(!d || !d.length){ $("chartInfo").textContent = ""; return; }
  const css = getComputedStyle(document.documentElement), G = "#22c07a", R = "#f0565b", M = "#8b94a3", mono = "11px "+css.getPropertyValue("--mono");
  c.font = mono;
  const lastW = c.measureText(fmt(T.tick ? T.tick.last : d[d.length-1][6])).width;
  const padR = CH.padR = Math.max(64, Math.ceil(lastW)+14), padB = 22, padT = 10, pw = W-padR, ph = H-padB-padT, volH = ph*0.2, priceH = ph-volH-4;
  const last = T.tick ? num(T.tick.last) : d[d.length-1][6];
  let lo = Infinity, hi = -Infinity, vmax = 0;
  d.forEach(k=>{ lo = Math.min(lo, k[5]); hi = Math.max(hi, k[4]); vmax = Math.max(vmax, k[1]); });
  lo = Math.min(lo, last); hi = Math.max(hi, last);
  if(hi===lo){ hi = hi*1.001 || 1; lo = lo*0.999; }
  const pad = (hi-lo)*0.07; hi += pad; lo -= pad;
  const y = (v)=> padT + (hi-v)/(hi-lo)*priceH;
  const n = d.length, step = pw/n, bw = Math.max(1, Math.min(12, step*0.7));
  const st = niceStep(hi-lo, Math.max(3, Math.floor(priceH/55))), dp = axisDp(st);
  c.font = mono; c.lineWidth = 1;
  for(let v = Math.ceil(lo/st)*st; v <= hi; v += st){
    const yy = Math.round(y(v))+.5; c.strokeStyle = "#1c2129"; c.beginPath(); c.moveTo(0,yy); c.lineTo(pw,yy); c.stroke();
    c.fillStyle = M; c.fillText(v.toFixed(dp), pw+6, yy+4);
  }
  const every = Math.max(1, Math.ceil(n/Math.max(2, Math.floor(pw/90))));
  for(let i=0;i<n;i+=every){ const x = Math.round(i*step+step/2)+.5; c.strokeStyle = "#1c2129"; c.beginPath(); c.moveTo(x,padT); c.lineTo(x,padT+ph); c.stroke();
    c.fillStyle = M; const l = tlabel(d[i][0], T.cmode); c.fillText(l, Math.min(pw-c.measureText(l).width, Math.max(0, x-c.measureText(l).width/2)), H-6); }
  d.forEach((k,i)=>{ const x = i*step+step/2, vh = vmax ? k[1]/vmax*volH : 0;
    c.fillStyle = k[6]>=k[3] ? "rgba(34,192,122,.30)" : "rgba(240,86,91,.30)"; c.fillRect(x-bw/2, padT+ph-vh, bw, vh); });
  d.forEach((k,i)=>{ const x = Math.round(i*step+step/2)+.5, up = k[6]>=k[3];
    c.strokeStyle = c.fillStyle = up ? G : R;
    c.beginPath(); c.moveTo(x, y(k[4])); c.lineTo(x, y(k[5])); c.stroke();
    const top = y(Math.max(k[3],k[6])), bh = Math.max(1, Math.abs(y(k[3])-y(k[6])));
    c.fillRect(Math.round(x-bw/2), top, Math.max(1, Math.round(bw)), bh); });
  const ly = Math.round(y(last))+.5, lc = d[n-1][6]>=d[n-1][3] ? G : R;
  c.setLineDash([3,3]); c.strokeStyle = lc; c.beginPath(); c.moveTo(0,ly); c.lineTo(pw,ly); c.stroke(); c.setLineDash([]);
  const lt = fmt(last); c.fillStyle = lc; c.fillRect(pw+1, ly-9, padR-2, 18); c.fillStyle = "#0b0e11"; c.fillText(lt, pw+5, ly+4);
  const hv = CH.hover>=0 && CH.hover<n ? CH.hover : n-1, k = d[hv];
  if(CH.hover>=0 && CH.hover<n){
    const x = Math.round(hv*step+step/2)+.5; c.strokeStyle = "#5b6472"; c.setLineDash([2,3]);
    c.beginPath(); c.moveTo(x,padT); c.lineTo(x,padT+ph); c.stroke();
    if(CH.my!=null && CH.my>padT && CH.my<padT+priceH){ const yy = Math.round(CH.my)+.5; c.beginPath(); c.moveTo(0,yy); c.lineTo(pw,yy); c.stroke();
      c.setLineDash([]); const pv = hi-(CH.my-padT)/priceH*(hi-lo); c.fillStyle = "#2a3039"; c.fillRect(pw+1, yy-9, padR-2, 18); c.fillStyle = "#e6e9ee"; c.fillText(pv.toFixed(Math.max(dp,2)), pw+5, yy+4); }
    c.setLineDash([]);
  }
  const ch = k[3] ? (k[6]/k[3]-1)*100 : 0, [B] = BQ();
  $("chartInfo").innerHTML = ts(k[0]/1000).slice(5,16)+" &nbsp;O <b>"+fmt(k[3])+"</b> H <b>"+fmt(k[4])+"</b> L <b>"+fmt(k[5])+"</b> C <b class='"+chgClass(ch)+"'>"+fmt(k[6])+"</b> &nbsp;V "+fmtVol(k[1])+" "+esc(B);
}
(function(){
  const wrap = $("cwrap");
  const at = (cx, cy)=>{ const r = wrap.getBoundingClientRect(), pw = r.width-(CH.padR||74), n = (T.candles||[]).length;
    const x = cx-r.left; CH.hover = x>=0 && x<=pw && n ? Math.min(n-1, Math.floor(x/(pw/n))) : -1; CH.my = cy-r.top; drawChart(); };
  wrap.addEventListener("mousemove", e=>at(e.clientX, e.clientY));
  wrap.addEventListener("mouseleave", ()=>{ CH.hover = -1; drawChart(); });
  wrap.addEventListener("touchstart", e=>{ const t = e.touches[0]; at(t.clientX, t.clientY); }, {passive:true});
  wrap.addEventListener("touchmove", e=>{ const t = e.touches[0]; at(t.clientX, t.clientY); }, {passive:true});
  wrap.addEventListener("touchend", ()=>{ CH.hover = -1; drawChart(); });
  if(window.ResizeObserver) new ResizeObserver(()=>drawChart()).observe(wrap); else window.addEventListener("resize", drawChart);
})();
window.addEventListener("resize", ()=>{ renderBook(); });

// =====================================================================
// ORDERS & HISTORY (shared by the Trade page bottom panel and the Orders tab)
// YoBit's API has no full order history, so orders placed from this app are
// also kept in a small local log and their status is checked with OrderInfo.
// =====================================================================
function olog(){ try{ return JSON.parse(load("olog")||"[]"); }catch(e){ return []; } }
function ologSave(l){ store("olog", JSON.stringify(l.slice(0, 300))); }
function ologAdd(o){
  const l = olog(), id = o.id && Number(o.id) ? String(o.id) : "local-"+Date.now();
  const filled = num(o.received), rem = num(o.remains);
  l.unshift({id, pair:o.pair, side:o.side, rate:String(o.rate), amount:String(o.amount), kind:o.kind, ts:Math.floor(Date.now()/1000),
    prof:o.prof || (S.status && S.status.active)||"", filled:String(filled), status: o.status!=null ? o.status : (rem>0 ? 0 : 1)});
  ologSave(l);
}
function myOlog(){ const prof = (S.status && S.status.active)||""; return olog().filter(o=>!o.prof || o.prof===prof); }
const OSTATUS = {0:"Open", 1:"Filled", 2:"Cancelled", 3:"Partly filled, cancelled"};
const OR = { open:{}, openAt:0, trades:{}, tradesAt:0, infos:{}, busy:false, views:{} };
function candidatePairs(){
  const set = new Set();
  if(T.pair) set.add(T.pair);
  ((S.status && S.status.recent_pairs)||[]).slice(0,12).forEach(p=>set.add(p));
  const weekAgo = Date.now()/1000 - 8*86400;
  myOlog().forEach(o=>{ if(o.ts > weekAgo || o.status===0) set.add(o.pair); });
  return Array.from(set).filter(p=>S.pairs[p] || !Object.keys(S.pairs).length);
}
const onlyIds = (r)=>{ const o = {}; for(const k in (r||{})) if(/^\d+$/.test(k) && r[k] && typeof r[k]==="object") o[k] = r[k]; return o; };
OR.fetchOpen = async function(full){
  const out = {};
  const pairs = full ? candidatePairs() : (T.pair ? [T.pair] : []);
  if(full){ try{ Object.assign(out, onlyIds(await priv("ActiveOrders", {}))); }catch(e){} }
  for(const p of pairs){ try{ Object.assign(out, onlyIds(await priv("ActiveOrders", {pair:p}))); }catch(e){} }
  if(full){ OR.open = out; } else { for(const id in OR.open) if(OR.open[id].pair===T.pair) delete OR.open[id]; Object.assign(OR.open, out); }
  OR.openAt = Date.now();
  // orders in the local log that are no longer open: ask YoBit what happened
  const l = olog(); let changed = false;
  for(const o of l){ if(o.status===0 && pairs.indexOf(o.pair)>=0 && !OR.open[o.id] && /^\d+$/.test(o.id)){
    try{ const r = onlyIds(await priv("OrderInfo", {order_id:o.id}))[o.id]; if(r){ o.status = Number(r.status); o.filled = String(num(r.start_amount)-num(r.amount)); changed = true; } }catch(e){} } }
  if(changed) ologSave(l);
};
OR.fetchTrades = async function(){
  // No "since" date: YoBit's docs say that with "since" only the last week is
  // available. Instead page back through the newest trades, 1,000 at a time,
  // until we reach the oldest date any history view asks for.
  const need = Math.min.apply(null, Object.values(OR.views).map(v=>OR.range(v).from)) || 0;
  const all = {};
  const pageBack = async (params)=>{
    for(let from=0, pages=0; pages<25; pages++, from+=1000){
      let got;
      try{ got = onlyIds(await priv("TradeHistory", Object.assign({count:1000, from}, params))); }catch(e){ break; }
      Object.assign(all, got);
      const ids = Object.keys(got); if(ids.length < 1000) break;
      const oldest = Math.min.apply(null, ids.map(id=>num(got[id].timestamp)));
      if(need && oldest < need) break;
    }
  };
  await pageBack({});
  for(const p of candidatePairs()) await pageBack({pair:p});
  OR.trades = all; OR.tradesAt = Date.now(); OR.tradesFrom = need;
};
// period filter -> {from, to} in unix seconds (0 = no limit)
OR.range = function(v){
  const now = Date.now()/1000;
  if(v.period==="custom"){
    const f = v.dfrom ? new Date(v.dfrom+"T00:00:00").getTime()/1000 : 0, t = v.dto ? new Date(v.dto+"T23:59:59").getTime()/1000 : 0;
    return {from:f||0, to:t||0};
  }
  if(v.period==="ytd") return {from:new Date(new Date().getFullYear(),0,1).getTime()/1000, to:0};
  if(v.period==="all") return {from:0, to:0};
  return {from: now - Number(v.period||0)*86400, to:0};
};
OR.refresh = async function(mode){
  if(!S.status || !S.status.key_set){ OR.renderAll(); return; }
  // one refresh at a time; a bigger request made meanwhile runs right after
  const rank = {quick:0, full:1, trades:2};
  if(OR.busy){ if(!OR.pending || rank[mode] > rank[OR.pending]) OR.pending = mode; return; }
  OR.busy = true; OR.renderAll(true);
  try{
    if(mode==="quick") await OR.fetchOpen(false);
    else { await OR.fetchOpen(true); const v = Object.values(OR.views).find(v=>v.tab==="ohist"||v.tab==="thist"); if(v || mode==="trades") await OR.fetchTrades(); }
  } finally {
    OR.busy = false; OR.renderAll();
    if(OR.pending){ const m = OR.pending; OR.pending = null; OR.refresh(m); }
  }
};
OR.mount = function(rootId, opts){
  const root = $(rootId); if(!root) return;
  const v = OR.views[rootId] = Object.assign({tab:"open", pair:"", period:"ytd", dfrom:"", dto:"", side:""}, OR.views[rootId]||{}, opts||{});
  root.innerHTML = "<div class='otabs'>"+
    [["open","Open orders"],["ohist","Order history"],["thist","Trade history"]].concat(v.assets?[["assets","Assets"]]:[])
      .map(([k,l])=>"<button data-ot='"+k+"' class='"+(v.tab===k?"on":"")+"'>"+l+(k==="open"?" <span class='cnt' data-cnt></span>":"")+"</button>").join("")+
    "<span class='sp'></span><div class='ofil'>"+
      "<select data-f='pair'><option value=''>All pairs</option></select>"+
      "<select data-f='days' title='Period'><option value='1'>24h</option><option value='7'>7 days</option><option value='30'>30 days</option><option value='90'>90 days</option>"+
        "<option value='ytd'>Since 1 Jan</option><option value='all'>All</option><option value='custom'>Custom dates…</option></select>"+
      "<span class='ofdates' data-f='dates'><input type='date' data-f='dfrom' title='From'><span class='muted'>–</span><input type='date' data-f='dto' title='To'></span>"+
      "<button class='btn sm' data-act='refresh' title='Refresh'>↻</button>"+
      "<button class='btn sm' data-act='cancelall'>Cancel all</button></div></div>"+
    "<div class='obody'></div>";
  root.querySelectorAll(".otabs [data-ot]").forEach(b=>b.onclick=()=>{ v.tab = b.dataset.ot;
    root.querySelectorAll(".otabs [data-ot]").forEach(x=>x.classList.toggle("on", x===b));
    if((v.tab==="ohist"||v.tab==="thist") && !OR.tradesAt) OR.refresh("trades"); else OR.render(rootId); });
  root.querySelector("[data-f='pair']").onchange = (e)=>{ v.pair = e.target.value; OR.render(rootId); };
  root.querySelector("[data-f='days']").value = String(v.period);
  const periodChanged = ()=>{ const r = OR.range(v); if(OR.tradesAt && (!OR.tradesFrom || (r.from && r.from < OR.tradesFrom) || (!r.from && OR.tradesFrom))) OR.refresh("trades"); else OR.render(rootId); };
  root.querySelector("[data-f='days']").onchange = (e)=>{ v.period = e.target.value; periodChanged(); };
  const y0 = new Date(new Date().getFullYear(),0,1), iso = (d)=>d.getFullYear()+"-"+String(d.getMonth()+1).padStart(2,"0")+"-"+String(d.getDate()).padStart(2,"0");
  const df = root.querySelector("[data-f='dfrom']"), dt = root.querySelector("[data-f='dto']");
  df.value = v.dfrom || iso(y0); dt.value = v.dto || iso(new Date()); v.dfrom = df.value; v.dto = dt.value;
  df.onchange = ()=>{ v.dfrom = df.value; periodChanged(); }; dt.onchange = ()=>{ v.dto = dt.value; OR.render(rootId); };
  root.querySelector("[data-act='refresh']").onclick = ()=>OR.refresh(v.tab==="open" ? "full" : "trades");
  root.querySelector("[data-act='cancelall']").onclick = ()=>OR.cancelAll(v);
  OR.render(rootId);
};
OR.renderAll = function(loading){ Object.keys(OR.views).forEach(id=>OR.render(id, loading)); };
OR.render = function(rootId, loading){
  const root = $(rootId), v = OR.views[rootId]; if(!root || !v) return;
  const body = root.querySelector(".obody"), keyed = S.status && S.status.key_set;
  const openList = Object.entries(OR.open).map(([id,o])=>Object.assign({id}, o));
  const cnt = root.querySelector("[data-cnt]"); if(cnt) cnt.textContent = openList.length ? "("+openList.length+")" : "";
  // pair filter options
  const pairs = new Set(candidatePairs()); openList.forEach(o=>pairs.add(o.pair)); Object.values(OR.trades).forEach(t=>pairs.add(t.pair));
  const sel = root.querySelector("[data-f='pair']"), cur = v.pair;
  sel.innerHTML = "<option value=''>All pairs</option>"+Array.from(pairs).sort().map(p=>"<option value='"+esc(p)+"'"+(p===cur?" selected":"")+">"+esc(prettyPair(p))+"</option>").join("");
  const hist = v.tab==="thist"||v.tab==="ohist";
  root.querySelector("[data-f='days']").style.display = hist ? "" : "none";
  root.querySelector("[data-f='dates']").style.display = hist && v.period==="custom" ? "" : "none";
  root.querySelector("[data-act='cancelall']").style.display = v.tab==="open" && openList.length ? "" : "none";
  sel.style.display = v.tab==="assets" ? "none" : "";
  if(!keyed){ body.innerHTML = "<div class='empty'>Add your API key in Settings to see your orders.</div>"; return; }
  const fp = (o)=>!v.pair || o.pair===v.pair;
  const rg = OR.range(v), since = rg.from, until = rg.to || Infinity;
  const spin = loading || OR.busy ? "<div class='note' style='margin:0 0 6px'>Updating…</div>" : "";
  if(v.tab==="open"){
    const list = openList.filter(fp).sort((a,b)=>num(b.timestamp_created)-num(a.timestamp_created));
    const logById = {}; myOlog().forEach(o=>logById[o.id]=o);
    body.innerHTML = spin + (list.length ? "<div class='oscroll'><table><thead><tr><th>Date</th><th>Pair</th><th>Side</th><th class='r'>Price</th><th class='r'>Amount</th><th class='r'>Filled</th><th class='r'>Total</th><th></th></tr></thead>"+
      list.map(o=>{ const lg = logById[o.id], start = lg ? num(lg.amount) : (OR.infos[o.id] ? num(OR.infos[o.id].start_amount) : null);
        const filled = start!=null ? Math.max(0, start-num(o.amount)) : null, [B,Q] = splitPair(o.pair).map(x=>x.toUpperCase());
        return "<tr><td class='muted'>"+ts(o.timestamp_created).slice(5,16)+"</td><td class='t'><a class='plink' data-p='"+esc(o.pair)+"'>"+esc(B+"/"+Q)+"</a></td>"+
          "<td class='"+(o.type==="buy"?"up":"down")+"'>"+esc(o.type)+"</td><td class='r'>"+fmt(o.rate)+"</td><td class='r'>"+fmt(start!=null?start:o.amount)+"</td>"+
          "<td class='r'>"+(filled!=null ? (start ? (filled/start*100).toFixed(1)+"%" : "–") : "<span class='muted' title='Placed outside this app'>–</span>")+"</td><td class='r'>"+fmt(num(o.rate)*num(o.amount))+" "+esc(Q)+"</td>"+
          "<td class='r'><button class='btn sm' data-cancel='"+esc(o.id)+"' data-desc='"+esc(o.type+" "+fmt(o.amount)+" "+B+" @ "+fmt(o.rate))+"'>Cancel</button></td></tr>"; }).join("")+"</table></div>"
      : "<div class='empty'>No open orders"+(v.pair?" for "+esc(prettyPair(v.pair)):"")+"</div>");
    body.querySelectorAll("[data-cancel]").forEach(b=>b.onclick=()=>OR.cancel(b.dataset.cancel, b.dataset.desc));
  } else if(v.tab==="thist"){
    const list = Object.entries(OR.trades).map(([id,t])=>Object.assign({tid:id}, t)).filter(t=>fp(t) && num(t.timestamp)>=since && num(t.timestamp)<=until).sort((a,b)=>num(b.timestamp)-num(a.timestamp));
    let sum = "";
    if(v.pair && list.length){ const [B,Q] = splitPair(v.pair).map(x=>x.toUpperCase()); let bb=0,bq=0,sb=0,sq=0;
      list.forEach(t=>{ const a = num(t.amount), q = a*num(t.rate); if(t.type==="buy"){ bb+=a; bq+=q; } else { sb+=a; sq+=q; } });
      sum = "<div class='osum'>"+list.length+" trades · bought <b class='up'>"+fmt(bb)+" "+B+"</b> for "+fmt(bq)+" "+Q+(bb?" (avg "+fmt(bq/bb)+")":"")+
        " · sold <b class='down'>"+fmt(sb)+" "+B+"</b> for "+fmt(sq)+" "+Q+(sb?" (avg "+fmt(sq/sb)+")":"")+"</div>"; }
    body.innerHTML = spin + sum + (list.length ? "<div class='oscroll'><table><thead><tr><th>Time</th><th>Pair</th><th>Side</th><th class='r'>Price</th><th class='r'>Amount</th><th class='r'>Total</th><th class='r'>Order</th></tr></thead>"+
      list.map(t=>{ const [B,Q] = splitPair(t.pair).map(x=>x.toUpperCase());
        return "<tr><td class='muted'>"+ts(t.timestamp).slice(0,16)+"</td><td class='t'><a class='plink' data-p='"+esc(t.pair)+"'>"+esc(B+"/"+Q)+"</a></td><td class='"+(t.type==="buy"?"up":"down")+"'>"+esc(t.type)+"</td>"+
          "<td class='r'>"+fmt(t.rate)+"</td><td class='r'>"+fmt(t.amount)+" "+esc(B)+"</td><td class='r'>"+fmt(num(t.rate)*num(t.amount))+" "+esc(Q)+"</td><td class='r muted'>"+esc(t.order_id)+"</td></tr>"; }).join("")+"</table></div>"
      : "<div class='empty'>"+(OR.tradesAt ? "No trades in this period"+(v.pair?" for "+esc(prettyPair(v.pair)):"")+"." : "Loading…")+"</div>");
  } else if(v.tab==="ohist"){
    // orders: from the local log + orders seen in trade history
    const map = {};
    myOlog().forEach(o=>{ map[o.id] = {id:o.id, pair:o.pair, side:o.side, rate:num(o.rate), amount:num(o.amount), filled:num(o.filled), ts:o.ts, kind:o.kind==="instant"?"Instant fill":"Limit", status: OR.open[o.id] ? 0 : o.status}; });
    Object.values(OR.trades).forEach(t=>{ const id = String(t.order_id); if(!id || id==="0") return;
      const m = map[id] || (map[id] = {id, pair:t.pair, side:t.type, rate:0, amount:0, filled:0, ts:num(t.timestamp), kind:"—", status: OR.open[id] ? 0 : 1, fromTrades:true, val:0});
      if(m.fromTrades){ m.filled += num(t.amount); m.amount = m.filled; m.val += num(t.amount)*num(t.rate); m.rate = m.val/m.filled; m.ts = Math.min(m.ts, num(t.timestamp)); } });
    const list = Object.values(map).filter(o=>fp(o) && o.ts>=since && o.ts<=until).sort((a,b)=>b.ts-a.ts);
    body.innerHTML = spin + (list.length ? "<div class='oscroll'><table><thead><tr><th>Date</th><th>Pair</th><th>Type</th><th>Side</th><th class='r'>Price</th><th class='r'>Amount</th><th class='r'>Filled</th><th class='r'>Status</th></tr></thead>"+
      list.map(o=>{ const [B,Q] = splitPair(o.pair).map(x=>x.toUpperCase()), st = OSTATUS[o.status] || "—";
        return "<tr><td class='muted'>"+ts(o.ts).slice(0,16)+"</td><td class='t'><a class='plink' data-p='"+esc(o.pair)+"'>"+esc(B+"/"+Q)+"</a></td><td class='t muted'>"+esc(o.kind)+"</td><td class='"+(o.side==="buy"?"up":"down")+"'>"+esc(o.side)+"</td>"+
          "<td class='r'>"+fmt(o.rate)+"</td><td class='r'>"+fmt(o.amount)+" "+esc(B)+"</td><td class='r'>"+fmt(o.filled)+"</td><td class='r t "+(o.status===1?"up":o.status===0?"":"muted")+"'>"+esc(st)+"</td></tr>"; }).join("")+"</table></div>"
      +"<div class='note'>Shows orders placed from this app (including cancelled ones) and orders found in your trade history. YoBit's API has no complete order history.</div>"
      : "<div class='empty'>No orders in this period.</div>");
  } else if(v.tab==="assets"){
    body.innerHTML = assetsTable(true);
  }
  body.querySelectorAll(".plink").forEach(a=>a.onclick=()=>openPair(a.dataset.p));
};
OR.cancel = async function(id, desc){
  if(!await confirmBox("Cancel order "+id+"?", "<p>"+esc(desc||"")+"</p>", "Cancel order", "sell")) return;
  try{ const r = await priv("CancelOrder", {order_id:id}); toast("Order "+id+" cancelled", "ok");
    const l = olog(); const o = l.find(x=>x.id===String(id)); if(o){ o.status = 2; ologSave(l); }
    delete OR.open[id]; if(r.funds) S.funds = r.funds; updateForms(); OR.renderAll(); loadBalances(true); }
  catch(e){ toast(e.message, "err"); }
};
OR.cancelAll = async function(v){
  const list = Object.entries(OR.open).filter(([id,o])=>!v.pair || o.pair===v.pair);
  if(!list.length) return;
  if(!await confirmBox("Cancel "+list.length+" open order"+(list.length>1?"s":"")+"?", "<p class='muted'>"+(v.pair?esc(prettyPair(v.pair)):"All pairs shown")+"</p>", "Cancel all", "sell")) return;
  let ok = 0;
  for(const [id] of list){ try{ await priv("CancelOrder", {order_id:id}); delete OR.open[id]; ok++;
    const l = olog(); const o = l.find(x=>x.id===String(id)); if(o){ o.status = 2; ologSave(l); } }catch(e){ toast("Order "+id+": "+e.message, "err"); } }
  toast("Cancelled "+ok+" order"+(ok===1?"":"s"), "ok"); OR.renderAll(); loadBalances(true);
};
function loadMine(){ OR.refresh("quick"); }

// ---------- balances (Wallet → Assets, and Trade → Assets) ----------
$("refreshBal").onclick = ()=>loadBalances();
$("hideZero").onchange = renderBalances; $("balFilter").oninput = renderBalances;
async function loadBalances(quiet){
  if(!S.status.key_set){ if(!quiet) $("balTable").innerHTML = "<div class='empty'>Add your API key in Settings</div>"; return; }
  try{
    const r = await priv("getInfo", {});
    S.funds = r.funds || {}; S.fundsAll = r.funds_incl_orders || {};
    showRights(r.rights); renderBalances(); updateForms(); buildCoinList(); swapPanels.forEach(p=>p.refreshBal()); updateWdAvail();
    OR.renderAll();
  }catch(e){ if(!quiet) $("balTable").innerHTML = "<div class='empty'>"+esc(e.message)+"</div>"; else toast(e.message, "err"); }
}
function showRights(rt){
  if(!rt) return;
  $("keyRights").innerHTML = "Key permissions: "+Object.keys(rt).map(k=>"<span class='tag' style='color:"+(rt[k]?"var(--green)":"var(--muted)")+"'>"+esc(k)+(rt[k]?" ✓":" ✗")+"</span>").join(" ");
}
function assetsTable(compact){
  const coins = Array.from(new Set(Object.keys(S.funds).concat(Object.keys(S.fundsAll)))).sort();
  const f = compact ? "" : $("balFilter").value.trim().toLowerCase(), hide = compact || $("hideZero").checked;
  const rows = coins.filter(c=>(!f || c.indexOf(f)>=0) && (!hide || num(S.fundsAll[c])>0 || num(S.funds[c])>0))
    .map(c=>{ const av = num(S.funds[c]), tot = Math.max(num(S.fundsAll[c]), av), usd = tot*usdRate(c); return {c, av, tot, usd}; })
    .sort((a,b)=>b.usd-a.usd || a.c.localeCompare(b.c));
  if(!rows.length) return "<div class='empty'>"+(coins.length?"No balances":"Press Refresh")+"</div>";
  const total = rows.reduce((s,r)=>s+r.usd, 0);
  return "<div class='osum'>Estimated total <b>"+(total ? "$"+fmt(total,2) : "–")+"</b> <span class='muted'>(from YoBit prices)</span></div>"+
    "<div class='oscroll'><table><thead><tr><th>Coin</th><th class='r'>Available</th><th class='r'>In orders</th><th class='r'>Total</th><th class='r'>≈ USD</th></tr></thead>"+
    rows.map(r=>"<tr><td class='t'><b>"+esc(r.c.toUpperCase())+"</b></td><td class='r'>"+fmt(r.av)+"</td><td class='r muted'>"+fmt(r.tot-r.av)+"</td><td class='r'>"+fmt(r.tot)+"</td><td class='r muted'>"+(r.usd?"$"+fmt(r.usd,2):"–")+"</td></tr>").join("")+"</table></div>";
}
function renderBalances(){ $("balTable").innerHTML = assetsTable(false); OR.renderAll(); }

// ---------- DeFi & Bridge ----------
const BRIDGE_KNOWN = ["usdt_usdc","wbtc_btc","btcb_btc","wshib_shib","usdt_usdttrc20","usdt_usdtbep20"];
function rootCoin(c){ return String(c).toLowerCase().replace(/(erc20|trc20|bep20|bsc)$/,"").replace(/^w(?=[a-z]{3,})/,"").replace(/b$/,""); }
function isBridge(name){
  if(BRIDGE_KNOWN.indexOf(name)>=0) return true;
  const [a,b] = splitPair(name); return a!==b && rootCoin(a)===rootCoin(b);
}
let poolsLoading = null;
async function loadPools(force){
  if(poolsLoading) return poolsLoading;
  if(!force && Object.keys(S.pools).length && Date.now()-(S.poolsAt||0) < 15000){ renderPools(); return; }
  poolsLoading = call("/api/defi", {}).then(d=>{ S.pools = (d && d.pools) || {}; S.poolsAt = Date.now(); buildCoinList(); renderPools(); })
    .catch(e=>{ toast(e.message, "err"); $("defiTable").innerHTML = $("bridgeCards").innerHTML = "<div class='empty'>"+esc(e.message)+"</div>"; })
    .finally(()=>{ poolsLoading = null; });
  return poolsLoading;
}
$("defiRefresh").onclick = ()=>loadPools(true); $("bridgeRefresh").onclick = ()=>loadPools(true);
$("defiFilter").oninput = renderPools;
function poolLiqUSD(p){ return ""; }
function renderPools(){
  const names = Object.keys(S.pools);
  const f = $("defiFilter").value.trim().toLowerCase();
  const list = names.filter(n=>!f || n.indexOf(f)>=0).sort((a,b)=>num(S.pools[b].vol2)*num(S.pools[b].price2) - num(S.pools[a].vol2)*num(S.pools[a].price2) || a.localeCompare(b));
  $("defiTable").innerHTML = list.length ? "<table><thead><tr><th>Pool</th><th class='r'>Price</th><th class='r'>Liquidity</th><th class='r'>24h volume</th><th class='r'>Fee</th></tr></thead>"+
    list.map(n=>{ const p = S.pools[n], [a,b] = splitPair(n);
      return "<tr class='click"+(defiPanel.pool===n?" sel":"")+"' data-pool='"+esc(n)+"'><td class='t'><b>"+coinLabel(a,p.algo1)+" / "+coinLabel(b,p.algo2)+"</b>"+(isBridge(n)?" <span class='tag'>bridge</span>":"")+
        "</td><td class='r'>"+fmt(p.price1)+"</td><td class='r'>"+fmtVol(p.liq1)+" / "+fmtVol(p.liq2)+"</td><td class='r'>"+fmtVol(p.vol1)+" / "+fmtVol(p.vol2)+"</td><td class='r'>"+fmt(num(p.fee)*100,2)+"%</td></tr>"; }).join("")+"</table>"
    : "<div class='empty'>No pools</div>";
  $("defiTable").querySelectorAll("tr[data-pool]").forEach(tr=>tr.onclick=()=>{ defiPanel.setPool(tr.dataset.pool); renderPools(); });
  const bl = names.filter(isBridge).sort();
  $("bridgeCards").innerHTML = bl.length ? bl.map(n=>{ const p = S.pools[n], [a,b] = splitPair(n);
      return "<div class='bcard"+(bridgePanel.pool===n?" sel":"")+"' data-pool='"+esc(n)+"'><div class='t'>"+coinLabel(a,p.algo1)+" ⇄ "+coinLabel(b,p.algo2)+"</div>"+
        "<div class='s'>1 "+esc(a.toUpperCase())+" = "+fmt(p.price1)+" "+esc(b.toUpperCase())+"</div>"+
        "<div class='s'>liquidity "+fmtVol(p.liq1)+" / "+fmtVol(p.liq2)+" · fee "+fmt(num(p.fee)*100,2)+"%</div></div>"; }).join("")
    : "<div class='empty'>No bridge pools found</div>";
  $("bridgeCards").querySelectorAll(".bcard").forEach(c=>c.onclick=()=>{ bridgePanel.setPool(c.dataset.pool); renderPools(); });
  swapPanels.forEach(sp=>sp.refreshPool());
}

function SwapPanel(root, title){
  const id = (s)=>root.id+"_"+s;
  root.innerHTML =
    "<h2>"+title+"</h2>"+
    "<div id='"+id("empty")+"' class='empty'>Pick a pool on the left</div>"+
    "<div id='"+id("body")+"' style='display:none'>"+
      "<div class='kv'><span>Pool</span><b id='"+id("pool")+"'></b></div>"+
      "<label style='margin-top:10px'>Direction</label><div class='seg small' id='"+id("dir")+"'><button class='n' data-d='0'></button><button class='n' data-d='1'></button></div>"+
      "<div style='margin-top:10px'><div class='labelrow'><label>You pay</label><span class='muted' style='font-size:12px' id='"+id("bal")+"'></span></div>"+
        "<div class='inline'><input class='num' id='"+id("amt")+"' inputmode='decimal' placeholder='0.00000000'>"+
        "<span class='btn' style='cursor:default;min-width:110px;text-align:center' id='"+id("payc")+"'></span></div></div>"+
      "<div class='pct'><button class='btn sm' data-p='25'>25%</button><button class='btn sm' data-p='50'>50%</button><button class='btn sm' data-p='75'>75%</button><button class='btn sm' data-p='100'>Max</button></div>"+
      "<div class='flip'><button class='btn' id='"+id("flip")+"' title='Swap direction'>⇅</button></div>"+
      "<div><label>You receive (estimate)</label><div class='inline'><input class='num' id='"+id("get")+"' readonly placeholder='–'>"+
        "<span class='btn' style='cursor:default;min-width:110px;text-align:center' id='"+id("getc")+"'></span></div></div>"+
      "<div id='"+id("info")+"' style='margin-top:8px'></div>"+
      "<button class='btn primary wide' id='"+id("go")+"'>Swap</button>"+
      "<div class='note'>The estimate comes from YoBit's own swap preview. You'll confirm before anything is sent.</div>"+
    "</div>";
  const P = { pool:"", pay:"", root, preview:null, timer:null, seq:0 };
  const el = (s)=>$(id(s));
  P.setPool = (name, pay)=>{
    P.pool = name; const [a,b] = splitPair(name);
    P.pay = pay || b; P.preview = null;
    el("empty").style.display = "none"; el("body").style.display = "";
    el("amt").value = ""; el("get").value = ""; el("info").innerHTML = "";
    P.refreshPool(); P.refreshBal();
    store(root.id+"_pool", name);
  };
  P.other = ()=>{ const [a,b] = splitPair(P.pool); return P.pay===a ? b : a; };
  P.algo = (c)=>{ const p = S.pools[P.pool]||{}, [a] = splitPair(P.pool); return c===a ? p.algo1 : p.algo2; };
  P.refreshPool = ()=>{
    if(!P.pool) return;
    const p = S.pools[P.pool]; const [a,b] = splitPair(P.pool);
    el("pool").innerHTML = coinLabel(a,p&&p.algo1)+" / "+coinLabel(b,p&&p.algo2) + (p ? " · fee "+fmt(num(p.fee)*100,2)+"%" : "");
    el("payc").innerHTML = coinLabel(P.pay, P.algo(P.pay)); el("getc").innerHTML = coinLabel(P.other(), P.algo(P.other()));
    el("go").textContent = "Swap "+P.pay.toUpperCase()+" → "+P.other().toUpperCase();
    const pc = [a,b], btns = el("dir").querySelectorAll("button");
    btns.forEach((bt,i)=>{ const from = pc[i], to = pc[1-i];
      bt.innerHTML = coinLabel(from, P.algo(from))+" → "+coinLabel(to, P.algo(to));
      bt.classList.toggle("on", P.pay===from); });
  };
  P.refreshBal = ()=>{
    if(!P.pool) return;
    el("bal").textContent = S.status && S.status.key_set ? "balance "+fmt(S.funds[P.pay]||0)+" "+P.pay.toUpperCase() : "";
  };
  P.spot = (amt)=>{ // estimate with no price impact, from pool prices
    const p = S.pools[P.pool]; if(!p) return 0; const [a] = splitPair(P.pool);
    return P.pay===a ? amt*num(p.price1) : amt/Math.max(num(p.price1),1e-18);
  };
  P.schedule = ()=>{
    clearTimeout(P.timer); P.preview = null;
    const amt = num(el("amt").value);
    if(!(amt>0)){ el("get").value=""; el("info").innerHTML=""; return; }
    el("get").value = "≈ "+fmt(P.spot(amt)*(1-num((S.pools[P.pool]||{}).fee)));
    if(!S.status.key_set){ el("info").innerHTML = "<div class='note'>Add your API key in Settings to get an exact quote and swap.</div>"; return; }
    el("info").innerHTML = "<div class='note'>Getting quote…</div>";
    P.timer = setTimeout(P.quote, 700);
  };
  P.quote = async ()=>{
    const amt = el("amt").value.trim(); if(!(num(amt)>0)) return null;
    const my = ++P.seq;
    try{
      const r = await priv("DefiSwapInfo", {pool:P.pool, PayCurrency:P.pay, PayAmount:amt});
      if(my!==P.seq) return null;
      const i = r.info || r;
      P.preview = {amt, info:i};
      el("get").value = fmt(i.get_amount);
      const spot = P.spot(num(amt)), impact = spot>0 ? Math.max(0,(1-num(i.get_amount)/spot)*100) : 0;
      el("info").innerHTML = kv("Rate", "1 "+esc(String(i.pay_currency||P.pay).toUpperCase())+" = "+fmt(num(i.get_amount)/num(amt))+" "+esc(String(i.get_currency||P.other()).toUpperCase())) +
        kv("Fee", fmt(i.fee_total)+" "+esc(String(i.fee_total_currency||"").toUpperCase())) +
        kv("Price impact (incl. fee)", impact.toFixed(2)+"%", impact>2?"warn":"") +
        (i.desc ? "<div class='note'>"+esc(i.desc)+"</div>" : "");
      return P.preview;
    }catch(e){ if(my===P.seq) el("info").innerHTML = "<div class='down' style='font-size:13px'>"+esc(e.message)+"</div>"; return null; }
  };
  el("amt").addEventListener("input", P.schedule);
  P.setPay = (c)=>{ if(c===P.pay) return; P.pay = c; el("amt").value=""; P.schedule(); P.refreshPool(); P.refreshBal(); };
  el("flip").onclick = ()=>P.setPay(P.other());
  el("dir").querySelectorAll("button").forEach((bt,i)=>bt.onclick=()=>P.setPay(splitPair(P.pool)[i]));
  root.querySelectorAll("[data-p]").forEach(b=>b.onclick=()=>{
    const bal = num(S.funds[P.pay]);
    if(!(bal>0)){ toast(S.status.key_set ? "No "+P.pay.toUpperCase()+" balance" : "Add your API key in Settings", "err"); return; }
    el("amt").value = fmt(floorTo(bal*Number(b.dataset.p)/100, 8)); P.schedule();
  });
  el("go").onclick = async ()=>{
    if(!S.status.key_set){ toast("Add your API key in Settings", "err"); return; }
    const amt = el("amt").value.trim(); if(!(num(amt)>0)){ toast("Enter an amount", "err"); return; }
    el("go").disabled = true;
    try{
      clearTimeout(P.timer);
      const q = await P.quote(); if(!q) return;
      const i = q.info, spot = P.spot(num(amt)), impact = spot>0 ? Math.max(0,(1-num(i.get_amount)/spot)*100) : 0;
      const html = kv("Pool", esc(P.pool)) + kv("You pay", esc(amt)+" "+coinLabel(P.pay, P.algo(P.pay))) +
        kv("You receive ≈", fmt(i.get_amount)+" "+coinLabel(P.other(), P.algo(P.other())), "up") +
        kv("Fee", fmt(i.fee_total)+" "+esc(String(i.fee_total_currency||"").toUpperCase())) +
        kv("Price impact", impact.toFixed(2)+"%", impact>2?"warn":"") +
        (impact>5 ? "<div class='warnbox' style='margin-top:10px'>Large price impact — this pool is thin for this amount.</div>" : "");
      if(!await confirmBox("Confirm swap", html, "Swap now", "primary")) return;
      const r = await priv("DefiSwap", {pool:P.pool, PayCurrency:P.pay, PayAmount:amt});
      const info = r.info || {};
      hlogAdd("slog", {kind: root.id==="bridgeSwap" ? "Bridge" : "DeFi", pool:P.pool, pay:String(info.pay_currency||P.pay).toLowerCase(), pay_amount:String(info.pay_amount||amt),
        get:String(info.get_currency||P.other()).toLowerCase(), get_amount:String(info.get_amount||""), fee:String(info.fee_total||""), fee_cur:String(info.fee_total_currency||"").toLowerCase(),
        price:String(info.price_of_swap||"")});
      toast("Swapped "+fmt(info.pay_amount||amt)+" "+P.pay.toUpperCase()+" → "+fmt(info.get_amount)+" "+P.other().toUpperCase(), "ok");
      el("amt").value = ""; el("get").value = ""; el("info").innerHTML = "";
      if(r.user){ el("info").innerHTML = "<div class='note'>New balances: "+fmt(r.user.new_balance1)+" "+esc(String(r.user.new_balance1_currency||"").toUpperCase())+
        " · "+fmt(r.user.new_balance2)+" "+esc(String(r.user.new_balance2_currency||"").toUpperCase())+"</div>"; }
      loadBalances(true); loadPools(true);
    }catch(e){ toast(e.message, "err"); }
    finally{ el("go").disabled = false; }
  };
  return P;
}
const defiPanel = SwapPanel($("defiSwap"), "Swap");
const bridgePanel = SwapPanel($("bridgeSwap"), "Bridge transfer");
const swapPanels = [defiPanel, bridgePanel];

// ---------- wallet: deposit with QR + min deposit ----------
function qrSvg(text){
  try{ const q = qrcode(0, "M"); q.addData(text); q.make(); return q.createSvgTag({cellSize:5, margin:2, scalable:true}); }
  catch(e){ return "<div class='empty' style='color:#000'>QR unavailable</div>"; }
}
// Read from YoBit's own deposit windows on 5 Dec 2026. Your own saved value (Wallet tab) overrides these.
const YOBIT_DEPOSIT_INFO = {
  ETH:   {min:"0.05", note:"This is Ethereum ETH (not Ethereum Classic ETC)."},
  ETC:   {min:"0.05", note:"This is Ethereum Classic ETC (not Ethereum ETH)."},
  TON:   {min:"0.05"},
  WAVES: {min:"0.5"},
  BTC:   {none:true, note:"If you use this address for a mining pool, set the pool's minimal payout to 0.001 BTC or 0.01 BTC."},
  LTC:{none:true}, DASH:{none:true}, USDTERC20:{none:true}, USDTTRC20:{none:true}, USDTBEP20:{none:true}, USDT:{none:true}
};
const YOBIT_INFO_DATE = "5 Dec 2026";
function minFromResponse(r){
  for(const k of Object.keys(r||{})){ if(/min/i.test(k) && r[k]!=null && r[k]!=="") return {key:k, val:r[k]}; }
  return null;
}
$("getDep").onclick = async ()=>{
  const c = $("depCoin").value.trim().toUpperCase(); if(!c){ toast("Pick a coin", "err"); return; }
  if($("depNew").checked && !await confirmBox("Generate a new address?", "<p class='muted'>YoBit will create a new deposit address for "+esc(c)+".</p>")) return;
  $("depOut").innerHTML = "<div class='empty'>Loading…</div>";
  try{
    const r = await priv("GetDepositAddress", {coinName:c, need_new:$("depNew").checked});
    const addr = String(r.address||"");
    depSnapshot(c, addr, r.processed_amount);
    const fromApi = minFromResponse(r), saved = (S.status.coin_notes||{})[c], known = YOBIT_DEPOSIT_INFO[c.replace(/[^A-Z0-9]/g,"")];
    const minVal = saved ? "<span class='warn'>"+fmt(saved)+" "+esc(c)+"</span> <span class='muted'>(your value)</span>"
      : known && known.min ? "<span class='warn'>"+fmt(known.min)+" "+esc(c)+"</span> <span class='muted'>(YoBit, checked "+YOBIT_INFO_DATE+")</span>"
      : known && known.none ? "<span class='muted'>none shown by YoBit</span>"
      : "<span class='muted'>not known — check YoBit or add your own</span>";
    const noteHtml = known && known.note ? "<div class='warnbox' style='margin-top:8px;font-size:12px'>"+esc(known.note)+"</div>" : "";
    const minHtml = fromApi ? kv("Minimum deposit", fmt(fromApi.val)+" "+esc(c), "warn") + noteHtml
      : "<div class='kv'><span>Minimum deposit</span><b>"+minVal+"</b></div>"+noteHtml+
        "<div class='inline' style='margin-top:6px'><input class='num' id='minNote' inputmode='decimal' placeholder='Set your own minimum (optional)' value='"+esc(saved||"")+"'>"+
        "<button class='btn sm' id='minSave'>Save</button></div>";
    const extra = Object.keys(r).filter(k=>["address","processed_amount","server_time"].indexOf(k)<0 && (!fromApi || k!==fromApi.key))
      .map(k=>kv(esc(k.replace(/_/g," ")), esc(typeof r[k]==="object"?JSON.stringify(r[k]):r[k]))).join("");
    $("depOut").innerHTML = "<div class='qrwrap'><div class='qr'>"+qrSvg(addr)+"</div><div class='qrinfo'>"+
      "<label>"+esc(c)+" deposit address</label><div class='addr'>"+esc(addr)+"</div>"+
      "<div class='row' style='margin:8px 0'><button class='btn sm' id='copyDep'>Copy address</button></div>"+
      minHtml + (r.processed_amount!=null ? kv("Deposited so far", fmt(r.processed_amount)+" "+esc(c)) : "") + extra +
      "<div class='note'>Send only "+esc(c)+" on the network YoBit lists for it. Amounts below the minimum may be lost.</div></div></div>";
    $("copyDep").onclick = ()=>{ (navigator.clipboard ? navigator.clipboard.writeText(addr) : Promise.reject()).then(()=>toast("Copied","ok"), ()=>toast("Select and copy it manually","err")); };
    if($("minSave")) $("minSave").onclick = async ()=>{
      try{ const notes = await call("/api/coinnote", {coin:c, min_deposit:$("minNote").value.trim()}); S.status.coin_notes = notes; toast("Saved minimum for "+c, "ok"); $("getDep").onclick(); }
      catch(e){ toast(e.message, "err"); }
    };
  }catch(e){ $("depOut").innerHTML = "<div class='empty'>"+esc(e.message)+"</div>"; }
};
$("depCoin").addEventListener("keydown", e=>{ if(e.key==="Enter") $("getDep").onclick(); });

// ---------- wallet: withdraw with QR scanning ----------
// Withdrawal fees read from YoBit's own withdrawal windows on 5 Dec 2026.
// YoBit takes the fee OUT of the amount you withdraw: the address receives amount − fee.
const YOBIT_WD_FEE = {BTC:"0.0012", ETH:"0.001", LTC:"0.005", DASH:"0.002", TON:"0.1", WAVES:"0.01", ETC:"0.005",
  USDTBEP20:"0.5", USDTERC20:"5", USDT:"5", USDTTRC20:"5"};
const coinKey = (c)=>String(c||"").toUpperCase().replace(/[^A-Z0-9]/g,"");
function wdFee(c){ const k = coinKey(c); return k in YOBIT_WD_FEE ? num(YOBIT_WD_FEE[k]) : null; }
function updateWdAvail(){
  const c = $("wdCoin").value.trim().toLowerCase();
  $("wdAvail").textContent = c && S.status.key_set ? "(available "+fmt(S.funds[c]||0)+")" : "";
  updateWdCalc();
}
function updateWdCalc(){
  const c = $("wdCoin").value.trim().toUpperCase(), amt = num($("wdAmt").value), fee = wdFee(c);
  if(!c){ $("wdCalc").innerHTML = ""; return; }
  let h = kv("Withdrawal fee", fee!=null ? fmt(fee)+" "+esc(c)+" <span class='muted'>(YoBit, 5 Dec 2026)</span>" : "<span class='muted'>not known for this coin — YoBit takes it from the amount</span>");
  h += kv("Recipient gets", fee!=null && amt>0 ? fmt(Math.max(0, amt-fee))+" "+esc(c) : "–", "up");
  if(fee!=null && amt>0 && amt<=fee) h += "<div class='down' style='font-size:12px'>The amount must be more than the fee.</div>";
  const av = num(S.funds[c.toLowerCase()]);
  if(amt>0 && S.status.key_set && amt>av) h += "<div class='down' style='font-size:12px'>More than your available "+fmt(av)+" "+esc(c)+".</div>";
  $("wdCalc").innerHTML = h;
}
$("wdCoin").addEventListener("input", updateWdAvail);
$("wdAmt").addEventListener("input", updateWdCalc);
$("wdMax").onclick = ()=>{
  const c = $("wdCoin").value.trim().toLowerCase();
  if(!c){ toast("Pick a coin first", "err"); return; }
  if(!S.status.key_set){ toast("Add your API key in Settings", "err"); return; }
  const av = S.funds[c];
  if(!(num(av)>0)){ toast("No "+c.toUpperCase()+" available", "err"); return; }
  $("wdAmt").value = String(av); updateWdCalc();   // whole balance; YoBit deducts the fee from it
};
const Scan = { stream:null, raf:0, detector:null, canvas:document.createElement("canvas"), jsqr:null };
function loadJsQR(){
  if(window.jsQR) return Promise.resolve(window.jsQR);
  if(Scan.jsqr) return Scan.jsqr;
  Scan.jsqr = new Promise((res, rej)=>{ const s = document.createElement("script"); s.src = "/lib/jsqr.js";
    s.onload = ()=>res(window.jsQR); s.onerror = ()=>rej(new Error("QR reader failed to load")); document.head.appendChild(s); });
  return Scan.jsqr;
}
function decodeImageData(img){ const r = window.jsQR && window.jsQR(img.data, img.width, img.height, {inversionAttempts:"attemptBoth"}); return r ? r.data : null; }
function parseScanned(text){
  let t = String(text||"").trim(), amount = null;
  const m = t.match(/^([a-z][a-z0-9+.-]*):(?:\/\/)?([^?]+)(?:\?(.*))?$/i);
  if(m && !/^0x/i.test(t)){
    t = m[2];
    if(m[3]){ const q = new URLSearchParams(m[3]); amount = q.get("amount") || q.get("tx_amount"); }
  }
  if(/^ethereum:/i.test(text)){ t = String(text).replace(/^ethereum:/i,"").split(/[?@/]/)[0]; }
  return {address:t, amount};
}
function useScanned(text){
  const p = parseScanned(text);
  if(!p.address){ toast("That QR code has no address", "err"); return; }
  $("wdAddr").value = p.address; $("wdAddr2").value = p.address;
  if(p.amount && !$("wdAmt").value) $("wdAmt").value = p.amount;
  closeScanner(); toast("Address scanned — check it before sending", "ok");
}
async function openScanner(){
  $("scanner").classList.add("on"); $("scanMsg").textContent = "Starting camera…";
  try{ await loadJsQR(); }catch(e){ $("scanMsg").textContent = e.message; }
  if("BarcodeDetector" in window){ try{ Scan.detector = new BarcodeDetector({formats:["qr_code"]}); }catch(e){ Scan.detector = null; } }
  if(!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia){ $("scanMsg").textContent = "No camera access here — use “From image…” with a screenshot or photo of the QR code."; return; }
  try{
    Scan.stream = await navigator.mediaDevices.getUserMedia({video:{facingMode:{ideal:"environment"}}, audio:false});
    const v = $("scanVideo"); v.srcObject = Scan.stream; await v.play();
    $("scanMsg").textContent = "Point the camera at the QR code.";
    const tick = async ()=>{
      if(!Scan.stream) return;
      if(v.readyState >= 2 && v.videoWidth){
        let found = null;
        if(Scan.detector){ try{ const r = await Scan.detector.detect(v); if(r && r[0]) found = r[0].rawValue; }catch(e){} }
        if(!found && window.jsQR){
          const c = Scan.canvas, w = Math.min(v.videoWidth, 800), h = Math.round(v.videoHeight*w/v.videoWidth);
          c.width = w; c.height = h; const ctx = c.getContext("2d", {willReadFrequently:true});
          ctx.drawImage(v, 0, 0, w, h); found = decodeImageData(ctx.getImageData(0,0,w,h));
        }
        if(found){ useScanned(found); return; }
      }
      Scan.raf = setTimeout(tick, 150);
    };
    tick();
  }catch(e){ $("scanMsg").textContent = "Camera not available ("+(e.name||e.message)+"). Use “From image…” instead."; }
}
function closeScanner(){
  clearTimeout(Scan.raf);
  if(Scan.stream){ Scan.stream.getTracks().forEach(t=>t.stop()); Scan.stream = null; }
  $("scanVideo").srcObject = null; $("scanner").classList.remove("on");
}
$("scanAddr").onclick = openScanner; $("scanClose").onclick = closeScanner;
$("scanFile").onchange = async (e)=>{
  const f = e.target.files && e.target.files[0]; e.target.value = ""; if(!f) return;
  try{
    await loadJsQR();
    const img = new Image(); const url = URL.createObjectURL(f);
    await new Promise((res, rej)=>{ img.onload = res; img.onerror = rej; img.src = url; });
    const c = Scan.canvas, scale = Math.min(1, 1600/Math.max(img.width, img.height));
    c.width = Math.round(img.width*scale); c.height = Math.round(img.height*scale);
    const ctx = c.getContext("2d", {willReadFrequently:true}); ctx.drawImage(img, 0, 0, c.width, c.height);
    URL.revokeObjectURL(url);
    const found = decodeImageData(ctx.getImageData(0,0,c.width,c.height));
    if(found) useScanned(found); else $("scanMsg").textContent = "No QR code found in that image. Try a sharper, closer picture.";
  }catch(err){ $("scanMsg").textContent = "Couldn't read that image."; }
};
$("wdBtn").onclick = async ()=>{
  const coin = $("wdCoin").value.trim().toUpperCase(), amt = $("wdAmt").value.trim(), a1 = $("wdAddr").value.trim(), a2 = $("wdAddr2").value.trim();
  if(!coin || !(num(amt)>0) || !a1){ toast("Fill in coin, amount and address", "err"); return; }
  if(a1!==a2){ toast("The two addresses don't match", "err"); return; }
  const fee = wdFee(coin);
  if(fee!=null && num(amt)<=fee){ toast("The amount must be more than the "+fmt(fee)+" "+coin+" fee", "err"); return; }
  const ok = await confirmBox("Withdraw "+esc(amt)+" "+esc(coin)+"?",
    kv("Amount", esc(amt)+" "+esc(coin)) + kv("Withdrawal fee", fee!=null ? fmt(fee)+" "+esc(coin) : "taken by YoBit") +
    kv("Recipient gets", fee!=null ? fmt(num(amt)-fee)+" "+esc(coin) : "amount − YoBit's fee", "up") +
    "<div class='kv'><span>To</span></div><div class='addr'>"+esc(a1)+"</div><div class='warnbox' style='margin-top:10px'>This can't be undone. Make sure the address is on the right network.</div>",
    "Withdraw", "sell");
  if(!ok) return;
  try{ const r = await priv("WithdrawCoinsToAddress", {coinName:coin, amount:amt, address:a1}); toast("Withdrawal request sent", "ok");
    hlogAdd("wlog", {coin, amount:amt, fee: fee!=null ? String(fee) : "", address:a1, server_time: r && r.server_time});
    $("wdAmt").value=""; $("wdAddr").value=""; $("wdAddr2").value=""; updateWdCalc(); loadBalances(true); renderWalletHist(); }
  catch(e){ toast(e.message, "err"); }
};

// =====================================================================
// MULTI-KEY BOT: the same Instant-fill trade or DeFi swap on several saved
// API keys, each sized as a % of that account's own balance, run one key
// after another with a fresh look at the order book before each key.
// =====================================================================
const BOT = { kind: ["defi","wd"].indexOf(load("bot_kind"))>=0 ? load("bot_kind") : "spot", coin: load("bot_coin")||"", pair: load("bot_pair")||"", pool: load("bot_pool")||"",
  side: load("bot_side")==="sell" ? "sell" : "buy", pay: load("bot_pay")||"", pct: load("bot_pct")||"50", slip: load("slip")||"3",
  sel: (()=>{ try{ return JSON.parse(load("bot_sel")||"{}"); }catch(e){ return {}; } })(), pcts:{}, bal:{}, loading:false,
  running:false, stop:false, book:null, results:null };
const privAs = (prof, method, params)=> call("/api/private", {method, params:params||{}, profile:prof});
const sleep = (ms)=> new Promise(r=>setTimeout(r, ms));
function botKeys(){ return ((S.status && S.status.profiles)||[]); }
function botSpend(){ if(BOT.kind==="wd") return BOT.coin.toLowerCase(); if(BOT.kind==="spot"){ if(!BOT.pair) return ""; const [b,q] = splitPair(BOT.pair); return BOT.side==="buy" ? q : b; } return BOT.pay; }
function botGet(){ if(BOT.kind==="wd") return BOT.coin.toLowerCase(); if(BOT.kind==="spot"){ if(!BOT.pair) return ""; const [b,q] = splitPair(BOT.pair); return BOT.side==="buy" ? b : q; }
  if(!BOT.pool) return ""; const [a,b] = splitPair(BOT.pool); return BOT.pay===a ? b : a; }
function coinText(c, algo){ const up = String(c||"").toUpperCase(), net = algo && NET_RE.test(algo) ? algo.toUpperCase() : "";
  const name = net && up.length > net.length && up.endsWith(net) ? up.slice(0,-net.length) : up; return name + (net ? " ("+net+")" : ""); }
function poolAlgo(c){ const p = S.pools[BOT.pool]||{}, [a] = splitPair(BOT.pool||"_"); return c===a ? p.algo1 : p.algo2; }
function botSave(){ store("bot_kind", BOT.kind); store("bot_pair", BOT.pair); store("bot_pool", BOT.pool); store("bot_side", BOT.side);
  store("bot_pay", BOT.pay); store("bot_pct", BOT.pct); store("bot_coin", BOT.coin); store("slip", BOT.slip); store("bot_sel", JSON.stringify(BOT.sel)); }
function botSelected(){ return botKeys().filter(k=>BOT.sel[k.name]!==false && k.secret_set); }
function botPctOf(name){ const v = BOT.pcts[name]; return num(v!=null && v!=="" ? v : BOT.pct); }

// ---- inputs ----
document.querySelectorAll("#botKind button").forEach(b=>b.onclick=()=>{ BOT.kind = b.dataset.k; botSave();
  if(BOT.kind==="defi") loadPools().then(renderBot); renderBot(); });
$("botPairBtn").onclick = ()=>{ S.pickFor = "bot"; openPicker(); };
function botSetPair(p){ BOT.pair = p; botSave(); BOT.book = null; renderBot(); botLoadBook(); }
$("botCoin").value = BOT.coin;
$("botCoin").addEventListener("input", ()=>{ BOT.coin = $("botCoin").value.trim().toUpperCase(); botSave(); renderBotKeys(); });
// saved withdrawal address per key and coin (kept on this device)
function wdAddrs(){ try{ return JSON.parse(load("wd_addr")||"{}"); }catch(e){ return {}; } }
function wdAddrOf(prof, coin){ return ((wdAddrs()[prof]||{})[coinKey(coin)]) || ""; }
async function wdEditAddr(prof){
  const coin = BOT.coin; if(!coin){ toast("Choose the coin first", "err"); return; }
  const cur = wdAddrOf(prof, coin);
  const ok = await confirmBox(coin+" address for “"+prof+"”",
    "<label>Destination address</label><input class='num' id='wdA1' value='"+esc(cur)+"' spellcheck='false' autocomplete='off'>"+
    "<label style='margin-top:10px'>Type or paste it again</label><input class='num' id='wdA2' value='"+esc(cur)+"' spellcheck='false' autocomplete='off'>"+
    "<div class='note'>Saved on this device for this key and coin only. Leave both empty to remove it. Make sure it is on the network YoBit uses for "+esc(coin)+".</div>", "Save address");
  if(!ok) return;
  const a1 = $("wdA1").value.trim(), a2 = $("wdA2").value.trim();
  if(a1!==a2){ toast("The two addresses don't match — not saved", "err"); return; }
  if(a1 && (a1.length>200 || /\s/.test(a1))){ toast("That address looks invalid", "err"); return; }
  const all = wdAddrs(); all[prof] = all[prof]||{}; if(a1) all[prof][coinKey(coin)] = a1; else delete all[prof][coinKey(coin)];
  store("wd_addr", JSON.stringify(all)); renderBotKeys(); toast(a1 ? "Address saved for "+prof : "Address removed", "ok");
}
$("botPool").onchange = ()=>{ BOT.pool = $("botPool").value; BOT.pay = splitPair(BOT.pool)[1]; botSave(); renderBot(); };
$("botPct").value = BOT.pct; $("botSlip").value = BOT.slip;
$("botPct").addEventListener("input", ()=>{ BOT.pct = $("botPct").value; botSave(); renderBotKeys(); });
$("botSlip").addEventListener("input", ()=>{ BOT.slip = $("botSlip").value; botSave(); renderBotKeys(); });
document.querySelectorAll("[data-bp]").forEach(b=>b.onclick=()=>{ BOT.pct = b.dataset.bp; $("botPct").value = BOT.pct; BOT.pcts = {}; botSave(); renderBotKeys(); });
$("botReload").onclick = ()=>botLoadBalances(true);
$("botRun").onclick = botRun;
$("botStop").onclick = ()=>{ BOT.stop = true; $("botStop").disabled = true; $("botStop").textContent = "Stopping…"; };

async function botLoadBook(){
  if(BOT.kind!=="spot" || !BOT.pair) return;
  try{ const d = await pub("depth", BOT.pair, 2000); BOT.book = d[BOT.pair] || {asks:[], bids:[]}; renderBotKeys(); }catch(e){}
}
async function botLoadBalances(force){
  if(BOT.loading) return; BOT.loading = true;
  try{
    for(const k of botKeys()){
      if(!k.secret_set){ BOT.bal[k.name] = {err:"secret missing — add it in Settings"}; continue; }
      if(!force && BOT.bal[k.name] && BOT.bal[k.name].at > Date.now()-60000) continue;
      BOT.bal[k.name] = Object.assign({}, BOT.bal[k.name]||{}, {loading:true}); renderBotKeys();
      try{ const r = await privAs(k.name, "getInfo"); BOT.bal[k.name] = {funds:r.funds||{}, at:Date.now()}; }
      catch(e){ BOT.bal[k.name] = {err:e.message, at:Date.now()}; }
      renderBotKeys();
    }
  } finally { BOT.loading = false; renderBotKeys(); }
}

// ---- preview: simulate the keys one after another on the same order book ----
function cloneSide(lv){ return (lv||[]).map(r=>[r[0], num(r[1])]); }
function consume(lv, amount){ let left = amount; while(left>1e-12 && lv.length){ const take = Math.min(left, lv[0][1]); lv[0][1] -= take; left -= take; if(lv[0][1] <= 1e-12) lv.shift(); } }
function botPreview(){
  const rows = [], spend = botSpend(), get = botGet();
  const fee = BOT.kind==="spot" ? num((S.pairs[BOT.pair]||{}).fee || 0.2) : num((S.pools[BOT.pool]||{}).fee)*100;
  const book = BOT.kind==="spot" && BOT.book ? {asks:cloneSide(BOT.book.asks), bids:cloneSide(BOT.book.bids)} : null;
  const minAmt = BOT.kind==="spot" ? num((S.pairs[BOT.pair]||{}).min_amount) : 0;
  for(const k of botKeys()){
    const b = BOT.bal[k.name]||{}, on = BOT.sel[k.name]!==false && k.secret_set;
    const avail = b.funds ? num(b.funds[spend]) : null, pct = botPctOf(k.name);
    let budget = avail!=null ? floorTo(avail*Math.min(100,Math.max(0,pct))/100, 8) : null;
    let est = null, note = "";
    if(!k.secret_set) note = "secret missing";
    else if(b.err) note = b.err;
    else if(avail==null) note = b.loading ? "loading…" : "";
    else if(!(budget>0)) note = "no "+spend.toUpperCase()+" balance";
    else if(BOT.kind==="wd"){
      const fee = wdFee(BOT.coin), addr = wdAddrOf(k.name, BOT.coin);
      if(!addr) note = "add an address";
      else if(fee!=null && budget<=fee) note = "less than the "+fmt(fee)+" fee";
      else { est = fee!=null ? budget-fee : budget; if(fee==null) note = "fee unknown — YoBit takes it from the amount"; }
    }
    else if(BOT.kind==="spot" && book && on){
      const plan = planSweep(BOT.side, budget, book, Math.max(0.1, num(BOT.slip)||3), fee);
      if(!plan) note = "no orders within max price move";
      else { est = plan.receive; if(minAmt && plan.amount < minAmt) note = "below pair minimum "+fmt(minAmt);
        else { consume(BOT.side==="buy" ? book.asks : book.bids, plan.amount); if(plan.bookShort) note = "book runs short — partial"; } }
    } else if(BOT.kind==="defi" && on){
      const p = S.pools[BOT.pool]; if(p){ const [a] = splitPair(BOT.pool); est = (BOT.pay===a ? budget*num(p.price1) : budget/Math.max(num(p.price1),1e-18))*(1-num(p.fee)); }
    }
    if(BOT.kind==="wd" && budget>0 && num(pct)>=100 && b.funds) budget = b.funds[spend];   // Max: exact balance, fee included
    rows.push({k, on, avail, pct, budget, est, note});
  }
  return rows;
}
function renderBot(){
  document.querySelectorAll("#botKind button").forEach(b=>b.classList.toggle("on", b.dataset.k===BOT.kind));
  $("botSpotPick").style.display = BOT.kind==="spot" ? "" : "none";
  $("botPoolPick").style.display = BOT.kind==="defi" ? "" : "none";
  $("botCoinPick").style.display = BOT.kind==="wd" ? "" : "none";
  $("botStepDir").style.display = BOT.kind==="wd" ? "none" : "";
  $("botSlipRow").style.display = BOT.kind==="spot" ? "" : "none";
  $("botPctLbl").textContent = BOT.kind==="wd" ? "How much of each account's balance (100% = Max: everything, fee taken from it)" : "How much of each account's balance";
  let n = 0; document.querySelectorAll("#tab-bot .bstep").forEach(st=>{ if(st.style.display!=="none") st.querySelector(".bnum").textContent = ++n; });
  $("botFootNote").textContent = BOT.kind==="wd"
    ? "Withdrawals go out one key after another, each to that key's own saved address. You can stop between keys. YoBit's API doesn't report when a withdrawal completes — check each account's history on YoBit."
    : "Orders go out one key after another. Before each key, the bot reads the order book again, so a key that comes later never pays more than your max price move. Anything left unfilled is cancelled straight away.";
  if(BOT.kind==="wd"){ renderBotKeys(); return; }
  if(BOT.kind==="spot"){
    const [b,q] = BOT.pair ? splitPair(BOT.pair).map(x=>x.toUpperCase()) : ["",""];
    $("botPairTxt").innerHTML = BOT.pair ? esc(b)+" <span class='q'>/ "+esc(q)+"</span>" : "Choose a pair";
    $("botDir").innerHTML = BOT.pair ? "<button class='b"+(BOT.side==="buy"?" on":"")+"' data-d='buy'>Buy "+esc(b)+"</button><button class='s"+(BOT.side==="sell"?" on":"")+"' data-d='sell'>Sell "+esc(b)+"</button>"
      : "<span class='muted' style='padding:6px'>Choose a pair first</span>";
    $("botDir").querySelectorAll("[data-d]").forEach(x=>x.onclick=()=>{ BOT.side = x.dataset.d; botSave(); renderBot(); });
  } else {
    const names = Object.keys(S.pools).sort((a,b)=>(isBridge(b)-isBridge(a)) || a.localeCompare(b));
    if(BOT.pool && !S.pools[BOT.pool] && names.length) BOT.pool = "";
    if(!BOT.pool && names.length){ BOT.pool = names[0]; BOT.pay = splitPair(BOT.pool)[1]; }
    $("botPool").innerHTML = names.length ? names.map(n=>{ const p = S.pools[n], [a,b] = splitPair(n);
      return "<option value='"+esc(n)+"'"+(n===BOT.pool?" selected":"")+">"+(isBridge(n)?"Bridge · ":"DeFi · ")+esc(coinText(a,p.algo1))+" ⇄ "+esc(coinText(b,p.algo2))+"</option>"; }).join("")
      : "<option>Loading pools…</option>";
    if(BOT.pool){ const [a,b] = splitPair(BOT.pool); if(BOT.pay!==a && BOT.pay!==b) BOT.pay = b;
      $("botDir").innerHTML = [[b,a],[a,b]].map(([x,y])=>"<button class='n"+(BOT.pay===x?" on":"")+"' data-pay='"+esc(x)+"'>"+esc(coinText(x,poolAlgo(x)))+" → "+esc(coinText(y,poolAlgo(y)))+"</button>").join("");
      $("botDir").querySelectorAll("[data-pay]").forEach(x=>x.onclick=()=>{ BOT.pay = x.dataset.pay; botSave(); renderBot(); }); }
    else $("botDir").innerHTML = "<span class='muted' style='padding:6px'>Loading pools…</span>";
  }
  renderBotKeys();
}
function renderBotKeys(){
  const keys = botKeys(), spend = botSpend().toUpperCase(), get = botGet().toUpperCase();
  if(!keys.length){ $("botKeys").innerHTML = "<div class='empty'>Add your API keys in Settings first.</div>"; $("botRun").disabled = true; return; }
  if(BOT.kind==="wd" && !S.status.withdrawals_enabled){
    $("botKeys").innerHTML = "<div class='warnbox'>Withdrawals are switched off. Turn them on in <b>Settings → Withdrawals</b> to use batch withdraw. Each key also needs the <b>withdrawals</b> permission on YoBit.</div>";
    $("botRun").disabled = true; $("botRun").textContent = "Run"; return; }
  if(BOT.kind==="wd" && !BOT.coin){ $("botKeys").innerHTML = "<div class='empty'>Choose the coin to withdraw first.</div>"; $("botRun").disabled = true; return; }
  const rows = botPreview(); let tot = 0, totEst = 0, n = 0;
  $("botKeys").innerHTML = "<div class='oscroll'><table class='bottbl'><thead><tr><th></th><th>Key</th><th class='r'>Available"+(spend?" ("+esc(spend)+")":"")+"</th><th class='r'>%</th><th class='r'>Will spend</th><th class='r'>≈ Get"+(get?" ("+esc(get)+")":"")+"</th><th></th></tr></thead>"+
    rows.map(r=>{ const ok = r.on && r.budget>0 && r.est!=null && !/minimum|no orders|missing|no |add an address|less than/.test(r.note);
      if(ok){ tot += num(r.budget); totEst += num(r.est); n++; }
      return "<tr class='"+(r.on?"":"off")+"'><td><input type='checkbox' data-bk='"+esc(r.k.name)+"'"+(r.on?" checked":"")+(r.k.secret_set?"":" disabled")+"></td>"+
        "<td class='t'><b>"+esc(r.k.name)+"</b>"+(r.k.name===S.status.active?" <span class='tag'>in use</span>":"")+"</td>"+
        "<td class='r'>"+(r.avail!=null ? fmt(r.avail) : "<span class='muted'>–</span>")+"</td>"+
        "<td class='r'><input class='num bpct' data-bpk='"+esc(r.k.name)+"' inputmode='decimal' value='"+esc(BOT.pcts[r.k.name]!=null?BOT.pcts[r.k.name]:"")+"' placeholder='"+esc(BOT.pct)+"'></td>"+
        "<td class='r'>"+(r.budget>0 ? fmt(r.budget) : "–")+"</td><td class='r up'>"+(r.est!=null && r.on ? fmt(r.est) : "–")+"</td>"+
        "<td class='t bnote "+(ok?"":"warn")+"'>"+(BOT.kind==="wd" ? "<span class='waddr' title='"+esc(wdAddrOf(r.k.name, BOT.coin))+"'>"+esc(shortAddr(wdAddrOf(r.k.name, BOT.coin))||"")+"</span> <button class='btn sm' data-wa='"+esc(r.k.name)+"'>"+(wdAddrOf(r.k.name, BOT.coin)?"Edit":"Add address")+"</button> " : "")+esc(r.note)+"</td></tr>"; }).join("")+
    "<tr class='btot'><td></td><td class='t'><b>Total</b></td><td></td><td></td><td class='r'><b>"+(tot?fmt(tot)+" "+esc(spend):"–")+"</b></td><td class='r up'><b>"+(totEst?"≈ "+fmt(totEst)+" "+esc(get):"–")+"</b></td><td></td></tr></table></div>"+
    (BOT.kind==="wd" ? "<div class='note'>“≈ Get” is what arrives at each address after YoBit's withdrawal fee"+(wdFee(BOT.coin)!=null?" ("+fmt(wdFee(BOT.coin))+" "+esc(BOT.coin)+" per withdrawal)":"")+". Each key sends to its own saved address.</div>" :
     BOT.kind==="spot" ? "<div class='note'>The estimate plays the keys one after another on today's order book, so later keys see the prices left after earlier ones.</div>" : "<div class='note'>Estimate from the pool price; each key gets an exact quote from YoBit when it runs.</div>");
  $("botKeys").querySelectorAll("[data-wa]").forEach(b=>b.onclick=()=>wdEditAddr(b.dataset.wa));
  $("botKeys").querySelectorAll("[data-bk]").forEach(c=>c.onchange=()=>{ BOT.sel[c.dataset.bk] = c.checked; botSave(); renderBotKeys(); });
  $("botKeys").querySelectorAll("[data-bpk]").forEach(i=>i.onchange=()=>{ const v = i.value.trim(); if(v==="") delete BOT.pcts[i.dataset.bpk]; else BOT.pcts[i.dataset.bpk] = v; renderBotKeys(); });
  $("botRun").disabled = BOT.running || !n;
  $("botRun").textContent = BOT.running ? "Running…" : (BOT.kind==="wd" ? "Withdraw from " : "Run on ")+n+" key"+(n===1?"":"s");
}

// ---- run ----
function botResultRow(name, status, detail, cls){
  BOT.results = BOT.results || {}; BOT.results[name] = {status, detail, cls};
  $("botLog").innerHTML = "<table><tbody>"+Object.entries(BOT.results).map(([k,r])=>"<tr><td class='t'><b>"+esc(k)+"</b></td><td class='t "+(r.cls||"")+"'>"+esc(r.status)+"</td><td class='t muted' style='white-space:normal'>"+r.detail+"</td></tr>").join("")+"</tbody></table>";
}
async function botRun(){
  if(BOT.running) return;
  if(BOT.kind==="spot" && !BOT.pair){ toast("Choose a pair first", "err"); return; }
  if(BOT.kind==="defi" && !BOT.pool){ toast("Choose a pool first", "err"); return; }
  if(BOT.kind==="wd" && (!BOT.coin || !S.status.withdrawals_enabled)){ toast(BOT.coin ? "Turn on withdrawals in Settings first" : "Choose the coin first", "err"); return; }
  await botLoadBalances(true); if(BOT.kind==="spot") await botLoadBook();
  const rows = botPreview().filter(r=>r.on && r.budget>0 && r.est!=null && !/minimum|no orders|missing|no |add an address|less than/.test(r.note));
  if(!rows.length){ toast("Nothing to run — check balances and the keys you selected", "err"); return; }
  const spend = botSpend().toUpperCase(), get = botGet().toUpperCase();
  if(BOT.kind==="wd"){ await botRunWithdraw(rows); return; }
  const what = BOT.kind==="spot" ? (BOT.side==="buy" ? "Buy " : "Sell ")+splitPair(BOT.pair)[0].toUpperCase()+" on "+prettyPair(BOT.pair)+" (Instant fill, max move "+esc(BOT.slip)+"%)"
                                 : "Swap "+coinText(BOT.pay, poolAlgo(BOT.pay))+" → "+coinText(botGet(), poolAlgo(botGet()));
  const html = "<p style='margin-top:0'>"+esc(what)+"</p><table><thead><tr><th>Key</th><th class='r'>Spend</th><th class='r'>≈ Get</th></tr></thead>"+
    rows.map(r=>"<tr><td class='t'>"+esc(r.k.name)+"</td><td class='r'>"+fmt(r.budget)+" "+esc(spend)+"</td><td class='r up'>"+fmt(r.est)+" "+esc(get)+"</td></tr>").join("")+"</table>"+
    "<div class='note'>Sent from each key one after another. Unfilled parts are cancelled. You can stop between keys.</div>";
  if(!await confirmBox("Run on "+rows.length+" key"+(rows.length===1?"":"s")+"?", html, "Run now", BOT.kind==="spot" ? (BOT.side==="buy"?"buy":"sell") : "primary")) return;
  BOT.running = true; BOT.stop = false; BOT.results = {}; renderBotKeys();
  $("botStop").style.display = ""; $("botStop").disabled = false; $("botStop").textContent = "Stop after current key";
  $("botWhen").textContent = new Date().toLocaleTimeString();
  rows.forEach(r=>botResultRow(r.k.name, "waiting", "", "muted"));
  let i = 0;
  for(const r of rows){
    const name = r.k.name;
    if(BOT.stop){ botResultRow(name, "stopped", "Not run — you pressed Stop.", "muted"); continue; }
    botResultRow(name, "running…", "", "warn");
    try{
      const info = await privAs(name, "getInfo"); const avail = num((info.funds||{})[botSpend()]);
      BOT.bal[name] = {funds:info.funds||{}, at:Date.now()};
      const budget = floorTo(avail*Math.min(100,Math.max(0,botPctOf(name)))/100, 8);
      if(!(budget>0)){ botResultRow(name, "skipped", "No "+esc(spend)+" available.", "muted"); continue; }
      if(BOT.kind==="spot"){
        const [B,Q] = splitPair(BOT.pair).map(x=>x.toUpperCase()), m = S.pairs[BOT.pair]||{};
        const d = await pub("depth", BOT.pair, 2000 - (i++)); const book = d[BOT.pair] || {asks:[], bids:[]};   // fresh book for every key
        const plan = planSweep(BOT.side, budget, book, Math.max(0.1, num(BOT.slip)||3), num(m.fee||0.2));
        if(!plan){ botResultRow(name, "skipped", "No orders left within the "+esc(BOT.slip)+"% max price move.", "muted"); continue; }
        if(m.min_amount && plan.amount < num(m.min_amount)){ botResultRow(name, "skipped", "Below the pair minimum of "+fmt(m.min_amount)+" "+esc(B)+".", "muted"); continue; }
        const t = await privAs(name, "Trade", {pair:BOT.pair, type:BOT.side, rate:String(plan.price), amount:fmt(plan.amount)});
        let left = "", status = 1;
        if(num(t.remains)>0 && t.order_id){
          try{ await privAs(name, "CancelOrder", {order_id:String(t.order_id)}); left = " · unfilled "+fmt(t.remains)+" "+esc(B)+" cancelled"; status = 3; }
          catch(e){ left = " · <span class='down'>couldn't cancel leftover "+fmt(t.remains)+" "+esc(B)+": "+esc(e.message)+"</span>"; status = 0; }
        }
        ologAdd({id:t.order_id, pair:BOT.pair, side:BOT.side, rate:String(plan.price), amount:fmt(plan.amount), kind:"instant", received:t.received, remains:t.remains, status, prof:name});
        botResultRow(name, "done", (BOT.side==="buy" ? "Bought " : "Sold ")+"<b>"+fmt(t.received)+" "+esc(B)+"</b> · avg ≈ "+fmt(plan.avg)+" "+esc(Q)+" · "+plan.levels+" order"+(plan.levels>1?"s":"")+left, "up");
      } else {
        const s = await privAs(name, "DefiSwap", {pool:BOT.pool, PayCurrency:BOT.pay, PayAmount:fmt(budget)});
        const inf = s.info || {};
        hlogAdd("slog", {kind:isBridge(BOT.pool)?"Bridge":"DeFi", pool:BOT.pool, pay:String(inf.pay_currency||BOT.pay).toLowerCase(), pay_amount:String(inf.pay_amount||budget),
          get:String(inf.get_currency||botGet()).toLowerCase(), get_amount:String(inf.get_amount||""), fee:String(inf.fee_total||""), fee_cur:String(inf.fee_total_currency||"").toLowerCase(),
          price:String(inf.price_of_swap||""), prof:name});
        botResultRow(name, "done", "Paid "+fmt(inf.pay_amount||budget)+" "+esc(spend)+" → got <b>"+fmt(inf.get_amount)+" "+esc(get)+"</b>"+(inf.fee_total?" · fee "+fmt(inf.fee_total)+" "+esc(String(inf.fee_total_currency||"").toUpperCase()):""), "up");
      }
    }catch(e){ botResultRow(name, "error", esc(e.message), "down"); }
    await sleep(400);
  }
  BOT.running = false; $("botStop").style.display = "none";
  toast("Bot finished", "ok");
  botLoadBalances(true); if(BOT.kind==="spot") botLoadBook(); else loadPools(true);
  if(S.status.key_set){ loadBalances(true); OR.refresh("quick"); }
  renderWalletHist();
}

async function botRunWithdraw(rows){
  const coin = BOT.coin, fee = wdFee(coin);
  const html = "<div class='warnbox' style='margin-bottom:10px'>Withdrawals can't be reversed. Check every address.</div>"+
    "<table><thead><tr><th>Key</th><th class='r'>Withdraw</th><th class='r'>Arrives</th><th>To</th></tr></thead>"+
    rows.map(r=>{ const a = wdAddrOf(r.k.name, coin); return "<tr><td class='t'>"+esc(r.k.name)+"</td><td class='r'>"+fmt(r.budget)+"</td><td class='r up'>"+(fee!=null?fmt(num(r.budget)-fee):"amount − fee")+"</td>"+
      "<td class='t' style='font-family:var(--mono);white-space:normal;word-break:break-all;font-size:11.5px'>"+esc(a)+"</td></tr>"; }).join("")+"</table>"+
    "<label style='margin-top:12px'>Type <b>WITHDRAW</b> to confirm</label><input id='wdConfirmWord' autocomplete='off' spellcheck='false'>";
  if(!await confirmBox("Withdraw "+esc(coin)+" from "+rows.length+" key"+(rows.length===1?"":"s")+"?", html, "Withdraw now", "sell")) return;
  if(($("wdConfirmWord").value||"").trim().toUpperCase()!=="WITHDRAW"){ toast("Not confirmed — nothing was sent", "err"); return; }
  BOT.running = true; BOT.stop = false; BOT.results = {}; renderBotKeys();
  $("botStop").style.display = ""; $("botStop").disabled = false; $("botStop").textContent = "Stop after current key";
  $("botWhen").textContent = new Date().toLocaleTimeString();
  rows.forEach(r=>botResultRow(r.k.name, "waiting", "", "muted"));
  for(const r of rows){
    const name = r.k.name, addr = wdAddrOf(name, coin);
    if(BOT.stop){ botResultRow(name, "stopped", "Not run — you pressed Stop.", "muted"); continue; }
    botResultRow(name, "running…", "", "warn");
    try{
      const info = await privAs(name, "getInfo"); const funds = info.funds||{}, avail = num(funds[coin.toLowerCase()]);
      BOT.bal[name] = {funds, at:Date.now()};
      const pct = Math.min(100, Math.max(0, botPctOf(name)));
      const amount = pct>=100 ? String(funds[coin.toLowerCase()]||"0") : fmt(floorTo(avail*pct/100, 8));
      if(!(num(amount)>0)){ botResultRow(name, "skipped", "No "+esc(coin)+" available.", "muted"); continue; }
      if(fee!=null && num(amount)<=fee){ botResultRow(name, "skipped", "Less than the "+fmt(fee)+" "+esc(coin)+" fee.", "muted"); continue; }
      await privAs(name, "WithdrawCoinsToAddress", {coinName:coin, amount, address:addr});
      hlogAdd("wlog", {coin, amount, fee: fee!=null ? String(fee) : "", address:addr, prof:name});
      botResultRow(name, "sent", "Withdrew <b>"+fmt(amount)+" "+esc(coin)+"</b>"+(fee!=null?" · arrives "+fmt(num(amount)-fee):"")+" → <span style='font-family:var(--mono)'>"+esc(shortAddr(addr))+"</span>", "up");
    }catch(e){ botResultRow(name, "error", esc(e.message)+(/permission|right|withdraw/i.test(e.message)?" — does this key have the <b>withdrawals</b> permission?":""), "down"); }
    await sleep(500);
  }
  BOT.running = false; $("botStop").style.display = "none";
  toast("Batch withdraw finished — check each account's history on YoBit", "ok");
  botLoadBalances(true); if(S.status.key_set) loadBalances(true); renderWalletHist();
}

// ---------- wallet history ----------
// YoBit's API has no deposit, withdrawal or DeFi history, so the app keeps its own
// record of what you do here, per API key. The full history is on YoBit's website.
function hlog(name){ try{ return JSON.parse(load(name)||"[]"); }catch(e){ return []; } }
function hlogAdd(name, rec){ const l = hlog(name); l.unshift(Object.assign({ts:Math.floor(Date.now()/1000), prof:(S.status&&S.status.active)||""}, rec)); store(name, JSON.stringify(l.slice(0,500))); }
const myLog = (name)=> hlog(name).filter(r=>!r.prof || r.prof===((S.status&&S.status.active)||""));
function depSnapshot(coin, addr, processed){
  // "Deposited via this address" only ever grows: a rise since last check = a new deposit
  if(processed==null) return;
  const prof = (S.status&&S.status.active)||"", l = hlog("dsnap");
  const prev = l.find(x=>x.coin===coin && x.address===addr && (x.prof||"")===prof);
  const now = num(processed);
  if(prev && now > num(prev.processed)) hlogAdd("dlog", {coin, amount:String(+(now-num(prev.processed)).toFixed(8)), address:addr});
  const rest = l.filter(x=>!(x.coin===coin && x.address===addr && (x.prof||"")===prof));
  rest.unshift({coin, address:addr, processed:String(processed), ts:Math.floor(Date.now()/1000), prof});
  store("dsnap", JSON.stringify(rest.slice(0,200)));
}
let WH_TAB = "wd";
document.querySelectorAll("#whTabs [data-wh]").forEach(b=>b.onclick=()=>{ WH_TAB = b.dataset.wh;
  document.querySelectorAll("#whTabs [data-wh]").forEach(x=>x.classList.toggle("on", x===b)); renderWalletHist(); });
function shortAddr(a){ a = String(a||""); return a.length > 18 ? a.slice(0,8)+"…"+a.slice(-6) : a; }
function renderWalletHist(){
  const body = $("whBody"); if(!body) return;
  $("ybHist").href = ((S.status&&S.status.base)||"https://yobit.net") + "/en/history/";
  const note = (t)=>"<div class='note'>"+t+"</div>";
  if(WH_TAB==="wd"){
    const l = myLog("wlog");
    body.innerHTML = (l.length ? "<div class='oscroll'><table><thead><tr><th>Date</th><th>Coin</th><th class='r'>Amount</th><th class='r'>Fee</th><th class='r'>Recipient gets</th><th>To</th></tr></thead>"+
      l.map(w=>"<tr><td class='muted'>"+ts(w.ts).slice(0,16)+"</td><td class='t'><b>"+esc(w.coin)+"</b></td><td class='r'>"+fmt(w.amount)+"</td><td class='r muted'>"+(w.fee?fmt(w.fee):"–")+"</td>"+
        "<td class='r up'>"+(w.fee?fmt(num(w.amount)-num(w.fee)):"–")+"</td><td class='t' title='"+esc(w.address)+"' style='font-family:var(--mono)'>"+esc(shortAddr(w.address))+"</td></tr>").join("")+"</table></div>"
      : "<div class='empty'>No withdrawals made from this app yet.</div>") +
      note("Withdrawal requests sent from this app. YoBit's API doesn't report their status or transaction ID — check <b>Full history on YoBit</b> for that.");
  } else if(WH_TAB==="swap"){
    const l = myLog("slog");
    body.innerHTML = (l.length ? "<div class='oscroll'><table><thead><tr><th>Date</th><th>Type</th><th>Pool</th><th class='r'>Paid</th><th class='r'>Received</th><th class='r'>Fee</th></tr></thead>"+
      l.map(w=>{ const [a,b] = splitPair(w.pool); return "<tr><td class='muted'>"+ts(w.ts).slice(0,16)+"</td><td class='t muted'>"+esc(w.kind)+"</td><td class='t'>"+esc(a.toUpperCase()+"/"+b.toUpperCase())+"</td>"+
        "<td class='r down'>"+fmt(w.pay_amount)+" "+esc(w.pay.toUpperCase())+"</td><td class='r up'>"+fmt(w.get_amount)+" "+esc(w.get.toUpperCase())+"</td><td class='r muted'>"+(w.fee?fmt(w.fee)+" "+esc(w.fee_cur.toUpperCase()):"–")+"</td></tr>"; }).join("")+"</table></div>"
      : "<div class='empty'>No DeFi or Bridge swaps made from this app yet.</div>") +
      note("Swaps made from this app. Swaps made on the website are only in <b>Full history on YoBit</b>.");
  } else {
    const snaps = myLog("dsnap"), ev = myLog("dlog");
    body.innerHTML = (ev.length ? "<div class='oscroll'><table><thead><tr><th>Noticed</th><th>Coin</th><th class='r'>Amount</th><th>Address</th></tr></thead>"+
      ev.map(d=>"<tr><td class='muted'>"+ts(d.ts).slice(0,16)+"</td><td class='t'><b>"+esc(d.coin)+"</b></td><td class='r up'>+"+fmt(d.amount)+"</td><td class='t' style='font-family:var(--mono)' title='"+esc(d.address)+"'>"+esc(shortAddr(d.address))+"</td></tr>").join("")+"</table></div>"
      : "") +
      (snaps.length ? "<div class='osum' style='margin-top:10px'>Total received per deposit address (as reported by YoBit)</div><div class='oscroll'><table><thead><tr><th>Coin</th><th>Address</th><th class='r'>Received so far</th><th class='r'>Last checked</th></tr></thead>"+
        snaps.map(d=>"<tr><td class='t'><b>"+esc(d.coin)+"</b></td><td class='t' style='font-family:var(--mono)' title='"+esc(d.address)+"'>"+esc(shortAddr(d.address))+"</td><td class='r'>"+fmt(d.processed)+"</td><td class='r muted'>"+ts(d.ts).slice(0,16)+"</td></tr>").join("")+"</table></div>"
        : "<div class='empty'>Open a coin's deposit address above to start tracking it.</div>") +
      note("YoBit's API only tells the app the total received on each deposit address. When that total goes up between checks, the app lists it as a deposit above. Exact deposit times and transaction IDs are in <b>Full history on YoBit</b>.");
  }
}

// ---------- start ----------
(async function init(){
  try{ await refreshStatus(); }catch(e){ setConn(false, "local server not running"); toast(e.message, "err"); return; }
  OR.mount("ordersTrade", {assets:true}); OR.mount("ordersPage", {});
  setSide(T.side); setOtype(T.otype);
  await loadPairs();
  if(S.status.key_set) loadBalances(true);
  const dp = load("defiSwap_pool"), bp = load("bridgeSwap_pool");
  if(dp || bp) loadPools().then(()=>{ if(dp && S.pools[dp]) defiPanel.setPool(dp); if(bp && S.pools[bp]) bridgePanel.setPool(bp); renderPools(); });
  const last = load("pair") || "btc_usdt"; $("pair").value = S.pairs[last] ? last : "btc_usdt"; await selectPair();
  let tab = load("tab"); if(tab==="balances") tab = "wallet"; if(tab==="history") tab = "orders";
  if(tab && $("tab-"+tab)) showTab(tab); else showTab("trade");
  if(S.status.key_set) OR.refresh("full");
  loadAllTickers();
  if(!S.status.key_set) toast("Market data works now. Add your API key in Settings to trade.");
})();
</script>
</body>
</html>
"""

if __name__ == "__main__":
    main()
