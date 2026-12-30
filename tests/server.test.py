"""Server-side checks for the Volume Optimizer params and YoBit code (coupon) redeem.

No network: the API client is replaced by a fake. Run with:
    python3 tests/server.test.py
"""
import importlib.util
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "server"))  # so app.py imports server/vol_engine.py
spec = importlib.util.spec_from_file_location("kserver", os.path.join(ROOT, "server", "app.py"))
app = importlib.util.module_from_spec(spec)
sys.modules["kserver"] = app
spec.loader.exec_module(app)

CODE = "YOBITUZ0HH25L3H01ABTC"  # example layout, not a real code


class FakeClient:
    def __init__(self, reply=None, error=None):
        self.reply = reply
        self.error = error
        self.calls = []

    def private(self, method, params, profile=None):
        self.calls.append((method, dict(params), profile))
        if self.error:
            raise app.ApiError(self.error)
        return self.reply


class VolParams(unittest.TestCase):
    def test_defaults_when_empty(self):
        P, out = app.vol_params({})
        self.assertEqual(out, {})
        self.assertGreater(P.target_usd, 0)

    def test_accepts_page_numbers_as_text(self):
        P, out = app.vol_params({"params": {"target_usd": "50000", "days": 30, "max_impact_pct": "1.5"}})
        self.assertEqual(P.days, 30)
        self.assertEqual(P.target_usd / app.vol_engine.SCALE, 50000)
        self.assertEqual(out["days"], "30")

    def test_unknown_keys_dropped(self):
        _, out = app.vol_params({"target_usd": "1000", "evil": "1", "__proto__": "x"})
        self.assertNotIn("evil", out)
        self.assertNotIn("__proto__", out)

    def test_rejects_bad_values(self):
        for bad, needle in [
            ({"days": "30.5"}, "days must be a whole number"),
            ({"days": "-1"}, "days must be a whole number"),
            ({"max_trips_day": "ten"}, "max trips day must be a whole number"),
            ({"target_usd": "1; drop"}, "target usd must be a positive number"),
            ({"max_impact_pct": "-2"}, "max impact pct must be a positive number"),
            ({"target_usd": "0"}, "greater than zero"),
            ({"days": "0"}, "days must be at least 1"),
            ({"max_trips_day": "0"}, "max trips day must be at least 1"),
        ]:
            with self.subTest(bad=bad):
                with self.assertRaises(app.ApiError) as cm:
                    app.vol_params(bad)
                self.assertIn(needle, str(cm.exception))

    def test_non_dict_body(self):
        P, out = app.vol_params(None)
        self.assertEqual(out, {})
        self.assertGreater(P.days, 0)


class YobicodeParsing(unittest.TestCase):
    def test_normalises(self):
        self.assertEqual(app._yobicode("  yobit uz0hh 25l3h01abtc "), CODE)
        self.assertEqual(app._yobicode(CODE.lower()), CODE)

    def test_rejects(self):
        for bad in ["", "YOBIT", "YOBIT-ABC", "HELLO" + "A" * 20, CODE + "!", CODE + "A" * 66, None]:
            with self.subTest(bad=bad):
                with self.assertRaises(app.ApiError) as cm:
                    app._yobicode(bad)
                # the message must never echo what was typed
                typed = str(bad or "").strip().upper()
                if len(typed) > 5 and typed != "YOBIT":
                    self.assertNotIn(typed, str(cm.exception))

    def test_mask_and_scrub(self):
        self.assertEqual(app.mask_code(CODE), "YOBIT...ABTC")
        self.assertEqual(app.mask_code("SHORT"), "...")
        self.assertNotIn(CODE, app.scrub_code("bad code " + CODE + " refused", CODE))
        self.assertIn("YOBIT...ABTC", app.scrub_code("bad code " + CODE + " refused", CODE))
        self.assertEqual(app.scrub_code("plain error", ""), "plain error")


class Redeem(unittest.TestCase):
    def test_params_whitelisted(self):
        p = app.build_private_params("RedeemYobicode", {"coupon": " " + CODE.lower(), "extra": "x"}, None)
        self.assertEqual(p, {"coupon": CODE})
        with self.assertRaises(app.ApiError):
            app.build_private_params("RedeemYobicode", {"coupon": "nope"}, None)

    def test_success_mapping(self):
        cl = FakeClient(reply={"success": 1, "return": {
            "couponAmount": "0.0005", "couponCurrency": "btc", "transID": "123456",
            "funds": {"btc": "0.0105"}}})
        r = app.redeem_yobicode(cl, " " + CODE.lower() + " ")
        self.assertTrue(r["ok"])
        self.assertEqual(r["amount"], "0.0005")
        self.assertEqual(r["currency"], "BTC")
        self.assertEqual(r["trans_id"], "123456")
        self.assertEqual(r["funds"], {"btc": "0.0105"})
        self.assertEqual(r["code"], "YOBIT...ABTC")
        self.assertNotIn(CODE, str(r))
        self.assertEqual(cl.calls[0][0], "RedeemYobicode")
        self.assertEqual(cl.calls[0][1], {"coupon": CODE})
        self.assertEqual(len(cl.calls), 1)  # exactly one attempt, never retried

    def test_error_does_not_leak_code(self):
        cl = FakeClient(error="Coupon " + CODE + " is invalid")
        with self.assertRaises(app.ApiError) as cm:
            app.redeem_yobicode(cl, CODE)
        self.assertNotIn(CODE, str(cm.exception))
        self.assertIn("YOBIT...ABTC", str(cm.exception))
        self.assertEqual(len(cl.calls), 1)

    def test_return_level_error(self):
        cl = FakeClient(reply={"success": 1, "return": {"error": "code " + CODE + " used"}})
        with self.assertRaises(app.ApiError) as cm:
            app.redeem_yobicode(cl, CODE)
        self.assertNotIn(CODE, str(cm.exception))

    def test_garbage_reply(self):
        cl = FakeClient(reply={"success": 1, "return": "ok"})
        with self.assertRaises(app.ApiError) as cm:
            app.redeem_yobicode(cl, CODE)
        self.assertIn("Unexpected reply from YoBit.", str(cm.exception))
        self.assertIn("only be redeemed once", str(cm.exception))  # may have gone through
        self.assertEqual(len(cl.calls), 1)

    def test_ambiguous_transport_error_warns(self):
        for msg in ["Cannot reach yobit.net (timed out).", "Connection to yobit.net failed: reset",
                    "yobit.net answered HTTP 502.", "yobit.net sent a web page instead of data"]:
            with self.subTest(msg=msg):
                cl = FakeClient(error=msg)
                with self.assertRaises(app.ApiError) as cm:
                    app.redeem_yobicode(cl, CODE)
                self.assertIn("only be redeemed once", str(cm.exception))
                self.assertEqual(len(cl.calls), 1)
        cl = FakeClient(error="Coupon " + CODE + " is invalid")
        with self.assertRaises(app.ApiError) as cm:
            app.redeem_yobicode(cl, CODE)
        self.assertNotIn("only be redeemed once", str(cm.exception))  # definite no

    def test_no_key_checked_before_network(self):
        req = app.YobitClient.__new__(app.YobitClient)
        req.cfg = type("C", (), {"profile": lambda s, p: None, "secret": lambda s, p: ""})()
        with self.assertRaises(app.ApiError) as cm:
            app.YobitClient.private(req, "RedeemYobicode", {"coupon": CODE})
        self.assertIn("API key", str(cm.exception))


class Create(unittest.TestCase):
    CFG = {"withdrawals_enabled": True}

    def test_params_need_withdrawals_switch(self):
        for cfg in [{}, {"withdrawals_enabled": False}]:
            with self.subTest(cfg=cfg):
                with self.assertRaises(app.ApiError) as cm:
                    app.build_private_params("CreateYobicode", {"currency": "btc", "amount": "0.001"}, cfg)
                self.assertIn("switch on withdrawals", str(cm.exception))
        p = app.build_private_params("CreateYobicode", {"currency": " btc ", "amount": "0.0010", "extra": "x"}, self.CFG)
        self.assertEqual(p, {"currency": "BTC", "amount": "0.001"})

    def test_params_reject_bad_input(self):
        for bad, needle in [({"currency": "btc!", "amount": "1"}, "Coin must look like BTC"),
                            ({"currency": "", "amount": "1"}, "Coin must look like BTC"),
                            ({"currency": "BTC", "amount": "0"}, "Amount must be greater than zero"),
                            ({"currency": "BTC", "amount": "-1"}, "Amount must be greater than zero"),
                            ({"currency": "BTC", "amount": "abc"}, "Amount must be a number")]:
            with self.subTest(bad=bad):
                with self.assertRaises(app.ApiError) as cm:
                    app.build_private_params("CreateYobicode", bad, self.CFG)
                self.assertIn(needle, str(cm.exception))

    def test_success_mapping(self):
        cl = FakeClient(reply={"success": 1, "return": {
            "coupon": " yobit" + CODE[5:].lower() + " ", "transID": "555",
            "funds": {"btc": "0.009"}}})
        r = app.create_yobicode(cl, "btc", " 0.0010 ", self.CFG)
        self.assertTrue(r["ok"])
        self.assertEqual(r["code"], CODE)  # shown once, raw, so the user can copy it
        self.assertEqual(r["currency"], "BTC")
        self.assertEqual(r["amount"], "0.001")
        self.assertEqual(r["trans_id"], "555")
        self.assertEqual(r["funds"], {"btc": "0.009"})
        self.assertEqual(cl.calls[0][0], "CreateYobicode")
        self.assertEqual(cl.calls[0][1], {"currency": "BTC", "amount": "0.001"})
        self.assertEqual(len(cl.calls), 1)

    def test_definite_error_has_no_warning(self):
        cl = FakeClient(error="Not enough funds")
        with self.assertRaises(app.ApiError) as cm:
            app.create_yobicode(cl, "BTC", "1", self.CFG)
        self.assertEqual(str(cm.exception), "Not enough funds")
        self.assertEqual(len(cl.calls), 1)

    def test_return_level_error(self):
        cl = FakeClient(reply={"success": 1, "return": {"error": "not enough funds"}})
        with self.assertRaises(app.ApiError) as cm:
            app.create_yobicode(cl, "BTC", "1", self.CFG)
        self.assertIn("not enough funds", str(cm.exception))

    def test_ambiguous_errors_warn(self):
        for msg in ["Cannot reach yobit.net (timed out).", "yobit.net answered HTTP 502.",
                    "yobit.net sent a web page instead of data"]:
            with self.subTest(msg=msg):
                cl = FakeClient(error=msg)
                with self.assertRaises(app.ApiError) as cm:
                    app.create_yobicode(cl, "BTC", "0.01", self.CFG)
                self.assertIn("coins have already left your balance", str(cm.exception))
                self.assertEqual(len(cl.calls), 1)  # never retried

    def test_reply_without_a_code_warns(self):
        for reply in [{"success": 1, "return": {"transID": "1"}},
                      {"success": 1, "return": {"coupon": "NOPE"}},
                      {"success": 1, "return": "ok"}]:
            with self.subTest(reply=reply):
                cl = FakeClient(reply=reply)
                with self.assertRaises(app.ApiError) as cm:
                    app.create_yobicode(cl, "BTC", "0.01", self.CFG)
                self.assertIn("coins have already left your balance", str(cm.exception))


if __name__ == "__main__":
    unittest.main(verbosity=2)
