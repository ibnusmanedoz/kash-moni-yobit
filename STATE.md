# Kash Moni YoBit (kash-moni-yobit)

## What it is
Trading/portfolio app for yobit.net. Python stdlib server (`server/app.py`) + single-page JS (`web/page.html`).
Desktop single-file build: `desktop/kash_moni_yobit.py` (via `python3 tools/build_desktop.py`).
Android: CI runs `python3 tools/build_www.py` → `npx cap sync android` → Gradle APK → GitHub release `v2.0.<run#>`.
`www/` is gitignored (generated). Tests: `tests/server.test.py`, `tests/local_api.test.mjs`, `tests/vol_engine.test.mjs`.

## How to run / check
- Check: `bash check.sh` → "ALL OK" (syntax + all 3 test suites).
- Desktop: `python3 tools/build_desktop.py`; run `cd desktop && YOBIT_DESK_NOBROWSER=1 YOBIT_DESK_PORT=8767 python3 kash_moni_yobit.py`
  (API calls need header `X-Desk-Token: <TOKEN from the served page's const TOKEN>`).
- After any `web/` or `server/app.py` edit: `python3 tools/build_www.py` + `python3 tools/build_desktop.py`, restart process, rerun check.sh.
- Git push to main triggers the Android APK build (`.github/workflows/android.yml`).

## Shipped
- 2026-12-30 (commit 264e242, CI run #10): Volume Optimizer (tab `volume`, `/api/vol/optimize`, `server/vol_engine.py` + `web/lib/vol_engine.js`, 125 parity checks) and YoBit Codes redeem card in Wallet (`/api/yobicode/redeem`, RedeemYobicode, single attempt, code masked in errors). Ambiguous redeem errors (timeout/unclear reply/anti-bot page) now add "may already have been used - check your balance on YoBit…". README notes for both features; `check.sh` added.

## Known problems / unverified
- Live yobicode redeem never executed (no API key here) — only stubbed tests + format/no-key paths.
- Volume Optimizer is planning only: never sends trades; results come from live public order books.
- yovip.net fallback domain untested live.

## Next steps
- Try a real small yobicode on the phone with a key saved.
- Optional: desktop/Android UI polish for the Volume tab.