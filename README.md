# Kash Moni Yobit

A fast, lightweight app for your YoBit account, built on the official YoBit API. Use it on your **Android phone** (APK) or on **Windows / Linux** (one Python file).

## Android: install the APK

1. On your phone, open **[the latest release](https://github.com/ibnusmanedoz/kash-moni-yobit/releases/latest)** and tap the `.apk` file to download it.
2. Open the downloaded file. If Android asks, allow your browser to **install unknown apps**.
3. Open **Kash Moni Yobit**, go to **Settings**, and add your API key.

Updates install over the old version and keep your saved keys. Your keys stay in the app's private storage on the phone, and cloud backup is switched off for this app.

## Desktop (Windows / Zorin OS / Termux)

Download [`desktop/kash_moni_yobit.py`](desktop/kash_moni_yobit.py) and run it with Python 3. Details below.

## Building

- `web/page.html` is the interface shared by both versions.
- `server/app.py` is the desktop server. `python3 tools/build_desktop.py` builds `desktop/kash_moni_yobit.py`.
- `web/local_api.js` is the Android app's built-in backend. GitHub Actions builds, signs and publishes the APK on every push to `main` (see `.github/workflows/android.yml`). Signing uses the `ANDROID_KEYSTORE_B64` and `ANDROID_KEYSTORE_PASSWORD` repository secrets.

Bundled libraries: qrcode-generator (MIT, Kazuhiko Arase) and jsQR (Apache 2.0, Cosmo Wolfe).

---

A lightweight local app for trading on your YoBit account through the API. It is one Python file and uses only the standard library, so there's nothing to `pip install`. It runs a tiny server on your own machine at `127.0.0.1` and opens a fast page in your browser.

**Features**

- **Markets:** every YoBit market in one place: ★ favourites, **Top** (most traded across all markets), USDT, BTC, ETH, DOGE, YO, W (WAVES), USD and RUR, plus shortcuts to DeFi and Bridge. Prices and 24h volume (in $) come from YoBit's public data; inactive pairs are tucked away under "Show inactive pairs". Search covers all 9,000+ pairs.
- **Trade:** laid out like Binance / Bybit:
  - **Top bar:** pair, last price (≈ $), 24h change, high, low and volume.
  - **Order book:** cumulative depth bars; switch between both sides, buys only or sells only; tap a price to use it.
  - **Chart:** YoBit's own candles (12H, 24H, 7D, 1M, 6M), with volume and a crosshair showing open/high/low/close.
  - **Order forms:** Buy and Sell side by side, with a LIVE best price, a % slider, and YoBit's fee and Total + fee lines.
  - **Instant fill (YoBit extra):** combines the next orders into one, so you are filled at once with nothing left pending.
  - **Side panel:** markets list and market trades.
  - **Phones:** works like the exchange apps: Trade, Chart and Trades views, with the order form next to a compact book.
- **Orders:** open orders (Cancel / Cancel all), order history and trade history (24h, 7, 30, 90 days, since 1 January, all, or your own From/To dates; by pair, with buy/sell totals and average prices).
- **DeFi** and **Bridge:** swap in any DeFi pool, or move coins between networks (USDT ERC20 ⇄ TRC20 / BEP20, WBTC ⇄ BTC…), with an exact quote first.
- **Bot (multi-key):** the same trade on several of your saved API keys at once. Pick a pair (Instant fill, buy or sell) or a DeFi/Bridge pool, the direction, and what % of each account's own balance to use (one % for all, or per key). The bot previews what every key will spend and get, then after one confirmation runs the keys one after another. Before each key it reads the order book again and respects your max price move. Unfilled parts are cancelled, and you can stop between keys. Results show per key.
  - **Batch withdraw** (third Bot mode): withdraw one coin from several keys at once, each to **its own saved address** (entered twice, kept on this device per key and coin). Choose a % of each balance, or 100% = Max: everything, with YoBit's fee taken from it. You must type **WITHDRAW** to confirm. Needs withdrawals switched on in Settings and the *withdrawals* permission on each key.
- **Wallet:** assets with ≈ $ value, deposit address with **QR code** and YoBit's **minimum deposit**, and withdrawals with **QR scanning** and a **Max** button (withdraws your whole balance; YoBit takes its fee from that amount, and the app shows what the recipient gets). Withdrawals are off unless you enable them. **History** shows withdrawals and DeFi/Bridge swaps made from the app, plus deposits the app notices on your deposit addresses; the full record is on YoBit's website (YoBit's API has no deposit, withdrawal or DeFi history).
- **Settings:** several API keys (switch from the 🔑 menu), domain switch (yobit.net / yovip.net).
- Every order, swap, cancel and withdrawal asks you to confirm first.

YoBit's API has no complete order history. The app also remembers orders you place from it, including cancelled ones, and checks their status with YoBit.

---

Upgrading from YoBit Desk? Delete the old `yobit_desk.py` and use `desktop/kash_moni_yobit.py` instead. It reads the same settings file, so your keys carry over.

## Which device to use

Every platform runs the same file. **Zorin OS** is the easiest: Python 3 is already installed. Windows works just as well once Python is installed. Termux is handy on your phone.

## Zorin OS (Linux)

```bash
cd ~/Downloads          # or wherever you saved kash_moni_yobit.py
python3 kash_moni_yobit.py
```

Your browser opens at `http://127.0.0.1:8765`. Press **Ctrl+C** in the terminal to stop the app.

## Windows

1. Install Python 3 from https://www.python.org/downloads/ and tick **"Add python.exe to PATH"** in the installer.
2. Double-click `desktop/kash_moni_yobit.py`. If Windows asks which program to open it with, pick Python.
   You can also open a terminal in that folder and run `py desktop/kash_moni_yobit.py`.
3. Keep the black console window open while you use the app. Closing it stops the app.

## Android (Termux)

```bash
pkg update && pkg install python
termux-setup-storage                 # only once, to reach your Downloads folder
cp ~/storage/downloads/desktop/kash_moni_yobit.py ~/
python ~/desktop/kash_moni_yobit.py
```

Then open `http://127.0.0.1:8765` in your phone's browser. Leave Termux running in the background. If Android kills it, pull down the Termux notification and tap **Acquire wakelock**.

---

## First-time setup

1. On the YoBit site, go to **API keys** and create a key. Copy the **secret** immediately: YoBit only shows it for one hour.
2. Give the key only the permissions you need:
   - **info**: view balances, orders and history
   - **trade**: place and cancel orders
   - **deposits**: get deposit addresses
   - **withdrawals**: leave this **off** unless you really need it
3. In the app, open **Settings**, give the key a name (e.g. "Main"), paste the key and secret, then click **Save key** and then **Test connection**.
   - You can save **several keys**. Click **+ New key**, enter a different name, and save. Switch keys from the 🔑 menu at the top, or with **Use** in Settings. Each key keeps its own nonce counter.
4. If `yobit.net` is blocked on your network, switch the domain to `https://yovip.net` in Settings.

## Notes on some features

- **Minimum deposit:** the API doesn't return minimums, so the app has YoBit's own values built in. They come from YoBit's deposit windows, checked on 5 Dec 2026: **ETH 0.05, TON 0.05, WAVES 0.5, ETC 0.05**. BTC, LTC, DASH and USDT (ERC20/TRC20/BEP20) showed no minimum; BTC only has a note for mining pools (set the pool payout to 0.001 or 0.01 BTC). YoBit can change these, so you can type your own value under any address and press **Save**; your value overrides the built-in one.
- **QR scanning:** the first time, your browser asks for camera permission; allow it. It works in the phone browser on Termux too. On a PC without a camera, use **From image…** with a screenshot or photo of the QR code. Always compare the scanned address with the one you expect before sending.
- **Instant fill and fees:** when buying, the app holds back the pair's fee from your balance so the order isn't rejected. You may see a tiny leftover of the coin you paid with.
- **Swaps and bridge** need the **trade** permission on your API key.
- **Volume optimizer:** a planning tool, not a bot. It reads YoBit's public order books (no API key needed, nothing is traded) and ranks the markets where a monthly volume target is cheapest to reach, after fees, spread and slippage on the live book. It only keeps markets whose 24h volume, book depth and spread can carry the volume within your limits, so you often get "no feasible market" with a list of the reasons. Results are cached for 20 seconds; **Fresh run** ignores the cache.
- **YoBit codes (coupons):** paste a code under **Wallet > Redeem a YoBit code** to redeem it to your account. A code can only be redeemed once, so the app sends it exactly once and never retries; if the reply is unclear, check your balance or the YoBit website before trying again. The code is shown masked (`YOBIT...ABTC`) and is removed from any error message. A code is worth real money — don't paste it into chats or screenshots.
- **Dice is not included:** YoBit has no API for dice. It only works inside the logged-in website, so this app can't support it through your API key.

## Security notes

- The app only listens on `127.0.0.1`, so other devices on your Wi-Fi can't reach it. Each launch creates a random session token, and the app checks the Host and Origin headers, so other websites open in your browser can't send commands to it.
- Your key and secret are stored in `~/.yobit_desk.json` (on Windows: `C:\Users\<you>\.yobit_desk.json`). Untick **"Remember the secret"** to keep the secret in memory only; you then re-enter it each time you start the app.
- Don't use the same API key in two programs at once. YoBit requires every request to carry a higher "nonce" number than the last one, and two programs will keep tripping over each other. If that happens, the app tries to recover on its own once. If the error keeps coming back, create a fresh key.

## Troubleshooting

| Problem | Fix |
|---|---|
| "Cannot reach yobit.net" | Switch the domain to yovip.net in Settings, or change your DNS to 1.1.1.1 |
| "sent a web page instead of data" | YoBit's anti-bot check. Wait a minute, or switch the domain |
| "invalid nonce (has already been used)" | The app now fixes this by itself: it jumps the nonce ahead and retries. If it still appears, the key is also being used by another app or bot. Stop that program, or create a new key just for this app |
| "already running" message when starting | A copy is already open. The app opens it instead of starting a second one (two copies with one key cause nonce errors) |
| Port already in use | The app automatically tries the next port; use the URL it prints |
| Page says the program isn't running | Start `desktop/kash_moni_yobit.py` again and reload the page |

Advanced settings: set `YOBIT_DESK_PORT` to choose a different port, `YOBIT_DESK_CONFIG` to use a different settings file, and `YOBIT_DESK_NOBROWSER=1` to stop the browser from opening automatically.
