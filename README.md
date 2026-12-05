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

- **Trade:** tap the market button to open the **market picker**. It has tabs for each base market (USDT, BTC, ETH, DOGE, USD, RUR…), coins sorted by 24h volume with their current price, a search box that covers every market, and ☆ to add favourites. Also a live ticker and order book. The price box follows the best market price until you type your own; tap *live price* to go back to it. Buy/sell with % of balance, and see your open orders with Cancel.
- **Instant fill:** for pairs with a thin order book. It combines the next orders in the book, up to your balance, into **one order**, so everything fills at once and nothing stays pending. A preview shows how many orders it combines, the average and worst price, and how far the price moves. *Max price move %* stops it from reaching too deep into a thin book, and anything left unfilled is cancelled automatically.
- **DeFi:** every DeFi pool, with price, liquidity, volume and fee. Pick a pool to get an exact quote from YoBit and swap.
- **Bridge:** move coins between networks and wrapped versions (USDT ERC20 ⇄ TRC20 / BEP20, WBTC ⇄ BTC, and so on) through YoBit's bridge pools.
- **Wallet:** pick a coin from the list or type it, see the deposit address with a **QR code**, keep the **minimum deposit** for each coin, and **scan a QR code** with your camera or from a picture to fill in a withdrawal address.
- **Also:** balances, order lookup, and a week of trade history.
- **Confirmation:** every order, swap, cancel and withdrawal asks you to confirm before it's sent.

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
