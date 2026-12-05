"""Render the Kash Moni logo into Android launcher icons and splash screens."""
import asyncio, os, re
from PIL import Image
from playwright.async_api import async_playwright

RES = "android/app/src/main/res"
BG = "#0f1216"
GRAD = '<linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#2fe39a"/><stop offset="1" stop-color="#1b8fe0"/></linearGradient>'
MARK = '<circle cx="20" cy="20" r="12.6" fill="none" stroke="#06231a" stroke-opacity=".28" stroke-width="2.2"/><path d="M15.2 12.5v15M15.2 20.6l8.3-8.1M18.4 17.9l5.8 9.6" fill="none" stroke="#06231a" stroke-width="3.3" stroke-linecap="round" stroke-linejoin="round"/><circle cx="28.6" cy="11.4" r="2.1" fill="#fff" fill-opacity=".85"/>'
FULL = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40"><defs>'+GRAD+'</defs><rect width="40" height="40" rx="11" fill="url(#g)"/>'+MARK+'</svg>'
ROUND = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40"><defs>'+GRAD+'</defs><circle cx="20" cy="20" r="20" fill="url(#g)"/>'+MARK+'</svg>'
# adaptive: background = gradient full bleed, foreground = mark scaled into the 66% safe zone
ADBG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40"><defs>'+GRAD+'</defs><rect width="40" height="40" fill="url(#g)"/></svg>'
ADFG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40"><g transform="translate(20 20) scale(0.95) translate(-20 -20)">'+MARK+'</g></svg>'

DENS = {"mdpi":1, "hdpi":1.5, "xhdpi":2, "xxhdpi":3, "xxxhdpi":4}

async def render(page, svg, w, h, path, bg="transparent", html_extra=""):
    html = ("<html><body style='margin:0;background:%s;width:%dpx;height:%dpx;display:flex;align-items:center;justify-content:center'>%s</body></html>"
            % (bg, w, h, svg if not html_extra else html_extra))
    await page.set_viewport_size({"width": w, "height": h})
    await page.set_content(html)
    await page.screenshot(path=path, omit_background=(bg == "transparent"))

async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch(); page = await b.new_page()
        for d, s in DENS.items():
            n = int(48*s); fg = int(108*s)
            await render(page, FULL.replace('<svg ', '<svg width="%d" height="%d" ' % (n, n)), n, n, f"{RES}/mipmap-{d}/ic_launcher.png")
            await render(page, ROUND.replace('<svg ', '<svg width="%d" height="%d" ' % (n, n)), n, n, f"{RES}/mipmap-{d}/ic_launcher_round.png")
            await render(page, ADFG.replace('<svg ', '<svg width="%d" height="%d" ' % (fg, fg)), fg, fg, f"{RES}/mipmap-{d}/ic_launcher_foreground.png")
            await render(page, ADBG.replace('<svg ', '<svg width="%d" height="%d" ' % (fg, fg)), fg, fg, f"{RES}/mipmap-{d}/ic_launcher_background.png")
        for root, _, files in os.walk(RES):
            for f in files:
                if f == "splash.png":
                    path = os.path.join(root, f); w, h = Image.open(path).size
                    logo = int(min(w, h) * 0.28)
                    extra = ("<div style='display:flex;flex-direction:column;align-items:center;gap:%dpx;font-family:system-ui,sans-serif'>%s"
                             "<div style='font-size:%dpx;font-weight:700;color:#e6e9ee'><span style='background:linear-gradient(90deg,#2fe39a,#5fb0ff);-webkit-background-clip:text;color:transparent'>Kash Moni</span> Yobit</div></div>"
                             % (int(logo*0.18), FULL.replace('<svg ', '<svg width="%d" height="%d" ' % (logo, logo)), max(12, int(logo*0.22))))
                    await render(page, "", w, h, path, bg=BG, html_extra=extra)
        await b.close()
asyncio.run(main())
