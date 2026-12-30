"""Build the Android app's web files (www/) from the shared page in web/.

The desktop version talks to a small local Python server. Inside the Android app
that job is done by web/local_api.js, so here we swap the page's `call()` helper
to use it and add phone-friendly tweaks (safe areas around notches/status bar).
"""
import os, re, shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB, OUT = os.path.join(ROOT, "web"), os.path.join(ROOT, "www")
VERSION = os.environ.get("APP_VERSION", "2.0")

page = open(os.path.join(WEB, "page.html"), encoding="utf-8").read()

def swap(old, new, count=1):
    global page
    assert page.count(old) == count, "build_www: pattern not found: " + old[:60]
    page = page.replace(old, new)

page = page.replace("__TOKEN__", "").replace("__VERSION__", VERSION)
start = page.index("async function call(path, body){")
end = page.index("\n}\n", start) + 3
page = page[:start] + """async function call(path, body){
  const j = await window.KMLocalApi(path, body || {});
  if(!j.ok) throw new Error(j.error || "Error");
  return j.data;
}
""" + page[end:]
swap('<script src="/lib/qrgen.js"></script>', '<script src="local_api.js"></script>\n<script src="lib/qrgen.js"></script>')
swap('<script src="/lib/vol_engine.js"></script>', '<script src="lib/vol_engine.js"></script>')
swap('s.src = "/lib/jsqr.js";', 's.src = "lib/jsqr.js";')
swap('<meta name="viewport" content="width=device-width, initial-scale=1">',
     '<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">\n<meta name="color-scheme" content="dark">')
swap('</style>', '''/* Android app: keep clear of the status bar, notch and gesture bar */
:root{--sat:max(env(safe-area-inset-top,0px),var(--safe-area-inset-top,0px));--sab:max(env(safe-area-inset-bottom,0px),var(--safe-area-inset-bottom,0px))}
header{padding-top:calc(8px + var(--sat)) !important}
@media (max-width:680px){nav{padding-bottom:calc(4px + var(--sab)) !important}main{padding-bottom:calc(84px + var(--sab)) !important}}
html,body{overscroll-behavior:none;-webkit-tap-highlight-color:transparent}
</style>''')

if os.path.isdir(OUT):
    shutil.rmtree(OUT)
os.makedirs(os.path.join(OUT, "lib"))
open(os.path.join(OUT, "index.html"), "w", encoding="utf-8").write(page)
shutil.copy(os.path.join(WEB, "local_api.js"), OUT)
for f in os.listdir(os.path.join(WEB, "lib")):
    shutil.copy(os.path.join(WEB, "lib", f), os.path.join(OUT, "lib", f))
print("www/ built (version %s)" % VERSION)
