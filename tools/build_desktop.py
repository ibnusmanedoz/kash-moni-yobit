"""Build the single-file desktop app (desktop/kash_moni_yobit.py) from server/app.py + web/."""
import base64, os
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
src = open(os.path.join(ROOT, "server", "app.py"), encoding="utf-8").read()
page = open(os.path.join(ROOT, "web", "page.html"), encoding="utf-8").read()
assert '"""' not in page
libs = {n: base64.b64encode(open(os.path.join(ROOT, "web", "lib", n), "rb").read()).decode() for n in ("qrgen.js", "jsqr.js")}
lib_src = "_LIBS = {\n" + "".join('    "%s": (\n        "%s"\n    ),\n' % (k, v) for k, v in libs.items()) + "}"
out = src.replace("__PAGE__", page).replace("_LIBS = {}  # __LIBS__", lib_src)
os.makedirs(os.path.join(ROOT, "desktop"), exist_ok=True)
open(os.path.join(ROOT, "desktop", "kash_moni_yobit.py"), "w", encoding="utf-8").write(out)
print("desktop/kash_moni_yobit.py built")
