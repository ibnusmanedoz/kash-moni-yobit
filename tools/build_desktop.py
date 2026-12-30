"""Build the single-file desktop app (desktop/kash_moni_yobit.py) from server/app.py + web/."""
import base64, os
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
src = open(os.path.join(ROOT, "server", "app.py"), encoding="utf-8").read()
page = open(os.path.join(ROOT, "web", "page.html"), encoding="utf-8").read()
assert '"""' not in page
libs = {n: base64.b64encode(open(os.path.join(ROOT, "web", "lib", n), "rb").read()).decode() for n in ("qrgen.js", "jsqr.js", "vol_engine.js")}
lib_src = "_LIBS = {\n" + "".join('    "%s": (\n        "%s"\n    ),\n' % (k, v) for k, v in libs.items()) + "}"
vol_src = open(os.path.join(ROOT, "server", "vol_engine.py"), encoding="utf-8").read()
vol_b64 = base64.b64encode(vol_src.encode("utf-8")).decode()
out = (src.replace("__PAGE__", page)
       .replace("_LIBS = {}  # __LIBS__", lib_src)
       .replace('_VOL_ENGINE_B64 = ""  # __VOL_ENGINE__', '_VOL_ENGINE_B64 = "%s"  # __VOL_ENGINE__' % vol_b64))
assert vol_b64[:40] in out and "  # __VOL_ENGINE__" in out, "vol_engine embed failed"
assert "_LIBS = {}  # __LIBS__" not in out, "libs embed failed"
assert "__PAGE__" not in out, "page embed failed"
os.makedirs(os.path.join(ROOT, "desktop"), exist_ok=True)
open(os.path.join(ROOT, "desktop", "kash_moni_yobit.py"), "w", encoding="utf-8").write(out)
print("desktop/kash_moni_yobit.py built")
