#!/usr/bin/env bash
# Project check: syntax of the JS/Python sources + both test suites.
# Run from anywhere: bash check.sh
set -e
cd "$(dirname "$0")"

echo "== syntax: js"
for f in web/local_api.js web/lib/vol_engine.js; do node --check "$f"; done

echo "== syntax: python"
python3 -m py_compile server/app.py server/vol_engine.py tools/build_desktop.py tools/build_www.py

echo "== tests: in-phone backend (web/local_api.js)"
node tests/local_api.test.mjs

echo "== tests: vol engine (python port == js port)"
node tests/vol_engine.test.mjs

echo "== tests: server (optimizer params, YoBit code redeem)"
python3 tests/server.test.py

echo "ALL OK"
