#!/usr/bin/env bash
# Concatenates the sources into the single self-contained deliverable.
# src/ui.html deliberately ends with an unclosed <script> tag; the Three.js
# bundle is poured straight into it so the page needs no network at all.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=astrogurdian_ag_simulation.html

node --check src/app.js

{
  cat src/ui.html
  cat src/vendor/three.min.js
  printf '</script>\n<script>\n'
  cat src/app.js
  printf '</script>\n</body>\n</html>\n'
} > "$OUT"

echo "built $OUT ($(wc -c < "$OUT") bytes)"
# Guard the one property that matters: the page must load nothing over the
# network. Only real resource references count - Three.js embeds a couple of
# documentation URLs inside console-warning strings, which load nothing.
if grep -n -o -E '(src|href)[[:space:]]*=[[:space:]]*["'"'"']https?://|url\([[:space:]]*["'"'"']?https?://|(fetch|importScripts)[[:space:]]*\([[:space:]]*["'"'"']https?://|@import[[:space:]]+["'"'"']?https?://' "$OUT"; then
  echo "FAIL: the build loads something over the network (listed above)." >&2
  exit 1
fi
echo "no external resource loads - fully self-contained"
