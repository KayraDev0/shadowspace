#!/usr/bin/env bash
# Optional print check: renders a scan's report to PDF with headless Chromium and prints the
# page count, page size and the first pages as PNG, so the A4 layout can be looked at.
# Not part of `make test`. Needs a running app (make dev) and a Chromium/Chrome binary.
#
#   make report-check                     # latest finished scan, Turkish
#   make report-check ID=<uuid> REPORT_LANG=en
#
# Environment: CHROME (browser binary), APP_URL (default http://localhost:5173),
# API_URL (default http://localhost:8000), OUT (default ./report-check).
set -euo pipefail

APP_URL="${APP_URL:-http://localhost:5173}"
API_URL="${API_URL:-http://localhost:8000}"
OUT="${OUT:-report-check}"
ID="${1:-}"
LANG_CODE="${2:-tr}"

find_chrome() {
  if [[ -n "${CHROME:-}" ]]; then echo "$CHROME"; return; fi
  for name in google-chrome google-chrome-stable chromium chromium-browser; do
    if command -v "$name" >/dev/null 2>&1; then command -v "$name"; return; fi
  done
  # A browser Playwright downloaded earlier, if any.
  find "$HOME/.cache/ms-playwright" -path '*chrome-linux*/chrome' -type f 2>/dev/null | sort | tail -1
}

CHROME_BIN="$(find_chrome)"
if [[ -z "$CHROME_BIN" ]]; then
  echo "No Chromium or Chrome found; set CHROME=/path/to/chrome." >&2
  exit 2
fi

if [[ -z "$ID" ]]; then
  ID="$(curl -fsS "$API_URL/api/investigations?limit=100" | python3 -c '
import json, sys
items = [i for i in json.load(sys.stdin)["items"] if i["status"] == "done"]
print(items[0]["id"] if items else "")')"
  if [[ -z "$ID" ]]; then
    echo "No finished scan found at $API_URL." >&2
    exit 2
  fi
fi

mkdir -p "$OUT"
PDF="$OUT/report-${ID:0:8}-$LANG_CODE.pdf"
URL="$APP_URL/investigations/$ID/report?lang=$LANG_CODE"
echo "Printing $URL"

# Virtual time lets the graph layout and PNG export finish before printing.
"$CHROME_BIN" --headless=new --no-sandbox --disable-gpu --hide-scrollbars \
  --no-pdf-header-footer --virtual-time-budget=30000 \
  --print-to-pdf="$PDF" "$URL" >/dev/null 2>&1

if [[ ! -s "$PDF" ]]; then
  echo "Chromium wrote no PDF." >&2
  exit 1
fi

status=0
if command -v pdfinfo >/dev/null 2>&1; then
  pages="$(pdfinfo "$PDF" | awk '/^Pages:/ {print $2}')"
  size="$(pdfinfo "$PDF" | awk -F': *' '/^Page size:/ {print $2}')"
  echo "PDF: $PDF ($pages pages, $size)"
  [[ "$size" == *"(A4)"* ]] || { echo "FAIL: page size is not A4" >&2; status=1; }
fi
if command -v pdftotext >/dev/null 2>&1; then
  text="$(pdftotext -layout "$PDF" -)"
  # Section headings that every finished report has, in either language.
  for heading in "Yönetici özeti|Executive summary" "Bulgular|Findings" \
    "Metodoloji ve sınırlar|Methodology and limits"; do
    grep -Eq "$heading" <<<"$text" || { echo "FAIL: missing section ($heading)" >&2; status=1; }
  done
  # The browser toolbar must not be printed.
  grep -Eq "PDF indir|Download PDF" <<<"$text" && { echo "FAIL: toolbar is printed" >&2; status=1; }
fi
if command -v pdftoppm >/dev/null 2>&1; then
  pdftoppm -png -r 60 -f 1 -l 4 "$PDF" "$OUT/page"
  echo "Page previews: $OUT/page-*.png"
fi
[[ $status -eq 0 ]] && echo "OK"
exit $status
