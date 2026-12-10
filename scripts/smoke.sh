#!/bin/bash
# Boot smoke test for easyemu refactors. Starts a guest from a toml, waits, captures the serial
# log, and reports a verdict. Uses the deployed /usr/local/bin/easyemu.msix on the test pod.
#
# Usage: smoke.sh <toml> <serial_log> <out_log> <timeout_s> <expect_regex>
#   expect_regex: e.g. "login:|Reached target graphical" for Linux, "Windows Boot Manager" for Win.
# Verdict: PASS if expect_regex appears; FAIL otherwise. Always prints serial size + tail.
set -u
CFG="$1"; SER="$2"; OUT="$3"; TMO="${4:-150}"; EXPECT="${5:-login:}"

for p in $(pgrep -x easyemu.msix 2>/dev/null); do kill -9 "$p" 2>/dev/null; done
sleep 1
rm -f "$SER" "$OUT"
nohup /usr/local/bin/easyemu.msix run --config "$CFG" >"$OUT" 2>&1 &
PID=$!
echo "started pid=$PID cfg=$CFG"

end=$(( $(date +%s) + TMO ))
ok=0
while [ "$(date +%s)" -lt "$end" ]; do
  sleep 3
  if ! kill -0 "$PID" 2>/dev/null; then echo "guest exited early"; break; fi
  if tr -d '\000' <"$SER" 2>/dev/null | grep -aqE "$EXPECT"; then ok=1; break; fi
done

SZ=$(wc -c <"$SER" 2>/dev/null || echo 0)
echo "serial_bytes=$SZ"
if [ "$ok" = 1 ]; then
  echo "VERDICT: PASS (matched '$EXPECT')"
else
  echo "VERDICT: FAIL (no '$EXPECT' within ${TMO}s)"
fi
echo "--- last serial lines ---"
tr -d '\000' <"$SER" 2>/dev/null | sed 's/\x1b\[[0-9;?=]*[A-Za-z]//g' | tail -6
