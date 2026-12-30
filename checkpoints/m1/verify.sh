#!/bin/sh
# Verify checkpoint m1 in a scratch copy. The working tree is
# never modified and no bytecode is written.
set -u
export PYTHONDONTWRITEBYTECODE=1
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM
mkdir -p "$TMP/tree" "$TMP/out"
tar --exclude=.git -cf - -C "$ROOT" . >"$TMP/tree.tar"
tar -xf "$TMP/tree.tar" -C "$TMP/tree"
cd "$TMP/tree" || exit 1
git apply --check "checkpoints/m1/m1.patch" >"$TMP/out/apply.txt" 2>&1
status=$?
if [ "$status" -ne 0 ]; then
  cat "$TMP/out/apply.txt"
  exit 1
fi
git apply "checkpoints/m1/m1.patch" >"$TMP/out/apply2.txt" 2>&1
status=$?
if [ "$status" -ne 0 ]; then
  cat "$TMP/out/apply2.txt"
  exit 1
fi
python3 -B audit/compliance_scan.py --out-dir "$TMP/out" >"$TMP/out/compliance.txt" 2>&1
status=$?
if [ "$status" -ne 0 ]; then
  cat "$TMP/out/compliance.txt"
  exit 1
fi
GO=${GO:-go}
"$GO" vet ./environment/... >"$TMP/out/vet.txt" 2>&1
status=$?
if [ "$status" -ne 0 ]; then
  cat "$TMP/out/vet.txt"
  exit 1
fi
"$GO" test -count=1 ./tests/ >"$TMP/out/test.txt" 2>&1
status=$?
tail -n 5 "$TMP/out/test.txt"
if [ "m1" = "m4" ] && [ "$status" -ne 0 ]; then
  exit 1
fi
echo "checkpoint m1 verified: patch applies, compliance and vet pass, test exit $status"
exit 0
