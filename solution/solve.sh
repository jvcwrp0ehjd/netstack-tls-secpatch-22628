#!/usr/bin/env bash
# Apply a solution patch for netstack-tls-secpatch-22628.
# Run from the repository root. Applies solution/reference.patch by
# default; with ALT=1 it applies solution/alt_impl.patch instead.
# Uses git apply when available and falls back to patch -p1.
set -euo pipefail
cd "$(dirname "$0")/.."
if [ "${ALT:-0}" = "1" ]; then
  PATCH="solution/alt_impl.patch"
else
  PATCH="solution/reference.patch"
fi
if git apply --check "$PATCH" 2>/dev/null; then
  git apply "$PATCH"
else
  patch -p1 < "$PATCH"
fi
echo "$PATCH applied"
