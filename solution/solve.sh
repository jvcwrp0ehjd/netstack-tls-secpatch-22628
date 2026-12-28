#!/usr/bin/env bash
# Apply the reference patch for netstack-tls-secpatch-22628.
# Run from the repository root. Uses git apply when available and
# falls back to patch -p1.
set -euo pipefail
cd "$(dirname "$0")/.."
if git apply --check solution/reference.patch 2>/dev/null; then
  git apply solution/reference.patch
else
  patch -p1 < solution/reference.patch
fi
echo "reference patch applied"
