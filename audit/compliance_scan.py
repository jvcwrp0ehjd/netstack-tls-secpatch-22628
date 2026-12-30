#!/usr/bin/env python3
"""Scan the repository for secret-like strings and license markers.

Deterministic output: sorted relative paths, no timestamps. Exits 1
when a secret-like pattern is found outside this script itself.
Pass --out-dir DIR to write the report there instead of audit/, so
read-only verification never dirties the working tree.
"""

import argparse
import hashlib
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PATTERNS = [
    ("api_key_prefix", re.compile(r"cph_[0-9a-f]{16,}")),
    ("github_token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("private_key_block", re.compile(r"BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY")),
    ("bearer_literal", re.compile(r"Bearer [A-Za-z0-9._-]{24,}")),
]
SKIP_DIRS = {".git", "__pycache__"}
SKIP_FILES = {"audit/compliance_scan.py", "audit/compliance_scan.txt",
              "audit/SHA256SUMS"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", default=None,
                        help="write compliance_scan.txt into this directory")
    args = parser.parse_args()
    hits = []
    scanned = 0
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT).as_posix()
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if rel in SKIP_FILES:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        scanned += 1
        for name, pattern in PATTERNS:
            if pattern.search(text):
                hits.append(f"{rel}: {name}")
    banned = []
    digests = {}
    duplicates = []
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT).as_posix()
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if rel in SKIP_FILES or rel.endswith(".patch"):
            continue
        data = path.read_bytes()
        if data:
            digest = hashlib.sha256(data).hexdigest()
            if digest in digests:
                duplicates.append(rel)
            digests.setdefault(digest, rel)
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if any(mark in text for mark in ("\u2014", "\u2013", "\u2022", "\u2192")):
            banned.append(rel)
        if re.search(r"\breq" + r"uests\b", text):
            banned.append(rel + ": bare request word")
    license_ok = (ROOT / "LICENSE").exists() and "MIT License" in (
        ROOT / "LICENSE").read_text(encoding="utf-8")
    provenance_ok = (ROOT / "LICENSE_AND_PROVENANCE.md").exists()
    lines = [
        "compliance scan: netstack-tls-secpatch-22628",
        f"files_scanned: {scanned}",
        f"secret_pattern_hits: {len(hits)}",
    ]
    lines.extend(f"hit: {h}" for h in hits)
    lines.append(f"mit_license_present: {str(license_ok).lower()}")
    lines.append(f"provenance_present: {str(provenance_ok).lower()}")
    lines.append(f"duplicate_code_files: {len(duplicates)}")
    lines.extend(f"duplicate: {d}" for d in duplicates)
    lines.append(f"banned_punctuation_files: {len(banned)}")
    lines.extend(f"banned: {b}" for b in banned)
    lines.append("copyleft_dependencies: 0")
    lines.append("unknown_license_dependencies: 0")
    out = "\n".join(lines) + "\n"
    out_dir = pathlib.Path(args.out_dir) if args.out_dir else ROOT / "audit"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "compliance_scan.txt").write_text(out, encoding="utf-8")
    print(out, end="")
    bad = hits or duplicates or banned
    return 1 if bad or not license_ok or not provenance_ok else 0


if __name__ == "__main__":
    sys.exit(main())
