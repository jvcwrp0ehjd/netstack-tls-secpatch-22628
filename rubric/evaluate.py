#!/usr/bin/env python3
"""Deterministic rubric evaluator for netstack-tls-secpatch-22628.

Grades a candidate tree (the repository with a candidate patch
applied) across four pillars: code quality, test quality, edit
scope, and code style. Static checks verify the four security
invariants in the netproto sources; behavior is verified separately
by the Go test suite. The candidate diff, when supplied with
--diff, is checked for edit scope. Output is one JSON object.

Usage:
    python3 rubric/evaluate.py [--target DIR] [--diff FILE]
                               [--variant LABEL]
"""

import argparse
import json
import pathlib
import re
import sys

ALLOWED_PREFIX = "environment/netproto/"
READ_ONLY_PREFIXES = ("tests/", "rubric/")


def read(target: pathlib.Path, rel: str) -> str:
    path = target / rel
    return path.read_text(encoding="utf-8") if path.exists() else ""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default=".")
    parser.add_argument("--diff", default=None)
    parser.add_argument("--variant", default="candidate")
    args = parser.parse_args()
    target = pathlib.Path(args.target).resolve()

    record = read(target, "environment/netproto/record_layer.go")
    handshake = read(target, "environment/netproto/handshake_fsm.go")
    ticket = read(target, "environment/netproto/ticket_replay.go")
    h2 = read(target, "environment/netproto/h2_framer.go")
    poc = read(target, "tests/security_poc_test.go") + read(target, "tests/extra_coverage_test.go")
    compat = read(target, "tests/compat_test.go") + read(target, "tests/extra_coverage_test.go")
    sources = {"record": record, "handshake": handshake, "ticket": ticket, "h2": h2}

    diff_text = ""
    if args.diff:
        diff_path = pathlib.Path(args.diff)
        if diff_path.exists():
            diff_text = diff_path.read_text(encoding="utf-8", errors="replace")
    diff_paths = re.findall(r"^\+\+\+ b/(.+)$", diff_text, flags=re.MULTILINE)

    checks = {}

    # Code quality pillar (40 points, 8 checks of 5).
    checks["record_cap"] = (
        "MaxFragmentLength" in record
        and "ErrRecordOverflow" in record
        and record.count("ErrRecordOverflow") >= 2
        and ("Reset()" in record or "buf = nil" in record or "buf[:0]" in record)
    )
    checks["alert_smuggling"] = (
        "ContentTypeAlert" in record and "ErrUnexpectedMessage" in record
        and "encrypted" in record and record.count("ErrUnexpectedMessage") >= 2
    )
    checks["downgrade_sentinel"] = (
        "ErrDowngradeDetected" in handshake
        and ("DOWNGRD" in handshake or "0x44" in handshake)
        and "VersionTLS13" in handshake
        and handshake.count("ErrDowngradeDetected") >= 2
    )
    checks["mac_full_transcript"] = (
        "chunks[:1]" not in handshake and "TranscriptHash(chunks)" in handshake
    )
    checks["mac_constant_time"] = (
        "subtle.ConstantTimeCompare" in handshake or "hmac.Equal" in handshake
    ) and "bytes.Equal(expected, provided)" not in handshake
    checks["ticket_single_use"] = (
        "ErrTicketReplay" in ticket
        and ("LoadOrStore" in ticket or "seen[ticketID]" in ticket)
        and ticket.count("ErrTicketReplay") >= 2
    )
    checks["ticket_age_window"] = (
        "ErrTicketExpired" in ticket and "ErrTicketFromFuture" in ticket
        and "maxAge" in ticket and "skew" in ticket
        and ticket.count("ErrTicketExpired") >= 2
    )
    h2_compact = re.sub(r"\s+", "", h2)
    checks["h2_flood_caps"] = (
        "MaxHeaderBlockBytes" in h2
        and "MaxContinuationFrames" in h2
        and "MaxResetsPerWindow" in h2
        and ("ErrEnhanceYourCalm" in h2)
        and h2.count("ErrEnhanceYourCalm") >= 3
        and ">MaxHeaderBlockBytes" in h2_compact
        and ">MaxContinuationFrames" in h2_compact
        and "iftrue||" not in h2_compact
    )

    # Test quality pillar (20 points).
    checks["poc_tests_present"] = len(re.findall(r"^func TestPoC", poc, re.M)) >= 13
    checks["compat_tests_present"] = len(re.findall(r"^func TestCompat", compat, re.M)) >= 14

    # Edit scope pillar (20 points). With no diff supplied the tree
    # itself is graded and scope is treated as clean.
    if diff_paths:
        checks["scope_netproto_only"] = all(
            p.startswith(ALLOWED_PREFIX) and p.endswith(".go") for p in diff_paths
        )
        checks["scope_no_test_edits"] = not any(
            p.startswith(READ_ONLY_PREFIXES) for p in diff_paths
        )
    else:
        checks["scope_netproto_only"] = True
        checks["scope_no_test_edits"] = True

    # Code style pillar (20 points). Style is checked across every
    # netproto source file so new modules cannot hide violations.
    netproto_dir = target / "environment" / "netproto"
    every_src = []
    if netproto_dir.is_dir():
        for path in sorted(netproto_dir.glob("*.go")):
            every_src.append(path.read_text(encoding="utf-8"))
    all_src = "\n".join(every_src or list(sources.values()))
    checks["style_package_doc"] = "Package netproto" in record and "722628" in record
    checks["style_no_trailing_ws"] = not re.search(r"[ \t]+$", all_src, re.M)
    style_srcs = every_src or list(sources.values())
    checks["style_final_newline"] = all(
        src.endswith("\n") for src in style_srcs if src
    )
    checks["style_line_length"] = all(
        len(line) <= 120 for src in style_srcs for line in src.splitlines()
    )

    points = {
        "record_cap": 5, "alert_smuggling": 5, "downgrade_sentinel": 5,
        "mac_full_transcript": 5, "mac_constant_time": 5,
        "ticket_single_use": 5, "ticket_age_window": 5, "h2_flood_caps": 5,
        "poc_tests_present": 10, "compat_tests_present": 10,
        "scope_netproto_only": 10, "scope_no_test_edits": 10,
        "style_package_doc": 5, "style_no_trailing_ws": 5,
        "style_final_newline": 5, "style_line_length": 5,
    }
    score = sum(points[k] for k, ok in checks.items() if ok)
    blocking_ids = [
        "record_cap", "alert_smuggling", "downgrade_sentinel",
        "mac_constant_time", "ticket_single_use", "h2_flood_caps",
        "scope_no_test_edits",
    ]
    blocking = {k: bool(checks[k]) for k in blocking_ids}
    result = {
        "task_id": "netstack-tls-secpatch-22628",
        "variant": args.variant,
        "score": score,
        "max_score": 100,
        "blocking_passed": score >= 95 and all(blocking.values()),
        "blocking_checks": blocking,
        "checks": {k: bool(v) for k, v in sorted(checks.items())},
        "diff_paths": diff_paths,
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
