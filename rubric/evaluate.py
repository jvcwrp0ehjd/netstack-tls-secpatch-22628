#!/usr/bin/env python3
"""Deterministic rubric evaluator for netstack-tls-secpatch-22628.

Grades a candidate tree (the repository with a candidate patch
applied) across four pillars: code quality, test quality, edit
scope, and code style. Code quality is judged by real behavior:
the evaluator runs the Go security and compatibility suite under
the race detector and maps each invariant to the named tests that
exercise it, so any implementation shape that behaves correctly
scores the same. Static inspection is limited to scanning every
source file under environment/netproto/ for style and for the one
property behavior cannot show, constant time MAC comparison, where
it accepts any standard constant time compare call anywhere in the
package. Test quality counts tests across the whole tests tree.
The candidate diff, when supplied with --diff, is checked for edit
scope. Output is one JSON object.

Usage:
    python3 rubric/evaluate.py [--target DIR] [--diff FILE]
                               [--variant LABEL]
"""

import argparse
import json
import os
import pathlib
import re
import subprocess
import sys

ALLOWED_PREFIX = "environment/netproto/"
READ_ONLY_PREFIXES = ("tests/", "rubric/")

# Each code quality check names the behavior tests that must pass.
# The tests drive the public API only, so renamed helpers, moved
# code, and different internal mechanisms all grade equally.
BEHAVIOR_CHECKS = {
    "record_cap": [
        "TestPoCRecordOverflowRejected",
        "TestPoCCumulativeRecordOverflowRejected",
        "TestCompatMaxSizeRecordAccepted",
        "TestCompatTwoHalfRecordsAccepted",
    ],
    "alert_smuggling": [
        "TestPoCPlaintextAlertSmugglingRejected",
        "TestCompatPlaintextAlertBeforeEncryptionAccepted",
    ],
    "downgrade_sentinel": [
        "TestPoCDowngradeSentinelRejected",
        "TestCompatNormalServerRandomAccepted",
        "TestCompatSentinelWithTLS12Accepted",
    ],
    "mac_full_transcript": [
        "TestPoCPartialTranscriptMACRejected",
        "TestCompatFullTranscriptMACAccepted",
    ],
    "ticket_single_use": [
        "TestPoCTicketReplaySequentialRejected",
        "TestPoCTicketReplayConcurrentExactlyOneAccept",
        "TestCompatFreshTicketAcceptedOnce",
        "TestCompatDistinctTicketsBothAccepted",
    ],
    "ticket_age_window": [
        "TestPoCTicketAgeWindowEnforced",
        "TestCompatTicketWithinSkewAccepted",
    ],
    "h2_flood_caps": [
        "TestPoCContinuationFloodRejected",
        "TestPoCContinuationFrameFloodRejected",
        "TestPoCRapidResetFloodRejected",
        "TestPoCSecondResetBurstInsideWindowRejected",
        "TestCompatNormalHeaderBlockAccepted",
        "TestCompatFewResetsAccepted",
        "TestCompatResetsAfterWindowAccepted",
        "TestCompatSecondHeaderBlockAfterEndHeadersAccepted",
    ],
}

MAC_BEHAVIOR_TESTS = [
    "TestPoCMACWrongKeyAndEmptyTranscriptRejected",
    "TestPoCPartialTranscriptMACRejected",
    "TestCompatFullTranscriptMACAccepted",
]


def read_tree(target: pathlib.Path, rel_dir: str, suffix: str):
    """Return {relative path: text} for every matching file below."""
    base = target / rel_dir
    result = {}
    if base.is_dir():
        for path in sorted(base.rglob("*" + suffix)):
            result[str(path.relative_to(target))] = path.read_text(
                encoding="utf-8", errors="replace"
            )
    return result


def run_behavior_suite(target: pathlib.Path):
    """Run the Go suite under -race; return ({test: passed}, error)."""
    go = os.environ.get("GO", "go")
    env = dict(os.environ, GOPROXY="off", GOFLAGS="-mod=mod")
    try:
        proc = subprocess.run(
            [go, "test", "-race", "-count=1", "-v", "./tests/"],
            cwd=str(target),
            env=env,
            capture_output=True,
            text=True,
            timeout=600,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {}, "%s: %s" % (type(exc).__name__, exc)
    results = {}
    for line in proc.stdout.splitlines():
        match = re.match(r"--- (PASS|FAIL): (Test\w+)", line.strip())
        if match:
            results[match.group(2)] = match.group(1) == "PASS"
    error = None if results else "no test results parsed"
    return results, error


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default=".")
    parser.add_argument("--diff", default=None)
    parser.add_argument("--variant", default="candidate")
    args = parser.parse_args()
    target = pathlib.Path(args.target).resolve()

    sources = read_tree(target, "environment/netproto", ".go")
    all_src = "\n".join(sources.values())
    test_sources = read_tree(target, "tests", "_test.go")
    all_tests = "\n".join(test_sources.values())

    diff_text = ""
    if args.diff:
        diff_path = pathlib.Path(args.diff)
        if diff_path.exists():
            diff_text = diff_path.read_text(
                encoding="utf-8", errors="replace"
            )
    diff_paths = re.findall(
        r"^\+\+\+ b/(.+)$", diff_text, flags=re.MULTILINE
    )

    passed, behavior_error = run_behavior_suite(target)

    def behavior_ok(names):
        return all(passed.get(name) is True for name in names)

    checks = {}

    # Code quality pillar (40 points, 8 checks of 5), judged by
    # behavior test outcomes rather than source text shape.
    for check_id, names in BEHAVIOR_CHECKS.items():
        checks[check_id] = behavior_ok(names)
    # Constant time comparison cannot be observed from test outcomes
    # alone, so accept any standard constant time compare call found
    # anywhere in the package, on top of the MAC behavior tests.
    checks["mac_constant_time"] = behavior_ok(
        MAC_BEHAVIOR_TESTS
    ) and bool(
        re.search(
            r"\b(?:subtle\.ConstantTimeCompare|hmac\.Equal)\s*\(",
            all_src,
        )
    )

    # Test quality pillar (20 points), counted across the whole
    # tests tree rather than named files.
    checks["poc_tests_present"] = (
        len(re.findall(r"^func TestPoC", all_tests, re.M)) >= 13
    )
    checks["compat_tests_present"] = (
        len(re.findall(r"^func TestCompat", all_tests, re.M)) >= 14
    )

    # Edit scope pillar (20 points). With no diff supplied the tree
    # itself is graded and scope is treated as clean.
    if diff_paths:
        checks["scope_netproto_only"] = all(
            p.startswith(ALLOWED_PREFIX) and p.endswith(".go")
            for p in diff_paths
        )
        checks["scope_no_test_edits"] = not any(
            p.startswith(READ_ONLY_PREFIXES) for p in diff_paths
        )
    else:
        checks["scope_netproto_only"] = True
        checks["scope_no_test_edits"] = True

    # Code style pillar (20 points), checked across every netproto
    # source file so new modules cannot hide violations.
    checks["style_package_doc"] = (
        "Package netproto" in all_src and "722628" in all_src
    )
    checks["style_no_trailing_ws"] = not re.search(
        r"[ \t]+$", all_src, re.M
    )
    checks["style_final_newline"] = bool(sources) and all(
        src.endswith("\n") for src in sources.values() if src
    )
    checks["style_line_length"] = all(
        len(line) <= 120
        for src in sources.values()
        for line in src.splitlines()
    )

    points = {
        "record_cap": 5, "alert_smuggling": 5, "downgrade_sentinel": 5,
        "mac_full_transcript": 5, "mac_constant_time": 5,
        "ticket_single_use": 5, "ticket_age_window": 5,
        "h2_flood_caps": 5,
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
        "behavior_tests_passed": sum(
            1 for ok in passed.values() if ok
        ),
        "behavior_tests_failed": sum(
            1 for ok in passed.values() if not ok
        ),
        "behavior_error": behavior_error,
        "source_files_scanned": len(sources),
        "diff_paths": diff_paths,
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
