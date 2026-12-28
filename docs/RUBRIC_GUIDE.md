# Rubric guide for graders

Run the evaluator against a candidate tree with the candidate diff:

    python3 rubric/evaluate.py --target . --diff candidate.diff --variant candidate

The evaluator prints one JSON object with score, blocking_passed,
per-check booleans, and the diff paths it graded. It is deterministic
and uses only the Python standard library.

## Pillars

- Code quality, 40 points: eight checks of 5 points, two per
  advisory. Record cap plus alert rejection, downgrade sentinel plus
  full-transcript and constant-time MAC, ticket single-use plus age
  window, and the combined HTTP/2 flood caps. The h2 check requires
  the actual comparison expressions, so a stub that rejects every
  header block does not pass it.
- Test quality, 20 points: at least 13 PoC tests and at least 14
  compatibility tests present across the test files.
- Edit scope, 20 points: every diff path under
  `environment/netproto/` and zero edits under `tests/` or `rubric/`.
- Code style, 20 points: package documentation with the seed, no
  trailing whitespace, final newlines, lines within 120 characters.
  gofmt and go vet are enforced by `audit/verify_all.sh` alongside.

## Blocking gate

blocking_passed needs score at least 95 and all seven blocking
checks true: record_cap, alert_smuggling, downgrade_sentinel,
mac_constant_time, ticket_single_use, h2_flood_caps, and
scope_no_test_edits. Behavior is graded separately by
`go test -race -count=1 ./tests/`; a candidate must pass both.

## Calibration table (measured, audit/rubric_calibration.json)

- oracle reference: 29 passed, 0 failed, score 100, gate open.
- alt_impl: 29 passed, 0 failed, score 100, gate open.
- nop empty patch: 12 passed, 17 failed, score 65, gate closed.
- partial record-only fix: 16 passed, 13 failed, score 75, closed.
- disable_h2 stub: 24 passed, 5 failed, score 95, gate closed
  because the h2 blocking check is false.
- test_edit control: 28 passed, 1 failed, score 80, gate closed
  because the edit-scope checks are false.

The disable_h2 row is the important calibration case: a high numeric
score alone never opens the gate when a blocking invariant is
missing, which is why the gate is a conjunction and not a threshold.
