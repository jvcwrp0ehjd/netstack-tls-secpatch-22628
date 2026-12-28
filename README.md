# netstack-tls-secpatch-22628

B6 Security Patching benchmark task, network protocol stack, expert
difficulty, seed 722628. A clean-room Go 1.23 userspace library models
TLS 1.3 record and handshake invariants (RFC 8446) and HTTP/2 framing
guards (RFC 9113) in memory. Four coupled vulnerabilities are planted
in `environment/netproto/`; the candidate patches them without editing
tests or rubric files.

## Layout

- `task.yaml` and `task.toml`: Harbor task metadata, difficulty expert.
- `instruction.md`: the four advisories, PoC expectations, diff scope.
- `Dockerfile` and `docker-compose.yml`: single offline container
  (golang:1.23-bookworm, Python 3.12, pytest 8.3.4, ruff 0.8.4),
  network none, 2 CPUs, 2 GB RAM.
- `environment/netproto/`: `record_layer.go`, `handshake_fsm.go`,
  `ticket_replay.go`, `h2_framer.go` plus a root `go.mod`.
  Zero external Go dependencies.
- `solution/solve.sh`, `solution/reference.patch`,
  `solution/alt_impl.patch`: two distinct valid implementations.
  The reference uses a mutex-guarded ticket map with pruning, a
  sliding-window reset limiter, and `subtle.ConstantTimeCompare`.
  The alternative uses `sync.Map` LoadOrStore single-use tickets, a
  token-bucket reset limiter with per-stream header accounting,
  table-driven record rules, and `hmac.Equal`.
- `tests/security_poc_test.go`, `tests/extra_coverage_test.go`
  (13 PoC tests), `tests/compat_test.go` (14 compatibility tests),
  `tests/bench_test.go` (4 benchmarks), `tests/fuzz_test.go`
  (2 fuzz targets with seed corpora).
- `docs/THREAT_MODEL.md`: attacker moves, invariants, error values,
  and the test map for every advisory and negative control.
- `milestones/DAG.json`, `milestones/trace.jsonl`, and cumulative
  `checkpoints/m1` to `checkpoints/m4` patches with measured
  progression 16/29, 19/29, 24/29, 29/29 checks passing. Milestone
  DAG validation passes with topological order m1, m2, m3, m4
  (`audit/milestone_validation.json`).
- `docs/RUBRIC_GUIDE.md`: grader instructions, pillar definitions,
  and the measured calibration table. `SECURITY.md`: scope note for
  the intentionally vulnerable baseline.
- `rubric/rubric.json`, `rubric/blocking_criteria.json`,
  `rubric/evaluate.py`: four pillars (code quality 40, test quality
  20, edit scope 20, code style 20), blocking threshold 95/100.
- `trial/`: one recorded model trial with candidate diff, grader
  output, and rubric score.
- `audit/`: `verify_all.sh`, per-variant result logs, negative
  control patches, `rubric_calibration.json`, `compliance_scan.txt`,
  `spdx_inventory.json`, `repro_hashes.txt`, `SHA256SUMS`.
- `LICENSE` (MIT) and `LICENSE_AND_PROVENANCE.md` with the AI
  training and evaluation grant.

## The four fixes

1. Record layer: 16384 byte fragment cap (`ErrRecordOverflow`),
   plaintext alert after encryption rejected
   (`ErrUnexpectedMessage`), buffer cleared on rejection.
2. Handshake: RFC 8446 downgrade sentinels rejected under negotiated
   TLS 1.3, Finished MAC over the full SHA-256 transcript compared
   in constant time.
3. Tickets: single-use 0-RTT redemption safe under concurrency
   (16 parallel replays give 1 acceptance, 15 rejections) inside a
   skew-bounded age window.
4. HTTP/2 framer: header block capped at 65536 bytes and 32
   CONTINUATION frames, RST_STREAM capped at 100 per 10 seconds,
   both returning `ErrEnhanceYourCalm` while valid streams stay up.

## Measured before and after

Measured locally with Go 1.23.4 (see `audit/` logs, durations masked
for byte stability):

- Baseline (nop): 12 passed, 17 failed of 29 checks (27 tests plus
  two fuzz seed corpora). PoC tests fail across all four advisories,
  including 16 of 16 parallel ticket replays accepted, plus the
  full-transcript MAC and ticket tracking compatibility tests.
- Reference patch: 29 passed, 0 failed under `go test -race`.
- Alternative patch: 29 passed, 0 failed under `go test -race`.
- Partial fix (record layer only): 16 passed, 13 failed. PoC tests
  for the other three advisories still fail and the rubric blocking
  gate stays closed.
- Disable-H2 control: 24 passed, 5 failed. Compatibility tests fail
  because legal header blocks and resets are rejected, and the
  rubric h2 flood-cap check stays false.
- Test-edit control (reference fix plus one weakened PoC): 28 passed,
  1 failed, the rubric edit-scope pillar fails, and the blocking
  gate stays closed.
- Benchmarks on the reference implementation (100000 iterations,
  `audit/benchmark_result.txt`): 16 KiB record processing 3573 ns/op
  at 4586 MB/s, Finished MAC verification 3598 ns/op, ticket
  redemption 594 ns/op, continuation guard 37 ns/op. An early
  benchmark run exposed a quadratic ticket-prune scan at about
  1.6 ms/op; the shipped reference prunes in an amortized sweep and
  the same benchmark then measured under 600 ns/op.
- Fuzzing on the reference implementation (`audit/fuzz_result.txt`):
  FuzzProcessRecord ran 368419 executions in 15 seconds and
  FuzzContinuationGuard ran 221021 executions in 15 seconds, both
  PASS with no invariant violation.
- gofmt reports no unformatted files and `go vet ./...` reports
  no warnings in every variant.

Exact per-variant counts, failed test names, and rubric scores are in
`audit/nop_result.txt`, `audit/oracle_result.txt`,
`audit/alt_impl_result.txt`, `audit/partial_fail_result.txt`,
`audit/disable_h2_result.txt`, `audit/test_edit_result.txt`, and
`audit/rubric_calibration.json`.

## Reproduce

Without Docker (Go 1.23 and Python 3.12 on PATH):

    bash audit/verify_all.sh
    go test -race -count=1 ./tests/

With Docker:

    docker compose run --rm task

The delivery sandbox had no Docker daemon, so the Docker and Compose
path is provided as a reproducible definition and was not executed
for the audit logs; every log in `audit/` comes from the local Go
1.23.4 and Python 3.12 runs recorded there.
