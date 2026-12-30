# netstack-tls-secpatch-22628

Version 3.0.0. B6 Security Patching benchmark task, network
protocol stack, expert difficulty, seed 722628. A clean-room
Go 1.23 userspace library models TLS 1.3 record and handshake
invariants (RFC 8446) and HTTP/2 framing guards (RFC 9113) in
memory, together with the surrounding protocol machinery: wire
codecs, alerts, cipher suites, extensions, key schedule,
transcript, session cache, flow control, HPACK accounting,
SETTINGS, GOAWAY handling, metrics, configuration and a connection
facade. Four coupled vulnerabilities are planted in
`environment/netproto/`; the candidate patches them without editing
tests or rubric files.

## Layout

- `task.yaml` and `task.toml`: Harbor task metadata, difficulty expert.
- `instruction.md`: the four advisories, PoC expectations, diff scope.
- `Dockerfile` and `docker-compose.yml`: one offline `solve`
  service on the locked `golang:1.23.12-bookworm` image, packaging
  only `go.mod` and `environment/`, network none, 2 CPUs, 2 GB RAM.
  Test, solution, checkpoint and audit material never enters the
  solve image; `.dockerignore` excludes it as a second guard.
- `environment/netproto/`: 18 Go source files,
  81366 bytes: `alert.go`, `cipher_suites.go`, `config.go`, `connection.go`, `extensions.go`, `flow_control.go`, `goaway.go`, `h2_framer.go`, `handshake_fsm.go`, `hpack.go`, `key_schedule.go`, `metrics.go`, `record_layer.go`, `session_cache.go`, `settings.go`, `ticket_replay.go`, `transcript.go`, `wire.go`. Zero external Go dependencies.
  Every module is wired into the connection facade or the core
  record, handshake, ticket and framer paths.
- `solution/solve.sh`, `solution/reference.patch`,
  `solution/alt_impl.patch`: two distinct valid implementations.
  The reference uses a mutex-guarded ticket map with pruning, a
  sliding-window reset limiter, and `subtle.ConstantTimeCompare`.
  The alternative uses `sync.Map` LoadOrStore single-use tickets, a
  token-bucket reset limiter with per-stream header accounting,
  table-driven record rules, and `hmac.Equal`. Patch text
  similarity between the two is below 0.45 by SequenceMatcher.
- `tests/security_poc_test.go`, `tests/extra_coverage_test.go`
  (13 PoC tests), `tests/compat_test.go` (14 compatibility tests),
  `tests/modules_test.go` (12 module tests), `tests/bench_test.go`
  (4 benchmarks), `tests/fuzz_test.go` (2 fuzz targets with seed
  corpora).
- `docs/THREAT_MODEL.md`: attacker moves, invariants, error values,
  and the test map for every advisory and negative control.
- `milestones/DAG.json` and cumulative `checkpoints/m1` to
  `checkpoints/m4`, each holding a patch plus a `verify.sh` that
  checks the checkpoint in a scratch copy without dirtying the
  tree. Measured progression is 28/41, 31/41, 36/41, 41/41 checks
  passing.
- `docs/RUBRIC_GUIDE.md`: grader instructions, pillar definitions,
  and the measured calibration table. `SECURITY.md`: scope note for
  the intentionally vulnerable baseline.
- `rubric/rubric.json`, `rubric/blocking_criteria.json`,
  `rubric/evaluate.py`: four pillars (code quality 40, test quality
  20, edit scope 20, code style 20), blocking threshold 95/100.
- `audit/`: `verify_all.sh`, per-variant result logs, negative
  control patches, `rubric_calibration.json`,
  `compliance_scan.py` with `--out-dir` support,
  `compliance_scan.txt`, `spdx_inventory.json`, `repro_hashes.txt`,
  `SHA256SUMS`.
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

Measured locally with Go 1.23.12 on 2026-12-30 (see `audit/` logs,
durations masked for byte stability):

- Baseline (nop): 24 passed, 17 failed of 41 checks (39 tests plus
  two fuzz seed corpora). PoC tests fail across all four advisories,
  including 16 of 16 parallel ticket replays accepted.
- Reference patch: 41 passed, 0 failed under `go test -race`.
- Alternative patch: 41 passed, 0 failed under `go test -race`.
- Partial fix (record layer only): 28 passed, 13 failed.
- Disable-H2 control: 38 passed, 3 failed. Compatibility tests fail
  because legal header blocks are rejected, and the rubric h2
  flood-cap check stays false.
- Test-edit control: the library fix is correct and tests pass, but
  the rubric edit-scope pillar fails and the blocking gate stays
  closed.
- gofmt reports no unformatted files and `go vet ./...` reports
  no warnings in every variant.

Exact per-variant counts, failed test names, and rubric scores are
in `audit/nop_result.txt`, `audit/oracle_result.txt`,
`audit/alt_impl_result.txt`, `audit/partial_fail_result.txt`,
`audit/disable_h2_result.txt`, `audit/test_edit_result.txt`, and
`audit/rubric_calibration.json`.

## Reproduce

Without Docker (Go 1.23 and Python 3 on PATH):

    bash audit/verify_all.sh
    go test -race -count=1 ./tests/

With Docker:

    docker compose run --rm solve

The delivery sandbox had no Docker daemon, so the Docker and
Compose path is provided as a reproducible definition and was not
executed for the audit logs; every log in `audit/` comes from the
local Go 1.23.12 and Python runs recorded there. Compose syntax was
validated by parsing the YAML locally.
