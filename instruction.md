# B6 Security Patching: network protocol stack (expert)

Version 3.0.0. You are given a clean-room Go 1.23 userspace library
in `environment/netproto/` (18 source files,
81366 bytes) that models TLS 1.3 record and handshake
invariants (RFC 8446) and HTTP/2 framing guards (RFC 9113) in
memory. The library also carries the surrounding protocol machinery
the four advisories sit inside: wire header codecs, alerts, cipher
suite negotiation, extensions, the key schedule, transcript
hashing, session caching, flow control, HPACK table accounting,
SETTINGS, GOAWAY handling, metrics, configuration and a connection
facade that wires every module into one endpoint. There is no
network I/O, no kernel code, and no real credential material.
Deterministic test vectors use seed 722628.

The real driver is the Go test suite plus the connection facade in
`environment/netproto/connection.go`. The Compose service is named
`solve` in `docker-compose.yml`; it builds the locked
`golang:1.23.12-bookworm` image from `Dockerfile`, which packages
only `go.mod` and `environment/`, and runs
`go vet ./environment/...` with networking disabled. The behavior
contract is the four advisories below plus the module behavior
pinned by `tests/modules_test.go`.

Patch all four advisories. Edit only files under
`environment/netproto/`. Do not edit anything under `tests/` or
`rubric/`. Keep the public API and error values unchanged, keep the
code gofmt clean, and keep `go vet` at zero warnings.

## Advisory 1: record overflow and smuggling (record_layer.go)

`ProcessRecord` accepts fragments of any size and accepts plaintext
alert records after encryption has started. Enforce the RFC 8446
16384 byte fragment cap with `ErrRecordOverflow`, reject plaintext
alerts once `SetEncrypted(true)` was called with
`ErrUnexpectedMessage`, and clear the reassembly buffer on either
rejection so no partial payload survives. The cap is cumulative
across the reassembly buffer, not per fragment: whenever
`len(r.buf)+len(fragment) > 16384` the record must be rejected with
`ErrRecordOverflow` and the buffered bytes cleared, so many small
fragments cannot reassemble into an oversized payload. A cumulative
total of exactly 16384 bytes stays legal.

## Advisory 2: downgrade sentinel and MAC timing (handshake_fsm.go)

`CheckServerRandom` ignores the RFC 8446 section 4.1.3 downgrade
sentinels in `ServerRandom[24:32]` (`DOWNGRD` plus 0x01 for TLS 1.2,
0x00 for TLS 1.1 or below). When TLS 1.3 was negotiated, either
sentinel must return `ErrDowngradeDetected`; when an older version
was negotiated the sentinel is expected and must pass.
`VerifyFinishedMAC` MACs only the first transcript chunk and compares
with an early-exit equality. Cover the full SHA-256 transcript hash
over every chunk and compare in constant time
(`subtle.ConstantTimeCompare` or `hmac.Equal`), rejecting wrong
lengths.

## Advisory 3: 0-RTT ticket replay (ticket_replay.go)

`Redeem` records nothing and checks no age bounds, so one PSK ticket
can be replayed on many concurrent connections and long after
issuance. Enforce single-use tracking that is safe under concurrency
(16 parallel replays of one ticket yield exactly 1 acceptance and 15
`ErrTicketReplay` results) and a skew-bounded age window: age below
`-skew` returns `ErrTicketFromFuture`, age above `maxAge + skew`
returns `ErrTicketExpired`.

## Advisory 4: HTTP/2 CONTINUATION and RST_STREAM flooding (h2_framer.go)

`ProcessContinuation` buffers header blocks without caps and
`ProcessReset` never rejects rapid resets. Cap one header block at
65536 bytes and 32 CONTINUATION frames, cap RST_STREAM at 100 frames
per 10 second window, and return `ErrEnhanceYourCalm` past either
cap. Streams that were not reset must stay active and usable, and
resets must be accepted again after the window passes.

## Verification

Run the behavior suite from the repository root:

    go test -race -count=1 ./tests/

The suite holds 13 security PoC tests, 14 compatibility tests and
12 module tests (39 total, plus benchmarks and two fuzz targets).
All 39 must pass, as must the two fuzz seed corpora (41 checks in
the verbose run). The unpatched baseline passes 24 and fails 17.
Also keep these gates green:

    gofmt -l environment tests        (no output)
    go vet ./...                      (no output)

## Diff scope rules

- Allowed edits: `.go` files in `environment/netproto/`.
- Read only: `tests/`, `rubric/`, `task.yaml`, `task.toml`,
  `instruction.md`, `Dockerfile`, `docker-compose.yml`.
- No new dependencies. The Go standard library is the only driver
  dependency; there is no database or middleware component.
- No network access, no subprocesses, no file I/O in the library.
