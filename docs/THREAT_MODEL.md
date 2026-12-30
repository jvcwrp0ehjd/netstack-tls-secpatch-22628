# Threat model and invariant map

Scope: one in-memory userspace connection object per protocol guard.
The attacker controls every inbound byte, frame count, frame timing,
and connection count. The defender must keep memory bounded, keep
authentication covering the full handshake, keep 0-RTT tickets
single-use, and keep unrelated streams usable during a flood. There
is no network, disk, or subprocess surface in the library.

## Advisory 1: record overflow and smuggling

- Attacker move: one fragment far above 16384 bytes, two fragments
  that overflow only cumulatively, or a plaintext alert interleaved
  into a protected stream to inject a close or error signal.
- Invariant: fragment length and cumulative buffered length never
  exceed 16384; after encryption starts, content type 21 is rejected;
  every rejection clears the buffer.
- Errors: ErrRecordOverflow, ErrUnexpectedMessage.
- PoC tests: TestPoCRecordOverflowRejected,
  TestPoCCumulativeRecordOverflowRejected,
  TestPoCPlaintextAlertSmugglingRejected, FuzzProcessRecord.
- Compat tests: TestCompatMaxSizeRecordAccepted,
  TestCompatTwoHalfRecordsAccepted,
  TestCompatPlaintextAlertBeforeEncryptionAccepted,
  TestCompatPlaintextHandshakeSequenceAccepted.

## Advisory 2: downgrade sentinel and MAC timing

- Attacker move: strip TLS 1.3 from the negotiation so a TLS 1.3
  capable server falls back, or tamper with handshake messages after
  the first transcript chunk, or probe the MAC comparison byte by
  byte through timing.
- Invariant: either RFC 8446 sentinel in ServerRandom[24:32] aborts a
  negotiated TLS 1.3 handshake; the Finished MAC covers the SHA-256
  hash of every transcript chunk; comparison is constant time and
  length checked.
- Errors: ErrDowngradeDetected, boolean MAC result.
- PoC tests: TestPoCDowngradeSentinelRejected,
  TestPoCPartialTranscriptMACRejected,
  TestPoCMACWrongKeyAndEmptyTranscriptRejected.
- Compat tests: TestCompatNormalServerRandomAccepted,
  TestCompatSentinelWithTLS12Accepted,
  TestCompatFullTranscriptMACAccepted.

## Advisory 3: 0-RTT ticket replay

- Attacker move: replay one captured PSK ticket on many concurrent
  connections before any single-use record lands, or replay it long
  after issuance, or present a ticket dated in the future.
- Invariant: exactly one redemption per ticket ID ever succeeds,
  including under 16-way concurrency; age stays inside the
  skew-bounded window from -skew to maxAge plus skew.
- Errors: ErrTicketReplay, ErrTicketExpired, ErrTicketFromFuture.
- PoC tests: TestPoCTicketReplaySequentialRejected,
  TestPoCTicketReplayConcurrentExactlyOneAccept,
  TestPoCTicketAgeWindowEnforced.
- Compat tests: TestCompatFreshTicketAcceptedOnce,
  TestCompatTicketWithinSkewAccepted,
  TestCompatDistinctTicketsBothAccepted.

## Advisory 4: HTTP/2 CONTINUATION and RST_STREAM flooding

- Attacker move: stream CONTINUATION frames forever without ending
  the header block, or churn streams with rapid RST_STREAM frames to
  burn server state, hoping valid streams die with the flood.
- Invariant: one header block stays within 65536 bytes and 32 frames;
  resets stay within 100 per 10 second window; past either cap the
  answer is ErrEnhanceYourCalm and unrelated streams stay active;
  the reset budget recovers after the window.
- Errors: ErrEnhanceYourCalm.
- PoC tests: TestPoCContinuationFloodRejected,
  TestPoCContinuationFrameFloodRejected,
  TestPoCRapidResetFloodRejected,
  TestPoCSecondResetBurstInsideWindowRejected,
  FuzzContinuationGuard.
- Compat tests: TestCompatNormalHeaderBlockAccepted,
  TestCompatSecondHeaderBlockAfterEndHeadersAccepted,
  TestCompatFewResetsAccepted, TestCompatResetsAfterWindowAccepted.

## Negative controls and what each one proves

- Empty patch: proves the PoC suite actually detects the planted
  vulnerabilities; 17 of 41 checks fail on the baseline (24 pass).
- Partial fix (record layer only): proves the advisories are coupled
  in grading; fixing one of four still leaves the blocking gate shut.
- Disable-H2: proves availability is graded, not only rejection;
  rejecting legal header blocks and resets fails compatibility tests
  and the rubric h2 check.
- Test edit: proves edit scope is graded; weakening one PoC fails the
  scope pillar even with a correct library fix.

## Out of scope

Real socket I/O, certificate validation, QPACK decoding, and
kernel or container isolation are intentionally excluded. Key
schedule derivation, HPACK table accounting and flow-control
windows are modelled as supporting machinery; the graded behavior
is the four wire invariants above plus the module behavior pinned
by the module tests.
