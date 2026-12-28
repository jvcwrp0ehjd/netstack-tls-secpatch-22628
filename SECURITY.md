# Security notes

This repository is a benchmark task with intentionally planted
vulnerabilities in `environment/netproto/`. The baseline code is not
safe to deploy. The two patched variants in `solution/` are the
reference behavior for the four advisories in `instruction.md` and
`docs/THREAT_MODEL.md`.

Reporting: if a patched variant still violates one of the documented
invariants (record cap, alert rejection, downgrade sentinel,
full-transcript constant-time MAC, single-use skew-bounded tickets,
header and reset flood caps with valid streams preserved), treat the
failing PoC or fuzz seed as the report and include the exact command
from `audit/verify_all.sh` that reproduces it.

No real credentials, packet captures, or production data exist in
this repository; every vector is synthetic with seed 722628.
