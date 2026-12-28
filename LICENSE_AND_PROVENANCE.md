# License and Provenance Statement

## Task identification

| Field | Value |
| --- | --- |
| Task ID | netstack-tls-secpatch-22628 |
| Track / category | B6 Security Patching, network protocol stack, expert |
| Repository | netstack-tls-secpatch-22628 |
| Delivery date (UTC) | 2026-12-28 |
| Contributor | BrambleOps |

## Originality and provenance

All task specifications, the starting library scaffold, reference and
alternative solutions, tests, rubric, blocking criteria, trial record,
and audit scripts in this repository were authored clean-room for this
task delivery. Protocol constants and invariants follow the public
specifications RFC 8446 (TLS 1.3) and RFC 9113 (HTTP/2); no third
party implementation code was copied. All test vectors are synthetic
and generated deterministically with seed 722628. There are no packet
captures, no production data, and no real credentials anywhere in the
repository.

## License grant and AI training / evaluation rights

All original materials in this repository are licensed under the MIT
License (full text in `LICENSE`).

In addition to the permissions in the MIT License, the contributor
grants the commissioning party, the platform, and their designated
licensees a perpetual, irrevocable, worldwide, non-exclusive,
royalty-free, transferable, and sublicensable license to use, copy,
store, distribute, publicly display, modify, adapt, translate,
reformat, and create derivative works from all original materials in
this repository for:

- Training, pre-training, post-training, fine-tuning, reinforcement
  learning, and distillation of artificial intelligence and machine
  learning models.
- Automated and human benchmark evaluation, scoring, and calibration.
- Redaction, re-packaging, synthetic augmentation, and incorporation
  into internal or commercial benchmark datasets.

## Data hygiene attestation

Before delivery the repository was scanned with automated license,
secret, and PII checks (see `audit/compliance_scan.txt` and
`audit/spdx_inventory.json`). The repository contains no live
credentials, API tokens, private keys, real personal data, production
records, or copyleft dependencies.

## Third-party dependencies (SPDX inventory)

| Component | Version | License (SPDX) | Use |
| --- | --- | --- | --- |
| Go standard library | 1.23 | BSD-3-Clause | library and tests, zero external Go modules |
| Python standard library | 3.12 | PSF-2.0 | rubric evaluator and audit scripts |
| pytest | 8.3.4 | MIT | container test tooling only |
| ruff | 0.8.4 | MIT | container lint tooling only |
| golang base image | 1.23-bookworm | BSD-3-Clause and Debian package licenses | container build only |

No GPL, AGPL, LGPL, MPL, EPL, or unknown-license dependency is used
by the delivered code.
