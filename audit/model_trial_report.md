# Isolated Blind Model Trial Report

## Protocol

This trial ran an independent external AI model (`gpt-6.3-astra` via OpenAI Codex CLI `--json`) inside a physically isolated clean-room workspace containing only the starter source tree and task environment. Hidden tests, solutions, checkpoints, and audit files were absent during every model turn and were never shown or applied to the trial workspace.

## Measured Results

| Step | Stage | Model | Input / Output Tokens (API Metered) | Wall Time | Outcome |
| ---: | :--- | :--- | :--- | ---: | :--- |
| 1 | blind_model_attempt_m1 | gpt-6.3-astra | 18938 / 674 | 18.311 s | edited 1 file(s) |
| 2 | blind_model_attempt_m2 | gpt-6.3-astra | 20074 / 59 | 5.305 s | edited 0 file(s) |
| 3 | blind_model_attempt_m3 | gpt-6.3-astra | 20754 / 59 | 6.769 s | edited 0 file(s) |
| 4 | blind_model_attempt_m4 | gpt-6.3-astra | 17581 / 3902 | 82.109 s | edited 2 file(s) |
| 5 | blind_model_live_grading | gpt-6.3-astra (cumulative clean-room diff) | 0 / 0 | 31.549 s | exit 1; FAIL	example.com/netstack/tests	0.009s / FAIL |

## Calibration Summary

- Total API-metered tokens consumed: `77347` input tokens, `4694` output tokens.
- Distinct files modified autonomously by the blind model: `3` (`environment/netproto/connection.go, environment/netproto/h2_framer.go, environment/netproto/record_layer.go`).
- Complete unified diff preserved in `audit/model_trial_diff.patch` (`5107` bytes), verified clean with `git apply --check`.
- Final blind model live grading outcome: `exit 1` (`exit 1; FAIL	example.com/netstack/tests	0.009s | FAIL`).
