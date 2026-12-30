#!/usr/bin/env bash
# Full local verification for netstack-tls-secpatch-22628.
# Runs every variant (nop, oracle reference, alt implementation, and
# three negative controls plus a test-edit control) in a scratch copy:
# gofmt, go vet, go test -race, and the rubric evaluator. Logs under
# audit/ are normalized (durations masked) so reruns are byte stable.
# Exit 0 only when oracle and alt pass everything and every negative
# control is caught.
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
GO="${GO:-go}"
export GOPROXY=off GOFLAGS=-mod=mod
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p audit

normalize() {
  sed -E 's/\([0-9]+\.[0-9]+s\)/(T)/g; s/^(ok|FAIL)[[:space:]]+([^[:space:]]+)[[:space:]]+[0-9.]+s/\1 \2 T/'
}

run_variant() {
  local name="$1" patch="$2" log="audit/$3"
  local dir="$WORK/$name"
  mkdir -p "$dir"
  tar --exclude=.git -cf - . | (cd "$dir" && tar -xf -)
  local apply_exit=0
  if [ -s "$ROOT/$patch" ]; then
    (cd "$dir" && git apply "$ROOT/$patch") || apply_exit=$?
  fi
  local gofmt_out vet_exit test_exit
  gofmt_out="$(cd "$dir" && gofmt -l environment tests)"
  (cd "$dir" && "$GO" vet ./...) >"$WORK/$name.vet" 2>&1
  vet_exit=$?
  (cd "$dir" && "$GO" test -race -count=1 -v ./tests/) \
    >"$WORK/$name.test" 2>&1
  test_exit=$?
  local pass_count fail_count failed_names
  pass_count="$(grep -c '^--- PASS' "$WORK/$name.test" || true)"
  fail_count="$(grep -c '^--- FAIL' "$WORK/$name.test" || true)"
  failed_names="$(grep '^--- FAIL' "$WORK/$name.test" | awk '{print $3}' | paste -sd, -)"
  python3 -B rubric/evaluate.py --target "$dir" --diff "$ROOT/$patch" \
    --variant "$name" >"$WORK/$name.rubric.json"
  local score blocking
  score="$(python3 -B -c "import json,sys; d=json.load(open(sys.argv[1])); print(d['score'])" "$WORK/$name.rubric.json")"
  blocking="$(python3 -B -c "import json,sys; d=json.load(open(sys.argv[1])); print(str(d['blocking_passed']).lower())" "$WORK/$name.rubric.json")"
  {
    echo "variant: $name"
    echo "patch: $patch"
    echo "patch_apply_exit: $apply_exit"
    echo "gofmt_unformatted_files: ${gofmt_out:-none}"
    echo "go_vet_exit: $vet_exit"
    echo "go_test_race_exit: $test_exit"
    echo "tests_passed: $pass_count"
    echo "tests_failed: $fail_count"
    echo "failed_tests: ${failed_names:-none}"
    echo "rubric_score: $score"
    echo "rubric_blocking_passed: $blocking"
    echo "--- go test -race -v output (durations masked) ---"
    normalize <"$WORK/$name.test"
  } >"$log"
  echo "$name: apply=$apply_exit vet=$vet_exit test=$test_exit pass=$pass_count fail=$fail_count score=$score blocking=$blocking"
  # Stash machine fields for the calibration summary.
  echo "$name $test_exit $pass_count $fail_count $score $blocking" >>"$WORK/summary.txt"
}

: >"$WORK/summary.txt"
run_variant nop audit/negatives/empty.patch nop_result.txt
run_variant oracle solution/reference.patch oracle_result.txt
run_variant alt_impl solution/alt_impl.patch alt_impl_result.txt
run_variant partial audit/negatives/partial.patch partial_fail_result.txt
run_variant disable_h2 audit/negatives/disable_h2.patch disable_h2_result.txt
run_variant test_edit audit/negatives/test_edit.patch test_edit_result.txt

python3 -B - "$WORK" <<'PY'
import json, pathlib, sys
work = pathlib.Path(sys.argv[1])
rows = {}
for line in (work / "summary.txt").read_text().splitlines():
    name, test_exit, passed, failed, score, blocking = line.split()
    rows[name] = {
        "go_test_race_exit": int(test_exit),
        "tests_passed": int(passed),
        "tests_failed": int(failed),
        "rubric_score": int(score),
        "blocking_passed": blocking == "true",
    }
calibration = {
    "task_id": "netstack-tls-secpatch-22628",
    "seed": 722628,
    "variants": rows,
    "expectations_met": (
        rows["oracle"]["blocking_passed"] and rows["oracle"]["tests_failed"] == 0
        and rows["alt_impl"]["blocking_passed"] and rows["alt_impl"]["tests_failed"] == 0
        and not rows["nop"]["blocking_passed"] and rows["nop"]["tests_failed"] == 17
        and not rows["partial"]["blocking_passed"] and rows["partial"]["tests_failed"] > 0
        and not rows["disable_h2"]["blocking_passed"] and rows["disable_h2"]["tests_failed"] > 0
        and not rows["test_edit"]["blocking_passed"]
    ),
}
pathlib.Path("audit/rubric_calibration.json").write_text(
    json.dumps(calibration, indent=2, sort_keys=True) + "\n")
print("calibration expectations_met:", calibration["expectations_met"])
PY
calib_exit=$?

python3 -B audit/compliance_scan.py --out-dir audit >"$WORK/compliance.out"
compliance_exit=$?
echo "compliance_scan_exit: $compliance_exit"

{
  echo "reproducibility hashes (sha256 of patches and test sources)"
  sha256sum solution/reference.patch solution/alt_impl.patch \
    audit/negatives/empty.patch audit/negatives/partial.patch \
    audit/negatives/disable_h2.patch audit/negatives/test_edit.patch \
    tests/security_poc_test.go tests/compat_test.go \
    tests/modules_test.go \
    tests/modules_test.go
} >audit/repro_hashes.txt

if [ "$calib_exit" -eq 0 ] && [ "$compliance_exit" -eq 0 ] \
   && python3 -B -c "import json,sys; sys.exit(0 if json.load(open('audit/rubric_calibration.json'))['expectations_met'] else 1)"; then
  echo "VERIFY_ALL_OK"
  exit 0
fi
echo "VERIFY_ALL_FAILED"
exit 1
