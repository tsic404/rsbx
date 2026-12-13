#!/bin/bash
# Run the retained integration gates and total their three outcomes.
#
# Each gate is one `*/run.sh` under this directory. A gate builds its own
# disposable docker rig and reports `OK` / `SKIP` / `FAIL` lines followed by a
# `SUMMARY` line. This entry only runs them in order and totals the outcomes:
#
#   OK    the design criterion held
#   SKIP  this environment cannot express the check
#   FAIL  the design criterion did not hold
#
# A gate passes only when it printed a SUMMARY with a positive ok count and
# zero skip/fail counts and exited 0. A gate that exits 1 before printing FAIL,
# exits 0 without a valid SUMMARY, or exits nonzero without a summary is a
# failure, never a pass. A run in which nothing failed but something skipped
# exits 77.
#
# Exit status: 0 when every gate passed, 1 when any gate failed or produced no
# verdict, 77 when nothing failed but at least one gate could not be judged.
#
# These gates need two disposable machines, a real kernel facility or a real
# mount, so they are integration evidence, not unit tests, and they do not
# contribute to the unit coverage number.
#
# Usage:
#   bash tests/integration/run.sh                 # every gate
#   bash tests/integration/run.sh placement       # a subset
#   bash tests/integration/run.sh --self-test     # check the verdict rules
#
# Environment:
#   ACC_BIN        directory holding rsbx/rsbxd/rsbx-stub/rsbx-tramp/
#                  rsbx-guard/rsbx-testhooks (default /tmp/tcbuild; without it
#                  the images' own binaries are used and each gate says so)
#   ACC_CLIENT_IMG image for client containers   (default rsbx:ci)
#   ACC_DAEMON_IMG image for daemon containers   (default rsbx-daemon:full)
#   GATE_TIMEOUT   seconds one gate may run      (default 1800)
set -u

INVOKE_DIR=$(pwd)
HERE=$(cd "$(dirname "$0")" && pwd)
SELF="$HERE/$(basename "$0")"

# The verdict rules are the point of this runner: a failure must never total
# as a pass. Prove every branch with the same code path the real run uses.
# Each fixture records that it ran and each check asserts the runner's verdict
# line for it, so a fixture that never executed, or an output capture that
# failed, cannot satisfy an expected failure.
self_test(){
  local tmp failed=0
  if ! tmp=$(mktemp -d); then
    echo "FAIL self-test: cannot create a temporary directory"
    return 1
  fi
  if [ -z "$tmp" ] || [ ! -d "$tmp" ]; then
    echo "FAIL self-test: temporary directory is not usable"
    return 1
  fi
  if ! cp "$SELF" "$tmp/run.sh"; then
    echo "FAIL self-test: cannot copy the runner into $tmp"
    rm -rf "$tmp"
    return 1
  fi
  if ! mkdir -p "$tmp/pass" "$tmp/exit-one" "$tmp/no-summary" "$tmp/skip-only"; then
    echo "FAIL self-test: cannot create the fixture directories in $tmp"
    rm -rf "$tmp"
    return 1
  fi
  if ! cat > "$tmp/pass/run.sh" <<'GATE'
echo ran > pass/ran.marker
echo "OK one-check"
echo "SUMMARY pass ok=1 skip=0 fail=0"
exit 0
GATE
  then
    echo "FAIL self-test: cannot write the pass fixture"
    rm -rf "$tmp"
    return 1
  fi
  if ! cat > "$tmp/exit-one/run.sh" <<'GATE'
echo ran > exit-one/ran.marker
echo "OK started"
exit 1
GATE
  then
    echo "FAIL self-test: cannot write the exit-one fixture"
    rm -rf "$tmp"
    return 1
  fi
  if ! cat > "$tmp/no-summary/run.sh" <<'GATE'
echo ran > no-summary/ran.marker
echo "OK started"
exit 0
GATE
  then
    echo "FAIL self-test: cannot write the no-summary fixture"
    rm -rf "$tmp"
    return 1
  fi
  if ! cat > "$tmp/skip-only/run.sh" <<'GATE'
echo ran > skip-only/ran.marker
echo "SKIP one-check: environment"
echo "SUMMARY skip-only ok=0 skip=1 fail=0"
exit 77
GATE
  then
    echo "FAIL self-test: cannot write the skip-only fixture"
    rm -rf "$tmp"
    return 1
  fi
  check(){
    local label=$1 want=$2
    shift 2
    local out="$tmp/$label.out" rc=0 ok=0 spec gate verdict
    local gates=()
    for spec in "$@"; do gates+=("${spec%%:*}"); done
    for gate in "${gates[@]}"; do rm -f "$tmp/$gate/ran.marker"; done
    if ! : > "$out"; then
      echo "FAIL self-test $label: cannot create the output file"
      failed=1
      return
    fi
    bash "$tmp/run.sh" "${gates[@]}" >"$out" 2>&1
    rc=$?
    if [ "$rc" -ne "$want" ]; then
      echo "FAIL self-test $label: exit $rc, want $want"
      ok=1
    fi
    for spec in "$@"; do
      gate=${spec%%:*}
      verdict=${spec#*:}
      if [ ! -s "$tmp/$gate/ran.marker" ]; then
        echo "FAIL self-test $label: fixture $gate did not run"
        ok=1
      fi
      if ! grep -qF -- "=> $gate $verdict" "$out"; then
        echo "FAIL self-test $label: no '$verdict' verdict for $gate"
        ok=1
      fi
    done
    if [ "$ok" -eq 0 ]; then
      echo "OK self-test $label (exit $rc; every fixture ran; verdicts as expected)"
    else
      sed 's/^/    /' "$out"
      failed=1
    fi
  }
  check pass 0 pass:OK
  check exit-one-before-fail 1 exit-one:FAILED
  check exit-zero-without-summary 1 no-summary:FAILED
  check skip-only 77 skip-only:SKIPPED
  check pass-and-skip 77 pass:OK skip-only:SKIPPED
  check pass-and-failure 1 pass:OK exit-one:FAILED
  rm -rf "$tmp"
  return "$failed"
}

if [ "${1:-}" = --self-test ]; then
  self_test
  exit $?
fi

cd "$HERE" || exit 1

# A relative ACC_BIN is relative to where the caller ran this script, not to
# the gate's own directory. Resolve it before any gate cd's away, so the
# binaries under test are found instead of silently falling back to the
# images.
if [ -n "${ACC_BIN:-}" ] && [ "${ACC_BIN#/}" = "$ACC_BIN" ]; then
  ACC_BIN="$INVOKE_DIR/$ACC_BIN"
  export ACC_BIN
fi

GATES=(
  placement
  remote-bytes
  descriptor-exec
  disconnect
  cancel-crash
  reverse-channel
  mutual-tls
  dynamic-local-allocation
  dynamic-local-post-mount
  dynamic-local-delete
  capability-missing
  pipe-session
)
if [ $# -gt 0 ]; then
  GATES=("$@")
fi

total_ok=0
total_skip=0
total_fail=0
failed_names=()
skipped_names=()
passed_names=()

printf '=== %d integration gate(s) under %s ===\n' "${#GATES[@]}" "$HERE"
for gate in "${GATES[@]}"; do
  script=$gate/run.sh
  if [ ! -f "$script" ]; then
    printf '\n--- %s: MISSING (%s)\n' "$gate" "$script"
    total_fail=$((total_fail + 1))
    failed_names+=("$gate (missing run.sh)")
    continue
  fi

  printf '\n--- %s\n' "$gate"
  log=$(mktemp)
  # Each gate runs in its own process group; one that wedges must not wedge
  # the whole run.
  timeout "${GATE_TIMEOUT:-1800}" bash "$script" 2>&1 | tee "$log"
  rc=${PIPESTATUS[0]}

  ok=$(grep -c '^OK ' "$log" || true)
  skip=$(grep -c '^SKIP ' "$log" || true)
  fail=$(grep -c '^FAIL ' "$log" || true)
  summary=$(grep -E '^SUMMARY [^ ]+ ok=[0-9]+ skip=[0-9]+ fail=[0-9]+$' "$log" | tail -1)
  sum_ok=0
  sum_skip=0
  sum_fail=0
  if [ -n "$summary" ]; then
    sum_ok=$(printf '%s\n' "$summary" | sed -E 's/.* ok=([0-9]+) skip=[0-9]+ fail=[0-9]+$/\1/')
    sum_skip=$(printf '%s\n' "$summary" | sed -E 's/.* skip=([0-9]+) fail=[0-9]+$/\1/')
    sum_fail=$(printf '%s\n' "$summary" | sed -E 's/.* fail=([0-9]+)$/\1/')
  fi

  verdict=pass
  if [ "$fail" -gt 0 ] || [ "$sum_fail" -gt 0 ] || [ "$rc" -eq 1 ] ||
     { [ "$rc" -ne 0 ] && [ "$rc" -ne 77 ]; }; then
    verdict=fail
  elif [ "$rc" -eq 77 ] || [ "$skip" -gt 0 ] || [ "$sum_skip" -gt 0 ]; then
    verdict=skip
  elif [ -z "$summary" ] || [ "$sum_ok" -eq 0 ]; then
    # A clean exit without a completion record did not judge anything.
    verdict=fail
  fi

  case $verdict in
    fail)
      add=$sum_fail
      [ "$fail" -gt "$add" ] && add=$fail
      [ "$add" -eq 0 ] && add=1
      total_fail=$((total_fail + add))
      failed_names+=("$gate")
      printf '    => %s FAILED (ok=%d skip=%d fail=%d, exit=%d)\n' "$gate" "$ok" "$skip" "$fail" "$rc"
      ;;
    skip)
      add=$sum_skip
      [ "$skip" -gt "$add" ] && add=$skip
      [ "$add" -eq 0 ] && add=1
      total_skip=$((total_skip + add))
      skipped_names+=("$gate")
      printf '    => %s SKIPPED (ok=%d skip=%d fail=%d, exit=%d)\n' "$gate" "$ok" "$skip" "$fail" "$rc"
      ;;
    pass)
      add=$sum_ok
      [ "$ok" -gt "$add" ] && add=$ok
      total_ok=$((total_ok + add))
      passed_names+=("$gate")
      printf '    => %s OK (ok=%d)\n' "$gate" "$ok"
      ;;
  esac
  rm -f "$log"
done

printf '\n=== summary ===\n'
printf 'gates passed: %d\n' "${#passed_names[@]}"
printf 'gates skipped: %d\n' "${#skipped_names[@]}"
printf 'gates failed: %d\n' "${#failed_names[@]}"
printf 'checks ok=%d skip=%d fail=%d\n' "$total_ok" "$total_skip" "$total_fail"
if [ ${#skipped_names[@]} -gt 0 ]; then
  printf 'skipped:\n'
  printf '  %s\n' "${skipped_names[@]}"
fi
if [ ${#failed_names[@]} -gt 0 ]; then
  printf 'failed:\n'
  printf '  %s\n' "${failed_names[@]}"
fi

if [ "$total_fail" -gt 0 ]; then
  exit 1
fi
if [ ${#skipped_names[@]} -gt 0 ]; then
  exit 77
fi
exit 0
