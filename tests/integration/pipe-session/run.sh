#!/bin/bash
# TC-13 (AC-7) — a pipe session carries stdin in order and ends as the remote
# command ended.
#
# The design's pipe half of the scene (docs/03-acceptance.md §TC-13, contract
# C-16 in docs/design/contracts.md) writes to the remote command's standard
# input and makes that command end normally and by a signal. Three things
# have to hold:
#
#   a. the bytes written to the remote command's standard input arrive in the
#      order they were written;
#   b. the remote command's own end status is the status the caller observes;
#   c. a command killed by a signal is distinguishable from a normal exit.
#
# Nothing here is a unit boundary: the input crosses the real session, the
# daemon protocol and the daemon's own child, and the status crosses back.
# Only /bin/bash is allowlisted, so every /bin/cat and /bin/sh below is
# unlisted and runs on the daemon; the daemon-side copy of the input is what
# proves the bytes were consumed there, not by a local stand-in.
#
# The caller's own process image collapses a signal end into the shell's
# 128+signal status (cmd/rsbx/main.go, internal/sandbox/launch.go). That the
# gateway preserves WIFSIGNALED underneath is covered by
# cmd/rsbx-tramp/main_test.go::TestExitGatewayStatus__PreservesExitAndSignalStatus;
# this carrier judges what the caller of `rsbx` observes.
#
# Exit 0 all checks held; 1 a criterion failed; 77 nothing could be judged.
set -u
cd "$(dirname "$0")" || exit 1
. ../lib/harness.sh
. ../lib/rig.sh

ACC_PREFIX=acc-tc13-$$
ENTRY=/bin/bash
acc_init pipe-session

acc_rig_prereqs || exit 77
acc_rig_create || { acc_skip_all rig "could not create the docker rig"; exit 77; }
acc_ready || exit 77

# Only the entry shell is local. Every /bin/cat and /bin/sh below is unlisted,
# so each one runs on the daemon and the session's stdin has to cross the
# daemon boundary to reach it.
cfg=$(acc_config pipe '["/bin/bash"]' '[]' "$ENTRY")

IN=$ACC_WORK/tc13-in
OUT=$ACC_WORK/tc13-out
ERR=$ACC_STATE/tc13-err
RC=$ACC_STATE/tc13-rc
DUE_COPY=/proj/tc13-stdin

# The normal exits and the signal end, remembered so the last check can
# compare the end modes instead of each one alone.
NORMAL_STATUS=
SIGNAL_STATUS=

# --- a. standard input keeps its order across the session ------------------
check_stdin_order(){
  # 8000 ordered lines: past one 32 KiB stdin frame and one pipe buffer, so a
  # frame that reorders, duplicates, drops or truncates bytes changes the
  # file. The first cat reads the pipe and writes the daemon's copy; the
  # second reads that copy back, so the round trip covers both directions.
  acc_exec "seq -f 'line-%04g' 0 7999 > $IN"
  acc_exec "rm -f $OUT"; acc_daemon "rm -f $DUE_COPY" >/dev/null 2>&1
  acc_exec "cat $IN | timeout $ACC_SESSION_TIMEOUT /usr/local/bin/rsbx -config $cfg -- $ENTRY -c '/bin/cat > $DUE_COPY; /bin/cat $DUE_COPY' > $OUT 2> $ERR; echo \$? > $RC"
  local rc err in_bytes due_bytes
  rc=$(acc_exec "cat $RC 2>/dev/null")
  err=$(acc_exec "cat $ERR 2>/dev/null")
  [ "$rc" = 0 ] || { acc_fail stdin-order "the pipe session ended $rc: [$err]"; return 1; }
  acc_exec "cmp -s $IN $OUT" \
    || { acc_fail stdin-order "the returned bytes differ from the input: $(acc_exec "cmp $IN $OUT 2>&1" | head -2)"; return 1; }
  in_bytes=$(acc_exec "wc -c < $IN")
  due_bytes=$(acc_daemon "wc -c < $DUE_COPY 2>/dev/null")
  [ -n "$due_bytes" ] && [ "$in_bytes" = "$due_bytes" ] \
    || { acc_fail stdin-order "the daemon's copy is ${due_bytes:-absent} bytes, the caller wrote $in_bytes"; return 1; }
  acc_ok stdin-order "$in_bytes bytes crossed to the remote command and back in order"
  return 0
}

# --- b. a normal exit keeps the remote command's own status ----------------
check_normal_exit(){
  acc_session "$cfg" "$ENTRY" -c 'exit 0'
  NORMAL_STATUS=$ACC_RC
  [ "$ACC_RC" -eq 0 ] \
    || { acc_fail normal-exit-zero "a successful remote end reported $ACC_RC"; return 1; }
  acc_session "$cfg" "$ENTRY" -c '/bin/sh -c "exit 42"'
  [ "$ACC_RC" -eq 42 ] \
    || { acc_fail normal-exit-status "a remote exit(42) reported $ACC_RC"; return 1; }
  acc_ok normal-exit-status "the caller observed the remote command's own normal status"
  return 0
}

# --- c. a signal end is distinguishable from a normal exit -----------------
check_signal_end(){
  local want=143 # 128+SIGTERM, the status a shell gives a child killed by it
  acc_session "$cfg" "$ENTRY" -c '/bin/sh -c "kill -TERM \$\$"'
  SIGNAL_STATUS=$ACC_RC
  [ "$SIGNAL_STATUS" -eq "$want" ] \
    || { acc_fail signal-end "a remote command killed by SIGTERM reported $SIGNAL_STATUS, want $want"; return 1; }
  [ "$SIGNAL_STATUS" -ne "$NORMAL_STATUS" ] \
    || { acc_fail signal-end "a signal end is indistinguishable from the normal end ($NORMAL_STATUS)"; return 1; }
  acc_ok signal-end "the caller observed $SIGNAL_STATUS for a signal end, distinct from the normal end"
  return 0
}

check_stdin_order && check_normal_exit && check_signal_end
acc_finish
