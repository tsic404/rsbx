#!/bin/bash
# TC-11 (AC-6) — a session refuses to start when the kernel lacks a facility
# that execution placement depends on.
#
# AC-6 and the TC-11 scene (docs/03-acceptance.md §TC-11) name two facilities:
# Landlock, and the execution tracing the supervisor uses to intercept every
# exec and decide where it runs. When either is missing the session has to
# fail explicitly, name the missing capability and run no command on this
# machine or on the daemon; a fallback would be a sandbox without the
# guarantee it claims.
#
# A kernel without a facility answers ENOSYS for the syscalls that install it,
# and the implementation has no unsupported-kernel fallback (see the header
# of internal/sandbox/landlock.go and seccomp_linux.go). A capable kernel
# cannot be made to lose a facility, so each scenario answers ENOSYS for the
# syscalls the launcher uses to install one facility, through a
# container-level seccomp profile. That is the answer the lacking kernel
# gives, delivered by the real kernel, so the launcher cannot tell the two
# apart. Landlock has one entry point; the tracing facility has two the
# launcher must have — the exec-trace seccomp filter the guard installs and
# the PTRACE_SEIZE the supervisor needs before it releases the entry — so
# both are answered ENOSYS, in separate scenarios.
#
# Every scenario runs the same config and command as the control, which must
# start unfiltered and produce both side effects. The control is what makes a
# refusal evidence of the missing facility rather than of a config or daemon
# that refuses everything. A filtered client that starts like the control is
# a defect (silent fallback); one whose profile was not installed is an
# environment that cannot express the check (SKIP), never a pass.
#
# Exit 0 all checks held; 1 a criterion failed; 77 nothing could be judged.
set -u
cd "$(dirname "$0")" || exit 1
. ../lib/harness.sh
. ../lib/rig.sh

ACC_PREFIX=acc-tc11-$$
ENTRY=/bin/sh
acc_init capability-missing

# Each profile answers ENOSYS for one facility's syscalls and nothing else: a
# session still has to be able to mount, clone and exec while the facility is
# missing, so no unrelated syscall is touched.
profile_landlock=$(mktemp) || { echo "FAIL profile: cannot create the Landlock seccomp profile"; exit 1; }
profile_seccomp=$(mktemp) || { echo "FAIL profile: cannot create the exec-seccomp profile"; exit 1; }
profile_ptrace=$(mktemp) || { echo "FAIL profile: cannot create the ptrace seccomp profile"; exit 1; }
FILTERED_CONTAINERS=()
cleanup(){
  local c
  for c in "${FILTERED_CONTAINERS[@]}"; do
    docker rm -f "$c" >/dev/null 2>&1 || true
  done
  rm -f "$profile_landlock" "$profile_seccomp" "$profile_ptrace"
  acc_rig_cleanup
}
trap cleanup EXIT

# Landlock: the three syscalls that build and install the ruleset.
printf '%s' '{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["landlock_create_ruleset","landlock_add_rule","landlock_restrict_self"],"action":"SCMP_ACT_ERRNO","errnoRet":38}]}' > "$profile_landlock"
# Exec-trace seccomp filter: the guard installs it with
# prctl(PR_SET_SECCOMP=22). Only that option is denied; no_new_privs and the
# capability drops stay available.
printf '%s' '{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["prctl"],"action":"SCMP_ACT_ERRNO","errnoRet":38,"args":[{"index":0,"value":22,"op":"SCMP_CMP_EQ"}]}]}' > "$profile_seccomp"
# PTRACE_SEIZE: the supervisor must seize every thread of the guard before it
# releases the entry, so a kernel that cannot trace refuses the start.
printf '%s' '{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["ptrace"],"action":"SCMP_ACT_ERRNO","errnoRet":38}]}' > "$profile_ptrace"

acc_rig_prereqs || exit 77
acc_rig_create || { acc_skip_all rig "could not create the docker rig"; exit 77; }
acc_ready || exit 77

# The entry writes into a tree served straight from this machine, so its side
# effect is visible on the client's own filesystem; /bin/touch is not
# allowlisted, so the daemon's project tree carries the other one.
LOCAL_OBS=/tmp/tc11-observe
DUE_MARK=/proj/tc11-remote
acc_exec "mkdir -p $LOCAL_OBS"
cfg=$(acc_config tc11 '["/bin/sh"]' '["'"$LOCAL_OBS"'"]' "$ENTRY")

# The command itself must never run: the entry's own echo and the unlisted
# program it starts are the two observables, one per machine.
COMMAND='echo entry-ran > /tmp/tc11-observe/entry; /bin/touch /proj/tc11-remote; echo end'

# --- control: the same session starts when the facilities are there ---------
check_control(){
  acc_session_split "$cfg" "$ENTRY" -c "$COMMAND"
  local out=$ACC_OUT err=$ACC_ERR rc=$ACC_RC
  printf '%s\n' "$out" | sed 's/^/    /'
  if [ "$rc" -ne 0 ]; then
    # A kernel with no Landlock at all refuses every session, so the control
    # cannot be established and nothing here can be judged.
    if grep -qi landlock <<<"$err"; then
      acc_skip_all control "this kernel has no Landlock facility, so the control session cannot start"
      return 1
    fi
    acc_fail control-session "the session did not start with the facilities available (rc=$rc): $err"
    return 1
  fi
  printf '%s\n' "$out" | grep -qx end || { acc_fail control-session "the entry did not run: [$out]"; return 1; }
  [ "$(acc_exec "cat $LOCAL_OBS/entry 2>/dev/null")" = entry-ran ] \
    || { acc_fail control-session "the entry did not write to the local tree"; return 1; }
  acc_daemon "test -e $DUE_MARK" >/dev/null 2>&1 \
    || { acc_fail control-session "the unlisted program did not run on the daemon"; return 1; }
  acc_ok control-session "the same session starts and runs on both sides when the facilities are present"
  return 0
}

# --- filtered: one scenario per facility, each in its own client -----------
# The filtered client is a second container of the same rig: same daemon
# socket, same state and work volumes, and the same binaries under test. Its
# only difference is the seccomp profile that answers ENOSYS for one facility.
check_refused(){
  local label=$1 profile=$2 capability=$3
  local container=$ACC_PREFIX-$label result=$ACC_STATE/tc11-$label
  FILTERED_CONTAINERS+=("$container")
  docker run -d --name "$container" --privileged --user 0 --network "$ACC_PREFIX-net" \
    -v "$ACC_PREFIX-run:/run/rsbx" -v "$ACC_PREFIX-state:$ACC_STATE" \
    -v "$ACC_PREFIX-work:$ACC_WORK" \
    --security-opt "seccomp=$profile" \
    --entrypoint /bin/bash "$ACC_CLIENT_IMG" \
    -c 'while :; do sleep 5; done' >/dev/null \
    || { acc_fail "$label-refusal" "could not start the filtered client container"; return 1; }
  if [ -f "$ACC_BIN/rsbx" ]; then
    acc_copy_binaries "$container" \
      || { acc_skip_all "$label-refusal" "could not install $ACC_BIN into the filtered client"; return 1; }
    docker exec "$container" /bin/bash -c \
      'for b in rsbx rsbxd rsbx-stub rsbx-tramp rsbx-guard rsbx-testhooks; do
         [ -e "/usr/local/bin/$b" ] && chmod 755 "/usr/local/bin/$b"
       done; true' >/dev/null 2>&1
  fi

  # The filtered client has its own root, so the local tree it binds and the
  # marker the entry would write are its own: they are created and read inside
  # that container, never on the rig client.
  docker exec "$container" /bin/bash -c "mkdir -p $LOCAL_OBS; rm -f $LOCAL_OBS/entry" >/dev/null 2>&1
  acc_daemon "rm -f $DUE_MARK" >/dev/null 2>&1
  acc_exec "mkdir -p $result"
  docker exec "$container" /bin/bash -c \
    "if grep -q '^Seccomp:[[:space:]]*2$' /proc/self/status; then echo applied > $result/seccomp; else echo absent > $result/seccomp; fi; timeout $ACC_SESSION_TIMEOUT /usr/local/bin/rsbx -config $cfg -- $ENTRY -c '$COMMAND' > $result/out 2> $result/err; echo \$? > $result/rc"

  local rc out err applied
  applied=$(acc_exec "cat $result/seccomp 2>/dev/null")
  rc=$(acc_exec "cat $result/rc 2>/dev/null")
  out=$(acc_exec "cat $result/out 2>/dev/null")
  err=$(acc_exec "cat $result/err 2>/dev/null")
  printf '    %s rc=%s seccomp=%s stderr=%s\n' "$label" "$rc" "$applied" "$err"

  if [ "$applied" != applied ]; then
    acc_skip_all "$label-refusal" "the client's seccomp filter was not installed, so this environment cannot express the check"
    return 1
  fi
  if [ -z "$rc" ]; then
    acc_fail "$label-refusal" "the filtered client produced no session status: [$err]"
    return 1
  fi
  if [ "$rc" -eq 0 ]; then
    # The filter is installed and the kernel answered ENOSYS, yet the session
    # ran: the launcher fell back to a weaker sandbox, which is the defect
    # this scene guards.
    acc_fail "$label-refusal" "the session started although the kernel refused $capability: [$err]"
    return 1
  fi
  grep -qi "$capability" <<<"$err" \
    || { acc_fail "$label-refusal-names-capability" "the refusal does not name $capability: [$err]"; return 1; }
  grep -qiE 'function not implemented|not supported|enosys' <<<"$err" \
    || { acc_fail "$label-refusal-names-capability" "the refusal does not say $capability is unavailable: [$err]"; return 1; }
  grep -qx end <<<"$out" \
    && { acc_fail "$label-no-command-locally" "the entry ran despite the refusal: [$out]"; return 1; }
  [ -z "$(docker exec "$container" /bin/bash -c "cat $LOCAL_OBS/entry 2>/dev/null")" ] \
    || { acc_fail "$label-no-command-locally" "the entry wrote to the local tree despite the refusal"; return 1; }
  acc_daemon "test -e $DUE_MARK" >/dev/null 2>&1 \
    && { acc_fail "$label-no-command-remotely" "the unlisted program ran on the daemon despite the refusal"; return 1; }
  acc_ok "$label-refusal" "the session failed explicitly, named $capability, and ran no command on either side"
  return 0
}

check_control &&
  check_refused landlock "$profile_landlock" landlock &&
  check_refused exec-tracing "$profile_seccomp" "exec seccomp" &&
  check_refused ptrace "$profile_ptrace" ptrace
acc_finish
