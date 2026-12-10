#!/bin/bash
# Local codex home beside a remote task workspace.
#
# The task root is one envRoot: codex-home is declared local through a glob
# and workdir is the session's remote workspace. Both live under the same
# path, in the same session, and must stay on their own sides: the local tree
# reads and writes this machine's bytes, the workspace starts and stays on the
# daemon, and neither side observes the other's content.
#
# The glob is expanded again when the session's workspace is attached, before
# the daemon initializes that workspace and before the mount exists. The same
# frozen set is then used for validation, initialization and the mount.
# `TestSetWorkspaceAfterPrepare__ExpandsGlobPaths` fails without that refresh;
# `TestFrozenSessionPaths__IgnoreLaterGlobMatches` fails if allocation expands
# the rules again after the workspace was validated. This carrier judges the
# end-to-end composition of the two trees in one session.
#
# Exit 0 all checks held; 1 a criterion failed; 77 nothing could be judged.
set -u
ACC_DIR=$(cd "$(dirname "$0")" && pwd)
cd "$ACC_DIR" || exit 1
. ../lib/harness.sh
. ../lib/rig.sh

ACC_PREFIX=acc-codex-home-local-$$
acc_init dynamic-local-allocation
trap acc_rig_cleanup EXIT

acc_rig_prereqs || exit 77
acc_rig_create || { acc_skip_all rig "could not create the docker rig"; exit 77; }
acc_ready || exit 77

ENV_ROOT=$ACC_WORK/workspaces
HOME_DIR=$ENV_ROOT/device/task/codex-home
WORKDIR=$ENV_ROOT/device/task/workdir
SECRET=LOCAL-ONLY-$$
# The glob matches no directory when the client starts: the task tree is
# created by this carrier after the binaries are installed.
cfg=$(acc_config codexhome '["/bin/bash"]' '["'"$ENV_ROOT"'/*/*/codex-home"]' /bin/bash)

# The local home is created on this machine before the session starts. The
# remote workdir is the same session's workspace, created on the daemon before
# the agent starts, exactly as multica prepares a task before it spawns it.
# `TestSetWorkspaceAfterPrepare__ExpandsGlobPaths` creates the same directory
# after Prepare in-process and fails without the session refresh.
acc_exec "mkdir -p $(printf '%q' "$HOME_DIR")"
docker exec --user 0 "$ACC_DAEMON" /bin/sh -c \
  "mkdir -p $(printf '%q' "$WORKDIR") && chown 1000:1000 $(printf '%q' "$WORKDIR")" \
  >/dev/null 2>&1 || { acc_skip_all workdir "could not create the remote workdir"; exit 77; }
acc_put "$HOME_DIR/state.txt" "$SECRET
" 600

# One session, one envRoot: codex-home local, workdir the remote workspace.
ACC_SESSION_FLAGS="-workspace $WORKDIR"

check_local_home(){
  local out
  acc_session "$cfg" /bin/bash -c "pwd; IFS= read -r v < $HOME_DIR/state.txt; echo HOME=\$v; printf 'written-here' > $HOME_DIR/new.txt; IFS= read -r w < $HOME_DIR/new.txt; echo WROTE=\$w"
  out=$ACC_OUT
  printf '%s\n' "$out" | sed 's/^/    /'
  printf '%s\n' "$out" | grep -qx "$WORKDIR" || { echo "    the session did not start in the remote workspace"; return 1; }
  printf '%s\n' "$out" | grep -qx "HOME=$SECRET" || { echo "    codex home did not read local bytes"; return 1; }
  printf '%s\n' "$out" | grep -qx 'WROTE=written-here' || { echo "    codex home did not write local bytes"; return 1; }
  [ "$(acc_exec "cat $(printf '%q' "$HOME_DIR/new.txt")")" = written-here ] \
    || { echo "    write did not land on the client"; return 1; }
  return 0
}

check_remote_workdir(){
  local out
  acc_session "$cfg" /bin/bash -c "printf 'remote-product' > $WORKDIR/product.txt; cat $WORKDIR/product.txt"
  out=$ACC_OUT
  printf '%s\n' "$out" | sed 's/^/    /'
  printf '%s\n' "$out" | grep -qx 'remote-product' || { echo "    workdir read did not match the remote write"; return 1; }
  local daemon_bytes
  daemon_bytes=$(acc_daemon "cat $WORKDIR/product.txt 2>/dev/null")
  [ "$daemon_bytes" = remote-product ] || { echo "    workdir product is not remote: [$daemon_bytes]"; return 1; }
  return 0
}

check_no_cross_contamination(){
  local daemon_bytes local_bytes
  daemon_bytes=$(acc_daemon "cat $HOME_DIR/state.txt 2>/dev/null")
  [ -z "$daemon_bytes" ] || { echo "    daemon observed local codex home bytes"; return 1; }
  local_bytes=$(acc_exec "cat $WORKDIR/product.txt 2>/dev/null")
  [ -z "$local_bytes" ] || { echo "    remote workdir bytes appeared on the client"; return 1; }
  return 0
}

# The same prefix may be named by both paths and read_only_paths. The narrower
# declaration wins: the write must fail read-only and leave both sides as they
# were. Without that precedence the duplicate would be writable and the local
# file would change.
check_read_only_duplicate(){
  local dup=$ENV_ROOT/device/task/readonly-home out before after
  acc_exec "mkdir -p $(printf '%q' "$dup")"
  acc_put "$dup/original.txt" "original-bytes
" 600
  local dupcfg
  dupcfg=$(READ_ONLY='["'"$ENV_ROOT"'/*/*/readonly-home"]' \
    acc_config readonly '["/bin/bash"]' '["'"$ENV_ROOT"'/*/*/readonly-home"]' /bin/bash)
  before=$(acc_exec "cat $(printf '%q' "$dup/original.txt")")
  acc_session "$dupcfg" /bin/bash -c "printf 'changed' > $dup/original.txt; echo WRITE-RC=\$?"
  out=$ACC_OUT
  printf '%s\n' "$out" | sed 's/^/    /'
  printf '%s\n' "$out" | grep -q 'WRITE-RC=0' \
    && { echo "    a prefix declared both writable and read-only was writable"; return 1; }
  printf '%s\n' "$out" | grep -qiE 'read-only|permission denied' \
    || { echo "    the refusal does not say read-only: [$out]"; return 1; }
  after=$(acc_exec "cat $(printf '%q' "$dup/original.txt")")
  [ "$before" = "$after" ] || { echo "    the local original changed: [$before] -> [$after]"; return 1; }
  local daemon_bytes
  daemon_bytes=$(acc_daemon "cat $dup/original.txt 2>/dev/null")
  [ -z "$daemon_bytes" ] || { echo "    the daemon received the read-only tree's bytes"; return 1; }
  return 0
}

# A too-broad pattern that turns the workspace itself local is refused before
# the daemon writes any initial material. Both the workspace and its seed are
# passed before `--`, so the refusal has to name this target and not the
# positive case's workdir. Neither the entry nor the daemon may write.
check_refusal_leaves_daemon_untouched(){
  local broadcfg seed=$ENV_ROOT/device/refused/seed doomed=$ENV_ROOT/device/refused/workdir out rc
  acc_exec "mkdir -p $(printf '%q' "$seed")"
  acc_put "$seed/initial.txt" "should-not-be-written
" 600
  broadcfg=$(acc_config broad '["/bin/bash"]' '["'"$ENV_ROOT"'/*/*"]' /bin/bash)
  ACC_SESSION_FLAGS="-workspace $doomed -workspace-seed $seed" \
    acc_session_split "$broadcfg" /bin/bash -c 'echo RAN'
  rc=$ACC_RC; out=$ACC_ERR
  local stdout=$ACC_OUT
  printf '%s\n' "$out" | sed 's/^/    /'
  printf '%s\n' "$stdout" | sed 's/^/    /'
  [ $rc -ne 0 ] || { echo "    a workspace that became local was accepted"; return 1; }
  printf '%s\n' "$out" | grep -qi 'overlap' \
    || { echo "    the refusal did not name the local overlap: [$out]"; return 1; }
  printf '%s\n' "$out" | grep -Fq 'device/refused/workdir' \
    || { echo "    the refusal named another workspace: [$out]"; return 1; }
  printf '%s\n' "$out$stdout" | grep -q 'RAN' && { echo "    the entry ran after refusal"; return 1; }
  local daemon_bytes
  daemon_bytes=$(acc_daemon "cat $doomed/initial.txt 2>/dev/null")
  [ -z "$daemon_bytes" ] || { echo "    refused initialization wrote the daemon tree: [$daemon_bytes]"; return 1; }
  local seed_bytes
  seed_bytes=$(acc_exec "cat $(printf '%q' "$seed/initial.txt")")
  [ "$seed_bytes" = 'should-not-be-written' ] \
    || { echo "    the seed changed while refusing: [$seed_bytes]"; return 1; }
  return 0
}

check(){ local n=$1; shift; if "$@"; then acc_ok "$n"; else acc_fail "$n" "output above"; fi; }

check codex-home-reads-and-writes-local check_local_home
check workdir-stays-remote check_remote_workdir
check no-cross-contamination check_no_cross_contamination
check read-only-duplicate-stays-read-only check_read_only_duplicate
check refusal-leaves-daemon-untouched check_refusal_leaves_daemon_untouched

acc_finish
