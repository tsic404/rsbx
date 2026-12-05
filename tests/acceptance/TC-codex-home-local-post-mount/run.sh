#!/bin/bash
# Codex home created after sandbox mount must become local, while the sibling
# workdir stays remote in the same mount.
#
# Live timing: rsbx starts, then Multica's daemon process creates
# <envRoot>/.../codex-home on the client host after the task arrives. The glob
# exists at mount time, the directory does not. Without runtime refresh the
# directory is routed through the daemon; with refresh it becomes a local tree
# and the whole home subtree, including handle operations, produces no
# filesystem RPC.
#
# `mkdir` is allowlisted as a local program so an explicit create goes through
# the FUSE view, as Multica's own syscall would. In-session reads use shell
# builtins; every ownership readback runs as a host `docker exec` and is not a
# session file RPC.
#
# Exit 0 all checks held; 1 a criterion failed; 77 nothing could be judged.
set -u
ACC_DIR=$(cd "$(dirname "$0")" && pwd)
cd "$ACC_DIR" || exit 1
. ../lib/harness.sh
. ../lib/rig.sh

ACC_PREFIX=acc-codex-home-post-mount-$$
acc_init TC-codex-home-local-post-mount
trap acc_rig_cleanup EXIT

acc_rig_prereqs || exit 77
acc_rig_create || { acc_skip_all rig "could not create the docker rig"; exit 77; }
acc_ready || exit 77

ENV_ROOT=$ACC_WORK/workspaces
HOME_DIR=$ENV_ROOT/device/task/codex-home
WORKDIR=$ENV_ROOT/device/task/workdir
SECRET=LOCAL-AFTER-MOUNT-$$
CFG_ALLOW='["/bin/bash","/bin/mkdir"]'
ACC_SESSION_FLAGS="-workspace $WORKDIR"
RSBX_BIN=/usr/local/bin/rsbx
# The negative control runs a binary built with the rsbx_test_hooks tag: the
# switch is compiled in there and never exists in a shipped binary.
RSBX_NOREFRESH_BIN=/usr/local/bin/rsbx-testhooks

cfg=$(acc_config codexhome-post "$CFG_ALLOW" '["'"$ENV_ROOT"'/*/*/codex-home"]' /bin/bash)
conflict_cfg=$(acc_config codexhome-post-conflict "$CFG_ALLOW" '["'"$ENV_ROOT"'/*/*/workdir"]' /bin/bash)

# The same operation sequence runs in the positive and the negative case, so the
# two results differ only in whether runtime refresh is available. The open /
# read / close through a bash descriptor is what makes close and handle-stat
# observable when the home really is on the daemon.
AGENT_BODY='#!/bin/bash
set -eu
mkdir -m 0711 "$HOME_DIR"
printf "%s\n" "$SECRET" > "$HOME_DIR/state.txt"
IFS= read -r a < "$HOME_DIR/state.txt"
printf "%s\n" "$a"
test -s "$HOME_DIR/state.txt" && printf "%s\n" size-ok
exec {fh}<"$HOME_DIR/state.txt"
IFS= read -r -u "$fh" b
exec {fh}<&-
printf "%s\n" "$b"
printf "%s\n" "remote-product" > "$WORKDIR/product.txt"
IFS= read -r w < "$WORKDIR/product.txt"
printf "%s\n" "$w"
'

prepare_sides(){
  acc_exec "rm -rf $(printf '%q' "$HOME_DIR") $(printf '%q' "$ENV_ROOT/device/task")"
  acc_daemon "rm -rf $(printf '%q' "$HOME_DIR") $(printf '%q' "$WORKDIR")" >/dev/null 2>&1 || true
  # Multica creates the task directory on both sides before the agent starts.
  acc_exec "mkdir -p $(printf '%q' "$ENV_ROOT/device/task")"
  docker exec --user 0 "$ACC_DAEMON" /bin/sh -c \
    "mkdir -p $(printf '%q' "$WORKDIR") && chown -R 1000:1000 $(printf '%q' "$ENV_ROOT/device")" >/dev/null 2>&1 \
    || { echo "    could not create the remote workdir"; return 1; }
}

put_script(){ # CONTAINER PATH BODY
  printf '%s' "$3" | docker exec -i "$1" /bin/bash -c \
    "cat > $(printf '%q' "$2") && chmod 755 $(printf '%q' "$2")"
}

# run_agent BIN CFG LOG ENV — one session running the shared script above.
run_agent(){
  local bin=$1 cfgfile=$2 log=$3 env=${4:-}
  put_script "$ACC_DAEMON" "$WORKDIR/acc-post-mount.sh" "$AGENT_BODY" || return 1
  acc_run "$env HOME_DIR=$(printf '%q' "$HOME_DIR") SECRET=$(printf '%q' "$SECRET") WORKDIR=$(printf '%q' "$WORKDIR") ACC_FS_DBG=$log timeout $ACC_SESSION_TIMEOUT $bin -config $cfgfile $ACC_SESSION_FLAGS -- /bin/bash $WORKDIR/acc-post-mount.sh"
}

# rpc_count LOG PATH — daemon filesystem requests that name PATH or anything
# below it. A handle-only request is logged with the path its handle was opened
# for, so close/fstat/sync are counted too. A missing or unreadable log is a
# failure, never zero: "no evidence" must not read as "no request".
rpc_count(){
  local log=$1 p=$2 n
  acc_exec "test -s $(printf '%q' "$log")" >/dev/null 2>&1 || return 1
  n=$(acc_exec "awk -F'\\t' -v p=$(printf '%q' "$p") '\$2==p || index(\$2,p\"/\")==1 {c++} END{print c+0}' $(printf '%q' "$log") 2>/dev/null")
  case $n in
    ''|*[!0-9]*) return 1 ;;
  esac
  printf '%s' "$n"
}

# rpc_handle_count LOG PATH — the subset that carried only a handle. Their being
# attributed to PATH is what proves handle operations are covered.
rpc_handle_count(){
  local log=$1 p=$2 n
  n=$(acc_exec "awk -F'\\t' -v p=$(printf '%q' "$p") '(\$1==22 || \$1==23 || \$1==26) && (\$2==p || index(\$2,p\"/\")==1) {c++} END{print c+0}' $(printf '%q' "$log") 2>/dev/null")
  case $n in
    ''|*[!0-9]*) return 1 ;;
  esac
  printf '%s' "$n"
}

assert_log_usable(){ # LOG
  acc_exec "test -s $(printf '%q' "$1")" >/dev/null 2>&1 \
    || { echo "    no filesystem RPC log was produced at $1"; return 1; }
}

# Same session: home created after mount through the view, workdir is the remote
# workspace, and nothing in the home subtree may add a daemon file RPC.
check_same_mount_and_zero_home_rpc(){
  local out rc log=/tmp/acc-fs-post-mount.log n
  prepare_sides || return 1
  acc_exec "rm -f $log"
  run_agent "$RSBX_BIN" "$cfg" "$log" "" || { echo "    could not start the session"; return 1; }
  rc=$ACC_RC; out=$ACC_OUT
  printf '%s\n' "$out" | sed 's/^/    /'
  [ "$rc" -eq 0 ] || { echo "    session exited $rc"; return 1; }
  [ "$(printf '%s\n' "$out" | grep -c "^$SECRET$")" -eq 2 ] \
    || { echo "    home did not read local bytes twice"; return 1; }
  printf '%s\n' "$out" | grep -qx 'size-ok' || { echo "    home stat did not see the local file"; return 1; }
  printf '%s\n' "$out" | grep -qx 'remote-product' || { echo "    workdir did not read remote bytes"; return 1; }
  [ "$(acc_exec "cat $(printf '%q' "$HOME_DIR/state.txt")")" = "$SECRET" ] \
    || { echo "    home bytes did not land on the client"; return 1; }
  [ "$(acc_exec "stat -c %a $(printf '%q' "$HOME_DIR")")" = 711 ] \
    || { echo "    explicit mkdir did not preserve mode 0711"; return 1; }
  [ -z "$(acc_daemon "cat $(printf '%q' "$HOME_DIR/state.txt")" 2>/dev/null)" ] \
    || { echo "    daemon observed home bytes"; return 1; }
  [ "$(acc_daemon "cat $(printf '%q' "$WORKDIR/product.txt")" 2>/dev/null)" = remote-product ] \
    || { echo "    workdir product is not on the daemon"; return 1; }
  [ -z "$(acc_exec "cat $(printf '%q' "$WORKDIR/product.txt")" 2>/dev/null)" ] \
    || { echo "    remote workdir bytes appeared on the client"; return 1; }
  assert_log_usable "$log" || return 1
  n=$(rpc_count "$log" "$WORKDIR/product.txt") || { echo "    could not read the RPC log"; return 1; }
  [ "$n" -gt 0 ] || { echo "    the logger did not observe the known remote operation"; return 1; }
  n=$(rpc_count "$log" "$HOME_DIR") || { echo "    could not read the RPC log"; return 1; }
  [ "$n" -eq 0 ] || { echo "    home subtree produced $n daemon RPCs"; acc_exec "tail -n 40 $log" | sed 's/^/    LOG /'; return 1; }
  return 0
}

# Negative control: the same script and the same configuration, but a test-only
# binary with runtime refresh compiled out. The create must then go through the
# daemon, so the home holds the bytes and its handle operations appear in the
# log — the positive check cannot pass by measuring nothing.
check_remote_home_control(){
  local out rc log=/tmp/acc-fs-post-mount-remote.log n
  [ -x "$ACC_BIN/rsbx-testhooks" ] || { echo "    $ACC_BIN/rsbx-testhooks was not built"; return 1; }
  prepare_sides || return 1
  acc_exec "rm -f $log"
  run_agent "$RSBX_NOREFRESH_BIN" "$cfg" "$log" "RSBX_TEST_DISABLE_DYNAMIC_REFRESH=1" \
    || { echo "    could not start the negative control"; return 1; }
  rc=$ACC_RC; out=$ACC_OUT
  printf '%s\n' "$out" | sed 's/^/    /'
  [ "$rc" -eq 0 ] || { echo "    negative control exited $rc"; return 1; }
  [ "$(printf '%s\n' "$out" | grep -c "^$SECRET$")" -eq 2 ] \
    || { echo "    negative control did not read its bytes twice"; return 1; }
  [ "$(acc_daemon "cat $(printf '%q' "$HOME_DIR/state.txt")" 2>/dev/null)" = "$SECRET" ] \
    || { echo "    disabled refresh did not route home to the daemon"; return 1; }
  [ -z "$(acc_exec "cat $(printf '%q' "$HOME_DIR/state.txt")" 2>/dev/null)" ] \
    || { echo "    disabled refresh still wrote client bytes"; return 1; }
  assert_log_usable "$log" || return 1
  n=$(rpc_count "$log" "$HOME_DIR") || { echo "    could not read the RPC log"; return 1; }
  [ "$n" -gt 0 ] || { echo "    disabled refresh produced no home file RPC"; return 1; }
  n=$(rpc_handle_count "$log" "$HOME_DIR") || { echo "    could not read the handle RPCs"; return 1; }
  [ "$n" -gt 0 ] || { echo "    no close/fstat/sync of the remote home was counted"; return 1; }
  return 0
}

# A glob that matches nothing at startup but could match the workspace itself
# must be refused before the daemon writes any seed material. The normal
# sibling layout (check 1) stays accepted.
check_dynamic_workspace_conflict_is_refused(){
  local seed=$ENV_ROOT/device/seed-refused out rc err
  prepare_sides || return 1
  acc_exec "rm -rf $(printf '%q' "$seed") && mkdir -p $(printf '%q' "$seed")"
  acc_put "$seed/initial.txt" "must-not-be-written
" 600
  ACC_SESSION_FLAGS="-workspace $WORKDIR -workspace-seed $seed" \
    acc_session_split "$conflict_cfg" /bin/bash -c 'echo RAN'
  rc=$ACC_RC; err=$ACC_ERR; out=$ACC_OUT
  printf '%s\n' "$err" | sed 's/^/    /'
  [ "$rc" -ne 0 ] || { echo "    workspace matching a dynamic glob was accepted"; return 1; }
  printf '%s\n' "$err" | grep -qiE 'intersect local glob|overlap' \
    || { echo "    refusal did not name the dynamic glob conflict: [$err]"; return 1; }
  printf '%s\n' "$out$err" | grep -qx 'RAN' && { echo "    entry ran after refusal"; return 1; }
  [ -z "$(acc_daemon "cat $(printf '%q' "$WORKDIR/initial.txt")" 2>/dev/null)" ] \
    || { echo "    refused initialization wrote seed bytes to the daemon"; return 1; }
  [ "$(acc_exec "cat $(printf '%q' "$seed/initial.txt")")" = must-not-be-written ] \
    || { echo "    the local seed changed while refusing"; return 1; }
  return 0
}

# Real timing: the client host creates codex-home after the session and its
# mount are already live (the Multica daemon does this on the client). The
# agent's later open/stat/write must be local and produce no file RPC.
check_daemon_creates_home_after_mount(){
  local log=/tmp/acc-fs-post-mount-real.log out=/tmp/acc-real-out rcfile=/tmp/acc-real-rc
  local marker=$WORKDIR/mounted-marker n
  prepare_sides || return 1
  acc_exec "rm -f $log $out $rcfile"
  put_script "$ACC_DAEMON" "$WORKDIR/acc-post-mount-real.sh" "#!/bin/bash
set -eu
printf mounted > '$marker'
for i in \$(seq 1 600); do
  [ -r '$HOME_DIR/state.txt' ] && break
  sleep 0.05
done
IFS= read -r a < '$HOME_DIR/state.txt'
printf '%s\n' \"\$a\"
exec {fh}<'$HOME_DIR/state.txt'
IFS= read -r -u \"\$fh\" b
exec {fh}<&-
printf '%s\n' \"\$b\" > '$HOME_DIR/agent.txt'
" || return 1
  docker exec -d "$ACC_CLIENT" /bin/bash -c \
    "ACC_FS_DBG=$log timeout $ACC_SESSION_TIMEOUT /usr/local/bin/rsbx -config $cfg -- /bin/bash $WORKDIR/acc-post-mount-real.sh > $out 2>&1; echo \$? > $rcfile"
  local i
  for i in $(seq 1 200); do
    acc_daemon "test -e $(printf '%q' "$marker")" >/dev/null 2>&1 && break
    sleep 0.1
  done
  acc_daemon "test -e $(printf '%q' "$marker")" >/dev/null 2>&1 \
    || { echo "    session/mount did not become live"; return 1; }
  # The mount is live; now the client host creates the home after mount.
  acc_exec "mkdir -p $(printf '%q' "$HOME_DIR") && printf '%s\n' '$SECRET' > $(printf '%q' "$HOME_DIR/state.txt")"
  # `$out` is created by the redirection before rsbx starts and becomes non-empty
  # at the script's first printf, so it does not mark the end of the script: the
  # last write (agent.txt) may still be pending and the read below would race it.
  # The exit-status file is written only after rsbx, and therefore the agent
  # script, has exited. Waiting for it is the observable completion point; the
  # tick count covers the same session timeout, it does not extend it.
  local ticks=$(( ACC_SESSION_TIMEOUT * 10 + 100 ))
  acc_wait_file "$rcfile" "$ticks" || { echo "    real-timing session did not finish"; return 1; }
  local rc; rc=$(acc_exec "cat $rcfile" 2>/dev/null)
  [ "$rc" = 0 ] || { echo "    real-timing session exited $rc"; acc_exec "cat $out" | sed 's/^/    /'; return 1; }
  out=$(acc_exec "cat $out")
  printf '%s\n' "$out" | sed 's/^/    /'
  printf '%s\n' "$out" | grep -qx "$SECRET" \
    || { echo "    later-created home was not read locally"; return 1; }
  [ "$(acc_exec "cat $(printf '%q' "$HOME_DIR/agent.txt")" 2>/dev/null)" = "$SECRET" ] \
    || { echo "    agent write from later-created home did not land on the client"; return 1; }
  [ -z "$(acc_daemon "cat $(printf '%q' "$HOME_DIR/state.txt")" 2>/dev/null)" ] \
    || { echo "    daemon observed later-created home bytes"; return 1; }
  assert_log_usable "$log" || return 1
  n=$(rpc_count "$log" "$HOME_DIR") || { echo "    could not read the RPC log"; return 1; }
  [ "$n" -eq 0 ] || { echo "    later-created home produced $n daemon file RPCs"; acc_exec "tail -n 40 $log" | sed 's/^/    LOG /'; return 1; }
  return 0
}

check(){ local n=$1; shift; if "$@"; then acc_ok "$n"; else acc_fail "$n" "output above"; fi; }

check same-mount-home-local-workdir-remote-zero-home-rpc check_same_mount_and_zero_home_rpc
check remote-home-control-counts-file-rpc check_remote_home_control
check daemon-creates-home-after-mount check_daemon_creates_home_after_mount
check workspace-glob-conflict-refused check_dynamic_workspace_conflict_is_refused

acc_finish
