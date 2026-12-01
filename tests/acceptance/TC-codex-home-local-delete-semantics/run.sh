#!/bin/bash
# Deleting a dynamic local codex-home from either side, and mutating it
# through the sandbox, must stay local. Every scenario runs in the pin states
# that can reach it:
#
#   C  the root existed before the session was allocated, so the glob was
#      expanded into an exact configured root at allocation time
#   A  the root was created after the mount, before the tree's first lookup
#   B  the tree was installed with a missing root and the first mkdir created it
#   N  no local root ever existed
#
# Scenarios:
#   1. the daemon loses its copy while this machine keeps the tree
#   2. both sides lose it
#   3. this machine loses it while the daemon keeps its copy
#   4. the daemon lists a matching name before any lookup installed the tree
#   5. unlink / rmdir / rename of the tree root, its subtree and its ancestors
#   6. mkdir with mode 0300 as a worker without DAC override/read-search
#
# A test-only binary with runtime refresh compiled out runs the same body and
# the same probes as the "local missing, daemon present" condition; it must
# resolve on the daemon. That is the counter-proof that the positive answers
# come from local shadowing, not from an absent remote copy.
#
# Every probe is required to produce a result, every assertion propagates its
# failure, and the session's own exit status is part of the verdict: a missing
# probe or a failed session can never be read as a passing check.
#
# Exit 0 all checks held; 1 a criterion failed; 77 nothing could be judged.
set -u
ACC_DIR=$(cd "$(dirname "$0")" && pwd)
cd "$ACC_DIR" || exit 1
. ../lib/harness.sh
. ../lib/rig.sh

ACC_PREFIX=acc-codex-home-delete-$$
acc_init TC-codex-home-local-delete-semantics
trap acc_rig_cleanup EXIT

acc_rig_prereqs || exit 77
acc_rig_create || { acc_skip_all rig "could not create the docker rig"; exit 77; }
acc_ready || exit 77

ENV_ROOT=$ACC_WORK/workspaces
CONTROL=$ACC_WORK/control
PLAIN=$ACC_WORK/plain
SECRET=LOCAL-DELETE-$$
RSBX_BIN=/usr/local/bin/rsbx
RSBX_NOREFRESH_BIN=/usr/local/bin/rsbx-testhooks
ALLOW='["/bin/bash","/bin/ls","/bin/stat","/bin/mkdir","/bin/rm","/bin/rmdir","/bin/mv","/bin/sleep"]'
cfg=$(acc_config codexhome-delete "$ALLOW" \
  '["'"$CONTROL"'","'"$PLAIN"'","'"$ENV_ROOT"'/*/*/codex-home"]' /bin/bash)

# The payload runs inside the session next to the mount. It reports one
# `name|rc|text` line per probe into the local control tree, so the carrier can
# assert errno-level behaviour without a second sandboxed tool. Both the
# positive and the negative control use this same body, the same probe names
# for the shared facts, and the same phase handshake.
read -r -d '' AGENT_BODY <<'AGENT' || true
#!/bin/bash
set -u
say(){ printf '%s\n' "$*" >> "$CONTROL/out"; }
try(){
  local name=$1 text rc
  shift
  text=$("$@" 2>&1); rc=$?
  text=${text//$'\n'/ }
  say "$name|$rc|$text"
}
announce(){ printf '%s\n' "$1" > "$CONTROL/phase"; }
wait_signal(){
  local n=$1 i
  for ((i = 0; i < 3000; i++)); do
    [ -e "$CONTROL/go-$n" ] && return 0
    /bin/sleep 0.02
  done
  announce "timeout-$n"
  exit 90
}

: > "$CONTROL/out"
announce mounted
wait_signal 1

if [ "${NEG:-0}" = 1 ]; then
  :
elif [ "$PIN" = C ]; then
  try initial-exists test -d "$HOME_DIR"
  try initial-stat /bin/stat -c '%F %a' "$HOME_DIR"
elif [ "$PIN" = A ]; then
  try initial-exists test -d "$HOME_DIR"
  try initial-stat /bin/stat -c '%F %a' "$HOME_DIR"
  try parent-ls /bin/ls -a "$PARENT"
elif [ "$PIN" = B ]; then
  try initial-missing test -e "$HOME_DIR"
  try initial-mkdir /bin/mkdir -m 0711 "$HOME_DIR"
  try initial-created test -d "$HOME_DIR"
  printf 'LOCAL-%s\n' "$SECRET" > "$HOME_DIR/state.txt"
elif [ "$PIN" = N ]; then
  # enumerate-first measures the very first access to the leaf name, so this
  # scenario must not touch it before its parent enumeration probe.
  if [ "$SCENARIO" != enumerate-first ] && [ "$SCENARIO" != negative ]; then
    try initial-missing test -e "$HOME_DIR"
  fi
else
  say "bad-pin|1|$PIN"
  exit 91
fi
announce installed
wait_signal 2

case "$SCENARIO" in
  remote-deleted)
    try rd-exists test -e "$HOME_DIR"
    try rd-stat /bin/stat -c '%F %a' "$HOME_DIR"
    try rd-parent-ls /bin/ls -a "$PARENT"
    try rd-home-ls /bin/ls -a "$HOME_DIR"
    IFS= read -r v < "$HOME_DIR/state.txt"
    say "rd-state-read|0|$v"
    try rd-remote-only test -e "$HOME_DIR/remote-only"
    ;;
  both-deleted)
    try bd-exists test -e "$HOME_DIR"
    try bd-stat /bin/stat -c '%F %a %h' "$HOME_DIR"
    try bd-parent-ls /bin/ls -a "$PARENT"
    try bd-home-ls /bin/ls -a "$HOME_DIR"
    try bd-rebuild /bin/mkdir -m 0711 "$HOME_DIR"
    try bd-rebuilt-dir test -d "$HOME_DIR"
    try bd-rebuilt-mode /bin/stat -c '%a' "$HOME_DIR"
    try bd-rebuilt-ls /bin/ls -a "$HOME_DIR"
    ;;
  local-deleted)
    try ld-exists test -e "$HOME_DIR"
    try ld-stat /bin/stat -c '%F %a %h' "$HOME_DIR"
    try ld-parent-ls /bin/ls -a "$PARENT"
    try ld-home-ls /bin/ls -a "$HOME_DIR"
    try ld-remote-read test -r "$HOME_DIR/remote-only"
    try ld-rebuild /bin/mkdir -m 0705 "$HOME_DIR"
    try ld-rebuilt-ls /bin/ls -a "$HOME_DIR"
    try ld-remote-only-after test -e "$HOME_DIR/remote-only"
    ;;
  never-installed)
    # The parent enumeration is the first access to the local name: a leaf
    # test here would install the dynamic rule and turn this into the
    # already-installed case.
    try en-parent-ls /bin/ls -a "$PARENT"
    try en-exists test -e "$HOME_DIR"
    try en-stat /bin/stat -c '%F %a' "$HOME_DIR"
    try en-home-ls /bin/ls -a "$HOME_DIR"
    try en-remote-read test -r "$HOME_DIR/remote-only"
    try en-mkdir /bin/mkdir -m 0705 "$HOME_DIR"
    try en-created test -d "$HOME_DIR"
    try en-mode /bin/stat -c '%a' "$HOME_DIR"
    try en-local-ls /bin/ls -a "$HOME_DIR"
    try en-remote-only test -e "$HOME_DIR/remote-only"
    ;;
  enumerate-first)
    # Positive and negative controls run this exact body in this exact order:
    # one parent enumeration first, then the same leaf probes. Only the refresh
    # switch differs, so the two outcomes are directly comparable.
    try root-parent-ls /bin/ls -a "$PARENT"
    try root-exists test -e "$HOME_DIR"
    try root-stat /bin/stat -c '%F %a' "$HOME_DIR"
    try root-remote-read /bin/bash -c 'IFS= read -r v < "$HOME_DIR/remote-only" && printf %s "$v"'
    try root-mkdir /bin/mkdir -p "$HOME_DIR"
    try root-ls /bin/ls -a "$PARENT"
    ;;
  in-sandbox)
    /bin/mkdir -p "$HOME_DIR/sub"
    printf 'one\n' > "$HOME_DIR/a.txt"
    printf 'deep\n' > "$HOME_DIR/sub/deep.txt"
    try sb-unlink-root /bin/rm -f "$HOME_DIR"
    try sb-rmdir-nonempty /bin/rmdir "$HOME_DIR"
    try sb-rename-root /bin/mv --no-copy "$HOME_DIR" "$PARENT/renamed-home"
    try sb-renamed-absent test -e "$PARENT/renamed-home"
    try sb-root-still test -d "$HOME_DIR"
    try sb-ancestor-rmdir /bin/rmdir "$PARENT"
    # unlink(2) on a directory is EISDIR in the VFS before the view is asked,
    # so the ancestor's unlink refusal cannot be observed through a real mount;
    # its view-layer EROFS is asserted by the unit test instead.
    try sb-subtree /bin/rm -r "$HOME_DIR/sub"
    try sb-sub-gone test -e "$HOME_DIR/sub"
    try sb-rename-in-tree /bin/mv "$HOME_DIR/a.txt" "$HOME_DIR/b.txt"
    try sb-a-gone test -e "$HOME_DIR/a.txt"
    try sb-b-exists test -e "$HOME_DIR/b.txt"
    try sb-file-rm /bin/rm -f "$HOME_DIR/b.txt" "$HOME_DIR/state.txt"
    try sb-empty-rmdir /bin/rmdir "$HOME_DIR"
    try sb-gone-after test -e "$HOME_DIR"
    try sb-parent-ls-after /bin/ls -a "$PARENT"
    try sb-rebuild /bin/mkdir -m 0711 "$HOME_DIR"
    try sb-rebuilt /bin/stat -c '%F %a' "$HOME_DIR"
    try sb-cross-tree /bin/mv --no-copy "$HOME_DIR" "$WORKDIR/left-home"
    try sb-still-home test -d "$HOME_DIR"
    ;;
  no-read-mode)
    # The session runs with CAP_DAC_OVERRIDE and CAP_DAC_READ_SEARCH removed:
    # the carrier wraps only the rsbx process, so the worker and the agent
    # inside it share that reduced set. The probe below proves the capability
    # is gone, and mkdir must still create 0300 directories, for the dynamic
    # root and for an ordinary local subdirectory of an exact local tree.
    try nr-caps-denied /bin/bash -c "IFS= read -r v < '$CONTROL/dacfile'"
    try nr-root-mkdir /bin/mkdir -m 0300 "$HOME_DIR"
    try nr-root-stat /bin/stat -c '%F %a' "$HOME_DIR"
    try nr-sub-mkdir /bin/mkdir -m 0300 "$PLAIN/noread"
    try nr-sub-stat /bin/stat -c '%F %a' "$PLAIN/noread"
    ;;
  negative)
    # Byte-for-byte the same body and order as enumerate-first: the parent
    # enumeration is the first leaf-name access, then the identical probes.
    # With runtime refresh disabled these must resolve on the daemon.
    try root-parent-ls /bin/ls -a "$PARENT"
    try root-exists test -e "$HOME_DIR"
    try root-stat /bin/stat -c '%F %a' "$HOME_DIR"
    try root-remote-read /bin/bash -c 'IFS= read -r v < "$HOME_DIR/remote-only" && printf %s "$v"'
    try root-mkdir /bin/mkdir -p "$HOME_DIR"
    try root-ls /bin/ls -a "$PARENT"
    ;;
  *)
    say "bad-scenario|1|$SCENARIO"
    exit 92
    ;;
esac
announce done
printf 'SESSION-DONE\n'
AGENT

# Paths of the case that is currently running.
CASE_TASK=
CASE_HOME=
CASE_WORKDIR=
CASE_LOG=
CASE_OUT=
CASE_RC=
CASE_RESULTS=

put_script(){ # CONTAINER PATH BODY
  printf '%s' "$3" | docker exec -i "$1" /bin/bash -c \
    "cat > $(printf '%q' "$2") && chmod 755 $(printf '%q' "$2")"
}

reset_control(){
  acc_exec "rm -rf $(printf '%q' "$CONTROL") && mkdir -p $(printf '%q' "$CONTROL") $(printf '%q' "$PLAIN") \
    && chmod 777 $(printf '%q' "$CONTROL") $(printf '%q' "$PLAIN")" || return 1
}

session_alive(){ acc_exec "test -e $(printf '%q' "$CASE_RC")" >/dev/null 2>&1; }

wait_phase(){ # VALUE TICKS
  local want=$1 ticks=${2:-300} i got
  for ((i = 0; i < ticks; i++)); do
    got=$(acc_exec "cat $(printf '%q' "$CONTROL/phase") 2>/dev/null" || true)
    [ "$got" = "$want" ] && return 0
    if session_alive; then
      echo "    session exited before phase $want (last: ${got:-none}, rc=$(session_rc))"
      acc_exec "cat $(printf '%q' "$CASE_OUT") 2>/dev/null" | sed 's/^/    /'
      return 1
    fi
    sleep 0.1
  done
  echo "    session never reached phase $want (last: ${got:-none})"
  acc_exec "cat $(printf '%q' "$CASE_OUT") 2>/dev/null" | sed 's/^/    /'
  return 1
}

session_rc(){ acc_exec "cat $(printf '%q' "$CASE_RC") 2>/dev/null" || true; }

wait_session_end(){
  local i
  for ((i = 0; i < 600; i++)); do
    if session_alive; then
      acc_exec "grep -q SESSION-DONE $(printf '%q' "$CASE_OUT")" >/dev/null 2>&1 \
        || { echo "    session ended without SESSION-DONE (rc=$(session_rc))"; acc_exec "cat $(printf '%q' "$CASE_OUT") 2>/dev/null" | tail -20 | sed 's/^/    /'; return 1; }
      return 0
    fi
    sleep 0.1
  done
  echo "    session did not finish"
  acc_exec "cat $(printf '%q' "$CASE_OUT") 2>/dev/null" | sed 's/^/    /'
  return 1
}

signal_agent(){ acc_exec "touch $(printf '%q' "$CONTROL/go-$1")"; }

make_local_home(){
  acc_exec "mkdir -p $(printf '%q' "$CASE_HOME") && chmod 0711 $(printf '%q' "$CASE_HOME")" || return 1
  acc_put "$CASE_HOME/state.txt" "LOCAL-$SECRET
" 600
}

daemon_rm_home(){
  # The delete is part of the fixture, not an incidental cleanup: a scenario
  # that claims the daemon lost its copy must fail when it did not. Probe the
  # marker afterwards so a permission or mount problem cannot be reported as
  # "the daemon deleted it, the local side still answered".
  docker exec --user 0 "$ACC_DAEMON" /bin/bash -c \
    "rm -rf $(printf '%q' "$CASE_HOME")" || return 1
  docker exec "$ACC_DAEMON" /bin/bash -c \
    "test ! -e $(printf '%q' "$CASE_HOME")" || return 1
  docker exec "$ACC_DAEMON" /bin/bash -c \
    "test ! -e $(printf '%q' "$CASE_HOME/remote-only")" || return 1
  return 0
}

local_rm_home(){ acc_exec "rm -rf $(printf '%q' "$CASE_HOME")"; }

start_case(){ # NAME PIN SCENARIO [NEG] [WRAP] [EXTRA_ENV]
  local name=$1 pin=$2 scenario=$3 neg=${4:-0} wrap=${5:-} extra=${6:-}
  local device=$ENV_ROOT/device-$name
  CASE_TASK=$device/task
  CASE_HOME=$CASE_TASK/codex-home
  CASE_WORKDIR=$CASE_TASK/workdir
  CASE_LOG=/tmp/acc-delete-$name.log
  CASE_OUT=/tmp/acc-delete-$name.out
  CASE_RC=/tmp/acc-delete-$name.rc
  CASE_RESULTS=
  reset_control || return 1
  docker exec --user 0 "$ACC_DAEMON" /bin/bash -c \
    "rm -rf $(printf '%q' "$device") && mkdir -p $(printf '%q' "$CASE_WORKDIR") && chown -R 1000:1000 $(printf '%q' "$device")" \
    >/dev/null 2>&1 || { echo "    could not prepare the daemon side"; return 1; }
  acc_exec "rm -rf $(printf '%q' "$device") && mkdir -p $(printf '%q' "$CASE_TASK")" || return 1
  # The daemon keeps its own same-named tree with a marker the local copy
  # never has; each scenario deletes one or both sides after installation.
  docker exec --user 0 "$ACC_DAEMON" /bin/bash -c \
    "mkdir -p $(printf '%q' "$CASE_HOME") && printf 'REMOTE-%s\n' '$SECRET' > $(printf '%q' "$CASE_HOME/remote-only") && chown -R 1000:1000 $(printf '%q' "$device")" \
    >/dev/null 2>&1 || { echo "    could not prepare the daemon home"; return 1; }
  # Pin C: the root exists before the session starts, so the allocation-time
  # glob expansion hands it to the worker as an exact configured root.
  if [ "$pin" = C ]; then
    make_local_home || { echo "    could not create the allocation-time local tree"; return 1; }
  fi
  if [ "$scenario" = no-read-mode ]; then
    acc_exec "printf x > $(printf '%q' "$CONTROL/dacfile") && chmod 000 $(printf '%q' "$CONTROL/dacfile")" \
      || { echo "    could not prepare the permission probe"; return 1; }
    # The daemon's socket is 0600 for the daemon's own user. This case drops
    # DAC override/read-search from the session process to reproduce a worker
    # that cannot open a directory read-only just because its mode says so;
    # the socket then has to be reachable without those capabilities.
    acc_daemon "chmod 666 /run/rsbx/daemon.sock" \
      || { echo "    could not open the socket for the capability probe"; return 1; }
  fi
  put_script "$ACC_DAEMON" "$CASE_WORKDIR/agent.sh" "$AGENT_BODY" || return 1
  acc_exec "rm -f $(printf '%q' "$CASE_LOG") $(printf '%q' "$CASE_OUT") $(printf '%q' "$CASE_RC")"
  docker exec -d "$ACC_CLIENT" /bin/bash -c \
    "env $(printf '%q ' "CONTROL=$CONTROL" "PLAIN=$PLAIN" "PIN=$pin" "SCENARIO=$scenario" "NEG=$neg" \
      "HOME_DIR=$CASE_HOME" "PARENT=$CASE_TASK" "WORKDIR=$CASE_WORKDIR" \
      "SECRET=$SECRET" "ACC_FS_DBG=$CASE_LOG" $extra) \
      $wrap timeout $ACC_SESSION_TIMEOUT $RSBX_BIN -config $cfg -workspace $CASE_WORKDIR \
      -- /bin/bash $CASE_WORKDIR/agent.sh > $CASE_OUT 2>&1; echo \$? > $CASE_RC" || return 1
}

read_results(){
  CASE_RESULTS=$(acc_exec "cat $(printf '%q' "$CONTROL/out") 2>/dev/null")
}

res_line(){
  printf '%s\n' "$CASE_RESULTS" | awk -F'|' -v n="$1" '$1 == n {print; exit}'
}

res_require(){ # NAME
  [ -n "$(res_line "$1")" ] || { echo "    probe $1 produced no result"; return 1; }
}

res_rc(){
  local line
  line=$(res_line "$1")
  [ -n "$line" ] || { printf 'missing'; return 1; }
  printf '%s' "$line" | cut -d'|' -f2
}

res_text(){
  local line
  line=$(res_line "$1")
  printf '%s' "${line#*|*|}"
}

rc_is(){ # NAME WANT WHY
  local got
  res_require "$1" || return 1
  got=$(res_rc "$1")
  [ "$got" = "$2" ] || { echo "    $1 rc=$got, want $2: $3 [$(res_text "$1")]"; return 1; }
}

rc_not(){ # NAME UNWANTED WHY
  local got
  res_require "$1" || return 1
  got=$(res_rc "$1")
  [ "$got" != "$2" ] || { echo "    $1 rc=$got, wanted a failure: $3 [$(res_text "$1")]"; return 1; }
}

text_has(){ # NAME WORD
  res_require "$1" || return 1
  case " $(res_text "$1") " in
    *" $2 "*) return 0 ;;
  esac
  echo "    $1 does not name $2: [$(res_text "$1")]"
  return 1
}

text_lacks(){ # NAME WORD
  res_require "$1" || return 1
  case " $(res_text "$1") " in
    *" $2 "*) echo "    $1 unexpectedly names $2: [$(res_text "$1")]"; return 1 ;;
  esac
  return 0
}

text_contains(){ # NAME SUBSTRING
  res_require "$1" || return 1
  case "$(res_text "$1")" in
    *"$2"*) return 0 ;;
  esac
  echo "    $1 lacks [$2]: [$(res_text "$1")]"
  return 1
}

ls_empty(){ # NAME
  local text rest=
  rc_is "$1" 0 "the listing itself must succeed" || return 1
  text=$(res_text "$1")
  for text in $text; do
    case $text in
      .|..) ;;
      *) rest="$rest $text" ;;
    esac
  done
  [ -z "${rest// /}" ] || { echo "    $1 is not empty: [$rest]"; return 1; }
}

rpc_count(){ # LOG PATH
  local n
  n=$(acc_exec "awk -F'\\t' -v p=$(printf '%q' "$2") '\$2==p || index(\$2,p\"/\")==1 {c++} END{print c+0}' $(printf '%q' "$1") 2>/dev/null")
  case $n in
    ''|*[!0-9]*) return 1 ;;
  esac
  printf '%s' "$n"
}

require_probes(){ local n; for n in "$@"; do res_require "$n" || return 1; done; }

assert_session_ok(){ # NAME
  local rc
  rc=$(session_rc)
  [ -n "$rc" ] || { echo "    session exit status was not recorded"; return 1; }
  [ "$rc" = 0 ] || { echo "    session exited $rc"; acc_exec "cat $(printf '%q' "$CASE_OUT") 2>/dev/null" | tail -20 | sed 's/^/    /'; return 1; }
}

assert_initial_a(){ require_probes initial-exists initial-stat || return 1
  rc_is initial-exists 0 "the local tree is visible before the change" || return 1
  text_contains initial-stat directory || return 1
}

assert_initial_b(){ require_probes initial-missing initial-mkdir initial-created || return 1
  rc_not initial-missing 0 "the dynamic root is absent before mkdir" || return 1
  rc_is initial-mkdir 0 "mkdir creates the dynamic root locally" || return 1
  rc_is initial-created 0 "the created root is visible immediately" || return 1
}

assert_initial_n(){ require_probes initial-missing || return 1
  rc_not initial-missing 0 "no local root exists yet" || return 1
}

assert_remote_deleted(){ # PIN
  require_probes rd-exists rd-stat rd-parent-ls rd-home-ls rd-state-read rd-remote-only || return 1
  rc_is rd-exists 0 "the local tree survived the daemon delete" || return 1
  text_contains rd-stat directory || return 1
  rc_is rd-parent-ls 0 "the parent listing must succeed" || return 1
  text_has rd-parent-ls codex-home || return 1
  rc_is rd-home-ls 0 "the local home listing must succeed" || return 1
  text_has rd-home-ls state.txt || return 1
  text_lacks rd-home-ls remote-only || return 1
  rc_is rd-state-read 0 "the local bytes were readable" || return 1
  text_contains rd-state-read "LOCAL-$SECRET" || return 1
  rc_not rd-remote-only 0 "the daemon copy was not visible" || return 1
  acc_daemon "test -e $(printf '%q' "$CASE_HOME/remote-only")" >/dev/null 2>&1 \
    && { echo "    the daemon copy survived the delete"; return 1; }
  acc_exec "test -e $(printf '%q' "$CASE_HOME/state.txt")" >/dev/null 2>&1 \
    || { echo "    the local tree changed"; return 1; }
  local n
  n=$(rpc_count "$CASE_LOG" "$CASE_HOME") || { echo "    could not read the RPC log"; return 1; }
  [ "$n" -eq 0 ] || { echo "    local tree produced $n daemon RPCs"; return 1; }
}

assert_both_deleted(){
  require_probes bd-exists bd-stat bd-parent-ls bd-home-ls bd-rebuild bd-rebuilt-dir bd-rebuilt-mode bd-rebuilt-ls || return 1
  rc_not bd-exists 0 "a deleted root is ENOENT" || return 1
  rc_not bd-stat 0 "stat must not answer from the removed inode" || return 1
  rc_is bd-parent-ls 0 "the parent listing must succeed" || return 1
  text_lacks bd-parent-ls codex-home || return 1
  rc_not bd-home-ls 0 "a deleted root cannot be listed" || return 1
  rc_is bd-rebuild 0 "mkdir recreates the root locally" || return 1
  rc_is bd-rebuilt-dir 0 "the recreated root is visible immediately" || return 1
  text_contains bd-rebuilt-mode 711 || return 1
  ls_empty bd-rebuilt-ls || return 1
  acc_exec "test -d $(printf '%q' "$CASE_HOME")" >/dev/null 2>&1 \
    || { echo "    the rebuilt root is not on this machine"; return 1; }
  acc_daemon "test -e $(printf '%q' "$CASE_HOME")" >/dev/null 2>&1 \
    && { echo "    mkdir recreated the daemon copy"; return 1; }
  return 0
}

assert_local_deleted(){
  require_probes ld-exists ld-stat ld-parent-ls ld-home-ls ld-remote-read ld-rebuild ld-rebuilt-ls ld-remote-only-after || return 1
  rc_not ld-exists 0 "a locally deleted root is ENOENT, not the daemon copy" || return 1
  rc_not ld-stat 0 "stat must not answer from the daemon or a removed inode" || return 1
  rc_is ld-parent-ls 0 "the parent listing must succeed" || return 1
  text_lacks ld-parent-ls codex-home || return 1
  rc_not ld-home-ls 0 "the daemon copy must not be listable" || return 1
  rc_not ld-remote-read 0 "the daemon marker must not be readable" || return 1
  rc_is ld-rebuild 0 "mkdir recreates the local root" || return 1
  ls_empty ld-rebuilt-ls || return 1
  rc_not ld-remote-only-after 0 "the recreated local root still shadows the daemon" || return 1
  acc_daemon "test -e $(printf '%q' "$CASE_HOME/remote-only")" >/dev/null 2>&1 \
    || { echo "    the daemon copy disappeared"; return 1; }
  return 0
}

assert_never_installed(){
  require_probes en-parent-ls en-exists en-stat en-home-ls en-remote-read en-mkdir en-created en-mode en-local-ls en-remote-only || return 1
  rc_is en-parent-ls 0 "the parent listing must succeed" || return 1
  text_lacks en-parent-ls codex-home || return 1
  rc_not en-exists 0 "a declared local name with no local backing is ENOENT" || return 1
  rc_not en-stat 0 "stat must not fall through to the daemon" || return 1
  rc_not en-home-ls 0 "the daemon copy must not be listable" || return 1
  rc_not en-remote-read 0 "the daemon marker must not be readable" || return 1
  rc_is en-mkdir 0 "mkdir creates the local root" || return 1
  rc_is en-created 0 "the created root is visible immediately" || return 1
  text_contains en-mode 705 || return 1
  ls_empty en-local-ls || return 1
  rc_not en-remote-only 0 "the local root shadows the daemon copy" || return 1
  acc_exec "test -d $(printf '%q' "$CASE_HOME")" >/dev/null 2>&1 \
    || { echo "    mkdir did not land on this machine"; return 1; }
  return 0
}

# The positive and negative controls share one body, one order and one probe
# set; the only difference is whether runtime refresh is enabled. The positive
# run must hide the daemon name and keep the leaf local, and the negative run
# must resolve the same name on the daemon. Both also prove the daemon copy
# existed before the run, so "absent locally" cannot be confused with "deleted
# remotely".
assert_enumerate_first(){
  require_probes root-parent-ls root-exists root-stat root-remote-read root-mkdir root-ls || return 1
  rc_is root-parent-ls 0 "the parent listing itself must succeed" || return 1
  text_lacks root-parent-ls codex-home || return 1
  rc_not root-exists 0 "the uninstalled local name is ENOENT" || return 1
  rc_not root-stat 0 "stat must not fall through to the daemon" || return 1
  rc_not root-remote-read 0 "the daemon marker must not be readable" || return 1
  rc_is root-mkdir 0 "mkdir creates the name locally" || return 1
  rc_is root-ls 0 "the follow-up listing must succeed" || return 1
  text_has root-ls codex-home || return 1
  acc_exec "test -d $(printf '%q' "$CASE_HOME")" >/dev/null 2>&1 \
    || { echo "    the created name is not on this machine"; return 1; }
  return 0
}

assert_negative(){
  require_probes root-parent-ls root-exists root-stat root-remote-read root-mkdir root-ls || return 1
  rc_is root-parent-ls 0 "the daemon parent listing must succeed" || return 1
  text_has root-parent-ls codex-home || return 1
  rc_is root-exists 0 "without refresh the name resolves on the daemon" || return 1
  text_contains root-stat directory || return 1
  rc_is root-remote-read 0 "the daemon marker must be readable" || return 1
  text_contains root-remote-read "REMOTE-$SECRET" || return 1
  rc_is root-mkdir 0 "mkdir on the daemon-backed name succeeds" || return 1
  rc_is root-ls 0 "the follow-up listing must succeed" || return 1
  acc_daemon "test -d $(printf '%q' "$CASE_HOME")" >/dev/null 2>&1 \
    || { echo "    without refresh the name is not on the daemon"; return 1; }
  return 0
}

assert_in_sandbox(){
  require_probes sb-unlink-root sb-rmdir-nonempty sb-rename-root sb-renamed-absent sb-root-still \
    sb-ancestor-rmdir sb-subtree sb-sub-gone sb-rename-in-tree sb-a-gone sb-b-exists sb-file-rm \
    sb-empty-rmdir sb-gone-after sb-parent-ls-after sb-rebuild sb-rebuilt sb-cross-tree sb-still-home || return 1
  rc_not sb-unlink-root 0 "unlink of the tree root fails" || return 1
  text_contains sb-unlink-root "Is a directory" || return 1
  rc_not sb-rmdir-nonempty 0 "rmdir of a non-empty root fails" || return 1
  text_contains sb-rmdir-nonempty "not empty" || return 1
  rc_not sb-rename-root 0 "renaming the root crosses the source boundary" || return 1
  text_contains sb-rename-root "cross-device" || return 1
  rc_not sb-renamed-absent 0 "the failed rename left no target" || return 1
  rc_is sb-root-still 0 "the failed rename left the root" || return 1
  rc_not sb-ancestor-rmdir 0 "a local tree ancestor is read-only" || return 1
  text_contains sb-ancestor-rmdir "Read-only" || return 1
  rc_is sb-subtree 0 "deleting a subtree stays local" || return 1
  rc_not sb-sub-gone 0 || return 1
  rc_is sb-rename-in-tree 0 "a rename inside the tree stays local" || return 1
  rc_not sb-a-gone 0 || return 1
  rc_is sb-b-exists 0 || return 1
  rc_is sb-file-rm 0 || return 1
  rc_is sb-empty-rmdir 0 "rmdir of an empty root succeeds" || return 1
  rc_not sb-gone-after 0 || return 1
  rc_is sb-parent-ls-after 0 "the parent listing must succeed" || return 1
  text_lacks sb-parent-ls-after codex-home || return 1
  rc_is sb-rebuild 0 "mkdir rebuilds the root after rmdir" || return 1
  rc_is sb-rebuilt 0 || return 1
  text_contains sb-rebuilt "directory 711" || return 1
  rc_not sb-cross-tree 0 "a rename across trees is EXDEV" || return 1
  text_contains sb-cross-tree "cross-device" || return 1
  rc_is sb-still-home 0 || return 1
  acc_daemon "test -e $(printf '%q' "$CASE_HOME/remote-only")" >/dev/null 2>&1 \
    || { echo "    daemon tree was touched"; return 1; }
  acc_daemon "test -e $(printf '%q' "$CASE_HOME/b.txt")" >/dev/null 2>&1 \
    && { echo "    in-tree rename reached the daemon"; return 1; }
  acc_daemon "test -e $(printf '%q' "$CASE_HOME/sub")" >/dev/null 2>&1 \
    && { echo "    subtree delete reached the daemon"; return 1; }
  return 0
}

assert_no_read_mode(){
  require_probes nr-caps-denied nr-root-mkdir nr-root-stat nr-sub-mkdir nr-sub-stat || return 1
  rc_not nr-caps-denied 0 "the worker must run without DAC override/read-search" || return 1
  rc_is nr-root-mkdir 0 "mkdir of a 0300 dynamic root must succeed" || return 1
  text_contains nr-root-stat "directory 300" || return 1
  rc_is nr-sub-mkdir 0 "mkdir of a 0300 local subdirectory must succeed" || return 1
  text_contains nr-sub-stat "directory 300" || return 1
  acc_exec "test -d $(printf '%q' "$PLAIN/noread")" >/dev/null 2>&1 \
    || { echo "    the 0300 subdirectory is not on this machine"; return 1; }
  return 0
}

run_case(){ # NAME PIN SCENARIO [NEG] [WRAP] [EXTRA_ENV]
  local name=$1 pin=$2 scenario=$3 neg=${4:-0} wrap=${5:-} extra=${6:-}
  echo "    pin=$pin scenario=$scenario${wrap:+ wrapper=$wrap}${extra:+ extra=$extra}"
  start_case "$name" "$pin" "$scenario" "$neg" "$wrap" "$extra" || return 1
  wait_phase mounted 300 || return 1
  if [ "$pin" = A ]; then
    make_local_home || { echo "    could not create the pre-existing local tree"; return 1; }
  fi
  signal_agent 1 || return 1
  wait_phase installed 300 || return 1
  case $scenario in
    remote-deleted|no-read-mode) daemon_rm_home || { echo "    the daemon copy was not deleted"; return 1; } ;;
    both-deleted) daemon_rm_home || { echo "    the daemon copy was not deleted"; return 1; }; local_rm_home || return 1 ;;
    local-deleted) local_rm_home || return 1 ;;
    in-sandbox|never-installed|enumerate-first|negative) : ;;
  esac
  signal_agent 2 || return 1
  # SESSION-DONE is the session's own completion marker and the authoritative
  # one: the phase file is an auxiliary handshake, and a session that finished
  # between the last announce and this read must not be reported as stuck.
  wait_session_end || return 1
  assert_session_ok || return 1
  read_results || return 1
  case $pin in
    A|C) assert_initial_a || return 1 ;;
    B) [ "$neg" = 1 ] || { assert_initial_b || return 1; } ;;
    N) [ "$neg" = 1 ] || { assert_initial_n || return 1; } ;;
  esac
  case $scenario in
    remote-deleted) assert_remote_deleted ;;
    both-deleted) assert_both_deleted ;;
    local-deleted) assert_local_deleted ;;
    never-installed) assert_never_installed ;;
    enumerate-first) assert_enumerate_first ;;
    in-sandbox) assert_in_sandbox ;;
    no-read-mode) assert_no_read_mode ;;
    negative) assert_negative ;;
  esac
}

check_remote_deleted_pin_c(){ run_case remote-c C remote-deleted; }
check_remote_deleted_pin_a(){ run_case remote-a A remote-deleted; }
check_remote_deleted_pin_b(){ run_case remote-b B remote-deleted; }
check_both_deleted_pin_c(){ run_case both-c C both-deleted; }
check_both_deleted_pin_a(){ run_case both-a A both-deleted; }
check_both_deleted_pin_b(){ run_case both-b B both-deleted; }
check_local_deleted_pin_c(){ run_case local-c C local-deleted; }
check_local_deleted_pin_a(){ run_case local-a A local-deleted; }
check_local_deleted_pin_b(){ run_case local-b B local-deleted; }
check_enumerate_first(){ run_case enumerate N enumerate-first 1; }
check_never_installed(){ run_case never N never-installed; }
check_in_sandbox_pin_c(){ run_case sandbox-c C in-sandbox; }
check_in_sandbox_pin_a(){ run_case sandbox-a A in-sandbox; }
check_in_sandbox_pin_b(){ run_case sandbox-b B in-sandbox; }
check_no_read_mode(){
  # Pin N: the daemon-side copy is removed right after the mount, so the local
  # side is absent for a reason the fixture controls. The session process has
  # DAC override/read-search dropped; a 0300 mkdir must still succeed.
  run_case noread N no-read-mode 0 \
    "setpriv --bounding-set=-dac_override,-dac_read_search --inh-caps=-all --ambient-caps=-all --"
}
check_disabled_refresh_falls_through(){
  [ -x "$ACC_BIN/rsbx-testhooks" ] || { echo "    $ACC_BIN/rsbx-testhooks was not built"; return 1; }
  local saved=$RSBX_BIN
  RSBX_BIN=$RSBX_NOREFRESH_BIN
  # Same layout, order and probes as enumerate-first; only refresh is off.
  run_case control N negative 1 "" "RSBX_TEST_DISABLE_DYNAMIC_REFRESH=1"
  local rc=$?
  RSBX_BIN=$saved
  return $rc
}

check(){ local n=$1; shift; if "$@"; then acc_ok "$n"; else acc_fail "$n" "output above"; fi; }

check remote-deleted-pin-c check_remote_deleted_pin_c
check remote-deleted-pin-a check_remote_deleted_pin_a
check remote-deleted-pin-b check_remote_deleted_pin_b
check both-deleted-pin-c check_both_deleted_pin_c
check both-deleted-pin-a check_both_deleted_pin_a
check both-deleted-pin-b check_both_deleted_pin_b
check local-deleted-pin-c check_local_deleted_pin_c
check local-deleted-pin-a check_local_deleted_pin_a
check local-deleted-pin-b check_local_deleted_pin_b
check enumerate-first check_enumerate_first
check never-installed check_never_installed
check in-sandbox-pin-c check_in_sandbox_pin_c
check in-sandbox-pin-a check_in_sandbox_pin_a
check in-sandbox-pin-b check_in_sandbox_pin_b
check no-read-mode check_no_read_mode
check disabled-refresh-falls-through check_disabled_refresh_falls_through

acc_finish
