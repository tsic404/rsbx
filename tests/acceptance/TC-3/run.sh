#!/bin/bash
# TC-3 (AC-3) — real agent startup and local configuration ownership.
#
# Design `docs/03-acceptance.md` §TC-3: start each supported real agent
# program; the one that supports local configuration writes and reads back a
# value; a remote command observing the same path must not see it.
#
# The real binaries are deployment input. This carrier uses whatever installed
# tools REAL_TOOLS holds (default /opt/real) instead of the shell stand-ins in
# testdata/mixed: a stand-in proves placement, not CLI compatibility. Tools
# that are not installed are reported as INFO and are not claimed as judged;
# the carrier skips only when the directory holds none of them.
#
# Exit 0 all checks held; 1 a criterion failed; 77 nothing could be judged.
# runner: deployment-input
set -u
ACC_DIR=$(cd "$(dirname "$0")" && pwd)
cd "$ACC_DIR" || exit 1
. ../lib/harness.sh
. ../lib/rig.sh

ACC_PREFIX=acc-tc3-$$
acc_init TC-3
trap acc_rig_cleanup EXIT

acc_rig_prereqs || exit 77
acc_rig_create || { acc_skip_all rig "could not create the docker rig"; exit 77; }
acc_ready || exit 77

REAL_TOOLS=${REAL_TOOLS:-/opt/real}
# The real agent binaries are deployment input. A caller that has one can
# name it instead of staging a directory by hand.
if [ ! -x "$REAL_TOOLS/codex" ] && [ -n "${REAL_CODEX_BIN:-}" ]; then
  mkdir -p "$REAL_TOOLS" || { acc_skip_all real_tools "could not create $REAL_TOOLS"; exit 77; }
  cp "$REAL_CODEX_BIN" "$REAL_TOOLS/codex" || {
    acc_skip_all real_tools "could not stage REAL_CODEX_BIN"; exit 77; }
  chmod 755 "$REAL_TOOLS/codex"
fi
# rsbx-stub has an agent CLI's user interface but is not a real agent:
# the design requires the installed programs themselves, not a stand-in.
if [ -x /opt/agent/multica ] && strings /opt/agent/multica 2>/dev/null | grep -q 'rsbx-stub'; then
  printf 'INFO /opt/agent/multica is an rsbx stub, not a real agent; ignored for TC-3\n'
fi
if [ ! -x "$REAL_TOOLS/codex" ]; then
  acc_skip_all real_tools "no installed real agent under $REAL_TOOLS"
  exit 77
fi

# The executable is a read-only local tree, not a local content grant. Both
# sides must have the same path because a remote shell calling the absolute
# path would otherwise see ENOENT. The agent's home and its workdir are
# siblings under one envRoot, as multica prepares them before spawning agent.
TOOL_TREE=$ACC_LOCAL_DIR/tc3-tools
ENV_ROOT=$ACC_WORK/workspaces
CODEX_HOME=$ENV_ROOT/device/task/codex-home
WORKDIR=$ENV_ROOT/device/task/workdir
# The agent's home does not exist when the session mounts. Multica's daemon
# creates it on the client after the task arrives and before the agent starts;
# the entry below plays that part with a local mkdir through the view, so the
# directory appears after the mount and runtime refresh has to claim it. This is
# the timing users reported.
acc_exec "mkdir -p $TOOL_TREE $ENV_ROOT/device/task"
docker exec --user 0 "$ACC_DAEMON" /bin/sh -c \
  "mkdir -p $WORKDIR $TOOL_TREE && chown 1000:1000 $WORKDIR"
docker cp "$REAL_TOOLS/codex" "$ACC_CLIENT:$TOOL_TREE/codex" >/dev/null 2>&1 || {
  acc_skip_all "tool:codex" "could not install the real Codex binary in the client"; exit 77; }
docker cp "$REAL_TOOLS/codex" "$ACC_DAEMON:$TOOL_TREE/codex" >/dev/null 2>&1 || {
  acc_skip_all "tool:codex" "could not install the real Codex binary in the daemon"; exit 77; }
docker exec "$ACC_CLIENT" chmod 755 "$TOOL_TREE/codex"
docker exec "$ACC_DAEMON" chmod 755 "$TOOL_TREE/codex"

cfg=$(READ_ONLY='["'"$TOOL_TREE"'"]' \
  acc_config realagent "$(printf '["/bin/bash","/bin/mkdir","%s/codex","%s/init.sh"]' "$TOOL_TREE" "$TOOL_TREE")" \
    '["'"$ENV_ROOT"'/*/*/codex-home"]' /bin/bash)

# Feed one JSON-RPC initialize request on stdin. The init script is a local
# program that prints the line and holds the pipe open for a bounded startup
# window; this avoids quoting the JSON through two nested shells.
INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"rsbx-acc","version":"1"},"clientCapabilities":{}}}'
# Hold stdin open long enough for a cold Codex start. The request is already
# buffered in the pipe; the hold only keeps the app-server from seeing EOF and
# exiting before it has answered on a slow first start.
acc_put "$TOOL_TREE/init.sh" "#!/bin/bash
printf '%s\\n' '$INIT'
sleep 15
" 755
# mkdir runs as a local allowlisted program through the FUSE view, so the home
# appears after the mount, as it does when Multica's daemon prepares the task.
CODEX_CMD="/bin/mkdir -p $CODEX_HOME && $TOOL_TREE/init.sh | CODEX_HOME=$CODEX_HOME $TOOL_TREE/codex app-server"

check_real_codex_start_and_state(){
  local out rc
  ACC_SESSION_FLAGS="-workspace $WORKDIR" acc_session "$cfg" /bin/bash -c "$CODEX_CMD"
  rc=$?; out=$ACC_OUT
  printf '%s\n' "$out" | sed 's/^/    /'
  [ $rc -eq 0 ] || { echo "    real Codex app-server failed (rc=$rc)"; return 1; }
  printf '%s\n' "$out" | grep -q '"id":1,"result"' \
    || { echo "    initialize did not return a JSON-RPC result"; return 1; }
  printf '%s\n' "$out" | grep -Fq "\"codexHome\":\"$CODEX_HOME\"" \
    || { echo "    Codex did not own its local home"; return 1; }
  acc_exec "test -s $(printf '%q' "$CODEX_HOME/installation_id")" \
    || { echo "    Codex did not write installation_id locally"; return 1; }
  acc_exec "test -s $(printf '%q' "$CODEX_HOME/state_5.sqlite")" \
    || { echo "    Codex did not write sqlite state locally"; return 1; }
  local remote
  remote=$(acc_daemon "cat $(printf '%q' "$CODEX_HOME/installation_id") 2>/dev/null")
  [ -z "$remote" ] || { echo "    the daemon can read local Codex state: [$remote]"; return 1; }
  remote=$(acc_daemon "cat $(printf '%q' "$CODEX_HOME/state_5.sqlite") 2>/dev/null")
  [ -z "$remote" ] || { echo "    the daemon can read local sqlite state"; return 1; }
  return 0
}

check_local_agent_remote_product(){
  local product=TC3-REMOTE-PRODUCT-$$ out
  ACC_SESSION_FLAGS="-workspace $WORKDIR" \
    acc_session "$cfg" /bin/bash -c "printf '%s' '$product' > product.txt; IFS= read -r v < product.txt; echo PRODUCT=\$v"
  out=$ACC_OUT
  printf '%s\n' "$out" | sed 's/^/    /'
  printf '%s\n' "$out" | grep -qx "PRODUCT=$product" \
    || { echo "    the local shell did not read the remote workdir"; return 1; }
  local remote
  remote=$(acc_daemon "cat $WORKDIR/product.txt 2>/dev/null")
  [ "$remote" = "$product" ] || { echo "    the workdir product is not remote: [$remote]"; return 1; }
  return 0
}

check(){ local n=$1; shift; if "$@"; then acc_ok "$n"; else acc_fail "$n" "output above"; fi; }

check codex-real-agent-start-and-state check_real_codex_start_and_state
check local-agent-drives-remote-product check_local_agent_remote_product

acc_finish
