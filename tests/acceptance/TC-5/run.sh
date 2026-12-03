#!/bin/bash
# TC-5 (AC-4) — declared local content is visible here, and only here.
#
# Design `docs/03-acceptance.md` §TC-5 judges two directions:
#   a. a marker that exists only in the daemon's tree is visible both from
#      this machine's view and from a process running on the daemon;
#   b. a marker written into a tree this machine declares local is visible
#      here, and a daemon process at the same path does not observe it.
#
# Both markers are read back as bytes, never inferred from a declaration. The
# declared tree sits where the view can shadow it: its ancestors exist in the
# daemon's tree, so the view can address the local root, and the carrier reads
# the local marker back *inside the session*. A tree outside the view (a root
# the mount does not cover) reads ENOENT there, and that failure names the
# topology instead of looking like a product defect; a tree that is not really
# served from this machine fails the host-side byte check just as clearly.
#
# The client never mounts the project volume, so this machine's /proj is a
# different tree: the remote marker's absence here proves the view answer came
# over the wire, not from a local file.
#
# Exit 0 all checks held; 1 a criterion failed; 77 nothing could be judged.
set -u
ACC_DIR=$(cd "$(dirname "$0")" && pwd)
cd "$ACC_DIR" || exit 1
. ../lib/harness.sh
. ../lib/rig.sh

ACC_PREFIX=acc-tc5-$$
ACC_TREE=$ACC_PROJ/tc5
LOCAL_TREE=$ACC_TREE/local
REMOTE_DIR=$ACC_TREE/remote
REMOTE_MARKER=$REMOTE_DIR/marker.txt
LOCAL_MARKER=$LOCAL_TREE/marker.txt
REMOTE_ID=REMOTE-MARKER-$$
LOCAL_ID=LOCAL-MARKER-$$
ENTRY=/bin/bash
acc_init TC-5
trap acc_rig_cleanup EXIT

acc_rig_prereqs || exit 77
acc_rig_create || { acc_skip_all rig "could not create the docker rig"; exit 77; }
acc_ready || exit 77

# --- the two trees start one-sided ---------------------------------------
# The remote marker is seeded by a session with an empty allowlist, so the
# program that writes it runs on the daemon. The local tree is created on this
# machine only; the daemon's tree must not gain it.
acc_boot "mkdir -p $(printf '%q' "$REMOTE_DIR") && printf '%s\n' '$REMOTE_ID' > $(printf '%q' "$REMOTE_MARKER")" \
  >/dev/null
acc_exec "mkdir -p $(printf '%q' "$LOCAL_TREE") && chmod 777 $(printf '%q' "$LOCAL_TREE")" >/dev/null

seed_remote=$(acc_daemon "cat $(printf '%q' "$REMOTE_MARKER")")
seed_local=$(acc_exec "test -d $(printf '%q' "$LOCAL_TREE") && echo present")
if [ "$seed_remote" != "$REMOTE_ID" ] || [ "$seed_local" != present ]; then
  acc_skip_all seed "could not prepare the two one-sided trees"
  exit 77
fi
# Topology: the declared root's ancestors exist on the daemon, so the view can
# address the local root at its own absolute path. Without them this test
# would only prove the cold-view limit, not the AC.
acc_daemon "test -d $(printf '%q' "$ACC_TREE")" \
  || { acc_skip_all topology "the daemon tree lacks the declared root's ancestors"; exit 77; }
acc_daemon "test -e $(printf '%q' "$LOCAL_TREE")" \
  && { acc_skip_all topology "the declared local root already exists in the daemon's tree"; exit 77; }

cfg=$(acc_config tc5 '["'"$ENTRY"'"]' '["'"$LOCAL_TREE"'"]' "$ENTRY")

# --- one session writes the local marker and reads the remote one ---------
# The entry shell is local; every read below is its own builtin, so the bytes
# its file I/O returns are the ones the view serves.
view_script="IFS= read -r here < /proc/1/comm; echo \"LOCAL-INIT=\$here\"
if IFS= read -r seen < $REMOTE_MARKER; then echo \"VIEW-REMOTE=\$seen\"; else echo VIEW-REMOTE-READ-FAILED; fi
printf '%s\n' '$LOCAL_ID' > $LOCAL_MARKER
if IFS= read -r back < $LOCAL_MARKER; then echo \"VIEW-LOCAL=\$back\"; else echo VIEW-LOCAL-READ-FAILED; fi"
acc_session "$cfg" "$ENTRY" -c "$view_script"
VIEW_OUT=$ACC_OUT
printf '%s\n' "$VIEW_OUT" | sed 's/^/    /'

# --- a. the remote marker is visible in this machine's view ---------------
check_remote_marker_in_view(){
  printf '%s\n' "$VIEW_OUT" | grep -qx "LOCAL-INIT=$ACC_CLIENT_INIT" \
    || { echo "    the entry did not run on this machine"; return 1; }
  # The same path is absent from this machine's own tree, so the bytes below
  # can only have come through the view from the daemon.
  acc_exists "$REMOTE_MARKER" \
    && { echo "    the remote marker also exists on this machine; the view answer is ambiguous"; return 1; }
  printf '%s\n' "$VIEW_OUT" | grep -qx "VIEW-REMOTE=$REMOTE_ID" \
    || { echo "    the view did not read the daemon's marker"; return 1; }
  return 0
}

# --- b'. the declared tree is served from this machine inside the view ----
# The marker was written through the view by the local entry and read back at
# the same path in the same session; the host-side bytes prove which machine
# holds them. A declared root the view cannot reach (its root outside the
# view) fails here with the topology named.
check_declared_tree_shadowed(){
  local host_bytes
  if printf '%s\n' "$VIEW_OUT" | grep -q 'VIEW-LOCAL-READ-FAILED'; then
    echo "    the declared tree was not reachable at its own path inside the view:"
    echo "    the view cannot shadow it (check that its remote ancestors exist and it is not outside the mount)"
    return 1
  fi
  printf '%s\n' "$VIEW_OUT" | grep -qx "VIEW-LOCAL=$LOCAL_ID" \
    || { echo "    the view did not read back the local marker it just wrote"; return 1; }
  host_bytes=$(acc_exec "cat $(printf '%q' "$LOCAL_MARKER") 2>/dev/null")
  [ "$host_bytes" = "$LOCAL_ID" ] \
    || { echo "    the marker is not on this machine's tree: [$host_bytes]"; return 1; }
  acc_daemon "test -e $(printf '%q' "$LOCAL_TREE")" \
    && { echo "    the daemon's tree gained the declared local root"; return 1; }
  return 0
}

# --- a'/b. a daemon process observes the remote marker, not the local one --
# /bin/cat is outside the allowlist, so it is the daemon's program; the init
# it sees is the measurement that it really ran there. Its two reads are the
# same paths the local view just used.
probe_script="echo PROBE-INIT=\$(/bin/cat /proc/1/comm)
echo '--- remote marker ---'
/bin/cat $REMOTE_MARKER 2>&1; echo \"REMOTE-MARKER-RC=\$?\"
echo '--- local marker ---'
/bin/cat $LOCAL_MARKER 2>&1; echo \"LOCAL-MARKER-RC=\$?\""
acc_session "$cfg" "$ENTRY" -c "$probe_script"
PROBE_OUT=$ACC_OUT
printf '%s\n' "$PROBE_OUT" | sed 's/^/    /'

check_remote_marker_remote_process(){
  printf '%s\n' "$PROBE_OUT" | grep -qx "PROBE-INIT=$ACC_DAEMON_INIT" \
    || { echo "    the probe process did not run on the daemon"; return 1; }
  printf '%s\n' "$PROBE_OUT" | grep -qx "REMOTE-MARKER-RC=0" \
    || { echo "    a daemon process could not read the remote marker"; return 1; }
  printf '%s\n' "$PROBE_OUT" | grep -qx "$REMOTE_ID" \
    || { echo "    the daemon process read the wrong bytes for the remote marker"; return 1; }
  return 0
}

check_local_marker_invisible(){
  printf '%s\n' "$PROBE_OUT" | grep -q "^$LOCAL_ID$" \
    && { echo "    a daemon process observed the local marker"; return 1; }
  printf '%s\n' "$PROBE_OUT" | grep -qx "LOCAL-MARKER-RC=0" \
    && { echo "    a daemon process opened the local marker"; return 1; }
  printf '%s\n' "$PROBE_OUT" | grep -q '^LOCAL-MARKER-RC=[1-9]' \
    || { echo "    the daemon-side read of the local marker did not fail explicitly"; return 1; }
  acc_daemon "test -e $(printf '%q' "$LOCAL_MARKER")" \
    && { echo "    the local marker exists in the daemon's tree"; return 1; }
  return 0
}

check(){ local n=$1; shift; if "$@"; then acc_ok "$n"; else acc_fail "$n" "output above"; fi; }

check remote-marker-visible-in-view check_remote_marker_in_view
check declared-tree-shadowed-in-view check_declared_tree_shadowed
check remote-marker-visible-to-remote-process check_remote_marker_remote_process
check local-marker-invisible-to-remote-process check_local_marker_invisible

acc_finish
