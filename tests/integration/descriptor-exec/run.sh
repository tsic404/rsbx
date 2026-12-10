#!/bin/bash
# TC-9 (AC-5) — descriptor execution.
#
# Design `docs/03-acceptance.md` §TC-9:
#   场景：以命名描述符执行一个对应远端路径的程序；再对一个已删除或可执行
#   内容无路径对应的描述符发起执行。
#   可观察判据：命名描述符的执行落在远端；后者被显式拒绝，远端无对应进程，
#   本机字节未被上载。
#
# The caller is a real local program under the session's exec supervisor
# (descriptor-exec.c, built statically here). Only the supervisor can tell a
# descriptor that still names a stable daemon pathname from one that does not,
# so a unit-test seam could not express this: the decision and the placement it
# produces are both facts about real processes.
#
#   named     the descriptor is opened through the sandbox view on a program
#             that exists only in the daemon's tree. The caller prints this
#             machine's init, then execveat(fd, "", AT_EMPTY_PATH); the target
#             prints the init it sees. It must be the daemon's.
#   deleted   the caller copies its own ELF plus a per-run marker into a local
#             tree, opens it, deletes it, and execs the now-deleted descriptor.
#             A plain kernel would run that ELF, so an explicit failure is the
#             sandbox's refusal. The marker is looked for in the daemon's tree
#             (no local bytes uploaded), and the daemon is checked for a
#             process carrying the tag (none was produced).
#   memfd     the same ELF and marker in an anonymous descriptor, which has no
#             pathname at all. Also refused, with the same two negative checks.
#
# Placement is read from /proc/1/comm of the machine the process really ran on;
# both names are measured from the deployment, never assumed.
#
# Exit 0 all checks held; 1 a criterion failed; 77 nothing could be judged.
set -u
ACC_DIR=$(cd "$(dirname "$0")" && pwd)
cd "$ACC_DIR" || exit 1
. ../lib/harness.sh
. ../lib/rig.sh

ACC_PREFIX=acc-tc9-$$
ACC_CLIENT_IMG=${ACC_CLIENT_IMG:-rsbx:ci}
acc_init descriptor-exec
DESCRIPTOR_TMP=
descriptor_cleanup(){ [ -n "$DESCRIPTOR_TMP" ] && rm -rf "$DESCRIPTOR_TMP"; acc_rig_cleanup; }
trap descriptor_cleanup EXIT

acc_rig_prereqs || exit 77

# The probe is compiled here, at invocation, like the mixed-rig fixture: it is
# a local program under test, not a build artifact of the repository. A host
# without a C compiler cannot express the check, so that is a SKIP.
CC_BIN=${CC:-cc}
command -v "$CC_BIN" >/dev/null 2>&1 || {
  acc_skip_all compiler "no C compiler ($CC_BIN) on the carrier host"
  exit 77
}
DESCRIPTOR_TMP=$(mktemp -d)
"$CC_BIN" -static -O1 -Wall -o "$DESCRIPTOR_TMP/descriptor-exec" "$ACC_DIR/descriptor-exec.c" || {
  acc_skip_all compile "$CC_BIN could not build the static descriptor probe"
  exit 77
}
BIN=$DESCRIPTOR_TMP/descriptor-exec

acc_rig_create || { acc_skip_all rig "could not create the docker rig"; exit 77; }
acc_ready || exit 77

HELPER=$ACC_LOCAL_DIR/descriptor-exec
PROG=$ACC_PROJ/tc9/named-prog
LOCAL=$ACC_WORK/tc9
NONCE=$$-$RANDOM

if ! docker cp "$BIN" "$ACC_CLIENT:$HELPER" >/dev/null 2>&1; then
  acc_skip_all stage "could not copy the descriptor probe into the client"
  exit 77
fi
acc_exec "chmod 755 $HELPER"

# The named target exists only in the daemon's tree: the client container never
# mounts the project volume, so a read of this path can only be the view's.
acc_daemon "mkdir -p $ACC_PROJ/tc9"
docker cp "$BIN" "$ACC_DAEMON:$PROG" >/dev/null 2>&1 || {
  acc_skip_all seed "could not place the remote target on the daemon"
  exit 77
}
acc_daemon "chmod 755 $PROG"
local_sum=$(sha256sum "$BIN" | awk '{print $1}')
remote_sum=$(acc_daemon "sha256sum $PROG 2>/dev/null | awk '{print \$1}'")
[ -n "$remote_sum" ] && [ "$remote_sum" = "$local_sum" ] || {
  acc_skip_all seed "the daemon's copy of the remote target does not match the probe bytes"
  exit 77
}
acc_exists "$PROG" \
  && { acc_skip_all client_copy "this machine's own tree holds $PROG, so the view read would prove nothing"; exit 77; }

acc_exec "mkdir -p $LOCAL"

# --- control: a plain kernel executes both descriptor forms ----------------
# The refusal has to be the session's decision, not this environment's. Both
# descriptors are executed here without a session: the same bytes that a
# deleted or anonymous descriptor carries run normally, so a failure inside
# the session is attributable to the exec supervisor.
refusal_control(){
  local out rc
  acc_exec "rm -f $LOCAL/control-prog"
  out=$(acc_exec "$HELPER deleted $LOCAL/control-prog CTL-$NONCE; echo CTL-RC=\$?" 2>&1); rc=$?
  printf '%s\n' "$out" | sed 's/^/    control: /'
  printf '%s\n' "$out" | grep -q 'TC9-IDENTITY' \
    || { echo "    a plain kernel did not execute a deleted descriptor here (rc=$rc)"; return 1; }
  printf '%s\n' "$out" | grep -qx 'CTL-RC=0' \
    || { echo "    the deleted-descriptor control did not finish (rc=$rc)"; return 1; }
  out=$(acc_exec "$HELPER memfd CTL-MEMFD-$NONCE; echo CTL-RC=\$?" 2>&1); rc=$?
  printf '%s\n' "$out" | sed 's/^/    control: /'
  printf '%s\n' "$out" | grep -q 'TC9-IDENTITY' \
    || { echo "    a plain kernel did not execute an anonymous descriptor here (rc=$rc)"; return 1; }
  printf '%s\n' "$out" | grep -qx 'CTL-RC=0' \
    || { echo "    the anonymous-descriptor control did not finish (rc=$rc)"; return 1; }
  return 0
}
refusal_control || {
  acc_skip_all refusal_control "this kernel does not execute a deleted/anonymous descriptor, so a refusal could not be attributed"
  exit 77
}

# --- a. a named descriptor to a remote path runs on the daemon -------------
check_named_descriptor(){
  local cfg out rc
  cfg=$(acc_config tc9named '["/bin/bash","'"$HELPER"'"]' '[]' /bin/bash)
  acc_session "$cfg" "$HELPER" named "$PROG"
  rc=$?; out=$ACC_OUT
  printf '%s\n' "$out" | sed 's/^/    /'
  [ $rc -eq 0 ] || { echo "    the exec did not complete (rc=$rc)"; return 1; }
  if [ "$ACC_CLIENT_INIT" = "$ACC_DAEMON_INIT" ]; then
    echo "    both sides measured the same init ($ACC_CLIENT_INIT), so placement cannot be judged"
    return 77
  fi
  printf '%s\n' "$out" | grep -qx "SELF-INIT=$ACC_CLIENT_INIT" \
    || { echo "    the descriptor caller did not run on this machine"; return 1; }
  printf '%s\n' "$out" | grep -qx "TC9-IDENTITY init=$ACC_DAEMON_INIT argv0=tc9-named" \
    || { echo "    the named descriptor's execution did not land on the daemon: [$out]"; return 1; }
  # The target's bytes are the daemon's: the client container holds no copy.
  acc_exists "$PROG" \
    && { echo "    the executed target was also present on this machine"; return 1; }
  return 0
}

# --- b. a deleted descriptor is refused, with no process and no upload -----
check_deleted_descriptor(){
  local cfg out rc tag marker leaks
  tag="TC9DEL-$NONCE"; marker="TC9DEL-BYTES-$tag"
  cfg=$(acc_config tc9refuse '["/bin/bash","'"$HELPER"'"]' '["'"$LOCAL"'"]' /bin/bash)
  acc_session "$cfg" /bin/bash -c \
    "$HELPER deleted $LOCAL/deleted-prog $tag; echo HELPER-RC=\$?"
  rc=$?; out=$ACC_OUT
  printf '%s\n' "$out" | sed 's/^/    /'
  [ $rc -eq 0 ] || { echo "    the carrier session did not complete (rc=$rc)"; return 1; }
  printf '%s\n' "$out" | grep -qx 'HELPER-RC=0' \
    || { echo "    the probe itself failed instead of reporting a refusal"; return 1; }
  printf '%s\n' "$out" | grep -qx "SELF-INIT=$ACC_CLIENT_INIT" \
    || { echo "    the descriptor caller did not run on this machine"; return 1; }
  printf '%s\n' "$out" | grep -qE '^REFUSED mode=deleted errno=[1-9][0-9]* ' \
    || { echo "    the deleted descriptor was not refused explicitly: [$out]"; return 1; }
  printf '%s\n' "$out" | grep -q 'TC9-IDENTITY' \
    && { echo "    the deleted descriptor was executed instead of refused"; return 1; }
  acc_exists "$LOCAL/deleted-prog" \
    && { echo "    the local file was not the deleted descriptor the probe meant"; return 1; }
  if acc_proc_match daemon "$tag"; then
    echo "    the daemon ran a process for a refused deleted descriptor"
    return 1
  fi
  leaks=$(acc_daemon "grep -rl -- '$marker' /proj /tmp 2>/dev/null")
  [ -z "$leaks" ] \
    || { echo "    this machine's bytes reached the daemon's tree: $leaks"; return 1; }
  return 0
}

# --- c. an anonymous descriptor is refused, with no process and no upload ---
check_anonymous_descriptor(){
  local cfg out rc tag marker leaks
  tag="TC9MEM-$NONCE"; marker="TC9MEM-BYTES-$tag"
  cfg=$(acc_config tc9memfd '["/bin/bash","'"$HELPER"'"]' '["'"$LOCAL"'"]' /bin/bash)
  acc_session "$cfg" /bin/bash -c \
    "$HELPER memfd $tag; echo HELPER-RC=\$?"
  rc=$?; out=$ACC_OUT
  printf '%s\n' "$out" | sed 's/^/    /'
  [ $rc -eq 0 ] || { echo "    the carrier session did not complete (rc=$rc)"; return 1; }
  printf '%s\n' "$out" | grep -qx 'HELPER-RC=0' \
    || { echo "    the probe itself failed instead of reporting a refusal"; return 1; }
  printf '%s\n' "$out" | grep -q 'MEMFD-BYTES=' \
    || { echo "    the probe never built an anonymous executable descriptor"; return 1; }
  printf '%s\n' "$out" | grep -qx "SELF-INIT=$ACC_CLIENT_INIT" \
    || { echo "    the descriptor caller did not run on this machine"; return 1; }
  printf '%s\n' "$out" | grep -qE '^REFUSED mode=memfd errno=[1-9][0-9]* ' \
    || { echo "    the anonymous descriptor was not refused explicitly: [$out]"; return 1; }
  printf '%s\n' "$out" | grep -q 'TC9-IDENTITY' \
    && { echo "    the anonymous descriptor was executed instead of refused"; return 1; }
  if acc_proc_match daemon "$tag"; then
    echo "    the daemon ran a process for a refused anonymous descriptor"
    return 1
  fi
  leaks=$(acc_daemon "grep -rl -- '$marker' /proj /tmp 2>/dev/null")
  [ -z "$leaks" ] \
    || { echo "    this machine's bytes reached the daemon's tree: $leaks"; return 1; }
  return 0
}

check(){
  local n=$1 rc; shift
  "$@"; rc=$?
  case $rc in
    0) acc_ok "$n" ;;
    77) acc_skip "$n" "the environment could not be measured; see the lines above" ;;
    *) acc_fail "$n" "output above" ;;
  esac
}

check named-descriptor-lands-remote check_named_descriptor
check deleted-descriptor-refused check_deleted_descriptor
check anonymous-descriptor-refused check_anonymous_descriptor

acc_finish
