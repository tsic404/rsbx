#!/bin/bash
# TC-4 (AC-3) — a local program drives work on the daemon's tree, and the
# product is observed from both sides.
#
# Design `docs/03-acceptance.md` §TC-4 judges three things:
#   a. an allowlisted program on this machine calls a command the allowlist
#      does not name, and that command does the work in the daemon's tree;
#   b. the product exists in the daemon's tree;
#   c. reading the product through this machine's view yields the daemon's
#      bytes.
#
# The product records the init its producing process really saw, so "the work
# ran on the daemon" is measured from the producer, not assumed from the
# command line. This machine's own /proj is a different, absent tree (the
# client never mounts the project volume), so a local file cannot stand in for
# the product: if it exists here, the view result would be unattributable and
# the check fails.
#
# Exit 0 all checks held; 1 a criterion failed; 77 nothing could be judged.
set -u
ACC_DIR=$(cd "$(dirname "$0")" && pwd)
cd "$ACC_DIR" || exit 1
. ../lib/harness.sh
. ../lib/rig.sh

ACC_PREFIX=acc-tc4-$$
ACC_TREE=$ACC_PROJ/tc4
PRODUCT=$ACC_TREE/out/product.txt
PAYLOAD=TC4-PRODUCT-$$
ENTRY=/bin/bash
acc_init TC-4
trap acc_rig_cleanup EXIT

acc_rig_prereqs || exit 77
acc_rig_create || { acc_skip_all rig "could not create the docker rig"; exit 77; }
acc_ready || exit 77

# Only the entry shell is local. /bin/sh is outside the set, so the child it
# starts is the daemon's process; the product directory does not exist on
# either side yet, so the unlisted command creates it as part of the work.
cfg=$(acc_config tc4 '["'"$ENTRY"'"]' '[]' "$ENTRY")

# The unlisted child's own script. It is quoted with printf %q when embedded
# in the local entry's command line, so the local shell passes it through
# verbatim and the daemon's shell is the one that expands its variables.
remote_work="IFS= read -r there < /proc/1/comm
mkdir -p $ACC_TREE/out
printf 'MAKER=%s\nPAYLOAD=%s\n' \"\$there\" '$PAYLOAD' > $PRODUCT
printf 'MAKER-INIT=%s\n' \"\$there\""

# --- a. the unlisted child of the local entry does the work remotely ------
check_work_ran_remotely(){
  local out
  local script="IFS= read -r here < /proc/1/comm; echo \"LOCAL-INIT=\$here\"
$(printf '%q' /bin/sh) -c $(printf '%q' "$remote_work")"
  acc_session "$cfg" "$ENTRY" -c "$script"
  out=$ACC_OUT
  printf '%s\n' "$out" | sed 's/^/    /'
  printf '%s\n' "$out" | grep -qx "LOCAL-INIT=$ACC_CLIENT_INIT" \
    || { echo "    the entry did not run on this machine"; return 1; }
  # The unlisted child must be the daemon's own process. It measured the init
  # it saw and wrote it into the product, so placement is read from the
  # producer rather than from this machine's routing decision.
  printf '%s\n' "$out" | grep -qx "MAKER-INIT=$ACC_DAEMON_INIT" \
    || { echo "    the unlisted child did not run on the daemon"; return 1; }
  return 0
}

# --- b. the product is in the daemon's tree and nowhere else ---------------
check_product_in_daemon_tree(){
  local remote
  acc_daemon "test -f $(printf '%q' "$PRODUCT")" \
    || { echo "    the product is not in the daemon's tree"; return 1; }
  remote=$(acc_daemon "cat $(printf '%q' "$PRODUCT")")
  printf '%s\n' "$remote" | sed 's/^/    daemon: /'
  printf '%s\n' "$remote" | grep -qx "PAYLOAD=$PAYLOAD" \
    || { echo "    the daemon's product is not the one the work wrote: [$remote]"; return 1; }
  printf '%s\n' "$remote" | grep -qx "MAKER=$ACC_DAEMON_INIT" \
    || { echo "    the daemon's product was not written by a daemon process: [$remote]"; return 1; }
  acc_exists "$PRODUCT" \
    && { echo "    the product also exists on this machine; the view result would be ambiguous"; return 1; }
  return 0
}

# --- c. this machine's view reads the daemon's own bytes ------------------
# The read uses the entry shell's own `read` builtin: bash is allowlisted and
# local, and its file I/O goes through the sandbox view, so no second process
# could answer this from the daemon's argv side. Every VIEW line is compared
# with the bytes the daemon's tree really holds.
check_view_matches_daemon(){
  local out remote expected got
  remote=$(acc_daemon "cat $(printf '%q' "$PRODUCT")")
  [ -n "$remote" ] || { echo "    the daemon's product is empty or absent"; return 1; }
  local script="while IFS= read -r line; do printf 'VIEW=%s\n' \"\$line\"; done < $PRODUCT"
  acc_session "$cfg" "$ENTRY" -c "$script"
  out=$ACC_OUT
  printf '%s\n' "$out" | sed 's/^/    /'
  expected=$(printf '%s\n' "$remote" | sed 's/^/VIEW=/')
  got=$(printf '%s\n' "$out" | grep '^VIEW=')
  [ "$expected" = "$got" ] \
    || { echo "    the view did not read the daemon's bytes"; return 1; }
  return 0
}

check(){ local n=$1; shift; if "$@"; then acc_ok "$n"; else acc_fail "$n" "output above"; fi; }

check work-ran-on-daemon check_work_ran_remotely
check product-exists-in-daemon-tree check_product_in_daemon_tree
check view-matches-daemon-bytes check_view_matches_daemon

acc_finish
