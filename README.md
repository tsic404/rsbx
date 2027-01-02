# rsbx — a shell whose world is the daemon's

`rsbx` gives you an interactive shell that behaves like an ssh session: the
filesystem you see, the processes you start, and the output you read all live
on a remote daemon. There is no daemon jail and no root to configure: the
daemon executes on its own machine, and **its `/` is the remote filesystem**.
A path you see in the sandbox is a path the daemon can open, sent verbatim.

The one exception is the short list of programs you deliberately run **on your
machine**, with the host toolchain and the host kernel, while they still read
and write the remote tree through the sandbox filesystem.

```
$ rsbx                       # drop into the sandbox shell
[rsbx] /proj $ git status    # git runs remotely, in the daemon's /proj
[rsbx] /proj $ make          # make and its children run on the daemon
```

## Quick start

A session needs Linux ≥ 5.13 with Landlock, `fusermount3`, the mount and PID
namespaces, and `/dev/fuse`; building it needs Go ≥ 1.24. No Multica token, no
production cluster and no installed agent are involved below.

```sh
go build -o rsbx ./cmd/rsbx
go build -o rsbxd ./cmd/rsbxd
CGO_ENABLED=0 go build -o rsbx-tramp ./cmd/rsbx-tramp
CGO_ENABLED=0 go build -o rsbx-guard ./cmd/rsbx-guard
```

Install all four in one directory: `rsbx` looks for its helpers next to
itself. `-ldflags "-X main.version=..."` stamps the client and the daemon.

Check the resolved plan first. It starts nothing, mounts nothing, and needs no
daemon:

```sh
$ ./rsbx -no-mount -config config.example.toml
mount:       /home/you/.rsbx/sandbox
trampoline:  /path/to/checkout/rsbx-tramp
daemon:      /home/you/.rsbx/daemon.sock
user ns:     true
workspace:   none
local (1):
  /bin/sh
local trees (0):
landlock (13):
  /.rsbx-helpers/rsbx-guard
  ...
```

The plan names the entry shell and every runtime asset the sandbox will serve
read-only for it; the count and the paths depend on the host. An unresolvable
interpreter or library fails here, before a session exists.

Then start a daemon and a session. Both ends can run on one host; the daemon
owns the filesystem the session sees:

```sh
mkdir -p ~/.rsbx
cp config.example.toml ~/.rsbx/config.toml
log=$HOME/.rsbx/daemon.log
rm -f "$log"
./rsbxd -socket ~/.rsbx/daemon.sock > "$log" 2>&1 &
daemon=$!
i=0
while [ "$i" -lt 50 ] && ! grep -q 'rsbxd: socket=' "$log" 2>/dev/null; do
  if ! kill -0 "$daemon" 2>/dev/null; then
    echo "rsbxd exited before it listened" >&2
    [ -f "$log" ] && cat "$log" >&2
    exit 1
  fi
  sleep 0.1
  i=$((i + 1))
done
if ! grep -q 'rsbxd: socket=' "$log" 2>/dev/null; then
  echo "rsbxd did not listen within 5s" >&2
  [ -f "$log" ] && cat "$log" >&2
  kill "$daemon" 2>/dev/null
  exit 1
fi
client=$PWD/rsbx
cd /tmp
"$client" -config ~/.rsbx/config.toml
kill "$daemon"
```

`rsbxd` prints `rsbxd: socket=` only after it is listening, so that line is the
readiness signal; waiting for the socket file alone would accept one left by an
earlier run. The loop is bounded at five seconds and a daemon that exits first,
or one that never listens, stops the sequence with its own log on stderr
instead of a client error.

`/bin/sh` is the default entry and runs on this machine; every command not on
the local list executes on the daemon. The session starts in the directory it
was launched from, resolved on the daemon. The entry shell prints its own
prompt; the `[rsbx] <cwd> $` form below is illustrative.

```
[rsbx] /tmp $ pwd
/tmp
[rsbx] /tmp $ echo hello
hello
[rsbx] /tmp $ exit
```

With both ends on one host that boundary is invisible. [CI](#ci) runs them in
separate containers and reads `/proc/1/comm` on each side, which is what makes
placement observable.

## Two lists, two questions

**Where does it run?** Decided by `local.allow`, on the absolute path of the
executable. The default is empty: only `local.entry` (`/bin/sh`) runs locally.
Every other command — including `ls`, `cat` and a coding agent you did not
list — executes on the daemon. A directory or glob allow entry is expanded
once into an exact startup snapshot of the executables that exist then; it is
not a prefix grant for code created later.

**Whose files does it see?** Decided by `local.paths` and
`local.read_only_paths`, on the absolute path being opened. Both default to
empty: outside an explicit local tree, ordinary filesystem answers come from
the daemon. Exact selected programs and their verified runtime dependencies
are read-only host exceptions.

`/etc/hosts` and `/etc/resolv.conf` are read-only local exceptions by default,
so name resolution inside the sandbox matches your shell rather than the
daemon's `/etc`. They follow the same longest-prefix and exclusion rules as
other local paths; set `local.localize_resolver = false` to leave both files to
the daemon. A symlink at either resolver entry is followed on this machine and
presented as a read-only regular file.

The two lists are independent, and that is the point: a local program reads
both the local trees and (through the sandbox filesystem) the daemon tree,
while a program running on the daemon only ever sees the native remote tree.

| program | runs on | sees |
|---|---|---|
| `local.entry` | your machine | local trees, plus the daemon tree over FUSE |
| in `local.allow` | your machine | local trees, plus the daemon tree over FUSE |
| anything else | the daemon | the daemon's own filesystem, native paths |
| path in `local.paths` | — | served from this machine, read/write |
| path in `local.read_only_paths` | — | served from this machine, read-only |
| any other path | — | answered by the daemon |

## How it is implemented

```mermaid
flowchart TB
  subgraph client["your machine"]
    controller["rsbx controller<br/>session ownership, cancellation,<br/>daemon preflight"]
    worker["filesystem worker<br/>daemon tree + exact native assets<br/>+ explicit local trees"]
    init["PID 1 launcher<br/>namespaces, exec tracing,<br/>descendant cleanup"]
    entry["local entry / multica / agent"]
    gateway["native rsbx-tramp gateway<br/>one immutable request"]
    broker["private command relay"]
    controller --> worker
    controller --> init
    init --> entry
    entry -- "file IO" --> worker
    entry -- "execve/execveat" --> init
    init -- "allowed" --> entry
    init -- "not allowed: route" --> gateway
    gateway --> broker
  end
  subgraph remote["daemon host"]
    d["rsbxd<br/>file and command RPC"]
    tree[("daemon's native filesystem<br/>no jail, no root prefix")]
    d --> tree
  end
  worker == "fs frames" ==> d
  broker == "exec session" ==> d
```

Six mechanisms, each with one owner:

1. **Native daemon view.** `rsbxd` runs commands on its own machine. There is
   no root rewrite or mount jail: its `/proj` is the project tree.
2. **Immutable file sources.** A FUSE inode's source is chosen when it is
   resolved: daemon bytes, one exact native executable/runtime asset, or an
   explicit local tree. Project executables and project `.so` files stay
   remote bytes; reading them never substitutes a helper.
3. **Exec supervision.** The namespace's PID 1 traces `execve`/`execveat` for
   every descendant, including PATH, absolute, relative and project paths.
   An exact compiled local asset runs here; every other named executable is
   handed to a native gateway. Landlock refuses any remaining direct path.
4. **Verified local runtime.** A locally selected program runs from a
   controller-pinned immutable snapshot with the interpreter and library
   dependencies compiled for it. Runtime paths are dependencies, never a
   separate command allowlist.
5. **Private command gateway.** An intercepted remote exec carries target,
   argv, cwd, environment, TTY, signals and exit status to the daemon. The
   supervisor authenticates the gateway process; argv[0] cannot replace the
   executable target.
6. **Owned lifecycle.** Every invocation owns its mount, cache, broker,
   connections and process tree. Cancellation closes those resources first;
   PID 1 kills and reaps traced descendants, including children that changed
   process groups.

### The local runtime, and what is *not* local

Inside that layout, `/proc` and a minimal `/dev` are **kernel facilities** of
the client's own namespaces — not daemon content, and not overrides of daemon
files. They are documented here precisely because they are the one part of `/`
that does not come over the wire.

Everything else is explicit:

* no private `/tmp`: `/tmp` is whatever the daemon says it is;
* no implicit host directory tree: only exact runtime assets and their
  structural aliases are compiled for the selected local programs;
* no host `$HOME/.ssh` and no automatic SSH binary: the SSH client and the
  credentials used by the `ssh` transport stay outside the sandbox, and only a
  private relay socket is bound at the reserved `/.rsbx-rpc`.

ELF interpreters, shared libraries and shebang interpreter chains are resolved
before startup. Unresolvable assets fail explicitly. Extra package data and
dynamic plugins require explicit read-only resource paths; runtime dependencies
do not authorize independent interpreter invocations.

## Daemon live upgrade

A Unix-socket daemon on Linux can hand its listening entry to a new binary
without interrupting sessions that the old process already accepted. The old
generation keeps serving its connections and exits on its own after the last
one settles. This requires the same host and user, one Unix socket path whose
permissions and configuration do not change, and a compatible pair of daemon
versions (both must report the same handover protocol through
`rsbxd -handover-probe`). A TCP-only deployment refuses online upgrade
explicitly when started with `-control <path>` (otherwise it has no
management entry; restore it with a stopping restart).

The restricted management entry lives next to the socket at `<socket>.ctl`
(or the path given with `-control`). It is a Unix socket with mode `0600`, and
every request is checked against the daemon owner's UID. It is not reachable
through the session socket. From the daemon host:

```sh
rsbxd -socket ~/.rsbx/daemon.sock -upgrade /abs/path/to/new/rsbxd
rsbxd -socket ~/.rsbx/daemon.sock -upgrade-query latest
rsbxd -socket ~/.rsbx/daemon.sock -upgrade-wait latest -upgrade-wait-seconds 30
rsbxd -socket ~/.rsbx/daemon.sock -upgrade-force <draining-generation>
```

Each command prints one JSON response (`ok`, `status`, `attempt`, `error`).
An attempt starts within a fixed 30-second monotonic deadline; failure before
the switch revokes the candidate and leaves the old generation receiving.
Takeover is recorded as complete only after the new receiver actually begins
accepting; the old generation can exit first, and the receiver's later
activation completes the same attempt. The deadline check is made after the
access record lock is acquired, so time spent waiting on the record counts.
The record retains non-reused attempt and generation ids, both versions,
the current receiver generation, the phase, failure or end reason and the old
generation's unsettled connection count in `<socket>.lifecycle` next to the
socket. Replacing files on disk alone never starts a handover.

Startup and process-management constraints for deployments using this path:

* The deployment manager must let the old process exit without killing its
  successor. The candidate is started by the old generation and is reparented
  when the old one exits; a supervisor that kills its whole control group
  (for example systemd's default `KillMode=control-group`) or an `ExecStopPost`
  cleanup would kill the new receiver. Use a mode that leaves descendants
  alive (such as `KillMode=process`), or start the daemon outside such a unit.
* Do not recreate or unlink the socket path during an upgrade, and keep the
  same user, socket directory and configuration. Keep `<socket>.lock` and
  `<socket>.lifecycle*` alongside the socket.
* An older daemon that has no management entry or handover support cannot be
  moved in place: stop it and start the new binary as a maintenance restart.
  That restart is not a zero-downtime upgrade.
* If the new receiver exits abnormally, including after the old generation has
  exited, result queries report the entry as failed unless a later handover
  has already taken the entry over; the draining old generation does not take
  it back. Confirm the old generation has finished draining (or let it
  finish), then restore one receiver by starting a fresh daemon on the same
  socket path.

## Requirements

* Linux ≥ 5.13 for Landlock and the architecture's ptrace exec tracing on
  amd64/arm64. There is no silent weaker execution mode.
* `fusermount3` and the required mount/PID namespaces; nested user namespaces
  can be disabled explicitly inside an existing container user namespace.
* Go ≥ 1.24. Build client, daemon and helpers together. Execution wire version
  3 adds the initiator's terminal mode to a TTY request; a request without a
  mode (every pipe request) stays on version 2. A newer daemon still decodes
  version 2 from an older client, but a version 2 decoder rejects version 3,
  so an older daemon fails only a newer client's TTY requests: upgrade the
  daemon before the client, never the other way round.

## Container image

`Dockerfile` produces one image that carries both ends of the sandbox.

```sh
docker build -t rsbx .
docker run --rm -it --privileged -v /dev/fuse rsbx             # client
docker run --rm --entrypoint rsbxd -v /srv/tree:/proj rsbx \
  -socket /run/rsbx/daemon.sock                                # daemon
```

The client needs `--privileged` (or `--cap-add SYS_ADMIN` plus an unprivileged
user namespace) and `/dev/fuse`: it mounts the sandbox root and runs programs
inside it. The daemon needs neither.

The image also carries the musl runtime — `/lib/ld-musl-x86_64.so.1`, its
`libc.musl-x86_64.so.1` soname, and musl's `libstdc++.so.6` and
`libgcc_s.so.1` — beside Debian's glibc pair. Coding agents are published
musl-linked, and the client resolves a local program's loader and libraries
before it starts: a client image without this runtime downloads the
artifact and then refuses it at the loader.

The released image never rebuilds `ldconfig`'s cache after copying them; a
derived image that does would fold this group into the glibc cache too, and a
glibc binary asking for `libstdc++.so.6` could then be handed the musl build.

The two ends are separate disposable containers sharing a socket volume; see
CI below.

## CI

`.github/workflows/ci.yml` runs on every push and pull request:

| job | what it proves |
|---|---|
| `test` | gofmt, `go vet`, `go build`, `go test -race ./...` |
| `binaries` | all four build statically and report a version |
| `docker` | the image builds, a real FUSE mount passes the filesystem tests, a client drives a daemon in a **separate disposable container** whose `/proj` is a mounted test volume, and the mixed-placement stand-ins pass: 12 lab checks, 4 stress checks at N concurrent sessions on one shared configuration |

The `docker` job is the only place the sandbox is exercised end to end. It
starts `rsbxd` in its own disposable container with a test volume mounted at
`/proj` and a socket volume shared with the client, waits for the socket, then
runs the client in a second container: privileged for `/dev/fuse` and the user
namespace, with no bind of the project tree — the client's only view of
`/proj` is the one the daemon serves.

The mixed-placement scripts in `testdata/mixed` drive shell stand-ins for the
agent CLIs. That gate measures placement and file-source policy; it is not a
real-agent compatibility test. The real installed binaries are exercised
separately by `testdata/mixed/real.sh`, which is run where those binaries and
the sandbox host exist (see its header and `testdata/mixed/README.md`).

On `main` the image is pushed to `ghcr.io/<owner>/rsbx`.

## Configuration notes

* **session directories are control resources.** `sandbox.mount` and
  `sandbox.cache` allocate a unique directory per invocation. Configuring them
  inside a local content tree is rejected, because that would expose private
  sockets and mount ownership.
* **`sandbox.cache` holds disposable per-session scratch plus verified
  read-only native snapshots.** Local executables are cached by content
  digest under `exec-assets`; a replacement invalidates the snapshot instead
  of keeping a stale inode. No remote project file is ever copied there.

## Tests and verification

```sh
go test ./...
```

The unit suite pins the decisions that are easy to get silently wrong:
immutable file source identity, exact executable/runtime snapshot compilation,
private session resource ownership, transport cancellation, PID1 descendant
cleanup, execveat and argv[0]/target identity.

The sandbox itself needs `/dev/fuse` and namespaces, so the live gates run in
the `docker` CI job and in the integration rig:

* `tests/README.md` maps every design test case to its code evidence and the
  layer that can judge it; `tests/integration/run.sh` runs the gates that need
  two machines or a real kernel facility, each in a disposable daemon
  container plus a client container that never mounts the project volume.
* `testdata/mixed/README.md` covers placement and load with shell stand-ins
  (`lab.sh`, `stress.sh`) and, where the real CLIs are installed, the
  native-CLI gate (`real.sh`).
* Placement is read from `/proc/1/comm` on the machine that ran the process
  and compared with the deployment's `CLIENT_INIT`/`DAEMON_INIT`, so it is
  measured rather than asserted.

The stand-in CLIs prove placement and file-source policy only; `real.sh` is
the separate claim about installed binaries. No gate proves authenticated
model workflows or plugin loading: no model call is made and no host
credential is touched. Observed results and their run conditions are recorded
alongside those gates.

## Run

```sh
rsbxd -socket ~/.rsbx/daemon.sock &    # on the daemon host
rsbx -config ~/.rsbx/config.toml       # on your machine
```

Copy `config.example.toml` to `~/.rsbx/config.toml` and edit `[local]`; every
setting and its constraints are documented there. `rsbx -no-mount -config
<file>` prints the resolved plan without starting anything, as in the [quick
start](#quick-start).

Setting `RSBX_FUSE_OBSERVATION=<file>` on `rsbx` writes a JSON summary of FUSE
operations per time-bucketed startup phase (category, count, latency, result,
metadata vs content) when the mount closes. It changes no behavior and is
evidence for comparing baseline and cache-enabled runs, not a performance
target.

### Interactive terminals

An interactive session is a real terminal session, not a pipe dressed up as
one: the entry shell gets the controlling terminal, a foreground command and
the session's process-group handoff both work, raw-mode Ctrl-C is delivered as
a signal, and `rsbx` exits with the entry's own status. The caller's termios
settings are restored on exit. The interactive-terminal properties are
verified by the deployment acceptance cases in the design repository; they
need a real terminal, so they have no in-repo harness.

## Limits worth knowing

* **File metadata is kept briefly; file data is not.** A resolution, `stat` or
  directory listing that came from the daemon is retained by the sandbox's own
  view for one second, counted from the answer; a repeat inside that window
  does not reach the daemon. The kernel is given no timeout for these answers,
  so it asks the view every time and the view decides, and a lost connection
  fails a lookup instead of answering from what was kept. Answers the view
  produces from this machine are the other way round: the kernel keeps their
  attributes for the same second, and everything served read-only — local
  read-only trees, structural directories, links and fixed synthetic paths —
  keeps its entries there too. No daemon answer can go stale in any of that.
  By default file contents are never retained: every read is served by the daemon from
  the descriptor that was opened, with no page cache in between, so a file
  replaced on the daemon is read new once the metadata window has passed, and
  an already-open handle keeps the inode it opened. The one explicit exception
  is the default-off `[remote_cache]` setting: for its configured content
  targets and shared byte capacity it keeps remote file content in that
  session only, bounded by a required `max_age`; `metadata_targets` with a
  required `metadata_max_age` (both greater than 1s) retain matching positive
  path lookups, attributes and directory listings in the same budget. Both
  kinds are invalidated by a daemon watcher (falling back to direct reads and
  the one-second metadata window on watcher failure or disconnect), and writes
  still go through the daemon before returning success. A name the daemon reports
  as absent is not remembered. A name the sandbox established itself — a
  create, `mkdir`, `unlink`, `rmdir`, `rename`, `link` or `symlink` it carried
  out on the caller's behalf — is not retained, so those deletions and renames
  show on the next query. A name created by a command's own process is outside
  that accounting: the daemon cannot tell who made it, so it is an ordinary
  positive entry, kept for its second like any other. Handles keep their
  original inode identity across rename/unlink.
* **Anonymous executable descriptors have no remote pathname.** `execveat`
  with `AT_EMPTY_PATH` on a deleted or unreachable descriptor fails explicitly;
  uploading unknown local bytes into a command would violate the boundary
  instead of proving remote placement. Named descriptors, which resolve to a
  stable daemon path, route remotely like any other named executable.
* **The daemon trusts the client.** It executes the authenticated sandbox's
  gateway requests; it is not a multi-tenant service.
* **The runtime an agent needs must exist on both sides.** An agent that is
  dynamically linked against a libc that neither side ships cannot start, and
  the kernel reports `cannot execute: required file not found` when the ELF
  interpreter is missing. That is a property of the agent binary and its
  image, not a sandbox setting, and there is no runtime shim for it.

## Running coding agents inside the sandbox

An agent is an ordinary local program as far as the sandbox is concerned, with
a few consequences worth knowing before configuring one.

**A tool belongs on the list only if it must read local configuration.** All
other commands — including bare `git`, a project-local script and a host PATH
tool — are executed by the daemon. A local agent writes its configuration into
its explicit tree; no remote command receives that tree.

```toml
[local]
allow = ["/opt/real/multica", "/opt/real/omp",
         "/opt/real/codex", "/opt/real/claude"]
paths = ["/work/agent"]              # configuration/state stays local
entry = "/bin/sh"                    # trusted entry; remote commands still route
```

The configured names are startup executable identities, not directory prefixes.
Their runtime dependencies are resolved and verified with them. `multica` can
drive remote `git` without naming git in the configuration.

### Task workspaces

The task workspace belongs to the daemon's tree, not to the caller's machine.
The caller names the workspace's native daemon path and, when it has initial
material (a checkout, the task instructions, platform state), the local
directory that material came from:

```sh
rsbx -workspace /proj/tasks/4718 \
     -workspace-seed /var/lib/multica/tasks/4718 -- codex
```

Before anything is mounted or started, the workspace is created in the
daemon's tree and the seed is written through the daemon's filesystem channel.
The session then starts in `/proj/tasks/4718`, so remote commands and the local
entry work on one tree. Initialization is additive: paths present in the seed
get the seed's bytes and modes, while files the agent already wrote stay.
Symlinks in the seed are copied as links and never followed.

That channel carries the workspace's own material only. A seed or workspace
path that overlaps `local.paths`, `local.read_only_paths` or the implicit
resolver files is refused: those
trees are this machine's private configuration, they are never sent to the
daemon, and no failed remote read is answered from a local copy.

`-workspace` without `-workspace-seed` attaches to a workspace that already
exists in the daemon's tree. A missing start directory fails the session
explicitly; rsbx never substitutes another directory.

A matched local tree keeps its local ownership for the life of the mount even
when one side deletes it: the daemon's same-named copy never becomes visible
while the rule matches, a removed root is `ENOENT`, and `mkdir` recreates it
with the requested mode. `tests/integration/dynamic-local-delete/run.sh`
runs the delete, recreate and `0300 mkdir` cases.

## Where to go next

* **Authoritative design.** The approved target design — scope, contracts,
  module responsibilities and ADRs — lives in the `rsbx-design` repository at
  <https://gitea.tsic.top/tsic/rsbx-design>; access follows that host's
  permissions. This README describes this implementation, not the frozen
  design.
* **Configuration reference.** `config.example.toml` documents each setting
  and its constraints in place.
* **Verification.** `tests/README.md` and `testdata/mixed/README.md`, as above.
* **Support and feedback.** Use <https://github.com/tsic404/rsbx/issues>; the
  repository declares no separate support or security channel.
* **License.** No `LICENSE` file is present in this repository; ask the
  maintainers before redistributing.
