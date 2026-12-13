# Test layers

The repository has four verification layers. Each has one owner and one
failure mode; they are never merged into one number.

## Unit tests

The `test` CI job runs

```sh
go test -short -count=1 -covermode=atomic -coverpkg=./... -coverprofile=cover.out ./...
awk -f scripts/coverage-gate.awk cover.out
```

`-short` is the unit boundary: a test that needs a real FUSE mount, a real
pseudo-terminal, a private namespace or a live kernel facility skips there and
stays out of the 80% floor. Unit tests assert decisions and observable
results inside one process, with fake daemons, filesystems and process
boundaries.

## Real-mount tests

The `docker` job's `filesystem tests with a real mount` step runs

```sh
docker run --rm --privileged --user 0 -v /dev/fuse:/dev/fuse \
  rsbx-test-env test -v -count=1 ./internal/fusefs
```

without `-short`. Tests that call the mount helpers in
`internal/fusefs/mount_test.go`, `remote_test.go` or `cache_test.go` skip
under `-short` and run only here. They are real-mount evidence, not unit
tests.

## Real-terminal tests

The `build and test` job runs `go test -race ./...` without `-short`, so the
tests that need a real pseudo-terminal run there while the coverage step
above skips them. They are real-terminal evidence, not unit tests:
`internal/pty/pty_test.go`,
`internal/daemon/lifecycle_test.go::TestTTYChildNaturalExit__ReportsRealStatus`
and
`cmd/rsbx-tramp/main_test.go::TestGatewayPTYStdio__AppliesRealSizeAndRejectsRedirectedStdout`.

## Integration gates

The `docker` job runs the gates that need a real mount, a real daemon or two
disposable machines.

Inline steps in `ci.yml`:

| gate | fixture | what it proves |
|---|---|---|
| sandbox end to end | inline | a client in a second container reads a daemon-only file through a real mount |
| persistence probes | `testdata/probe` | a real program's atomic and durable writes, POSIX edges, concurrent sessions |
| concurrent sessions | `testdata/probe/dual.sh` | two clients work on one daemon tree |
| mixed local and remote execution | `testdata/mixed` | allowlisted stand-ins run locally, an unlisted `git` runs on the daemon |
| task workspace initialization | `testdata/workspace/session.sh` | a seed becomes the daemon-side start directory and local material never crosses |

`tests/integration/` holds the gates whose observable is *which machine* did
the work, a real kernel facility or a real mount. Each is one `*/run.sh`;
`tests/integration/run.sh` runs them and the CI `integration gates` step
builds the daemon image and supplies the binaries.

A gate passes only when it printed a `SUMMARY` with `ok>0`, `skip=0` and
`fail=0` and exited `0`. A gate that exits `1` before printing `FAIL`, or
exits `0` without a completion record, is a failure. A run in which nothing
failed but something skipped exits `77`. `tests/integration/run.sh
--self-test` exercises both malformed branches on every CI run.

| gate | design case | what only the real rig can judge |
|---|---|---|
| `placement` | TC-1 | which machine ran each program, including a custom `argv[0]`, a directory snapshot and an unlisted child |
| `remote-bytes` | TC-2 | the executable and shared library read through the view match the daemon's bytes |
| `descriptor-exec` | TC-9 | a named descriptor lands remotely; deleted and anonymous descriptors are refused with no process and no upload |
| `disconnect` | TC-10a | a mid-read disconnect fails reads, kills the running command and fails later access; a replaced program keeps its startup snapshot |
| `cancel-crash` | TC-14 | a live cancel and a `SIGKILL` each terminate the remote command, reap a detached local descendant, collect a descendant reparented to the daemon (a zombie has no command line for the marker scan) and leave no session process or resource |
| `reverse-channel` | TC-17 | the live session places the target locally, preserves its status and refuses unlisted, relative, TTY and loader-injected requests |
| `mutual-tls` | TC-18 | a real mutual-TLS handshake accepts the trusted pair and rejects untrusted or missing certificates |
| `dynamic-local-allocation` | TC-codex-home-local | a glob tree created before allocation is served locally; its reads and writes never reach the daemon, and the daemon's same path never shows them |
| `dynamic-local-post-mount` | TC-codex-home-local-post-mount | a tree created after mount is served by the same mount, with no file request for it and the workspace still remote |
| `dynamic-local-delete` | TC-codex-home-local-delete-semantics | delete, rename and rebuild states keep the tree local and never fall back to the daemon's same-named copy, including the capability-dropped `0300` mkdir |
| `capability-missing` | TC-11 | a kernel that answers ENOSYS for the Landlock or the exec-tracing syscalls makes the session fail explicitly, naming the capability, with no command on either machine |
| `pipe-session` | TC-13 (C-16) | pipe stdin keeps its order across the session, and a normal end is distinguishable from a signal end |

## Deployment acceptance

The design repository's `docs/verification/uat.md` defines the user-task
acceptance cases. They run against a deployed client and daemon and are not
reproducible as a repository test. UAT is used below only where a frozen case
actually covers the same observable.

## Design case to evidence

Design numbers appear here for traceability; the tests and gates are named by
behaviour.

| design case | unit tests (`-short`) | real mount / integration gate | uncovered or disposition |
|---|---|---|---|
| TC-1 mixed placement | `internal/policy/policy_test.go::TestIsLocalForExactExecutableName__AllowsOnlyExactPath` (only the exact configured path is local; sibling and variant paths are not), `internal/policy/alias_test.go::TestExecPathsForAllowlistedSymlink__IncludesAliasAndTargetButNotDirectory`, `TestExecPathsForDirectoryRule__SnapshotsExistingExecutablesOnly`, `internal/daemon/lifecycle_test.go::TestExecWithCustomArgvZero__TargetDoesNotReplaceIt` | `placement` (five checks, including `unlisted-child-remote`) | none; the unit tests prove non-locality, the gate proves the remote placement |
| TC-2 byte identity | `internal/fusefs/fusefs_test.go::TestRemoteExecutableAndSharedObjectLookup__KeepsDaemonSourceSizeAndBytes` | `remote-bytes` (three checks) | none |
| TC-3 real agent | `internal/fusefs/fusefs_test.go::TestAllowedHostExecutable__UsesCompiledSnapshotWithoutRerunningPolicy`, `internal/policy/runtime_test.go::TestELFRuntimeClosure__IncludesOnlyConcreteTransitiveDependencies`, `TestScriptShebangWithMissingInterpreter__ConstructionFails` | UAT TC-uat-2 | none; the installed agent and its local config need the deployment |
| TC-4 local drives remote product | `internal/sandbox/entry_test.go::TestEntryProgramOutsideAllowlist__IsLocalAndLandlockGranted` (entry runs locally), `internal/fusefs/fusefs_test.go` remote-write tests | `placement` covers the split; UAT TC-uat-2 covers the remote product | no separate gate for "product in the daemon tree"; UAT TC-uat-2 is the equivalent observable |
| TC-5 two-way visibility | `internal/fusefs/cache_identity_test.go::TestRemoteListingUnderDeclaredLocalTree__FilesNoChildAndIsNotServed`, `internal/fusefs/readdir_test.go::TestRemoteListingWithoutOverlay__KeepsNameOrderAcrossRepeatedReads` | real mount: `internal/fusefs/mount_test.go::TestLocalTreeStatOpenReadClose__AsksDaemonNothing`, `TestWriteThroughMountInLocalTree__LandsOnHost`; `dynamic-local-*` for the daemon-side negative control | a remote process reading a local declared path has no separate gate; the `dynamic-local-*` controls cover that side |
| TC-6 read-only tree | `internal/sandbox/session_paths_test.go::TestSessionPathsDuplicateWritableAndReadOnly__StaysNonWritable`, `internal/paths/paths_test.go::TestWithDuplicateRules__ReadOnlyWinsAndRootsDedupe`, `internal/fusefs/fusefs_test.go::TestReadOnlyAndRuntimeAssets__RejectOpenCreateChmodAndUnlink` | real mount: `internal/fusefs/mount_test.go::TestWriteThroughMountInLocalTree__LandsOnHost`; `dynamic-local-allocation` read-only duplicate; UAT TC-uat-5 for the remote write | "both sides unchanged after a refusal" has no separate gate; the unit and mount tests cover the refusal and the local bytes |
| TC-6a snapshot assets | `internal/fusefs/fusefs_test.go::TestReadOnlyAndRuntimeAssets__RejectOpenCreateChmodAndUnlink`, `TestHardLinkAliasToRuntimeAsset__WritesReturnEROFS`, `internal/sandbox/assets_linux_test.go::TestCacheSnapshotAfterSourceReplaced__KeepsStartupBytes`, `internal/fusefs/fusefs_test.go::TestPinnedExecutableAfterReplacement__KeepsChosenInodeAndBytes` | none | "daemon has no local bytes" has no gate; the unit tests prove the pinned snapshot and the read-only refusal |
| TC-7 unreachable daemon and missing directory | `internal/rpc/session_dial_test.go::TestSessionDialFailure__Returns127WithDialCause`, `internal/rpc/session_lifetime_test.go::TestSessionDisconnectBeforeExit__Returns127WithError`, `internal/workspace/workspace_test.go::TestEnsureMissingStartDirectory__RefusesWithoutCreatingIt`, `internal/daemon/lifecycle_test.go::TestExecWithMissingCwd__ReturnsErrorFrameAnd127` | UAT TC-uat-3 (unreachable) | a missing start directory has no frozen UAT case; the unit test covers the refusal |
| TC-8 missing target and dependency | `internal/daemon/target_missing_test.go::TestExecMissingTarget__ReturnsErrorFrameNamingFile`, `TestExecNonExecutableTarget__ReturnsErrorFrameAndNonZeroExit`, `internal/sandbox/prepare_dependency_test.go::TestPrepareWithUnresolvableInterpreter__IsRejected` | none | none |
| TC-9 descriptor execution | `internal/sandbox/exec_trace_test.go::TestNamedDaemonTarget__RequiresAStableAbsolutePathname`, `TestFdTarget__IdentifiesOpenDescriptorsAndReportsBadOnes`, `internal/sandbox/trace_reader_test.go::TestCaptureInvocationExecveat__UsesEmptyPathFlag` | `descriptor-exec` (three checks) | none |
| TC-10 no silent fallback | `internal/daemon/target_missing_test.go` | UAT TC-uat-4 | "no local side effect, no upload" has no gate; UAT TC-uat-4 covers the explicit failure |
| TC-10a disconnect and replacement | `internal/rpc/client_lifetime_test.go::TestFSConnectionDropped__ReportsLostAndFailsPendingRequest`, `TestFSDroppedConnection__FailedRequestNotRetriedNextRequestRedials`, `internal/rpc/session_lifetime_test.go::TestSessionDisconnectBeforeExit__Returns127WithError` | real mount: `internal/fusefs/cache_test.go::TestStructuralUnionAncestorAfterDisconnect__FailsExplicitly`, `TestRetainedRemoteResultAfterDisconnect__FailsExplicitlyThenRecovers`; `disconnect` (two checks) | none |
| TC-11 kernel capability | `internal/sandbox/landlock_terminal_test.go` only checks ruleset parameters and file grants, not a kernel without Landlock; `internal/sandbox/exec_trace_test.go::TestSeizeThread__ReportsFailureForUnreachablePID` only checks that a failed seize names ptrace | `capability-missing` (control plus three refusals: Landlock, the exec-trace seccomp filter and PTRACE_SEIZE; each filtered client must refuse explicitly, name the facility and leave both machines untouched) | none |
| TC-12 session resources | `internal/sandbox/sandbox_test.go::TestFilesystemWorkerCleanup__RemovesOnlyOwnedResources`, `TestRemoveOwnedSessionDirForeignOrReplacedPath__IsRefused`, `TestRemoveSessionResourcesWithLiveMount__RefusesAndKeepsContent`, `TestConcurrentSessions__OwnDisjointResources` | UAT TC-uat-8 for a real restart | a live two-tree teardown has no separate gate; the unit tests cover the owned-resource decisions |
| TC-13 terminal and pipes | `internal/daemon/lifecycle_test.go::TestExecNonTTYCommand__ReportsRealExitStatus`, `cmd/rsbx-tramp/main_test.go::TestExitGatewayStatus__PreservesExitAndSignalStatus` | real terminal: `internal/daemon/lifecycle_test.go::TestTTYChildNaturalExit__ReportsRealStatus`, `cmd/rsbx-tramp/main_test.go::TestGatewayPTYStdio__AppliesRealSizeAndRejectsRedirectedStdout`, `internal/pty/pty_test.go`; `pipe-session` (three checks: stdin order across the session, a normal status kept, and a signal end distinct from it); UAT TC-uat-7 covers C-15's input, interrupt, foreground handoff, entry-status end and terminal restore | none; C-16's caller-side pipe order and end-mode distinction are judged by `pipe-session` |
| TC-14 cancel and crash | `internal/rpc/session_lifetime_test.go::TestSessionCancellation__Returns127AndLeavesCallerStdinReadable`, `internal/daemon/lifecycle_test.go::TestClientDisconnect__KillsChildProcess`, `internal/daemon/reaper_test.go::TestCancelledGroup__ReapsOrphanedGrandchild`, `internal/sandbox/sandbox_test.go` cleanup tests | `cancel-crash` (thirteen checks) | none |
| TC-15 concurrent sessions | `internal/sandbox/sandbox_test.go::TestConcurrentSessions__OwnDisjointResources`, `internal/daemon/pread_reply_test.go::TestConcurrentPreadsOnSeparateConnections__ReturnEachFilesBytes` | CI `concurrent sessions` (`dual.sh`, eight checks) and mixed stress (`stress.sh`, four checks) | none |
| TC-16 task workspace | `internal/workspace/workspace_test.go` seed and refusal tests, `internal/sandbox/session_paths_test.go` conflict tests | CI `task workspace initialization` (eight checks) | none |
| TC-17 reverse channel | `internal/sandbox/reverse_linux_test.go::TestReverseTarget__RequiresAbsoluteAllowedPath`, `TestReverseTargetUnsafeRequest__IsRejected`, `TestReverseListener__RejectsBadTokenAndDeniesUnlistedCommand`, `internal/rpc/reverse_test.go`, `cmd/rsbx-stub` tests | `reverse-channel` (ten checks) | none |
| TC-18 mutual TLS | `internal/rpc/tls_test.go::TestServerTLSWithClientCA__RequiresAndVerifiesClientCert`, `TestClientTLSWithCA__VerifiesWithConfiguredRootPool`, `TestClientTLSWithoutCA__IsRefused`, `TestServerTLSWithoutClientCA__ReturnsError` | `mutual-tls` (four checks) | none |
| TC-19 view cache | `internal/fusefs/cache_identity_test.go::TestLateListingAfterNewerParentResolve__KeepsNewInodeAndIgnoresOldChild`, `internal/fusefs/readdir_test.go::TestRemoteListingWithoutOverlay__KeepsNameOrderAcrossRepeatedReads` | real mount: `internal/fusefs/cache_test.go::TestRepeatedMissingNameLookup__AsksDaemonEachTimeAndSeesLateCreate`, `TestReplacedFileAfterEntryWindow__ServesReplacementWhileOldHandleKeepsBytes`, `TestListedChildAttributes__ExpireWithListingWithoutRenewal`, `TestDaemonCommandRemoval__VisibleNextQueryWhileNoopKeepsRetention`, `TestRemoteDirectoryListing__ReusesInsideEntryWindowThenRelists`; `internal/fusefs/request_probe_test.go::TestExternalRenameProbe__ReadsNewAfterTTLWhileOldHandleKeepsBytes`, `TestRemoteTreeWalkAtZeroAndOneSecondTTL__ReadsEveryFileAsSmall` | a second live client is not staged; host operations on the same tree are the equivalent observable |
| TC-codex-home-local family | `internal/fusefs/dynamic_local_test.go`, `internal/fusefs/dynamic_local_delete_test.go`, `internal/sandbox/session_paths_test.go`, `internal/paths/paths_test.go` | `dynamic-local-allocation`, `dynamic-local-post-mount`, `dynamic-local-delete` (five, four and sixteen checks) | none |
