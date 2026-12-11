# Research digest: hyperrepo mounted worktrees

- Date: 2026-12-11
- Source repository: `/Users/whn/code/lovablelabs/hyperrepo` (inspected strictly
  read-only with `GIT_OPTIONAL_LOCKS=0` per `[D8]`)
- Pinned commit: `af7e98b1f0d146486c7d8310da44bb46cc5fbaac`
- Relevance: `[D23]` and `[D33]` direct `epsilon` to use `hyperrepo` directly
  for isolated swarm worker worktrees when available, with a fallback for
  environments without `hyperrepo`.

## Summary of hyperrepo architecture

`hyperrepo` mounts git worktrees instead of copying files:

1. Each worktree is a Linux kernel `overlayfs` mount at a slot directory
   (`/hr/wt/sNNN`) paired with a real linked gitdir beside it.
2. Its `lowerdir` is `snapfs`, a single lazy read-only FUSE mount per node
   exposing every commit as an immutable directory.
3. All worker writes land directly in a private `upperdir` handled by kernel
   code alone (zero daemon roundtrips on warm reads or writes).
4. Stock `git` owns all git state (HEAD, refs, index, commits, pushes);
   `hyperrepo` writes only the initial index and runs `hr-fsmonitor` so
   `git status` checks only modified paths.
5. Three tiers are supported: `Privileged` (root node agent + overlayfs),
   `Rootless` (user + mount namespace), and `Plain` (stock `git worktree add`,
   the only form on macOS).

## Measured baselines recorded in hyperrepo

From `hyperrepo/README.md` (commit `af7e98b1`, prototype runs on a 90,891-file
monorepo tree on a shared test VM; treated as indications, not guarantees):

| Operation | Stock git | btrfs snapshot | hyperrepo prototype |
| --- | --- | --- | --- |
| Create worktree | 3.2 to 8.8 s | 3.7 ms | 1.3 ms |
| Create + first clean `git status` | above 3.2 s | 221 ms | 33 ms |
| Warm `git status` | 125 ms | 123 ms | 31 ms |
| Extra data read by second worktree search | not measured | 832 MB | 0 MB |

## CLI and safety patterns relevant to epsilon

- **CLI surface (`hr`)**: `create`, `fork`, `remove`, `attach`, `detach`,
  `status`, `compact`, `eject`, `salvage`, `doctor`.
- **Uncommitted work safety**: `hr remove` refuses when a mount is busy or has
  late uncommitted work (parking/protecting the upper directory rather than
  silently deleting it). `epsilon` mirrors this in its swarm worker teardown
  contract `[D35]`.
- **Testable mount seam**: `crates/hr-worktree/src/mount.rs` isolates all OS
  mount calls behind a `Mounter` trait with a cross-OS `FakeMounter` for
  deterministic fault-injection tests. `epsilon` adopts the same seam pattern
  (`WorkspaceBackend` + `FakeWorkspaceBackend`) to preserve `PR-01` and
  `PR-06`.

## Integration boundary for epsilon

`hyperrepo`'s README notes that its individual crates pass their own tests but
end-to-end integration is still in progress at commit `af7e98b1`. Therefore,
`epsilon` defines a narrow `WorkspaceBackend` trait with two concrete backends:

1. **Hyperrepo backend (`hr` CLI)**: used when `hr` is installed and the target
   repository is configured for `hyperrepo` (`[D33]`). Calls `hr create`,
   `hr fork`, `hr status`, and `hr remove` without embedding FUSE or mount
   syscalls in `epsilon`.
2. **Plain git worktree backend**: calls stock `git worktree add` and
   `git worktree remove` as the portable fallback on macOS and non-hyperrepo
   Linux VMs.
