# ADR 0008: Workspace backend seam using hyperrepo directly with git fallback

- Date: 2026-12-11
- Status: Accepted
- Decided by: Owner [D23], [D33], [D35]
- Related: [docs/research/2026-12-11-hyperrepo-worktrees.md](../research/2026-12-11-hyperrepo-worktrees.md), [ADR 0007](0007-swarm-board-cli-and-reactive-wakeups.md)

## Context

Parallel swarm workers editing the same repository need fast, isolated
worktrees without copying large trees or corrupting each other's files. The
owner maintains `hyperrepo` (`/Users/whn/code/lovablelabs/hyperrepo`), which
provides instant Linux kernel `overlayfs` mounted worktrees with stock `git`
and safe uncommitted-work guards `[D23]`, and decided to use `hyperrepo`
directly rather than re-implementing FUSE/overlayfs mounts inside `epsilon`
`[D33]`.

## Decision

Decided `[D33]` `[D35]`: define a narrow `WorkspaceBackend` trait seam in the
daemon with three workspace modes per swarm worker (`inherit`, `worktree`,
`fork`) backed by:

1. **Hyperrepo backend (preferred when available)**: detects `hr` on `PATH` and
   a `hyperrepo`-configured repository, delegating worktree creation, forking,
   status checks, and removal directly to `hr` (`create`, `fork`, `status`,
   `remove`).
2. **Plain git worktree backend (portable fallback)**: uses stock
   `git worktree add` / `git worktree remove` on macOS and on Linux VMs without
   `hyperrepo`.
3. **Uncommitted-work protection**: killing a worker refuses to delete its
   worktree if dirty/uncommitted changes remain unless explicitly force-killed,
   preserving upper-directory work safely `[D35]`.

## Consequences

- `epsilon` avoids duplicating low-level Linux mount/FUSE syscalls while
  gaining instant mounted worktrees on VMs running `hyperrepo`.
- Deterministic simulation swaps in a `FakeWorkspaceBackend` (mirroring
  `hyperrepo`'s `FakeMounter` pattern) so worker lifecycle and uncommitted-work
  guards test cleanly on any OS (`PR-06`).
- Stock `git` remains the single owner of branches, commits, and merges across
  both backends.

## Alternatives considered

- Re-implementing Linux `overlayfs` mounts directly inside `epsilon`: avoids
  external `hr` dependency, but duplicates non-trivial kernel mount code
  already being built in `hyperrepo`.
- Re-implementing lazy FUSE `snapfs` inside `epsilon`: far too much filesystem
  complexity inside a coding harness.
- Plain `git worktree` only: misses instant mounted worktrees on large repos.
