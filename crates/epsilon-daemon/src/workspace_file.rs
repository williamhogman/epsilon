//! OS [`SafeFileReader`] implementation enforcing pinned `FileRootRef` containment,
//! component-wise `openat(..., O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`, `fstat` (`S_ISREG` +
//! `st_nlink == 1`), `/proc/self/fd` / `F_GETPATH` secondary root verification, true `O(slice)`
//! `seek` reads, Tier 0/1/2 secret exclusion, and `git -C <repo> show` fallback (`GAP-1`, `GAP-2`).
//!
//! Thin backwards-compatible adapter over [`safe_file::os`].

pub use safe_file::os::OsSafeFileReader;
pub(crate) use safe_file::os::{active_outer_session_tmpdir, normalize_path_for_tier0_check};
