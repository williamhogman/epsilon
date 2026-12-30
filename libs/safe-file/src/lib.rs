//! Pinned-root `openat(O_NOFOLLOW)` safe file reader, Tier 0/1/2 secret & control-plane
//! denylist, raster decompression-bomb guards, and pure file-slice primitives.
//!
//! With default features (`[]`), this crate is 100% pure deterministic (`#![forbid(unsafe_code)]`,
//! zero OS/network I/O, `wasm32-unknown-unknown`-clean). Enable the `os` feature for the native
//! Unix `openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` pinned-root reader (`OsSafeFileReader`).

#![cfg_attr(not(feature = "os"), forbid(unsafe_code))]

pub mod classifier;
#[cfg(feature = "os")]
pub mod os;
pub mod types;

pub use classifier::{
    MAX_RASTER_IMAGE_PIXELS, SECRET_SCAN_OVERLAP_BYTES, SafeFileError, SafeFileReader,
    SafeFileSlice, SafeFileStat, SecretDenialTier, StreamingSecretScanner,
    check_raster_image_dimensions, check_tier0_and_tier1_rel_path, check_tier0_root_path,
    normalize_segment_for_denylist, scan_content_for_secrets, sniff_media_type,
};
#[cfg(feature = "os")]
pub use os::{
    LinesSliceOutput, MAX_EXACT_LINE_COUNT_FILE_BYTES, OsSafeFileReader,
    active_outer_session_tmpdir, normalize_path_for_tier0_check, read_lines_slice_from_file,
};
pub use types::{
    ArtifactReadSlice, IncrementalSha256, MAX_ARTIFACT_FILENAME_BYTES, MAX_FILE_READ_LINE_BYTES,
    MAX_FILE_READ_LINES, MAX_PRESENTATION_CHUNK_BYTES, MAX_PRESENTATION_PATH_DEPTH,
    MAX_PRESENTATION_REL_PATH_BYTES, Sha256Digest, extract_table_preview_from_bytes,
    is_forbidden_bidi_or_invisible, is_valid_git_oid, validate_presentation_rel_path,
};
