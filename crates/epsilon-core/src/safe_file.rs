//! Deterministic `SafeFileReader` trait seam and Tier 0/1/2 secret & control-plane classifier
//! (`GAP-1`, `GAP-2`, ADR 0011, ADR 0021).
//!
//! Thin backwards-compatible re-export of [`safe_file::classifier`].

pub use safe_file::classifier::{
    MAX_RASTER_IMAGE_PIXELS, SECRET_SCAN_OVERLAP_BYTES, SafeFileError, SafeFileReader,
    SafeFileSlice, SafeFileStat, SecretDenialTier, StreamingSecretScanner,
    check_raster_image_dimensions, check_tier0_and_tier1_rel_path, check_tier0_root_path,
    normalize_segment_for_denylist, scan_content_for_secrets, sniff_media_type,
};
