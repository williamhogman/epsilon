//! Pure, deterministic wire schemas for unified File & Artifact Presentation
//! (`epsilon://` URIs, L1 CAS `ArtifactRef`, L2 `FileRef`, `PresentedFile`, and
//! `artifact.*` / `file.*` RPC contracts; ADR 0011, ADR 0020, ADR 0021).
//!
//! Uses strictly `BTreeMap`/`BTreeSet` (zero `HashMap`/`HashSet`), performs zero
//! OS or network I/O, and compiles cleanly to `wasm32-unknown-unknown`.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::bus::PeerId;
use crate::mesh::MAX_NODE_LABEL_LEN;
use crate::project::ProjectSlug;
use crate::scope::ScopeId;
use crate::session::SessionId;
use crate::swarm::SwarmId;

/// Bounded inline excerpt stored in [`LiveFileSnapshotHint`].
pub const MAX_ANCHOR_EXCERPT_BYTES: usize = 4 * 1024;
/// Maximum UTF-8 byte length for a single artifact filename.
pub const MAX_ARTIFACT_FILENAME_BYTES: usize = 255;
/// Maximum UTF-8 byte length for a MIME media type string.
pub const MAX_MEDIA_TYPE_BYTES: usize = 128;
/// Maximum raw chunk size for `artifact.read` / `file.read` / `artifact.put_chunk` (1 MiB).
pub const MAX_PRESENTATION_CHUNK_BYTES: usize = 1024 * 1024;
/// Maximum inline base64 payload for unary `artifact.publish` (1 MiB raw).
pub const MAX_ARTIFACT_INLINE_BYTES: usize = 1024 * 1024;
/// Default bounded size cap for a single L1 CAS blob (64 MiB).
pub const DEFAULT_MAX_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum number of bundled files attached to a single `CardKind::Artifact`.
pub const MAX_PRESENTED_FILES_PER_CARD: usize = 32;
/// Maximum byte length of a validated presentation relative path.
pub const MAX_PRESENTATION_REL_PATH_BYTES: usize = 4096;
/// Maximum segment depth of a validated presentation relative path.
pub const MAX_PRESENTATION_PATH_DEPTH: usize = 64;
/// Maximum line span returned by a single line-slice read.
pub const MAX_FILE_READ_LINES: u32 = 1000;
/// Maximum raw bytes returned by a single line-slice read.
pub const MAX_FILE_READ_LINE_BYTES: usize = 512 * 1024;

/// Returns `true` iff `c` is a Unicode BiDi control or invisible format character
/// blocked to prevent Trojan Source (CVE-2021-42574) and path spoofing.
pub const fn is_forbidden_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
            | '\u{FEFF}'
            | '\u{200B}'..='\u{200D}'
    )
}

/// Returns `true` iff `segment` (case-insensitively, ignoring any extension after the first `.`)
/// matches a Windows reserved device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`).
fn is_windows_reserved_name(segment: &str) -> bool {
    let stem = segment.split('.').next().unwrap_or(segment);
    matches!(
        stem.to_ascii_lowercase().as_str(),
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

/// Strict fail-closed validation of a workspace-relative presentation path (`PR-08`).
///
/// Enforces all transfer path invariants (non-empty, relative, no `\`, no `:`, no NUL/control,
/// no leading `/`, no empty segments, no `.`/`..`, no leading `-` on any segment) plus:
/// - max byte length [`MAX_PRESENTATION_REL_PATH_BYTES`] (`4096`),
/// - max segment length [`MAX_ARTIFACT_FILENAME_BYTES`] (`255`),
/// - max segment depth [`MAX_PRESENTATION_PATH_DEPTH`] (`64`),
/// - zero Unicode BiDi or zero-width invisible characters,
/// - zero Windows reserved device names,
/// - zero trailing `.` or `' '` on any segment.
pub fn validate_presentation_rel_path(rel_path: &str) -> Result<(), String> {
    if rel_path.is_empty() {
        return Err("presentation rel_path must not be empty".to_owned());
    }
    if rel_path.len() > MAX_PRESENTATION_REL_PATH_BYTES {
        return Err(format!(
            "presentation rel_path exceeds max {MAX_PRESENTATION_REL_PATH_BYTES} bytes"
        ));
    }
    if rel_path
        .chars()
        .any(|c| c == '\0' || c.is_control() || is_forbidden_bidi_or_invisible(c))
    {
        return Err(
            "presentation rel_path contains NUL, control, BiDi, or invisible characters".to_owned(),
        );
    }
    if rel_path.contains('\\') {
        return Err(format!(
            "presentation rel_path '{rel_path}' must not contain backslashes"
        ));
    }
    if rel_path.contains(':') {
        return Err(format!(
            "presentation rel_path '{rel_path}' must not contain colons"
        ));
    }
    if rel_path.starts_with('/') {
        return Err(format!(
            "presentation rel_path '{rel_path}' must be relative, not absolute"
        ));
    }
    let mut depth = 0usize;
    for segment in rel_path.split('/') {
        depth += 1;
        if depth > MAX_PRESENTATION_PATH_DEPTH {
            return Err(format!(
                "presentation rel_path exceeds max depth {MAX_PRESENTATION_PATH_DEPTH}"
            ));
        }
        if segment.is_empty() {
            return Err(format!(
                "presentation rel_path '{rel_path}' contains empty path segment"
            ));
        }
        if segment.len() > MAX_ARTIFACT_FILENAME_BYTES {
            return Err(format!(
                "presentation rel_path segment exceeds max {MAX_ARTIFACT_FILENAME_BYTES} bytes"
            ));
        }
        if segment == "." || segment == ".." {
            return Err(format!(
                "presentation rel_path '{rel_path}' must not contain '.' or '..' segments"
            ));
        }
        if segment.starts_with('-') {
            return Err(format!(
                "presentation rel_path segment '{segment}' must not start with '-'"
            ));
        }
        if segment.ends_with('.') || segment.ends_with(' ') {
            return Err(format!(
                "presentation rel_path segment '{segment}' must not end with '.' or space"
            ));
        }
        if is_windows_reserved_name(segment) {
            return Err(format!(
                "presentation rel_path segment '{segment}' is a reserved OS device name"
            ));
        }
    }
    Ok(())
}

/// Strict fail-closed validation of a single basename filename (no path separators).
pub fn validate_artifact_filename(filename: &str) -> Result<(), String> {
    if filename.contains('/') {
        return Err(format!(
            "artifact filename '{filename}' must be a single basename without '/'"
        ));
    }
    validate_presentation_rel_path(filename)?;
    if filename.len() > MAX_ARTIFACT_FILENAME_BYTES {
        return Err(format!(
            "artifact filename exceeds max {MAX_ARTIFACT_FILENAME_BYTES} bytes"
        ));
    }
    Ok(())
}

/// Strict fail-closed validation of a MIME media type string (`type/subtype[; params]`).
pub fn validate_media_type(media_type: &str) -> Result<(), String> {
    let trimmed = media_type.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_MEDIA_TYPE_BYTES {
        return Err(format!(
            "media_type must be 1..={MAX_MEDIA_TYPE_BYTES} bytes"
        ));
    }
    if trimmed
        .chars()
        .any(|c| c == '\0' || c.is_control() || is_forbidden_bidi_or_invisible(c))
    {
        return Err("media_type contains forbidden control or BiDi characters".to_owned());
    }
    let essence = trimmed.split(';').next().unwrap_or("").trim();
    let Some((top, sub)) = essence.split_once('/') else {
        return Err(format!(
            "invalid media_type '{media_type}': expected type/subtype"
        ));
    };
    if top.is_empty()
        || sub.is_empty()
        || sub.contains('/')
        || !top
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'.' | b'_'))
        || !sub
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'.' | b'_'))
    {
        return Err(format!("invalid media_type '{media_type}'"));
    }
    Ok(())
}

/// Returns `true` iff `raw` is a 40-char (SHA-1) or 64-char (SHA-256) lowercase hex Git OID.
pub fn is_valid_git_oid(raw: &str) -> bool {
    (raw.len() == 40 || raw.len() == 64)
        && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validated 64-char lowercase hex SHA-256 digest (`PR-01`, `PR-08`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Sha256Digest(pub String);

impl Sha256Digest {
    pub fn is_valid(raw: &str) -> bool {
        raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    pub fn parse(raw: impl Into<String>) -> Result<Self, String> {
        let s = raw.into();
        if !Self::is_valid(&s) {
            return Err(format!(
                "invalid sha256 digest '{s}': expected 64 lowercase hex chars"
            ));
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Short 6-hex prefix used in compact UI provenance pills (`[snap · 8a3f1c]`).
    pub fn short_prefix(&self) -> &str {
        self.0.get(0..6).unwrap_or(&self.0)
    }

    pub fn fanout_prefix(&self) -> Result<(&str, &str), String> {
        if !Self::is_valid(&self.0) {
            return Err("invalid sha256 digest".to_owned());
        }
        Ok((&self.0[0..2], &self.0[2..4]))
    }

    pub fn validate(&self) -> Result<(), String> {
        if !Self::is_valid(&self.0) {
            return Err(format!(
                "invalid sha256 digest '{}': expected 64 lowercase hex chars",
                self.0
            ));
        }
        Ok(())
    }

    pub fn write_canonical_into(&self, buf: &mut Vec<u8>) {
        write_len_prefixed_str(buf, &self.0);
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Authoritative workspace root handle resolved strictly server-side (never a raw host path).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "root_kind", rename_all = "snake_case")]
pub enum FileRootRef {
    Project { slug: ProjectSlug },
    SwarmWorktree { swarm_id: SwarmId, member: String },
    SessionWorkspace { session_id: SessionId },
}

impl FileRootRef {
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Project { slug } => {
                if slug.as_str().trim().is_empty() {
                    return Err("file root project slug must not be empty".to_owned());
                }
                Ok(())
            }
            Self::SwarmWorktree { swarm_id, member } => {
                if swarm_id.as_str().trim().is_empty() || member.trim().is_empty() {
                    return Err(
                        "file root swarm_worktree swarm_id and member must not be empty".to_owned(),
                    );
                }
                Ok(())
            }
            Self::SessionWorkspace { session_id } => {
                if session_id.as_str().trim().is_empty() {
                    return Err("file root session_id must not be empty".to_owned());
                }
                Ok(())
            }
        }
    }

    pub fn write_canonical_into(&self, buf: &mut Vec<u8>) {
        match self {
            Self::Project { slug } => {
                buf.push(1);
                write_len_prefixed_str(buf, slug.as_str());
            }
            Self::SwarmWorktree { swarm_id, member } => {
                buf.push(2);
                write_len_prefixed_str(buf, swarm_id.as_str());
                write_len_prefixed_str(buf, member);
            }
            Self::SessionWorkspace { session_id } => {
                buf.push(3);
                write_len_prefixed_str(buf, session_id.as_str());
            }
        }
    }
}

/// Sub-file selection anchor (`#L42-L88`, byte interval, or code symbol).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "anchor_kind", rename_all = "snake_case")]
pub enum FileAnchor {
    LineRange {
        /// 1-indexed inclusive start line.
        start_line: u32,
        /// 1-indexed inclusive end line (`>= start_line`).
        end_line: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        start_col: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        end_col: Option<u32>,
    },
    ByteRange {
        start_byte: u64,
        end_byte: u64,
    },
    Symbol {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kind: Option<String>,
    },
}

impl FileAnchor {
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::LineRange {
                start_line,
                end_line,
                start_col,
                end_col,
            } => {
                if *start_line == 0 || *end_line < *start_line {
                    return Err(format!(
                        "invalid line range {start_line}..={end_line}: must be 1-indexed with end >= start"
                    ));
                }
                if let (Some(sc), Some(ec)) = (start_col, end_col)
                    && *start_line == *end_line
                    && ec < sc
                {
                    return Err(
                        "invalid column range on single line: end_col < start_col".to_owned()
                    );
                }
                Ok(())
            }
            Self::ByteRange {
                start_byte,
                end_byte,
            } => {
                if end_byte < start_byte {
                    return Err(format!(
                        "invalid byte range {start_byte}..={end_byte}: end < start"
                    ));
                }
                Ok(())
            }
            Self::Symbol { name, .. } => {
                if name.trim().is_empty() || name.len() > 256 {
                    return Err("symbol anchor 'name' must be 1..=256 bytes".to_owned());
                }
                Ok(())
            }
        }
    }

    pub fn write_canonical_into(&self, buf: &mut Vec<u8>) {
        match self {
            Self::LineRange {
                start_line,
                end_line,
                start_col,
                end_col,
            } => {
                buf.push(1);
                buf.extend_from_slice(&start_line.to_be_bytes());
                buf.extend_from_slice(&end_line.to_be_bytes());
                write_opt_u32(buf, *start_col);
                write_opt_u32(buf, *end_col);
            }
            Self::ByteRange {
                start_byte,
                end_byte,
            } => {
                buf.push(2);
                buf.extend_from_slice(&start_byte.to_be_bytes());
                buf.extend_from_slice(&end_byte.to_be_bytes());
            }
            Self::Symbol { name, kind } => {
                buf.push(3);
                write_len_prefixed_str(buf, name);
                write_opt_str(buf, kind.as_deref());
            }
        }
    }

    /// Format a `LineRange` as `#L42` or `#L42-L88`.
    pub fn format_fragment(&self) -> Option<String> {
        match self {
            Self::LineRange {
                start_line,
                end_line,
                ..
            } if start_line == end_line => Some(format!("L{start_line}")),
            Self::LineRange {
                start_line,
                end_line,
                ..
            } => Some(format!("L{start_line}-L{end_line}")),
            _ => None,
        }
    }
}

/// Point-in-time drift & git-fallback metadata for a [`FileRef`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LiveFileSnapshotHint {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_rev: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_dirty: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_sha256: Option<Sha256Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_excerpt: Option<String>,
}

impl LiveFileSnapshotHint {
    pub fn validate(&self) -> Result<(), String> {
        if let Some(rev) = &self.git_rev
            && !is_valid_git_oid(rev)
        {
            return Err(format!("invalid snapshot_hint git_rev '{rev}'"));
        }
        if let Some(sha) = &self.content_sha256 {
            sha.validate()?;
        }
        if let Some(excerpt) = &self.anchor_excerpt
            && excerpt.len() > MAX_ANCHOR_EXCERPT_BYTES
        {
            return Err(format!(
                "anchor_excerpt exceeds max {MAX_ANCHOR_EXCERPT_BYTES} bytes"
            ));
        }
        Ok(())
    }

    pub fn write_canonical_into(&self, buf: &mut Vec<u8>) {
        write_opt_str(buf, self.git_rev.as_deref());
        write_opt_str(buf, self.git_branch.as_deref());
        match self.worktree_dirty {
            Some(b) => {
                buf.push(1);
                buf.push(u8::from(b));
            }
            None => buf.push(0),
        }
        write_opt_str(buf, self.content_sha256.as_ref().map(Sha256Digest::as_str));
        write_opt_str(buf, self.anchor_excerpt.as_deref());
    }
}

/// Class 1: Reference to a mutable live file inside a daemon-pinned [`FileRootRef`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_peer: Option<PeerId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_label: Option<String>,
    pub root: FileRootRef,
    pub rel_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<FileAnchor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_hint: Option<LiveFileSnapshotHint>,
}

impl FileRef {
    pub fn validate(&self) -> Result<(), String> {
        if let Some(label) = &self.node_label
            && (label.trim().is_empty() || label.len() > MAX_NODE_LABEL_LEN)
        {
            return Err(format!(
                "file_ref node_label must be 1..={MAX_NODE_LABEL_LEN} bytes"
            ));
        }
        self.root.validate()?;
        validate_presentation_rel_path(&self.rel_path)?;
        if let Some(anchor) = &self.anchor {
            anchor.validate()?;
        }
        if let Some(hint) = &self.snapshot_hint {
            hint.validate()?;
        }
        Ok(())
    }

    pub fn write_canonical_into(&self, buf: &mut Vec<u8>) {
        write_opt_str(buf, self.origin_peer.as_ref().map(PeerId::as_str));
        write_opt_str(buf, self.node_label.as_deref());
        self.root.write_canonical_into(buf);
        write_len_prefixed_str(buf, &self.rel_path);
        match &self.anchor {
            Some(a) => {
                buf.push(1);
                a.write_canonical_into(buf);
            }
            None => buf.push(0),
        }
        match &self.snapshot_hint {
            Some(h) => {
                buf.push(1);
                h.write_canonical_into(buf);
            }
            None => buf.push(0),
        }
    }
}

/// Class 2: Compact wire reference to an immutable SHA-256 blob in L1 CAS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRef {
    pub sha256: Sha256Digest,
    pub size_bytes: u64,
    pub media_type: String,
    pub filename: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_peer: Option<PeerId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_sha256: Option<Sha256Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_media_type: Option<String>,
}

/// Backwards-friendly alias matching the build brief (`ArtifactBlobRef`).
pub type ArtifactBlobRef = ArtifactRef;

impl ArtifactRef {
    pub fn validate(&self) -> Result<(), String> {
        self.sha256.validate()?;
        validate_media_type(&self.media_type)?;
        validate_artifact_filename(&self.filename)?;
        if let Some(p) = &self.preview_sha256 {
            p.validate()?;
        }
        if let Some(pm) = &self.preview_media_type {
            validate_media_type(pm)?;
        }
        Ok(())
    }

    pub fn write_canonical_into(&self, buf: &mut Vec<u8>) {
        self.sha256.write_canonical_into(buf);
        buf.extend_from_slice(&self.size_bytes.to_be_bytes());
        write_len_prefixed_str(buf, &self.media_type);
        write_len_prefixed_str(buf, &self.filename);
        write_opt_str(buf, self.origin_peer.as_ref().map(PeerId::as_str));
        write_opt_str(buf, self.preview_sha256.as_ref().map(Sha256Digest::as_str));
        write_opt_str(buf, self.preview_media_type.as_deref());
    }
}

/// Unified two-class reference uniting live workspace files and immutable CAS snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ref_kind", rename_all = "snake_case")]
pub enum FilePresentationRef {
    Live(Box<FileRef>),
    Artifact(Box<ArtifactRef>),
    Hybrid {
        live: Box<FileRef>,
        snapshot: Box<ArtifactRef>,
    },
}

impl FilePresentationRef {
    pub fn live(file: FileRef) -> Self {
        Self::Live(Box::new(file))
    }

    pub fn artifact(artifact: ArtifactRef) -> Self {
        Self::Artifact(Box::new(artifact))
    }

    pub fn hybrid(live: FileRef, snapshot: ArtifactRef) -> Self {
        Self::Hybrid {
            live: Box::new(live),
            snapshot: Box::new(snapshot),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Live(f) => f.validate(),
            Self::Artifact(a) => a.validate(),
            Self::Hybrid { live, snapshot } => {
                live.validate()?;
                snapshot.validate()
            }
        }
    }

    pub fn write_canonical_into(&self, buf: &mut Vec<u8>) {
        match self {
            Self::Live(f) => {
                buf.push(1);
                f.write_canonical_into(buf);
            }
            Self::Artifact(a) => {
                buf.push(2);
                a.write_canonical_into(buf);
            }
            Self::Hybrid { live, snapshot } => {
                buf.push(3);
                live.write_canonical_into(buf);
                snapshot.write_canonical_into(buf);
            }
        }
    }

    /// Return the underlying CAS [`ArtifactRef`] if this reference is `Artifact` or `Hybrid`.
    pub fn artifact_ref(&self) -> Option<&ArtifactRef> {
        match self {
            Self::Artifact(a) | Self::Hybrid { snapshot: a, .. } => Some(a.as_ref()),
            Self::Live(_) => None,
        }
    }

    /// Return the underlying live [`FileRef`] if this reference is `Live` or `Hybrid`.
    pub fn live_ref(&self) -> Option<&FileRef> {
        match self {
            Self::Live(f) | Self::Hybrid { live: f, .. } => Some(f.as_ref()),
            Self::Artifact(_) => None,
        }
    }
}

/// Recommended presentation mode for a [`PresentedFile`] item.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PresentationDisposition {
    #[default]
    Link,
    InlinePreview,
    Download,
}

impl PresentationDisposition {
    pub const fn tag_byte(self) -> u8 {
        match self {
            Self::Link => 1,
            Self::InlinePreview => 2,
            Self::Download => 3,
        }
    }
}

/// One file entry inside a single-file or multi-file `CardKind::Artifact` deliverable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresentedFile {
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub media_type: String,
    #[serde(default)]
    pub disposition: PresentationDisposition,
    pub reference: FilePresentationRef,
}

/// Alias matching the build brief (`ArtifactEntry`).
pub type ArtifactEntry = PresentedFile;

impl PresentedFile {
    pub fn validate(&self) -> Result<(), String> {
        if self.title.trim().is_empty() || self.title.len() > 512 {
            return Err("presented file 'title' must be 1..=512 bytes".to_owned());
        }
        if let Some(desc) = &self.description
            && desc.len() > 4096
        {
            return Err("presented file 'description' exceeds max 4096 bytes".to_owned());
        }
        validate_media_type(&self.media_type)?;
        self.reference.validate()
    }

    pub fn write_canonical_into(&self, buf: &mut Vec<u8>) {
        write_len_prefixed_str(buf, &self.title);
        write_opt_str(buf, self.description.as_deref());
        write_len_prefixed_str(buf, &self.media_type);
        buf.push(self.disposition.tag_byte());
        self.reference.write_canonical_into(buf);
    }
}

/// Retention policy governing L1 CAS garbage collection for an artifact blob.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "policy", rename_all = "snake_case")]
pub enum ArtifactRetention {
    Ephemeral {
        ttl_ms: u64,
    },
    #[default]
    Reachable,
    Pinned {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at_ms: Option<u64>,
    },
}

/// Ownership and origin metadata persisted with an L1 CAS blob for anti-oracle ACLs & `SEC-11`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ArtifactProvenance {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_peer: Option<PeerId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSlug>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<ScopeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<SwarmId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_rel_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_git_rev: Option<String>,
    /// Marks blobs originating from the UserAgent (`SEC-11` isolation from non-OwnerDevice peers).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_user_agent: bool,
}

impl ArtifactProvenance {
    pub fn validate(&self) -> Result<(), String> {
        if let Some(rel) = &self.source_rel_path {
            validate_presentation_rel_path(rel)?;
        }
        if let Some(rev) = &self.source_git_rev
            && !is_valid_git_oid(rev)
        {
            return Err(format!("invalid provenance source_git_rev '{rev}'"));
        }
        Ok(())
    }
}

/// Persisted at `<home>/blobs/meta/<ab>/<cd>/<sha256>.json` (`0600`, atomic rename).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactBlobMeta {
    pub sha256: Sha256Digest,
    pub size_bytes: u64,
    pub declared_media_type: String,
    pub detected_media_type: String,
    pub filename: String,
    pub created_at_ms: u64,
    #[serde(default)]
    pub retention: ArtifactRetention,
    #[serde(default)]
    pub provenance: ArtifactProvenance,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chunk_hashes: Vec<Sha256Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_sha256: Option<Sha256Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_media_type: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

impl ArtifactBlobMeta {
    pub fn validate(&self) -> Result<(), String> {
        self.sha256.validate()?;
        validate_media_type(&self.declared_media_type)?;
        validate_media_type(&self.detected_media_type)?;
        validate_artifact_filename(&self.filename)?;
        self.provenance.validate()?;
        for ch in &self.chunk_hashes {
            ch.validate()?;
        }
        if let Some(p) = &self.preview_sha256 {
            p.validate()?;
        }
        if let Some(pm) = &self.preview_media_type {
            validate_media_type(pm)?;
        }
        Ok(())
    }
}

/// Role of an `EntryKind::CardRef` pointer inside a 1:1 / CoS `SessionTree`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CardRefRole {
    #[default]
    Produced,
    Cited,
    Promoted,
}

// ---------------------------------------------------------------------------
// Canonical RFC 3986 `epsilon://` URI Grammar & Parser
// ---------------------------------------------------------------------------

/// Parsed, fail-closed canonical `epsilon://` inline presentation URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EpsilonUri {
    Artifact {
        card_id: String,
        /// Optional 1-based index into `CardKind::Artifact::files` (`1..=32`).
        item_idx: Option<u32>,
        scope_id: Option<ScopeId>,
        anchor: Option<FileAnchor>,
    },
    Workspace {
        rel_path: String,
        rev: Option<String>,
        anchor: Option<FileAnchor>,
    },
}

impl EpsilonUri {
    /// Emit the canonical normalized URI string.
    pub fn to_canonical_uri(&self) -> String {
        let mut out = String::new();
        match self {
            Self::Artifact {
                card_id,
                item_idx,
                scope_id,
                anchor,
            } => {
                out.push_str("epsilon://artifact/");
                out.push_str(card_id);
                if let Some(idx) = item_idx {
                    out.push('/');
                    out.push_str(&idx.to_string());
                }
                if let Some(scope) = scope_id {
                    out.push_str("?scope=");
                    out.push_str(scope.as_str());
                }
                if let Some(frag) = anchor.as_ref().and_then(FileAnchor::format_fragment) {
                    out.push('#');
                    out.push_str(&frag);
                }
            }
            Self::Workspace {
                rel_path,
                rev,
                anchor,
            } => {
                out.push_str("epsilon://ws/");
                out.push_str(rel_path);
                if let Some(oid) = rev {
                    out.push_str("?rev=");
                    out.push_str(oid);
                }
                if let Some(frag) = anchor.as_ref().and_then(FileAnchor::format_fragment) {
                    out.push('#');
                    out.push_str(&frag);
                }
            }
        }
        out
    }

    /// Canonical anti-spoofing visible display label (validated path/card_id + optional line anchor).
    pub fn canonical_display_label(&self) -> String {
        match self {
            Self::Artifact {
                card_id,
                item_idx,
                anchor,
                ..
            } => {
                let mut label = card_id.clone();
                if let Some(idx) = item_idx {
                    label.push('/');
                    label.push_str(&idx.to_string());
                }
                if let Some(FileAnchor::LineRange {
                    start_line,
                    end_line,
                    ..
                }) = anchor
                {
                    if start_line == end_line {
                        label.push_str(&format!(":{start_line}"));
                    } else {
                        label.push_str(&format!(":{start_line}-{end_line}"));
                    }
                }
                label
            }
            Self::Workspace {
                rel_path, anchor, ..
            } => {
                let mut label = rel_path.clone();
                if let Some(FileAnchor::LineRange {
                    start_line,
                    end_line,
                    ..
                }) = anchor
                {
                    if start_line == end_line {
                        label.push_str(&format!(":{start_line}"));
                    } else {
                        label.push_str(&format!(":{start_line}-{end_line}"));
                    }
                }
                label
            }
        }
    }
}

/// Parse an RFC 3986 `epsilon://artifact/...` or `epsilon://ws/...` URI strictly fail-closed.
///
/// Rules enforced:
/// - Scheme must be lowercase `epsilon://` and authority strictly `artifact` or `ws`.
/// - `?query` MUST precede `#fragment` (RFC 3986); duplicate or unknown query params are rejected.
/// - `epsilon://ws/<pct-rel-path>`: percent-decoded strictly once (rejecting malformed `%XX`,
///   `%00`, `%2F`/`%2f`, `%5C`/`%5c`) and validated via [`validate_presentation_rel_path`].
/// - `epsilon://artifact/<card_id>[/<item_idx>][?scope=<scope_id>][#L<start>[-L<end>]]`:
///   validates `card_id` slug (`[a-zA-Z0-9._-]`, 1..=128 chars, no `..`, no leading `-`),
///   `item_idx` in `1..=MAX_PRESENTED_FILES_PER_CARD`, and optional `ScopeId`.
/// - `#L<start>[-L<end>]`: 1-indexed positive `u32`, `end >= start`.
pub fn parse_epsilon_uri(raw: &str) -> Result<EpsilonUri, String> {
    if raw.is_empty() || raw.len() > MAX_PRESENTATION_REL_PATH_BYTES + 256 {
        return Err("epsilon URI is empty or exceeds max length".to_owned());
    }
    if raw
        .chars()
        .any(|c| c <= ' ' || c == '\x7f' || c.is_control() || is_forbidden_bidi_or_invisible(c))
    {
        return Err("epsilon URI contains whitespace, control, or BiDi characters".to_owned());
    }
    let Some(rest) = raw.strip_prefix("epsilon://") else {
        return Err("URI must start with 'epsilon://'".to_owned());
    };

    // Split fragment `#...` first (RFC 3986: everything after `#` is fragment).
    let (before_frag, frag_opt) = match rest.split_once('#') {
        Some((before, frag)) => {
            if frag.contains('#') {
                return Err("epsilon URI must contain at most one '#' fragment".to_owned());
            }
            (before, Some(frag))
        }
        None => (rest, None),
    };

    // Reject `?` inside fragment (`#L10?rev=...` violates RFC 3986).
    if let Some(frag) = frag_opt
        && frag.contains('?')
    {
        return Err("epsilon URI '?query' must appear before '#fragment'".to_owned());
    }

    // Split query `?...` from authority+path.
    let (auth_and_path, query_opt) = match before_frag.split_once('?') {
        Some((ap, q)) => {
            if q.is_empty() || q.contains('?') {
                return Err("malformed epsilon URI query string".to_owned());
            }
            (ap, Some(q))
        }
        None => (before_frag, None),
    };

    let anchor = match frag_opt {
        Some(f) => Some(parse_line_anchor_fragment(f)?),
        None => None,
    };

    let Some((authority, path)) = auth_and_path.split_once('/') else {
        return Err("epsilon URI missing authority/path separator".to_owned());
    };
    if path.is_empty() {
        return Err("epsilon URI path must not be empty".to_owned());
    }

    match authority {
        "artifact" => {
            let mut segs = path.split('/');
            let card_id = segs.next().unwrap_or("");
            validate_card_id_slug(card_id)?;
            let item_idx = match segs.next() {
                Some(raw_idx) => {
                    if segs.next().is_some() {
                        return Err("epsilon://artifact URI has too many path segments".to_owned());
                    }
                    if raw_idx.is_empty()
                        || raw_idx.starts_with('0')
                        || !raw_idx.bytes().all(|b| b.is_ascii_digit())
                    {
                        return Err(format!("invalid artifact item index '{raw_idx}'"));
                    }
                    let idx: u32 = raw_idx
                        .parse()
                        .map_err(|_| format!("overflow artifact item index '{raw_idx}'"))?;
                    if idx == 0 || (idx as usize) > MAX_PRESENTED_FILES_PER_CARD {
                        return Err(format!(
                            "artifact item index {idx} out of range 1..={MAX_PRESENTED_FILES_PER_CARD}"
                        ));
                    }
                    Some(idx)
                }
                None => None,
            };

            let mut scope_id: Option<ScopeId> = None;
            if let Some(q) = query_opt {
                for pair in q.split('&') {
                    let Some((k, v)) = pair.split_once('=') else {
                        return Err(format!("malformed query parameter '{pair}'"));
                    };
                    match k {
                        "scope" => {
                            if scope_id.is_some() {
                                return Err("duplicate 'scope' query parameter".to_owned());
                            }
                            scope_id = Some(ScopeId::new(v)?);
                        }
                        other => {
                            return Err(format!(
                                "unknown query parameter '{other}' on epsilon://artifact URI"
                            ));
                        }
                    }
                }
            }

            Ok(EpsilonUri::Artifact {
                card_id: card_id.to_owned(),
                item_idx,
                scope_id,
                anchor,
            })
        }
        "ws" => {
            let decoded = percent_decode_ws_rel_path(path)?;
            validate_presentation_rel_path(&decoded)?;

            let mut rev: Option<String> = None;
            if let Some(q) = query_opt {
                for pair in q.split('&') {
                    let Some((k, v)) = pair.split_once('=') else {
                        return Err(format!("malformed query parameter '{pair}'"));
                    };
                    match k {
                        "rev" => {
                            if rev.is_some() {
                                return Err("duplicate 'rev' query parameter".to_owned());
                            }
                            if !is_valid_git_oid(v) {
                                return Err(format!("invalid 'rev' git OID '{v}'"));
                            }
                            rev = Some(v.to_owned());
                        }
                        other => {
                            return Err(format!(
                                "unknown query parameter '{other}' on epsilon://ws URI"
                            ));
                        }
                    }
                }
            }

            Ok(EpsilonUri::Workspace {
                rel_path: decoded,
                rev,
                anchor,
            })
        }
        other => Err(format!(
            "unsupported epsilon:// authority '{other}' (expected 'artifact' or 'ws')"
        )),
    }
}

fn validate_card_id_slug(card_id: &str) -> Result<(), String> {
    if card_id.is_empty()
        || card_id.len() > 128
        || card_id.starts_with('-')
        || card_id.contains("..")
        || !card_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(format!(
            "invalid card_id '{card_id}' in epsilon://artifact URI"
        ));
    }
    Ok(())
}

fn parse_line_anchor_fragment(frag: &str) -> Result<FileAnchor, String> {
    let Some(rest) = frag.strip_prefix('L') else {
        return Err(format!(
            "invalid line anchor fragment '#{frag}' (expected #L<start>[-L<end>])"
        ));
    };
    let (start_s, end_s) = match rest.split_once("-L") {
        Some((s, e)) => (s, e),
        None => (rest, rest),
    };
    let start_line = parse_pos_u32(start_s)?;
    let end_line = parse_pos_u32(end_s)?;
    if end_line < start_line {
        return Err(format!(
            "inverted line anchor '#{frag}': end {end_line} < start {start_line}"
        ));
    }
    Ok(FileAnchor::LineRange {
        start_line,
        end_line,
        start_col: None,
        end_col: None,
    })
}

fn parse_pos_u32(raw: &str) -> Result<u32, String> {
    if raw.is_empty() || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid positive line number '{raw}'"));
    }
    let v: u32 = raw
        .parse()
        .map_err(|_| format!("line number '{raw}' overflows u32"))?;
    if v == 0 {
        return Err("line number must be >= 1".to_owned());
    }
    Ok(v)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Strictly percent-decode a workspace relative path once, rejecting malformed `%XX`
/// sequences as well as encoded NUL (`%00`), slash (`%2F`), and backslash (`%5C`).
fn percent_decode_ws_rel_path(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("truncated percent-encoding in epsilon://ws path".to_owned());
            }
            let hi = hex_nibble(bytes[i + 1])
                .ok_or_else(|| "invalid hex digit in percent-encoding".to_owned())?;
            let lo = hex_nibble(bytes[i + 2])
                .ok_or_else(|| "invalid hex digit in percent-encoding".to_owned())?;
            let decoded = (hi << 4) | lo;
            if decoded == 0x00 || decoded == b'/' || decoded == b'\\' {
                return Err(format!(
                    "forbidden percent-encoded byte 0x{decoded:02x} in epsilon://ws path"
                ));
            }
            out.push(decoded);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| "epsilon://ws path percent-decoded to invalid UTF-8".to_owned())
}

// ---------------------------------------------------------------------------
// Canonical Daemon RPC Parameter & Response Schemas (`artifact.*` & `file.*`)
// ---------------------------------------------------------------------------

/// Source payload for `artifact.publish`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source_kind", rename_all = "snake_case")]
pub enum ArtifactPublishSource {
    /// Snapshot a local workspace file zero-copy through `SafeFileReader` + Tier 0/1/2 checks.
    WorkspaceFile { file: Box<FileRef> },
    /// Small inline base64 payload (<= [`MAX_ARTIFACT_INLINE_BYTES`] decoded).
    InlineBase64 { data_b64: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactPublishParams {
    pub filename: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    pub source: ArtifactPublishSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<Sha256Digest>,
    #[serde(default)]
    pub retention: ArtifactRetention,
    #[serde(default)]
    pub provenance: ArtifactProvenance,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_sha256: Option<Sha256Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_media_type: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactPublishResponse {
    pub artifact: ArtifactRef,
    pub meta: ArtifactBlobMeta,
    pub deduplicated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactPutBeginParams {
    pub filename: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<Sha256Digest>,
    #[serde(default)]
    pub retention: ArtifactRetention,
    #[serde(default)]
    pub provenance: ArtifactProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactPutBeginResponse {
    pub upload_id: String,
    pub max_chunk_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactPutChunkParams {
    pub upload_id: String,
    pub offset: u64,
    pub data_b64: String,
    #[serde(default)]
    pub eof: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactPutChunkResponse {
    pub upload_id: String,
    pub bytes_written: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published: Option<ArtifactPublishResponse>,
}

/// Slice specifier for `artifact.read` / `artifact.get` / `file.read`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "slice_kind", rename_all = "snake_case")]
pub enum ArtifactReadSlice {
    Bytes { offset: u64, max_bytes: usize },
    Lines { start_line: u32, end_line: u32 },
    TablePreview { max_rows: u32, max_cols: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactStatParams {
    pub sha256: Sha256Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<ScopeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSlug>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_peer: Option<PeerId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactStatResponse {
    pub present_locally: bool,
    pub meta: ArtifactBlobMeta,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactReadParams {
    pub sha256: Sha256Digest,
    pub slice: ArtifactReadSlice,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<ScopeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSlug>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_peer: Option<PeerId>,
}

/// Response for both `artifact.read` and `artifact.get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactReadResponse {
    pub sha256: Sha256Digest,
    pub meta: ArtifactBlobMeta,
    /// Base64-encoded bytes of the requested slice (never > [`MAX_PRESENTATION_CHUNK_BYTES`]).
    pub data_b64: String,
    pub offset: u64,
    pub total_bytes: u64,
    pub eof: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_lines: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactGetParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<Sha256Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_id: Option<String>,
    /// 1-based item index when resolving via `card_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_idx: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<ScopeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSlug>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_peer: Option<PeerId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slice: Option<ArtifactReadSlice>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ArtifactListParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<ScopeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSlug>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactListResponse {
    pub items: Vec<ArtifactBlobMeta>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactPinParams {
    pub sha256: Sha256Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactUnpinParams {
    pub sha256: Sha256Digest,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ArtifactGcParams {
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ArtifactGcReport {
    pub dry_run: bool,
    pub total_blobs_scanned: u64,
    pub reachable_blobs: u64,
    pub pinned_blobs: u64,
    pub graced_blobs: u64,
    pub deleted_blobs: u64,
    pub reclaimed_bytes: u64,
    pub reaped_tmp_files: u64,
}

/// Resolution status of a live workspace file (`file.stat` / `file.read`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LiveFileStatus {
    Fresh,
    Drifted {
        current_sha256: Sha256Digest,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        current_git_rev: Option<String>,
    },
    HistoricalGit {
        resolved_git_rev: String,
    },
    SnapshotFallback,
    Missing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileStatParams {
    pub file: FileRef,
    #[serde(default)]
    pub compute_sha256: bool,
    #[serde(default)]
    pub allow_git_fallback: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileStatResponse {
    pub status: LiveFileStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(default)]
    pub is_binary: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<Sha256Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_at_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReadParams {
    pub file: FileRef,
    pub slice: ArtifactReadSlice,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_none_match: Option<String>,
    #[serde(default)]
    pub allow_git_fallback: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReadResponse {
    pub status: LiveFileStatus,
    pub not_modified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(default)]
    pub is_binary: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<Sha256Digest>,
    pub data_b64: String,
    pub offset: u64,
    pub total_bytes: u64,
    pub eof: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_lines: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDiffParams {
    pub file: FileRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_rev: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_rev: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_lines: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDiffResponse {
    pub rel_path: String,
    pub diff_text: String,
    pub truncated: bool,
}

// ---------------------------------------------------------------------------
// Deterministic Canonical Encoding Helpers
// ---------------------------------------------------------------------------

fn write_len_prefixed_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn write_opt_str(buf: &mut Vec<u8>, opt: Option<&str>) {
    match opt {
        Some(s) => {
            buf.push(1);
            write_len_prefixed_str(buf, s);
        }
        None => buf.push(0),
    }
}

fn write_opt_u32(buf: &mut Vec<u8>, opt: Option<u32>) {
    match opt {
        Some(v) => {
            buf.push(1);
            buf.extend_from_slice(&v.to_be_bytes());
        }
        None => buf.push(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_digest_validation_and_fanout() {
        let valid = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let d = Sha256Digest::parse(valid).expect("valid digest");
        assert_eq!(d.fanout_prefix().unwrap(), ("a1", "b2"));
        assert_eq!(d.short_prefix(), "a1b2c3");
        // Uppercase rejected fail-closed.
        assert!(Sha256Digest::parse(valid.to_ascii_uppercase()).is_err());
        // Short rejected.
        assert!(Sha256Digest::parse("deadbeef").is_err());
    }

    #[test]
    fn validate_presentation_rel_path_rejects_traversal_bidi_and_reserved() {
        assert!(validate_presentation_rel_path("crates/epsilon-proto/src/card.rs").is_ok());
        assert!(validate_presentation_rel_path("README.md").is_ok());

        for bad in [
            "",
            "/etc/passwd",
            "../secret",
            "a/../b",
            "a/./b",
            "a//b",
            "a/b/",
            "a\\b",
            "C:foo.txt",
            "-flag.txt",
            "dir/-flag",
            "foo\0bar",
            "foo\nbar",
            "dir/con.txt",
            "NUL",
            "lpt1",
            "trailing.",
            "trailing ",
            "bidi\u{202E}txt.rs",
            "zwsp\u{200B}file.rs",
        ] {
            assert!(
                validate_presentation_rel_path(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn parse_epsilon_uri_artifact_and_workspace_valid_cases() {
        let u1 = parse_epsilon_uri("epsilon://artifact/art_7f3a9c21").unwrap();
        assert_eq!(
            u1,
            EpsilonUri::Artifact {
                card_id: "art_7f3a9c21".to_owned(),
                item_idx: None,
                scope_id: None,
                anchor: None,
            }
        );
        assert_eq!(u1.to_canonical_uri(), "epsilon://artifact/art_7f3a9c21");

        let u2 =
            parse_epsilon_uri("epsilon://artifact/art_7f3a9c21/2?scope=swarm-abc#L10-L42").unwrap();
        assert_eq!(
            u2,
            EpsilonUri::Artifact {
                card_id: "art_7f3a9c21".to_owned(),
                item_idx: Some(2),
                scope_id: Some(ScopeId::new("swarm-abc").unwrap()),
                anchor: Some(FileAnchor::LineRange {
                    start_line: 10,
                    end_line: 42,
                    start_col: None,
                    end_col: None,
                }),
            }
        );
        assert_eq!(u2.canonical_display_label(), "art_7f3a9c21/2:10-42");

        let oid = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2";
        let u3 = parse_epsilon_uri(&format!(
            "epsilon://ws/crates/epsilon-proto/src/card.rs?rev={oid}#L444-L455"
        ))
        .unwrap();
        assert_eq!(
            u3,
            EpsilonUri::Workspace {
                rel_path: "crates/epsilon-proto/src/card.rs".to_owned(),
                rev: Some(oid.to_owned()),
                anchor: Some(FileAnchor::LineRange {
                    start_line: 444,
                    end_line: 455,
                    start_col: None,
                    end_col: None,
                }),
            }
        );
        assert_eq!(
            u3.canonical_display_label(),
            "crates/epsilon-proto/src/card.rs:444-455"
        );
    }

    #[test]
    fn parse_epsilon_uri_rejects_malformed_and_unsafe_inputs() {
        for bad in [
            "https://example.com/a",
            "javascript:alert(1)",
            "epsilon://unknown/foo",
            "epsilon://artifact/",
            "epsilon://artifact/../evil",
            "epsilon://artifact/art_1/0",
            "epsilon://artifact/art_1/33",
            "epsilon://artifact/art_1/1/extra",
            "epsilon://artifact/art_1#L10?scope=sw-1",
            "epsilon://artifact/art_1?foo=bar",
            "epsilon://artifact/art_1?scope=sw-1&scope=sw-2",
            "epsilon://ws/../etc/passwd",
            "epsilon://ws/a%2Fb",
            "epsilon://ws/a%5Cb",
            "epsilon://ws/a%00b",
            "epsilon://ws/a%ZZb",
            "epsilon://ws/src/main.rs?rev=NOT_HEX",
            "epsilon://ws/src/main.rs#L0",
            "epsilon://ws/src/main.rs#L20-L10",
            "epsilon://ws/src/main.rs#bad",
        ] {
            assert!(
                parse_epsilon_uri(bad).is_err(),
                "expected URI '{bad}' to be rejected"
            );
        }
    }
}
