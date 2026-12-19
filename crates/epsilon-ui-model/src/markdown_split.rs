//! Pure-Rust frozen-prefix streaming Markdown splitter (`ADR 0025`).
//!
//! Splits an in-progress assistant Markdown stream into immutable `frozen_blocks`
//! (closed paragraphs & closed fenced code blocks that render ONCE) plus a single
//! mutable `active_tail` (capped at `MAX_RICH_TAIL_BYTES = 8 KiB` so 60fps token
//! streaming never re-parses the entire message on every delta).

use serde::{Deserialize, Serialize};

/// Maximum active-tail byte size for rich Markdown parsing before falling back
/// to fast escaped monospace until the trailing block/fence closes.
pub const MAX_RICH_TAIL_BYTES: usize = 8 * 1024;

/// Result of splitting a streaming Markdown buffer into frozen blocks + mutable tail.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkdownSplit {
    pub frozen_blocks: Vec<String>,
    pub active_tail: String,
    pub active_tail_is_oversized: bool,
}

/// Deterministic incremental Markdown block boundary splitter.
#[derive(Debug, Clone, Default)]
pub struct StreamingMarkdownSplitter;

impl StreamingMarkdownSplitter {
    /// Split `input` into finalized `frozen_blocks` and a single trailing `active_tail`.
    pub fn split(input: &str) -> MarkdownSplit {
        if input.is_empty() {
            return MarkdownSplit::default();
        }

        let mut frozen_blocks = Vec::new();
        let mut current = String::new();
        let mut in_fence: Option<(char, usize)> = None;

        for segment in input.split_inclusive('\n') {
            let line = segment.trim_end_matches(['\r', '\n']);
            let trimmed = line.trim_start();

            if let Some((fc, flen)) = in_fence {
                current.push_str(segment);
                if is_closing_fence(trimmed, fc, flen) && segment.ends_with('\n') {
                    in_fence = None;
                    frozen_blocks.push(std::mem::take(&mut current));
                }
                continue;
            }

            if let Some((fc, flen)) = opening_fence(trimmed) {
                if !current.trim().is_empty() {
                    frozen_blocks.push(std::mem::take(&mut current));
                } else {
                    current.clear();
                }
                in_fence = Some((fc, flen));
                current.push_str(segment);
                continue;
            }

            if trimmed.is_empty() && segment.ends_with('\n') {
                if !current.trim().is_empty() {
                    frozen_blocks.push(std::mem::take(&mut current));
                } else {
                    current.clear();
                }
                continue;
            }

            current.push_str(segment);
        }

        let active_tail_is_oversized = current.len() > MAX_RICH_TAIL_BYTES;
        MarkdownSplit {
            frozen_blocks,
            active_tail: current,
            active_tail_is_oversized,
        }
    }
}

fn opening_fence(trimmed: &str) -> Option<(char, usize)> {
    let mut chars = trimmed.chars();
    let first = chars.next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let mut count = 1usize;
    for ch in chars {
        if ch == first {
            count += 1;
        } else {
            break;
        }
    }
    if count >= 3 {
        Some((first, count))
    } else {
        None
    }
}

fn is_closing_fence(trimmed: &str, fence_char: char, min_len: usize) -> bool {
    let mut count = 0usize;
    for ch in trimmed.chars() {
        if ch == fence_char {
            count += 1;
        } else if ch.is_ascii_whitespace() {
            return count >= min_len && trimmed[count..].trim().is_empty();
        } else {
            return false;
        }
    }
    count >= min_len
}
