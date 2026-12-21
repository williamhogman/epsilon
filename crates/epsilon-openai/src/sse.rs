//! Pure byte-chunk incremental Server-Sent Events (SSE) parser (`[D46]`, `PR-08`).

use epsilon_core::{CoreError, CoreResult};

/// Default maximum permitted byte size for a single SSE line or accumulated SSE event
/// payload (`16 MiB`, `PR-08`).
pub const MAX_SSE_EVENT_BYTES: usize = 16 * 1024 * 1024;

/// One logical frame yielded by [`SseParser`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseFrame {
    /// A dispatched SSE event whose `data:` lines have been joined with `\n`.
    Event { event: Option<String>, data: String },
    /// An SSE `:` keepalive/diagnostic comment frame (payload after leading `:`).
    Comment(String),
    /// Explicit `[DONE]` sentinel frame.
    Done,
}

/// Incremental, arbitrary-chunk-safe SSE parser handling mid-line, mid-UTF-8,
/// `\r\n` / `\n` / `\r` splits, UTF-8 BOM, multi-line `data:` events, `event:` headers,
/// comments, empty lines, and `[DONE]` sentinels while bounding pending line and event
/// buffers and failing closed on oversized input or invalid UTF-8 (`PR-08`).
#[derive(Debug)]
pub struct SseParser {
    buffer: Vec<u8>,
    max_event_bytes: usize,
    bom_checked: bool,
    event_type: Option<String>,
    data_lines: Vec<String>,
    data_bytes: usize,
    saw_data: bool,
    done: bool,
}

impl Default for SseParser {
    fn default() -> Self {
        Self::with_max_event_bytes(MAX_SSE_EVENT_BYTES)
    }
}

impl SseParser {
    /// Construct an empty incremental SSE parser with the default [`MAX_SSE_EVENT_BYTES`] bound.
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct an empty incremental SSE parser with a custom maximum byte bound applied to
    /// both pending line buffers and accumulated multi-line `data:` payloads (`PR-08`).
    pub fn with_max_event_bytes(max_event_bytes: usize) -> Self {
        Self {
            buffer: Vec::new(),
            max_event_bytes,
            bom_checked: false,
            event_type: None,
            data_lines: Vec::new(),
            data_bytes: 0,
            saw_data: false,
            done: false,
        }
    }

    /// Configured maximum byte size for a single line or accumulated event `data:` payload.
    pub fn max_event_bytes(&self) -> usize {
        self.max_event_bytes
    }

    /// Return `true` when the parser holds buffered bytes or fields belonging to an in-progress
    /// SSE event (as opposed to blank-line keepalives, split `:` comments, or an incomplete
    /// leading UTF-8 BOM).
    pub fn has_pending_event_data(&self) -> bool {
        if self.done {
            return false;
        }
        self.saw_data
            || self.event_type.is_some()
            || (self.bom_checked
                && !self.buffer.is_empty()
                && !self.buffer.starts_with(b":")
                && self.buffer != b"\r")
    }

    /// Feed an arbitrary slice of bytes from the HTTP response body and return
    /// all complete [`SseFrame`]s parsed so far.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> CoreResult<Vec<SseFrame>> {
        if self.done || chunk.is_empty() {
            return Ok(Vec::new());
        }

        let mut remaining = chunk;
        let mut frames = Vec::new();

        if !self.bom_checked {
            const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];
            if self.buffer.is_empty() && remaining.len() >= UTF8_BOM.len() {
                self.bom_checked = true;
                if remaining.starts_with(&UTF8_BOM) {
                    remaining = &remaining[UTF8_BOM.len()..];
                }
            } else {
                let needed = UTF8_BOM.len().saturating_sub(self.buffer.len());
                let take = remaining.len().min(needed);
                self.buffer.extend_from_slice(&remaining[..take]);
                remaining = &remaining[take..];

                if self.buffer.len() < UTF8_BOM.len() && UTF8_BOM.starts_with(&self.buffer) {
                    return Ok(Vec::new());
                }
                self.bom_checked = true;
                if self.buffer.starts_with(&UTF8_BOM) {
                    self.buffer.drain(..UTF8_BOM.len());
                } else {
                    self.drain_buffered_lines(&mut frames)?;
                }
            }
        }

        while !self.done && !remaining.is_empty() {
            if self.buffer.last() == Some(&b'\r') {
                if remaining[0] == b'\n' {
                    remaining = &remaining[1..];
                }
                let line_len = self.buffer.len() - 1;
                if line_len > self.max_event_bytes {
                    self.buffer.clear();
                    return Err(self.line_too_large_error());
                }
                let owned_line = std::str::from_utf8(&self.buffer[..line_len])
                    .map_err(|err| {
                        CoreError::Model(format!("invalid UTF-8 in OpenAI SSE stream: {err}"))
                    })?
                    .to_owned();
                self.buffer.clear();
                self.process_line(&owned_line, &mut frames)?;
                continue;
            }

            if let Some(pos) = remaining.iter().position(|&b| b == b'\n' || b == b'\r') {
                let line_len = self.buffer.len().saturating_add(pos);
                if line_len > self.max_event_bytes {
                    return Err(self.line_too_large_error());
                }

                if remaining[pos] == b'\r' && pos + 1 == remaining.len() {
                    self.buffer.extend_from_slice(remaining);
                    break;
                }

                let consume_len =
                    if remaining[pos] == b'\r' && remaining.get(pos + 1) == Some(&b'\n') {
                        pos + 2
                    } else {
                        pos + 1
                    };

                if self.buffer.is_empty() {
                    let line = std::str::from_utf8(&remaining[..pos]).map_err(|err| {
                        CoreError::Model(format!("invalid UTF-8 in OpenAI SSE stream: {err}"))
                    })?;
                    self.process_line(line, &mut frames)?;
                } else {
                    self.buffer.extend_from_slice(&remaining[..pos]);
                    let owned_line = std::str::from_utf8(&self.buffer)
                        .map_err(|err| {
                            CoreError::Model(format!("invalid UTF-8 in OpenAI SSE stream: {err}"))
                        })?
                        .to_owned();
                    self.buffer.clear();
                    self.process_line(&owned_line, &mut frames)?;
                }

                remaining = &remaining[consume_len..];
            } else {
                let next_len = self.buffer.len().saturating_add(remaining.len());
                if next_len > self.max_event_bytes {
                    return Err(self.line_too_large_error());
                }
                self.buffer.extend_from_slice(remaining);
                break;
            }
        }

        Ok(frames)
    }

    /// Signal EOF on the underlying byte stream, flushing any final line or
    /// buffered SSE event and failing closed on oversized data or trailing invalid UTF-8 (`PR-08`).
    pub fn finish(&mut self) -> CoreResult<Vec<SseFrame>> {
        if self.done {
            return Ok(Vec::new());
        }

        if !self.bom_checked {
            self.bom_checked = true;
            if self.buffer.starts_with(&[0xEF, 0xBB, 0xBF]) {
                self.buffer.drain(..3);
            }
        }

        let mut frames = Vec::new();
        self.drain_buffered_lines(&mut frames)?;

        if !self.done && !self.buffer.is_empty() {
            let trailing_cr = self.buffer.last() == Some(&b'\r');
            let line_bytes = if trailing_cr {
                &self.buffer[..self.buffer.len() - 1]
            } else {
                &self.buffer[..]
            };
            if line_bytes.len() > self.max_event_bytes {
                self.buffer.clear();
                return Err(self.line_too_large_error());
            }
            let owned_line = std::str::from_utf8(line_bytes)
                .map_err(|err| {
                    CoreError::Model(format!("invalid UTF-8 in OpenAI SSE stream: {err}"))
                })?
                .to_owned();
            self.buffer.clear();
            self.process_line(&owned_line, &mut frames)?;
        }

        if !self.done && self.saw_data {
            self.dispatch_event(&mut frames);
        }

        Ok(frames)
    }

    fn line_too_large_error(&self) -> CoreError {
        CoreError::Model(format!(
            "OpenAI SSE line exceeds maximum size of {} bytes",
            self.max_event_bytes
        ))
    }

    fn drain_buffered_lines(&mut self, frames: &mut Vec<SseFrame>) -> CoreResult<()> {
        while !self.done {
            let Some(pos) = self.buffer.iter().position(|&b| b == b'\n' || b == b'\r') else {
                break;
            };

            let consume_len = if self.buffer[pos] == b'\n' {
                pos + 1
            } else if pos + 1 == self.buffer.len() {
                break;
            } else if self.buffer[pos + 1] == b'\n' {
                pos + 2
            } else {
                pos + 1
            };

            if pos > self.max_event_bytes {
                self.buffer.clear();
                return Err(self.line_too_large_error());
            }

            let owned_line = std::str::from_utf8(&self.buffer[..pos])
                .map_err(|err| {
                    CoreError::Model(format!("invalid UTF-8 in OpenAI SSE stream: {err}"))
                })?
                .to_owned();
            self.buffer.drain(..consume_len);
            self.process_line(&owned_line, frames)?;
        }

        if !self.done {
            let pending_len = if self.buffer.last() == Some(&b'\r') {
                self.buffer.len() - 1
            } else {
                self.buffer.len()
            };
            if pending_len > self.max_event_bytes {
                self.buffer.clear();
                return Err(self.line_too_large_error());
            }
        }

        Ok(())
    }

    fn process_line(&mut self, line: &str, frames: &mut Vec<SseFrame>) -> CoreResult<()> {
        if line.is_empty() {
            if self.saw_data {
                self.dispatch_event(frames);
            } else {
                self.event_type = None;
            }
            return Ok(());
        }

        if let Some(comment) = line.strip_prefix(':') {
            let text = comment.strip_prefix(' ').unwrap_or(comment);
            frames.push(SseFrame::Comment(text.to_owned()));
            return Ok(());
        }

        let (field, raw_value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };

        match field {
            "data" => {
                let sep = usize::from(!self.data_lines.is_empty());
                let next_bytes = self
                    .data_bytes
                    .saturating_add(sep)
                    .saturating_add(raw_value.len());
                if next_bytes > self.max_event_bytes {
                    return Err(CoreError::Model(format!(
                        "OpenAI SSE event data exceeds maximum size of {} bytes",
                        self.max_event_bytes
                    )));
                }
                self.data_bytes = next_bytes;
                self.data_lines.push(raw_value.to_owned());
                self.saw_data = true;
            }
            "event" => {
                self.event_type = Some(raw_value.to_owned());
            }
            "id" | "retry" => {}
            _ => {}
        }

        Ok(())
    }

    fn dispatch_event(&mut self, frames: &mut Vec<SseFrame>) {
        let data = self.data_lines.join("\n");
        let event = self.event_type.take();
        self.data_lines.clear();
        self.data_bytes = 0;
        self.saw_data = false;

        if data.trim() == "[DONE]" {
            self.done = true;
            frames.push(SseFrame::Done);
        } else {
            frames.push(SseFrame::Event { event, data });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_unterminated_line_fails_closed_without_unbounded_allocation() {
        let mut parser = SseParser::with_max_event_bytes(32);

        // Single chunk exceeding the bound without any newline fails before extending buffer.
        let huge = vec![b'a'; 64];
        let err = parser.push_bytes(&huge).unwrap_err();
        assert!(
            matches!(err, CoreError::Model(ref m) if m.contains("exceeds maximum size")),
            "expected size limit error, got {err:?}"
        );
        assert_eq!(parser.buffer.len(), 0);

        // Incremental chunks crossing the bound fail before exceeding max_event_bytes.
        let mut inc_parser = SseParser::with_max_event_bytes(32);
        assert!(
            inc_parser
                .push_bytes(&[b'b'; 20])
                .expect("20 <= 32")
                .is_empty()
        );
        assert_eq!(inc_parser.buffer.len(), 20);
        let err2 = inc_parser.push_bytes(&[b'b'; 13]).unwrap_err();
        assert!(
            matches!(err2, CoreError::Model(ref m) if m.contains("exceeds maximum size")),
            "expected incremental size limit error, got {err2:?}"
        );
        assert!(inc_parser.buffer.len() <= 32);
    }

    #[test]
    fn oversized_multiline_data_event_fails_closed_without_unbounded_allocation() {
        let mut parser = SseParser::with_max_event_bytes(32);
        // Each line is short (<= 32 bytes), but accumulated data_lines cross 32 bytes.
        // Line 1: "0123456789" (10 bytes)
        // Line 2: "0123456789" (+1 sep + 10 = 21 bytes)
        // Line 3: "0123456789" (+1 sep + 10 = 32 bytes, exact limit)
        assert!(
            parser
                .push_bytes(b"data: 0123456789\ndata: 0123456789\ndata: 0123456789\n")
                .expect("32 bytes fits exact bound")
                .is_empty()
        );
        assert_eq!(parser.data_bytes, 32);

        // One more data line (even empty, because of the '\n' join separator) crosses 32 bytes.
        let err = parser.push_bytes(b"data: x\n").unwrap_err();
        assert!(
            matches!(err, CoreError::Model(ref m) if m.contains("event data exceeds maximum size")),
            "expected event data size error, got {err:?}"
        );
        assert_eq!(parser.data_bytes, 32);
        assert_eq!(parser.data_lines.len(), 3);
    }

    #[test]
    fn large_multi_event_chunk_with_small_individual_events_succeeds() {
        let mut parser = SseParser::with_max_event_bytes(32);
        let chunk = b"data: evt-1\n\ndata: evt-2\n\ndata: evt-3\n\ndata: evt-4\n\n";
        assert!(chunk.len() > 32);
        let frames = parser.push_bytes(chunk).expect("small events fit bound");
        assert_eq!(
            frames,
            vec![
                SseFrame::Event {
                    event: None,
                    data: "evt-1".to_owned(),
                },
                SseFrame::Event {
                    event: None,
                    data: "evt-2".to_owned(),
                },
                SseFrame::Event {
                    event: None,
                    data: "evt-3".to_owned(),
                },
                SseFrame::Event {
                    event: None,
                    data: "evt-4".to_owned(),
                },
            ]
        );
    }

    #[test]
    fn comment_lines_emit_sse_comment_frames_for_liveness_tracking() {
        let mut parser = SseParser::new();
        let frames = parser
            .push_bytes(b": keepalive\r\n:ping\ndata: {\"ok\":true}\n\n")
            .expect("parse comments and event");
        assert_eq!(
            frames,
            vec![
                SseFrame::Comment("keepalive".to_owned()),
                SseFrame::Comment("ping".to_owned()),
                SseFrame::Event {
                    event: None,
                    data: "{\"ok\":true}".to_owned(),
                },
            ]
        );
    }
}
