//! Pure byte-chunk incremental Server-Sent Events (SSE) parser (PR-07, PR-08).

use epsilon_core::{CoreError, CoreResult};

/// One logical frame yielded by [`SseParser`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseFrame {
    /// A dispatched SSE event whose `data:` lines have been joined with `\n`.
    Event { event: Option<String>, data: String },
    /// Explicit `[DONE]` sentinel frame.
    Done,
}

/// Incremental, arbitrary-chunk-safe SSE parser handling mid-line, mid-UTF-8,
/// `\r\n` / `\n` / `\r` splits, multi-line `data:` events, comments, empty lines,
/// and `[DONE]` sentinels while failing closed on invalid UTF-8 (`PR-07`, `PR-08`).
#[derive(Debug, Default)]
pub struct SseParser {
    buffer: Vec<u8>,
    bom_checked: bool,
    event_type: Option<String>,
    data_lines: Vec<String>,
    saw_data: bool,
    done: bool,
}

impl SseParser {
    /// Construct an empty incremental SSE parser.
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed an arbitrary slice of bytes from the HTTP response body and return
    /// all complete [`SseFrame`]s parsed so far.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> CoreResult<Vec<SseFrame>> {
        if self.done || chunk.is_empty() {
            return Ok(Vec::new());
        }
        self.buffer.extend_from_slice(chunk);

        if !self.bom_checked {
            const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];
            if self.buffer.len() < UTF8_BOM.len() && UTF8_BOM.starts_with(&self.buffer) {
                return Ok(Vec::new());
            }
            self.bom_checked = true;
            if self.buffer.starts_with(&UTF8_BOM) {
                self.buffer.drain(..UTF8_BOM.len());
            }
        }

        let mut frames = Vec::new();
        self.drain_complete_lines(&mut frames)?;
        Ok(frames)
    }

    /// Signal EOF on the underlying byte stream, flushing any final line or
    /// buffered SSE event and failing closed on trailing invalid UTF-8 (`PR-08`).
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
        self.drain_complete_lines(&mut frames)?;

        if !self.done && !self.buffer.is_empty() {
            // A trailing standalone '\r' held back for CRLF lookahead terminates a line at EOF.
            let trailing_cr = self.buffer.last() == Some(&b'\r');
            let line_bytes = if trailing_cr {
                &self.buffer[..self.buffer.len() - 1]
            } else {
                &self.buffer[..]
            };
            let line = std::str::from_utf8(line_bytes).map_err(|err| {
                CoreError::Model(format!("invalid UTF-8 in Gemini SSE stream: {err}"))
            })?;
            let owned_line = line.to_owned();
            self.buffer.clear();
            self.process_line(&owned_line, &mut frames);
        }

        if !self.done && self.saw_data {
            self.dispatch_event(&mut frames);
        }

        Ok(frames)
    }

    fn drain_complete_lines(&mut self, frames: &mut Vec<SseFrame>) -> CoreResult<()> {
        while !self.done {
            let Some(pos) = self.buffer.iter().position(|&b| b == b'\n' || b == b'\r') else {
                break;
            };

            let consume_len = if self.buffer[pos] == b'\n' {
                pos + 1
            } else if pos + 1 == self.buffer.len() {
                // Wait for the next byte to distinguish "\r\n" from standalone "\r".
                break;
            } else if self.buffer[pos + 1] == b'\n' {
                pos + 2
            } else {
                pos + 1
            };

            let line = std::str::from_utf8(&self.buffer[..pos]).map_err(|err| {
                CoreError::Model(format!("invalid UTF-8 in Gemini SSE stream: {err}"))
            })?;
            let owned_line = line.to_owned();
            self.buffer.drain(..consume_len);
            self.process_line(&owned_line, frames);
        }
        Ok(())
    }

    fn process_line(&mut self, line: &str, frames: &mut Vec<SseFrame>) {
        if line.is_empty() {
            if self.saw_data {
                self.dispatch_event(frames);
            } else {
                self.event_type = None;
            }
            return;
        }

        // Comment line starting with ':' is ignored per WHATWG SSE spec.
        if line.starts_with(':') {
            return;
        }

        let (field, raw_value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };

        match field {
            "data" => {
                self.data_lines.push(raw_value.to_owned());
                self.saw_data = true;
            }
            "event" => {
                self.event_type = Some(raw_value.to_owned());
            }
            "id" | "retry" => {}
            _ => {}
        }
    }

    fn dispatch_event(&mut self, frames: &mut Vec<SseFrame>) {
        let data = self.data_lines.join("\n");
        let event = self.event_type.take();
        self.data_lines.clear();
        self.saw_data = false;

        if data.trim() == "[DONE]" {
            self.done = true;
            frames.push(SseFrame::Done);
        } else {
            frames.push(SseFrame::Event { event, data });
        }
    }
}
