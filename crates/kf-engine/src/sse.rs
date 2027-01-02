//! Reads a stream of server-sent events.

#[derive(Debug)]
pub struct SseEvent {
    pub event: String,
    pub data: String,
}

/// Incremental EventSource (SSE) parser that yields complete events as soon as their
/// terminating blank line arrives — without waiting for stream EOF (Job 18a).
/// Tracks `current_event_bytes` so endless SSE streams enforce size limits per event
/// rather than over the lifetime of the connection (Job 19b).
#[derive(Default)]
pub struct IncrementalSseParser {
    line_buf: Vec<u8>,
    event_name: Option<String>,
    data_lines: Vec<String>,
    last_was_cr: bool,
    current_event_bytes: usize,
}

impl IncrementalSseParser {
    pub fn open_event_bytes(&self) -> usize {
        self.current_event_bytes
    }

    pub fn feed(&mut self, chunk: &[u8], max_event_bytes: usize) -> Result<Vec<SseEvent>, usize> {
        let mut out = Vec::new();
        for &b in chunk {
            self.current_event_bytes = self.current_event_bytes.saturating_add(1);
            if self.current_event_bytes > max_event_bytes {
                return Err(max_event_bytes);
            }
            if self.last_was_cr {
                self.last_was_cr = false;
                if b == b'\n' {
                    continue;
                }
            }
            if b == b'\r' {
                self.last_was_cr = true;
                self.push_line(&mut out);
            } else if b == b'\n' {
                self.push_line(&mut out);
            } else {
                self.line_buf.push(b);
            }
        }
        Ok(out)
    }

    pub fn finish(mut self) -> Vec<SseEvent> {
        let mut out = Vec::new();
        if !self.line_buf.is_empty() {
            self.push_line(&mut out);
        }
        if !self.data_lines.is_empty() {
            out.push(SseEvent {
                event: self.event_name.take().unwrap_or_else(|| "message".to_string()),
                data: self.data_lines.join("\n"),
            });
            self.data_lines.clear();
        }
        self.current_event_bytes = 0;
        out
    }

    fn push_line(&mut self, out: &mut Vec<SseEvent>) {
        let line = String::from_utf8_lossy(&self.line_buf).into_owned();
        self.line_buf.clear();
        if line.is_empty() {
            self.current_event_bytes = 0;
            if !self.data_lines.is_empty() {
                out.push(SseEvent {
                    event: self.event_name.take().unwrap_or_else(|| "message".to_string()),
                    data: self.data_lines.join("\n"),
                });
                self.data_lines.clear();
            } else {
                self.event_name = None;
            }
            return;
        }
        if line.starts_with(':') {
            return;
        }
        let (field, raw_value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line.as_str(), ""),
        };
        match field {
            "event" => self.event_name = Some(raw_value.to_string()),
            "data" => self.data_lines.push(raw_value.to_string()),
            _ => {}
        }
    }
}
