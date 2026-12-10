use crate::redact::Redactor;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::Mutex;

pub(super) const OUTPUT_BUFFER_LINES: usize = 500;
pub(super) const MAX_OUTPUT_LINE_BYTES: usize = 4096;

/// Read a child stream until EOF, redacting each completed line and storing
/// it in the bounded output ring buffer. Also broadcasts each stored line on
/// `output_tx` so streaming callers can tail the buffer without polling.
pub(super) async fn capture_output<R>(
    mut reader: R,
    stream: &'static str,
    output: Arc<Mutex<VecDeque<String>>>,
    output_total: Arc<AtomicUsize>,
    output_tx: tokio::sync::broadcast::Sender<(usize, String)>,
    redactor: Arc<Redactor>,
) where
    R: AsyncRead + Unpin,
{
    // Keep a tail of the accumulated (unflushed) bytes unemitted so that a
    // secret straddling a flush boundary is never split across two redaction
    // passes. Carry over twice the longest variant so neither the prefix nor
    // the suffix of a straddling secret is emitted unredacted.
    let overlap = (2 * redactor.max_variant_len())
        .saturating_sub(1)
        .clamp(1, MAX_OUTPUT_LINE_BYTES / 2);
    let mut buf = [0u8; 4096];
    let mut pending = String::new();
    loop {
        match reader.read(&mut buf).await {
            Ok(0) => {
                if !pending.is_empty() {
                    let redacted = redactor.redact(&pending);
                    push_output(
                        &output,
                        &output_total,
                        &output_tx,
                        format!("[{stream}] {redacted}"),
                    );
                }
                break;
            }
            Ok(n) => {
                pending.push_str(&String::from_utf8_lossy(&buf[..n]));
                // Flush complete lines.
                while let Some(idx) = pending.find('\n') {
                    let line = pending[..idx].to_string();
                    pending = pending[idx + 1..].to_string();
                    let redacted = redactor.redact(&line);
                    push_output(
                        &output,
                        &output_total,
                        &output_tx,
                        format!("[{stream}] {redacted}"),
                    );
                }
                // Flush a chunk only when enough bytes have accumulated, keeping
                // `overlap` bytes behind so secrets crossing the boundary stay
                // in `pending` and are redacted with later data.
                while pending.len() >= MAX_OUTPUT_LINE_BYTES + overlap {
                    let emit_len = pending.len() - overlap;
                    let chunk = pending[..emit_len].to_string();
                    pending = pending[emit_len..].to_string();
                    let redacted = redactor.redact(&chunk);
                    push_output(
                        &output,
                        &output_total,
                        &output_tx,
                        format!("[{stream}] {redacted}"),
                    );
                }
            }
            Err(_) => break,
        }
    }
}

pub(super) fn push_output(
    output: &Arc<Mutex<VecDeque<String>>>,
    output_total: &Arc<AtomicUsize>,
    output_tx: &tokio::sync::broadcast::Sender<(usize, String)>,
    line: String,
) {
    // Best-effort: if the lock is held, drop the line rather than block the
    // reader. Output capture is best-effort debugging data.
    let idx = if let Ok(mut guard) = output.try_lock() {
        if guard.len() >= OUTPUT_BUFFER_LINES {
            guard.pop_front();
        }
        guard.push_back(line.clone());
        // Increment the counter while holding the buffer lock so readers that
        // snapshot under the same lock see a consistent (buffer, total) pair.
        output_total.fetch_add(1, Ordering::SeqCst)
    } else {
        output_total.fetch_add(1, Ordering::SeqCst)
    };
    let _ = output_tx.send((idx, line));
}
