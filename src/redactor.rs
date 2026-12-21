//! Streaming Multi-Encoding Secret Redactor (Task 3.1 `[MASTER-ONLY]`).
//!
//! Uses a linear-time `aho-corasick` DFA (`O(n)`, zero ReDoS risk) over every
//! active secret expanded across raw UTF-8, URL percent-encoding (upper & lower),
//! Base64 / Base64URL (padded & unpadded, plus 1-byte and 2-byte shifted inner
//! substrings to catch secrets embedded inside Basic-Auth `user:pass` payloads),
//! hex (upper & lower), JSON-escaped, and HTML-entity-escaped encodings.
//!
//! Maintains a rolling overlap buffer of `max_pattern_len - 1` bytes across
//! streaming chunks so an upstream server or subprocess cannot bypass redaction
//! by splitting a secret across TCP/pipe chunk boundaries.

use std::{
    collections::BTreeSet,
    io::{Read, Write},
};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use thiserror::Error;
use zeroize::Zeroizing;

/// Replacement token emitted in place of every matched raw or encoded secret.
pub const REDACTION_PLACEHOLDER: &str = "[REDACTED:pk_ref]";

/// Minimum byte length for non-sensitive secret redaction to prevent false positives
/// on tiny values while still covering all real passwords/tokens/keys.
pub const MIN_REDACT_LEN: usize = 6;

/// Maximum decompressed response size accepted by the redactor (16 MiB) to guard
/// against gzip/brotli decompression bombs.
pub const MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum RedactorError {
    #[error("failed to construct redaction automaton: {0}")]
    Build(String),

    #[error("failed to decompress upstream response ({encoding}): {reason}")]
    Decompression { encoding: String, reason: String },

    #[error("decompressed response exceeded {limit} bytes (possible compression bomb)")]
    DecompressionLimitExceeded { limit: usize },

    #[error("opaque binary content-type '{content_type}' is blocked by default")]
    OpaqueBinaryBlocked { content_type: String },
}

/// Allowed text/structured content types that can be safely scanned by the redactor.
pub fn ensure_scannable_content_type(content_type: Option<&str>) -> Result<(), RedactorError> {
    let Some(raw) = content_type else {
        return Ok(());
    };
    let mime = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if mime.is_empty() {
        return Ok(());
    }
    let allowed = mime.starts_with("text/")
        || mime == "application/json"
        || mime.ends_with("+json")
        || mime == "application/xml"
        || mime.ends_with("+xml")
        || mime == "application/x-www-form-urlencoded"
        || mime == "application/javascript"
        || mime == "application/graphql";
    if allowed {
        Ok(())
    } else {
        Err(RedactorError::OpaqueBinaryBlocked {
            content_type: raw.to_owned(),
        })
    }
}

/// Decompress `gzip`, `deflate`, or `br` response bytes with a strict output cap.
pub fn decompress_with_limit(
    content_encoding: Option<&str>,
    raw: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, RedactorError> {
    let Some(enc_raw) = content_encoding else {
        return Ok(raw.to_vec());
    };
    let enc = enc_raw.trim().to_ascii_lowercase();
    if enc.is_empty() || enc == "identity" {
        return Ok(raw.to_vec());
    }

    match enc.as_str() {
        "gzip" | "x-gzip" => read_bounded(GzDecoder::new(raw), "gzip", max_bytes),
        "deflate" => {
            // Try zlib-wrapped deflate first (RFC 1950), fall back to raw deflate (RFC 1951).
            read_bounded(ZlibDecoder::new(raw), "deflate", max_bytes)
                .or_else(|_| read_bounded(DeflateDecoder::new(raw), "deflate", max_bytes))
        }
        "br" => read_bounded(brotli::Decompressor::new(raw, 4096), "br", max_bytes),
        other => Err(RedactorError::Decompression {
            encoding: other.to_owned(),
            reason: "unsupported content-encoding".to_owned(),
        }),
    }
}

fn read_bounded<R: Read>(
    reader: R,
    encoding: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, RedactorError> {
    let mut limited = reader.take((max_bytes as u64).saturating_add(1));
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|err| RedactorError::Decompression {
            encoding: encoding.to_owned(),
            reason: err.to_string(),
        })?;
    if out.len() > max_bytes {
        return Err(RedactorError::DecompressionLimitExceeded { limit: max_bytes });
    }
    Ok(out)
}

/// Multi-encoding DFA redactor compiled per blind call over all resolved secrets.
pub struct MultiEncodingRedactor {
    automaton: Option<AhoCorasick>,
    max_pattern_len: usize,
}

impl MultiEncodingRedactor {
    /// Build a short-lived multi-encoding DFA covering every supplied secret value.
    pub fn from_secrets<S: AsRef<str>>(secrets: &[S]) -> Result<Self, RedactorError> {
        let mut patterns: BTreeSet<Vec<u8>> = BTreeSet::new();

        for secret in secrets {
            let s = secret.as_ref();
            if s.len() < MIN_REDACT_LEN {
                continue;
            }
            expand_secret_variants(s, &mut patterns);
        }

        if patterns.is_empty() {
            return Ok(Self {
                automaton: None,
                max_pattern_len: 0,
            });
        }

        let max_pattern_len = patterns.iter().map(Vec::len).max().unwrap_or(0);
        // Zeroize intermediate pattern list after building the DFA.
        let pattern_vec: Vec<Zeroizing<Vec<u8>>> =
            patterns.into_iter().map(Zeroizing::new).collect();
        let slices: Vec<&[u8]> = pattern_vec.iter().map(|p| p.as_slice()).collect();

        let automaton = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&slices)
            .map_err(|err| RedactorError::Build(err.to_string()))?;

        Ok(Self {
            automaton: Some(automaton),
            max_pattern_len,
        })
    }

    /// Redact a complete in-memory byte slice, returning `(redacted_bytes, redaction_count)`.
    pub fn redact_bytes(&self, input: &[u8]) -> (Vec<u8>, usize) {
        let Some(ac) = &self.automaton else {
            return (input.to_vec(), 0);
        };

        let mut out = Vec::with_capacity(input.len());
        let mut last_end = 0usize;
        let mut count = 0usize;

        for mat in ac.find_iter(input) {
            out.extend_from_slice(&input[last_end..mat.start()]);
            out.extend_from_slice(REDACTION_PLACEHOLDER.as_bytes());
            last_end = mat.end();
            count = count.saturating_add(1);
        }
        out.extend_from_slice(&input[last_end..]);
        (out, count)
    }

    /// Redact a UTF-8 string (headers, error strings, text bodies).
    pub fn redact_str(&self, input: &str) -> (String, usize) {
        let (bytes, count) = self.redact_bytes(input.as_bytes());
        (String::from_utf8_lossy(&bytes).into_owned(), count)
    }

    /// Create a stateful streaming redactor preserving a `max_pattern_len - 1` rolling
    /// tail across arbitrary chunk boundaries (including 1-byte TCP chunks).
    pub fn stream_writer<'a, W: Write>(&'a self, sink: W) -> StreamingRedactor<'a, W> {
        StreamingRedactor {
            redactor: self,
            sink,
            tail: Vec::new(),
            redaction_count: 0,
        }
    }
}

/// Stateful streaming redactor with sliding chunk-boundary overlap.
pub struct StreamingRedactor<'a, W: Write> {
    redactor: &'a MultiEncodingRedactor,
    sink: W,
    tail: Vec<u8>,
    redaction_count: usize,
}

impl<'a, W: Write> StreamingRedactor<'a, W> {
    /// Feed the next arbitrary-sized chunk from a stream (e.g., 1 byte, 4 KiB, etc.).
    pub fn write_chunk(&mut self, chunk: &[u8]) -> std::io::Result<()> {
        if chunk.is_empty() {
            return Ok(());
        }
        let Some(ac) = &self.redactor.automaton else {
            return self.sink.write_all(chunk);
        };

        self.tail.extend_from_slice(chunk);
        let overlap = self.redactor.max_pattern_len.saturating_sub(1);
        if self.tail.len() <= overlap {
            return Ok(());
        }

        // We can safely emit bytes up to `safe_end` unless a match spans into or ends
        // inside the final `overlap` bytes.
        let safe_end = self.tail.len() - overlap;
        let mut cursor = 0usize;

        for mat in ac.find_iter(&self.tail) {
            if mat.end() <= safe_end {
                // Match is completely inside the safe region; emit immediately.
                self.sink.write_all(&self.tail[cursor..mat.start()])?;
                self.sink.write_all(REDACTION_PLACEHOLDER.as_bytes())?;
                cursor = mat.end();
                self.redaction_count = self.redaction_count.saturating_add(1);
            } else if mat.start() < safe_end {
                // Match starts in safe region and extends into the overlap tail:
                // emit everything before `mat.start()` and hold from `mat.start()` onward
                // so a longer match across the next chunk can still win (LeftmostLongest).
                self.sink.write_all(&self.tail[cursor..mat.start()])?;
                cursor = mat.start();
                break;
            } else {
                break;
            }
        }

        if cursor < safe_end {
            // Emit any remaining guaranteed-safe prefix not covered by a pending overlap match.
            let has_match_at_cursor = ac
                .find_iter(&self.tail[cursor..])
                .next()
                .is_some_and(|m| cursor + m.start() < safe_end);
            if !has_match_at_cursor {
                self.sink.write_all(&self.tail[cursor..safe_end])?;
                cursor = safe_end;
            }
        }

        if cursor > 0 {
            self.tail.drain(..cursor);
        }
        Ok(())
    }

    /// Flush the remaining overlap tail at EOF and return `(sink, total_redactions)`.
    pub fn finish(mut self) -> std::io::Result<(W, usize)> {
        if !self.tail.is_empty() {
            let (redacted, count) = self.redactor.redact_bytes(&self.tail);
            self.sink.write_all(&redacted)?;
            self.redaction_count = self.redaction_count.saturating_add(count);
            self.tail.clear();
        }
        self.sink.flush()?;
        Ok((self.sink, self.redaction_count))
    }
}

/// Expand a single secret into all required encoding variants.
fn expand_secret_variants(secret: &str, patterns: &mut BTreeSet<Vec<u8>>) {
    let raw = secret.as_bytes();
    insert_pattern(patterns, raw.to_vec());

    // 1. URL percent-encoding (strict RFC 3986 unreserved set, both upper and lower hex)
    //    plus full percent-encoding of every byte.
    let (url_upper, url_lower) = url_encode_variants(raw);
    insert_pattern(patterns, url_upper);
    insert_pattern(patterns, url_lower);
    let (all_pct_upper, all_pct_lower) = percent_encode_all(raw);
    insert_pattern(patterns, all_pct_upper);
    insert_pattern(patterns, all_pct_lower);

    // 2. Base64 (standard & URL-safe, padded & unpadded)
    insert_pattern(patterns, STANDARD.encode(raw).into_bytes());
    insert_pattern(patterns, STANDARD_NO_PAD.encode(raw).into_bytes());
    insert_pattern(patterns, URL_SAFE.encode(raw).into_bytes());
    insert_pattern(patterns, URL_SAFE_NO_PAD.encode(raw).into_bytes());

    // 3. Shifted 1-byte and 2-byte Base64 inner slices (catches secrets embedded inside
    //    `Authorization: Basic base64("user:secret")` regardless of `username.len() % 3`!).
    add_shifted_base64_slices(raw, patterns);

    // 4. Hex (lowercase & uppercase)
    insert_pattern(patterns, hex::encode(raw).into_bytes());
    insert_pattern(patterns, hex::encode_upper(raw).into_bytes());

    // 5. JSON string-escaped (without outer quotes)
    if let Ok(json_quoted) = serde_json::to_string(secret)
        && json_quoted.len() >= 2
    {
        insert_pattern(
            patterns,
            json_quoted.as_bytes()[1..json_quoted.len() - 1].to_vec(),
        );
    }

    // 6. HTML entity-escaped form
    insert_pattern(patterns, html_escape(secret).into_bytes());
}

fn insert_pattern(patterns: &mut BTreeSet<Vec<u8>>, bytes: Vec<u8>) {
    if bytes.len() >= MIN_REDACT_LEN {
        patterns.insert(bytes);
    }
}

fn add_shifted_base64_slices(raw: &[u8], patterns: &mut BTreeSet<Vec<u8>>) {
    // For offset in 0..3, prepend `offset` dummy bytes and strip the first partial Base64
    // quantum (which depends on the dummy bytes) and the final partial quantum (which depends
    // on trailing bytes/padding). The invariant core matches anywhere inside any Base64 stream!
    for offset in 1usize..=2 {
        let mut padded = Vec::with_capacity(offset + raw.len() + 2);
        padded.resize(offset, b'A');
        padded.extend_from_slice(raw);
        let skip_chars = 4; // First 3 input bytes = 4 base64 chars depend on prefix.
        let full_triplets_end = ((offset + raw.len()) / 3) * 4;
        if full_triplets_end > skip_chars + MIN_REDACT_LEN {
            for eng in [&STANDARD, &URL_SAFE] {
                let encoded = eng.encode(&padded);
                if encoded.len() >= full_triplets_end {
                    let core = &encoded.as_bytes()[skip_chars..full_triplets_end];
                    insert_pattern(patterns, core.to_vec());
                }
            }
        }
    }
}

fn url_encode_variants(raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut upper = Vec::with_capacity(raw.len() * 3);
    let mut lower = Vec::with_capacity(raw.len() * 3);
    for &b in raw {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            upper.push(b);
            lower.push(b);
        } else {
            upper.extend_from_slice(format!("%{b:02X}").as_bytes());
            lower.extend_from_slice(format!("%{b:02x}").as_bytes());
        }
    }
    (upper, lower)
}

fn percent_encode_all(raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut upper = Vec::with_capacity(raw.len() * 3);
    let mut lower = Vec::with_capacity(raw.len() * 3);
    for &b in raw {
        upper.extend_from_slice(format!("%{b:02X}").as_bytes());
        lower.extend_from_slice(format!("%{b:02x}").as_bytes());
    }
    (upper, lower)
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}
