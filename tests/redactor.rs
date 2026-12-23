//! Exhaustive tests for the Streaming Multi-Encoding Redactor (Task 3.1).

use std::io::Write;

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD},
};
use flate2::{
    Compression,
    write::{DeflateEncoder, GzEncoder},
};
use oriel_agent::redactor::{
    MAX_DECOMPRESSED_BYTES, MultiEncodingRedactor, REDACTION_PLACEHOLDER, RedactorError,
    decompress_with_limit, ensure_scannable_content_type,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[test]
fn redacts_raw_url_base64_shifted_basic_hex_json_and_html_variants() -> TestResult {
    let secret = "ghp_S3cr3t&Token+With/Chars<\"'>=99!";
    let redactor = MultiEncodingRedactor::from_secrets(&[secret])?;

    let b64_std = STANDARD.encode(secret.as_bytes());
    let b64_nopad = STANDARD_NO_PAD.encode(secret.as_bytes());
    let b64_url = URL_SAFE_NO_PAD.encode(secret.as_bytes());
    let hex_lo = hex::encode(secret.as_bytes());
    let hex_hi = hex::encode_upper(secret.as_bytes());
    // Basic Auth `user:secret` at all 3 prefix lengths mod 3 (shifts 0, 1, 2)!
    let basic_shift_0 = STANDARD.encode(format!("abc:{secret}").as_bytes()); // "abc:" = 4 bytes (offset 1)
    let basic_shift_1 = STANDARD.encode(format!("ab:{secret}").as_bytes()); // "ab:" = 3 bytes (offset 0)
    let basic_shift_2 = STANDARD.encode(format!("abcd:{secret}").as_bytes()); // "abcd:" = 5 bytes (offset 2)
    let json_escaped = serde_json::to_string(secret)?;
    let html_escaped = "ghp_S3cr3t&amp;Token+With/Chars&lt;&quot;&#x27;&gt;=99!";
    let url_encoded = "ghp_S3cr3t%26Token%2BWith%2FChars%3C%22%27%3E%3D99%21";
    let url_encoded_lower = "ghp_S3cr3t%26Token%2bWith%2fChars%3c%22%27%3e%3d99%21";

    let payload = format!(
        "raw={secret}\n\
         b64={b64_std}\n\
         b64np={b64_nopad}\n\
         b64u={b64_url}\n\
         hexlo={hex_lo}\n\
         hexhi={hex_hi}\n\
         basic0={basic_shift_0}\n\
         basic1={basic_shift_1}\n\
         basic2={basic_shift_2}\n\
         json={json_escaped}\n\
         html={html_escaped}\n\
         url={url_encoded}\n\
         urllo={url_encoded_lower}\n"
    );

    let (scrubbed, count) = redactor.redact_str(&payload);
    assert!(count >= 13, "expected >=13 redactions, got {count}");
    assert!(!scrubbed.contains(secret));
    assert!(!scrubbed.contains(&b64_std));
    assert!(!scrubbed.contains(&b64_nopad));
    assert!(!scrubbed.contains(&b64_url));
    assert!(!scrubbed.contains(&hex_lo));
    assert!(!scrubbed.contains(&hex_hi));
    assert!(!scrubbed.contains(&basic_shift_0));
    assert!(!scrubbed.contains(&basic_shift_1));
    assert!(!scrubbed.contains(&basic_shift_2));
    assert!(!scrubbed.contains(html_escaped));
    assert!(!scrubbed.contains(url_encoded));
    assert!(!scrubbed.contains(url_encoded_lower));
    assert!(scrubbed.contains(REDACTION_PLACEHOLDER));

    Ok(())
}

#[test]
fn streaming_redactor_catches_secrets_split_across_one_byte_chunks() -> TestResult {
    let secret = "sk_live_0123456789abcdefXYZ";
    let redactor = MultiEncodingRedactor::from_secrets(&[secret])?;
    let b64 = STANDARD.encode(secret.as_bytes());
    let input = format!("prefix-{secret}-mid-{b64}-suffix");

    // Feed ONE BYTE AT A TIME to prove sliding overlap window never misses boundary splits.
    let mut streamer = redactor.stream_writer(Vec::new());
    for byte in input.as_bytes() {
        streamer.write_chunk(&[*byte])?;
    }
    let (out_bytes, count) = streamer.finish()?;
    let out = String::from_utf8(out_bytes)?;

    assert_eq!(count, 2);
    assert_eq!(
        out,
        format!("prefix-{REDACTION_PLACEHOLDER}-mid-{REDACTION_PLACEHOLDER}-suffix")
    );
    Ok(())
}

#[test]
fn decompresses_gzip_deflate_brotli_and_blocks_opaque_binary_and_bombs() -> TestResult {
    let secret = "pk_super_secret_token_987654321";
    let redactor = MultiEncodingRedactor::from_secrets(&[secret])?;
    let plain = format!(r#"{{"echo":"{secret}"}}"#);

    // 1. gzip
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(plain.as_bytes())?;
    let gz_bytes = gz.finish()?;
    let dec_gz = decompress_with_limit(Some("gzip"), &gz_bytes, MAX_DECOMPRESSED_BYTES)?;
    let (scrub_gz, c1) = redactor.redact_bytes(&dec_gz);
    assert_eq!(c1, 1);
    assert!(!String::from_utf8_lossy(&scrub_gz).contains(secret));

    // 2. deflate
    let mut def = DeflateEncoder::new(Vec::new(), Compression::default());
    def.write_all(plain.as_bytes())?;
    let def_bytes = def.finish()?;
    let dec_def = decompress_with_limit(Some("deflate"), &def_bytes, MAX_DECOMPRESSED_BYTES)?;
    let (scrub_def, c2) = redactor.redact_bytes(&dec_def);
    assert_eq!(c2, 1);
    assert!(!String::from_utf8_lossy(&scrub_def).contains(secret));

    // 3. brotli
    let mut br_bytes = Vec::new();
    {
        let mut br = brotli::CompressorWriter::new(&mut br_bytes, 4096, 4, 22);
        br.write_all(plain.as_bytes())?;
    }
    let dec_br = decompress_with_limit(Some("br"), &br_bytes, MAX_DECOMPRESSED_BYTES)?;
    let (scrub_br, c3) = redactor.redact_bytes(&dec_br);
    assert_eq!(c3, 1);
    assert!(!String::from_utf8_lossy(&scrub_br).contains(secret));

    // 4. Decompression bomb limit enforced.
    let bomb_err = decompress_with_limit(Some("gzip"), &gz_bytes, 8);
    assert!(matches!(
        bomb_err,
        Err(RedactorError::DecompressionLimitExceeded { limit: 8 })
    ));

    // 5. Opaque binary content types blocked; JSON/text allowed.
    assert!(ensure_scannable_content_type(Some("application/json; charset=utf-8")).is_ok());
    assert!(ensure_scannable_content_type(Some("text/plain")).is_ok());
    assert!(matches!(
        ensure_scannable_content_type(Some("application/octet-stream")),
        Err(RedactorError::OpaqueBinaryBlocked { .. })
    ));
    assert!(matches!(
        ensure_scannable_content_type(Some("image/png")),
        Err(RedactorError::OpaqueBinaryBlocked { .. })
    ));

    Ok(())
}
