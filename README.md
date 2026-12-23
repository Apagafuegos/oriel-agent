# `pk-agent` — Password Keeper Zero-Exposure Blind Secrets CLI & MCP Server

Standalone Rust CLI (`pk`) and Model Context Protocol (MCP) server implementing Password Keeper's **Zero-Exposure ("Hidden-but-Usable") Blind Secret Architecture**.

## Core Security Guarantees

- **Opaque Secret Handles (`pk_ref:<id>`):** MCP tools expose strictly non-secret metadata (`list_secret_handles`, `get_secret_metadata`) — no plaintext secret retrieval tool exists in agent mode.
- **Blind Secret & SSH Key Generation (`generate_and_store_secret`):** Generates strong passwords, passphrases, API tokens, and Ed25519 SSH keypairs inside the trusted vault boundary, returning only the `pk_ref` handle (plus OpenSSH public key & SHA-256 fingerprint).
- **Domain-Bound Blind HTTP Proxy (`blind_http_request`):** Enforces `https://`, dual `allowed_domains` binding (vault item + `AgentGrant`), DNS-pinned SSRF private/metadata IP blocking, cross-host redirect blocking (`RedirectDomainViolation`), and zeroized secret lifecycle.
- **Streaming Multi-Encoding Redactor:** Linear-time `aho-corasick` DFA scrubbing raw, URL-encoded, Base64/Base64URL (including shifted Basic-Auth slices), hex, JSON-escaped, and HTML-escaped forms across arbitrary chunk boundaries and `gzip`/`deflate`/`br` compression, blocking opaque binary responses by default.
- **Allowlisted Blind Subprocess Runner (`blind_exec`):** Hardcoded interpreter/shell deny-list (`sh`, `bash`, `python`, `node`, `curl`, etc.), per-grant binary allowlist, sealed `0600` temp-file injection zeroized & unlinked on exit, and concurrent streaming `stdout`/`stderr` redaction.
- **Blind Browser Fill (`browser_fill_credential`):** Origin-validated dispatch adhering to CR-5 (`filled_field_kinds`, `exposure: "dom-readable"`).
- **Scoped Policy, Instant GRL Revocation & SHA-512 Audit Chain:** Fail-closed on expired revocation lease, HITL approval broker hooks, and tamper-evident metadata-only audit trail.

## Quick Verification

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo run -- --help
cargo run -- tools
```

## License

[MIT](LICENSE). Parts by others keep their own licenses.
