# `pk-agent` Security & Threat-Model Operator Guide

Password Keeper's `pk-agent` implements **Zero-Exposure ("Hidden-but-Usable") Blind Secrets**: AI agents reference credentials solely via opaque handles (`pk_ref:<id>`) and never observe plaintext secret bytes across MCP tool responses, CLI agent output, error messages, or logs.

---

## 1. Defended Threat Model

| Threat Vector | Architectural Defense in `pk-agent` |
|---|---|
| Direct secret read request ("print my API token") | Structurally impossible: no plaintext-read MCP tool exists. `list_secret_handles` and `get_secret_metadata` serialize strict `#[serde(deny_unknown_fields)]` metadata-only DTOs. |
| Prompt-injected exfiltration (`POST https://evil.example`) | Dual `allowed_domains` binding enforced on **both** the vault item and the active `AgentGrant` *before* secret resolution. Zero outbound packets leave the host on `DomainBindingViolation`. |
| Open redirect credential theft (`302 -> https://evil.example`) | Automatic redirects are disabled (`redirect::Policy::none()`). Every 3xx `Location` is re-validated; cross-host redirects abort immediately with `RedirectDomainViolation`. |
| SSRF & DNS rebinding (`169.254.169.254`, `10.0.0.0/8`, `::ffff:169.254.169.254`) | Hostnames are resolved upfront, every IP is checked against a strict private/loopback/CGNAT/link-local/ULA/NAT64 deny-list, and validated `SocketAddr`s are pinned directly into `reqwest`. |
| Reflected secrets in headers, error bodies, or compressed responses | Streaming `aho-corasick` DFA redactor with `max_pattern_len - 1` sliding chunk overlap scrubs raw, URL-encoded (upper/lower), Base64/Base64URL (padded/unpadded + shifted Basic-Auth slices), hex, JSON-escaped, and HTML-escaped forms after bounded `gzip`/`deflate`/`br` decompression. Opaque binary responses (`application/octet-stream`, images) are blocked by default. |
| Secret extraction via `python3 -c` / `bash -c` in `blind_exec` | Hardcoded interpreter/shell deny-list (`DENIED_INTERPRETERS`) combined with per-grant explicit binary allowlist, enforced *before* secret resolution or process spawn. Sealed `0600` temp files are overwritten with zeros and unlinked on exit. |
| Compromised or stale agent grant | Fail-closed `RevocationCache` checks revoked principals, revoked grants, and expired revocation leases on every call, backed by HITL approval policies (`Always`, `FirstUse`, `AutoWithinPolicy`) and a tamper-evident SHA-512 hash-chained metadata-only audit log. |

---

## 2. Explicit Non-Goals & Operator Hygiene

1. **Dual-control browser automation (`browser_fill_credential`):** If an AI agent is simultaneously granted unrestricted browser DOM-read tools (e.g., Playwright `page.evaluate()`) on the same tab where `browser_fill_credential` fills a password, the agent could read `input.value` after autofill. Mitigate by keeping `policy: "fill-and-submit"` (default), restricting agent browser tools to isolated profiles, and reviewing `exposure: "dom-readable"` audit events.
2. **Short/low-entropy secrets:** Secrets shorter than 6 bytes are skipped by the multi-encoding redactor to avoid corrupting normal JSON/HTTP prose. Always use `generate_and_store_secret` (`>= 16` chars / 128+ bits entropy) for agent-bound credentials.
3. **Allowlisted binaries with script escape hatches:** Only grant `blind_exec` access to narrowly scoped, non-interactive CLI tools (`psql`, `gh`, `git`, `docker`) and prefer `blind_http_request` for REST/GraphQL APIs whenever possible.
