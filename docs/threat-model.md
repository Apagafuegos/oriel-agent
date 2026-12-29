# `oriel-agent` Security & Threat-Model Operator Guide

Oriel's `oriel-agent` implements **Zero-Exposure Blind Secrets**: AI agents on an untrusted machine see only 128-bit per-run placeholders (`ghp_…`, `oriel_ph_…`) and opaque handles (`pk_ref:<ulid>`). Real secrets remain exclusively at the trusted holder (`oriel-desktop`, `oriel-mobile-android` fallback, or a kernel-isolated `oriel-broker`).

---

## 1. Defended Threat Model

| Threat Vector | Architectural Defense |
|---|---|
| Direct secret read request ("print my API token") | Structurally impossible: no plaintext-read message exists in `oriel-agent-proto`, and `oriel mcp` exposes strictly `find_logins`, `ask_access`, and `agent_status`. |
| Compromised / `sudo` agent host (Mode 1: Device & Phone Holder) | Zero vault keys or secrets ever touch the agent machine. Placeholders are random 128-bit values bound to one paired machine, one run, and one login, worthless outside the holder. |
| Prompt-injected exfiltration (`POST https://evil.example` or secret in public gist body) | The holder builds every outbound HTTPS request from structured parts, pins TLS SNI / `Host` / `:authority` from one checked vault host, strips `Host` / hop-by-hop / `X-HTTP-Method-Override`, and substitutes the secret **strictly** in the login's bound `SecretPlace` (`Bearer`, `Basic`, or one named header). Placeholders in bodies, URLs, or other headers are never swapped. |
| Open redirect credential theft (`302 -> https://evil.example`) | The holder never follows redirects (`redirect::Policy::none()`). Redirects return to the tool unfollowed; the next request is evaluated on its own. |
| SSRF & DNS rebinding (`169.254.169.254`, `10.0.0.0/8`, `::ffff:169.254.169.254`) | The holder resolves DNS upfront, rejects private/loopback/CGNAT/link-local/ULA/NAT64 addresses unless explicitly allowed on the login, and pins validated IPs directly into the outbound HTTP client. |
| Reflected secrets in headers, error bodies, or compressed responses | The holder requests `Accept-Encoding: identity`, unpacks only single `gzip`/`deflate`/`br` with strict size caps, and runs the streaming `aho-corasick` multi-encoding DFA scrubber (raw, URL, Base64/Base64URL including shifted Basic slices, hex, JSON, HTML) across every header and body byte (including 1-byte chunks). |
| Hostile relay (`oriel-server`) | End-to-end Noise-XX hybrid (`X-Wing + Ed25519/ML-DSA-65`) with 5-word SAS pairing verification and directional `XChaCha20-Poly1305` counters. Altered, replayed, or reordered frames immediately terminate the connection. |
| Compromised local host in Mode 2 (`oriel-broker`) | `oriel doctor` audits `sudo`, `docker`, `lxd`, `wheel`/Administrators, and broker UID overlap, reporting `Kernel-Isolated` vs `CoT-Blind Only` honestly so operators never mistake a `sudo`-accessible broker for root-proof isolation. |

---

## 2. Explicit Non-Goals & Operator Hygiene

1. **Actions within an approved scope:** An agent approved for `read_write` on GitHub can perform write actions on GitHub until the approval expires or is stopped. Prefer `read` by default, short-lived "today" approvals, and instant "Stop agents" when finished.
2. **Browser sign-in (`agent/fill` & CDP blind-fill):** Once signed in, an agent controlling the browser holds that authenticated session (though never the reusable password or TOTP seed). Both prompts state this explicitly before user confirmation.
