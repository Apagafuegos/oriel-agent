# `oriel-agent` — Oriel Zero-Exposure Blind Secrets CLI & MCP Server

Standalone Rust CLI (`oriel`) and Model Context Protocol (MCP) server implementing Oriel's **Zero-Exposure Blind Secrets** architecture. Real vault secrets never live on the agent's machine and never enter LLM context, Chain-of-Thought, transcripts, or tool output.

## Architecture

- **Blind Client (`oriel`):** Holds only its Noise-XX hybrid identity (`X-Wing + Ed25519/ML-DSA-65`), pinned holder public keys, and a domain-separated relay-only agent token (`v4.pkrelay`). Never holds vault keys or plaintext secrets.
- **Trusted Holder (`oriel-desktop`, `oriel-mobile-android` fallback, or `oriel-broker`):** Holds the real secrets, enforces host/port/place and `read` vs `read_write` policy, makes the outbound HTTPS request, and runs the multi-encoding DFA scrubber across every response header and body.
- **Multi-Holder Failover:** Connects automatically in priority order: **Local Isolated Broker** (`ORIEL_BROKER_SOCKET` / kernel `SO_PEERCRED`) → **Desktop Holder** → **Android Phone Fallback Holder** (Direct WebSocket, zero Firebase) → **Headless Holder**, bounded to 5 seconds.
- **Private Loopback Proxy (`oriel run`):** Starts a loopback-only authenticated HTTP/HTTPS proxy with a per-run ephemeral CA, 128-bit service-shaped placeholders (`ghp_…`, `sk-proj-…`, etc.), and non-TLS local base-URL listeners (`OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, etc.) for tools that ignore custom CA bundles. Unapproved hosts and unauthenticated requests pass through directly.
- **Lean 3-Tool MCP Server (`oriel mcp`):** Exposes strictly `find_logins`, `ask_access`, and `agent_status` over `stdio`. No plaintext-read or command-execution tool exists.

## Quick Start

```bash
# 1. Pair with your Desktop or Android holder (copy the one-shot command from Oriel -> Agents)
oriel link --server https://vault.example.com --code XXXX-XXXX-XXXX --ticket <ticket> --label "Work Laptop"

# 2. Record project login references in .oriel.toml (contains zero secrets; safe to commit)
oriel use GitHub --service github --access read

# 3. Run any tool or AI agent session with zero real secrets on this machine
oriel run -- gh pr list
oriel run -- claude

# 4. Inspect pairing status and host privilege isolation (Kernel-Isolated vs CoT-Blind Only)
oriel status
oriel doctor
```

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
