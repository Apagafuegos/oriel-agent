# MCP Host Setup Guide (`oriel-agent`)

`oriel` exposes a lean, static Rust MCP server over `stdio` (`oriel mcp --transport stdio`) providing strictly three Zero-Exposure Blind Secret tools backed by your paired Oriel holder (`oriel-desktop`, `oriel-mobile-android` fallback, or local `oriel-broker`):

- `find_logins` — search logins explicitly shared with agents (returns handle, name, and hosts; never secrets, never unshared logins).
- `ask_access` — request user approval at the holder for one or more shared logins (returns run placeholders and hosts; never raw secrets).
- `agent_status` — inspect pairing state, active holder, and `oriel doctor` host privilege isolation verdict.

Actual HTTPS requests flow through `oriel run -- <command>` and are executed exclusively at the holder.

---

## 1. Claude Code / Claude Desktop (`claude_desktop_config.json`)

Add `oriel` under `mcpServers`:

```json
{
  "mcpServers": {
    "oriel": {
      "command": "/usr/local/bin/oriel",
      "args": ["mcp", "--transport", "stdio"]
    }
  }
}
```

---

## 2. Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "oriel": {
      "command": "oriel",
      "args": ["mcp", "--transport", "stdio"]
    }
  }
}
```

---

## 3. Codex / T3 Code / Generic Stdio MCP Hosts

Configure a `stdio` server invoking:

```bash
oriel mcp --transport stdio
```

Inspect the exact exported JSON Schemas at any time without connecting a holder:

```bash
oriel tools
```

---

## 4. Secret Isolation

Real credentials never enter the agent machine's environment, files, memory, or MCP responses. All secret substitution and response scrubbing happen exclusively at the trusted Oriel holder.
