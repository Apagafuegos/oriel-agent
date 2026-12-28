# MCP Host Setup Guide (`oriel-agent`)

`oriel` exposes a lean, static Rust MCP server over `stdio` (`oriel mcp --transport stdio`) providing Zero-Exposure Blind Secret tools (`list_secret_handles`, `get_secret_metadata`, `generate_and_store_secret`, `blind_http_request`, `browser_fill_credential`).

---

## 1. Claude Desktop (`claude_desktop_config.json`)

Add `oriel` under `mcpServers`:

```json
{
  "mcpServers": {
    "oriel": {
      "command": "/usr/local/bin/oriel",
      "args": [
        "mcp",
        "--transport",
        "stdio",
        "--principal",
        "00000000-0000-0000-0000-000000000001"
      ]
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
      "args": [
        "mcp",
        "--transport",
        "stdio",
        "--principal",
        "00000000-0000-0000-0000-000000000001"
      ]
    }
  }
}
```

---

## 3. T3 Code / Generic Stdio MCP Hosts

Configure a `stdio` server invoking:

```bash
oriel mcp --transport stdio --principal <AGENT_PRINCIPAL_UUID>
```

Inspect the exact exported JSON Schemas at any time without connecting a vault:

```bash
oriel tools
```

---

## 4. Secret Isolation

Real credentials are never injected into local subprocess environment variables or temporary files on the agent's machine. All secret substitution happens exclusively at the trusted Oriel holder.
