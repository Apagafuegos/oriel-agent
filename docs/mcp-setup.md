# MCP Host Setup Guide (`pk-agent`)

`pk` exposes a lean, static Rust MCP server over `stdio` (`pk mcp --transport stdio`) providing strictly the six Zero-Exposure Blind Secret tools (`list_secret_handles`, `get_secret_metadata`, `generate_and_store_secret`, `blind_http_request`, `blind_exec`, `browser_fill_credential`).

---

## 1. Claude Desktop (`claude_desktop_config.json`)

Add `password-keeper` under `mcpServers`:

```json
{
  "mcpServers": {
    "password-keeper": {
      "command": "/usr/local/bin/pk",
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
    "password-keeper": {
      "command": "pk",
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
pk mcp --transport stdio --principal <AGENT_PRINCIPAL_UUID>
```

Inspect the exact exported JSON Schemas at any time without connecting a vault:

```bash
pk tools
```

---

## 4. Developer CLI (`pk run`)

Inject bound secrets strictly into an allowlisted binary without printing plaintext to the terminal or shell history:

```bash
pk run \
  --env PGPASSWORD=pk_ref:staging_db_01:password \
  -- psql -h db.staging.internal -U app -c "SELECT 1;"
```

General-purpose shells and interpreters (`sh`, `bash`, `python3`, `node`, `perl`, `ruby`, `curl`, etc.) are unconditionally blocked in agent mode before any secret is resolved.
