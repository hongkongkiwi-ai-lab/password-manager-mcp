---
name: password-manager-mcp
description: Policy-governed local password manager CLI and MCP server for 1Password (B5 / SRP-4096) and Bitwarden / Vaultwarden with OS keychain, Touch ID / desktop approval, blind secret injection, TOTP, SSH agent, and hash-chained audit logs.
license: MIT
---

# Password Manager MCP (`password-manager-mcp`)

Self-hosted, local-first password manager CLI and MCP secret broker supporting 1Password (B5 / 2SKD / SRP-4096 / AES-256-GCM) and Bitwarden (official cloud & self-hosted Vaultwarden). Designed to run locally with OS keychain credentials, zeroized in-memory vaults, tiered policy guardrails, human approval channels (macOS Touch ID / desktop dialog / TTY / webhook), blind secret injection, and tamper-evident SHA-256 audit logs.

> **Why no Cloudflare Worker:** `password-manager-mcp` is a local stateful secret broker (OS Keychain, encrypted on-disk vault snapshots, Unix domain socket daemon, Touch ID / local approval UI, local subprocess blind injection, SSH agent, and append-only audit/revocation files) that performs heavy PBKDF2/Argon2id/SRP-4096/RSA-OAEP vault decryption in zeroized local RAM. Running it in a stateless Cloudflare Worker would require storing master secrets in cloud env vars, lose local approval/audit/zeroized daemon state, and exceed Worker CPU budgets on cold decrypts. Run it locally via `serve` or `mcp-stdio`.

## Install

```bash
# Homebrew
brew install hongkongkiwi-ai-lab/tap/password-manager-mcp

# Cargo
cargo install --git https://github.com/hongkongkiwi-ai-lab/password-manager-mcp --locked
```

## Quick Start & CLI Usage

```bash
# 1. Create a local encrypted B5 demo vault (or sync from live 1Password / Bitwarden)
password-manager-mcp init-demo --out vault.1pw.json --email dev@example.com --password "demo-pass"

# 2. Store credentials in OS Keychain (never pass plaintext secrets in MCP configs)
password-manager-mcp auth set-keychain --email dev@example.com

# 3. Start the local broker daemon (Unix socket or localhost HTTP + /mcp + /ui)
password-manager-mcp serve --snapshot vault.1pw.json --email dev@example.com --keychain --bind 127.0.0.1:8787

# 4. Query vaults, items, TOTP codes, notes, and SSH keys
password-manager-mcp vaults --daemon http://127.0.0.1:8787
password-manager-mcp items --daemon http://127.0.0.1:8787 --query github
password-manager-mcp otp "GitHub" --daemon http://127.0.0.1:8787
password-manager-mcp note "Recovery Codes" --daemon http://127.0.0.1:8787
password-manager-mcp ssh "Prod Deploy Key" --daemon http://127.0.0.1:8787

# 5. Blind secret injection (subprocesses receive secrets without exposing them to LLMs)
password-manager-mcp run --daemon http://127.0.0.1:8787 -- env

# 6. Policy, leases, audit logs, and diagnostics
password-manager-mcp doctor
password-manager-mcp audit verify --log ~/.password-manager-mcp/audit.jsonl
password-manager-mcp install-mcp --client claude-code --daemon http://127.0.0.1:8787
```

## MCP Server (stdio & Streamable HTTP)

```bash
# Stdio (connects to running local daemon for shared session leases)
password-manager-mcp mcp-stdio --daemon unix://$HOME/.password-manager-mcp/broker.sock

# Streamable HTTP (/mcp) + Control Plane UI (/ui)
password-manager-mcp serve --snapshot vault.1pw.json --email dev@example.com --keychain --bind 127.0.0.1:8787
```

Example MCP client config:

```json
{
  "mcpServers": {
    "password-manager": {
      "command": "password-manager-mcp",
      "args": ["mcp-stdio", "--daemon", "http://127.0.0.1:8787"],
      "env": {
        "OP1_API_TOKEN": "<scoped-agent-token>"
      }
    }
  }
}
```

## Key MCP Tools

| Tool | Description |
| --- | --- |
| `op_status` / `pm_list_accounts` | Broker lock state, loaded vaults, and configured accounts |
| `op_list_vaults` / `op_list_items` / `op_search_items` | Metadata-only vault and item discovery |
| `op_get_item` / `op_read_field` / `op_get_note` | Policy-governed item and field retrieval |
| `op_get_otp` | Generate live RFC 6238 TOTP codes without exposing the TOTP seed |
| `op_get_ssh_key` / `op_ssh_sign` | SSH public key metadata and signing without exposing private keys |
| `pm_http_request` / `pm_write_env_file` | Blind-injected HTTP requests and scoped `.env` generation |
| `pm_generate_password` / `op_create_item` / `op_rotate_field` | Password generation, item creation, and secret rotation |
| `pm_check_policy` / `pm_health_report` | Policy preflight and vault security health checks |
| `op_list_leases` / `op_revoke_leases` / `op_audit_tail` / `op_lock` | Session lease management, audit inspection, and immediate lock |

## Key Environment Variables

| Variable | Description |
| --- | --- |
| `OP1_DAEMON` | Running local broker endpoint (`unix://...` or `http://127.0.0.1:8787`) |
| `OP1_API_TOKEN` / `MCP_API_KEY` | Bearer / `X-API-Key` token for authenticating to the local broker |
| `OP1_SNAPSHOT` | Path to local encrypted B5 vault snapshot |
| `OP1_EMAIL` / `OP1_SERVER` | Account email and optional live 1Password server URL |
| `OP1_KEYCHAIN` / `OP1_PASSWORD_FILE` / `OP1_SECRET_KEY_FILE` | Secret resolution sources (prefer `--keychain` or files over env vars) |
| `OP1_POLICY` / `OP1_APPROVAL_MODE` / `OP1_GUARDRAIL_PROFILE` | Tiered policy file, approval mode, and AI risk guardrail profile |
| `OP1_ALLOW_VAULTS` / `OP1_TTL_SECS` | Vault allowlist and auto-lock TTL in seconds |
| `OP1_AUDIT_LOG` / `OP1_REVOCATION_FILE` | Hash-chained JSONL audit log and revoked lease JTI persistence |
