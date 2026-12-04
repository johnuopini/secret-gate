# Secret Gate

**Human-in-the-loop secret approval for AI coding agents. Retrieve secrets from 1Password with Telegram-based approval.**

![CI](https://github.com/johnuopini/secret-gate/actions/workflows/test.yml/badge.svg)
![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)

---

## Why Secret Gate?

AI coding agents need credentials — SSH keys, API tokens, database passwords — but giving them free access to your secrets is a non-starter. Secret Gate puts you in control:

- **Approve secret access from your phone** via Telegram, with full context on what the agent needs and why — one secret at a time, or one tap for a working period (see [Approval Window](#approval-window))
- **Secrets never touch disk** — cached in memory only, with automatic expiry
- **MCP integration** — agents use secrets without you approving every single shell command. One Telegram tap, then the agent runs autonomously
- **Works with any AI coding tool** — Claude Code, Codex, Cline, OpenCode, Roo Code

### Without Secret Gate

Your agent needs credentials, and your options are bad:

- **1Password CLI locally** — requires the agent's machine to have `op` installed and authenticated. Works on your laptop, breaks on remote VMs, CI runners, and cloud dev environments.
- **Service account with vault access** — gives the agent (and anyone who compromises it) access to your *entire vault*. One leaked token = all secrets exposed.
- **Manual copy-paste** — you become the bottleneck. Every credential request interrupts your flow.

In all cases, secrets end up in plaintext — written to temp files, exported as env vars in shell history, or pasted into the conversation.

### With Secret Gate (CLI)

```
Agent: "I need the deploy SSH key"
→ You approve once on Telegram
→ Agent writes key to /tmp/key ← still on disk
→ Agent runs: export TOKEN=sk-... ← needs your approval
→ Agent runs: ssh -i /tmp/key ... ← needs your approval
→ Agent runs: rm /tmp/key ← needs your approval
```

Better — approval is remote and per-secret — but still four manual shell approvals and secrets on disk.

### With Secret Gate + MCP

```
Agent: "I need the deploy SSH key"
→ You approve once on Telegram
→ Agent calls exec_with_secret() ← zero interaction, secret never visible
→ Done.
```

One tap on your phone. Zero secrets on disk. Zero manual shell approvals. The agent never sees the secret value — it's injected into the subprocess environment only.

## How It Works

1. Your AI coding agent detects it needs a credential
2. The agent searches for the secret in 1Password via the Secret Gate server
3. The agent requests access — you receive a Telegram notification with **Approve** / **Deny** buttons, plus one button per [approval window](#approval-window) length (**8h**, **1 day**, **1 week**) when the client can hold a window
4. On approval, the agent retrieves the secret through a one-time-use token
5. SSH keys are automatically added to ssh-agent with TTL-matched expiry; secrets are cached in memory by the local daemon

## Quick Start

```bash
# 1. Clone and start the server
git clone https://github.com/johnuopini/secret-gate.git
cd secret-gate
cp .env.example .env  # Edit with your credentials
docker compose up -d

# 2. Install the client + AI tool integration
curl -sL https://raw.githubusercontent.com/johnuopini/secret-gate/main/install.sh | bash -s -- --server http://localhost:8080

# 3. That's it — your AI coding tool will auto-detect the skill
```

## Prerequisites

- **1Password Connect server** — a running instance that Secret Gate queries for secrets ([setup guide](https://developer.1password.com/docs/connect/get-started/))
- **Telegram bot** — created via [@BotFather](https://t.me/BotFather) to send approval notifications
- **Docker** (recommended) or Go 1.26+ for building from source

## Server Deployment

### Docker Compose (recommended)

Create a `.env` file with your configuration (see [Server Configuration](#server-configuration)), then:

```bash
docker compose up -d
```

### Docker

```bash
docker run -d \
  -p 8080:8080 \
  -e OP_CONNECT_HOST=https://connect.example.com \
  -e OP_CONNECT_TOKEN=your-token \
  -e TELEGRAM_BOT_TOKEN=your-bot-token \
  -e TELEGRAM_CHAT_ID=your-chat-id \
  -e WEBHOOK_BASE_URL=https://gate.example.com \
  ghcr.io/johnuopini/secret-gate:latest
```

### Binary

```bash
go install github.com/johnuopini/secret-gate/cmd/server@latest
```

Then run the `server` binary with the required environment variables set.

## Server Configuration

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `OP_CONNECT_HOST` | Yes | — | 1Password Connect server URL |
| `OP_CONNECT_TOKEN` | Yes | — | 1Password Connect API token |
| `TELEGRAM_BOT_TOKEN` | Yes | — | Telegram bot token from @BotFather |
| `TELEGRAM_CHAT_ID` | Yes | — | Telegram chat ID for approval notifications |
| `WEBHOOK_BASE_URL` | Yes | — | Public URL where this server is accessible |
| `PORT` | No | `8080` | HTTP listen port |
| `REQUEST_TTL` | No | `15m` | How long approval requests remain valid |
| `SESSION_TTL` | No | `8h,24h,168h` | [Approval window](#approval-window) lengths the approver can pick from, comma separated, at most 4. `0` turns the feature off |
| `CLEANUP_INTERVAL` | No | `5m` | Interval for cleaning up expired requests |

## Client Installation

The client binary (`secret-gate`) runs on the machine where your AI coding agent operates. It handles communication with the server and manages a local caching daemon.

### From the server

The server hosts pre-compiled client binaries for Linux and macOS at `/client/{os}/{arch}`:

```bash
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
curl -sL "https://your-server/client/${OS}/${ARCH}" -o secret-gate
chmod +x secret-gate
sudo mv secret-gate /usr/local/bin/
```

### From GitHub Releases

Download the latest release from [github.com/johnuopini/secret-gate/releases](https://github.com/johnuopini/secret-gate/releases).

### From source

```bash
go install github.com/johnuopini/secret-gate/cmd/client@latest
```

## AI Tool Integration

Secret Gate integrates with AI coding agents in two ways: **MCP** (recommended) and **Skills** (fallback).

### MCP Server (recommended)

The client binary includes a built-in [MCP](https://modelcontextprotocol.io/) server. When configured, your AI agent uses secrets through structured tool calls — no shell commands needed, no secrets visible in the conversation.

**Claude Code setup:**

Add to `~/.claude.json`:
```json
{
  "mcpServers": {
    "secret-gate": {
      "command": "secret-gate",
      "args": ["mcp"]
    }
  }
}
```

Add to `~/.claude/settings.json` under `permissions.allow`:
```json
"mcp__secret-gate__*"
```

**MCP Tools:**

| Tool | Description |
|------|-------------|
| `search_secrets` | Search 1Password items by name |
| `inspect_fields` | List field names/types without values |
| `request_secret` | Request access with Telegram approval (returns status, not the value) |
| `exec_with_secret` | Run a command with a secret injected as an env var |
| `ssh_with_secret` | SSH to a host using an approved SSH key |
| `daemon_status` | Check cache daemon status |

**Example flow:**

```
search_secrets(query="deploy ssh key")
→ [{name: "prod-deploy-key", vault: "infra"}]

request_secret(secret_name="prod-deploy-key", reason="deploy app to production")
→ Telegram approval → {status: "approved", cached: true}

ssh_with_secret(secret_name="prod-deploy-key", host="deploy@prod", command="kubectl rollout restart deployment/app")
→ {exit_code: 0, stdout: "deployment.apps/app restarted"}
```

The agent never sees the secret value. It's injected into the subprocess environment only.

### Skill Files (fallback)

For tools that don't support MCP, Secret Gate ships with skill files that teach agents how to use the CLI client. The `install.sh` script places these in the correct location.

**Supported tools:** Claude Code, OpenAI Codex, OpenCode, Cline, Roo Code.

```bash
# Auto-detect and install for all detected tools
curl -sL https://raw.githubusercontent.com/johnuopini/secret-gate/main/install.sh | bash -s -- \
  --server https://your-server

# Install for a specific tool
curl -sL https://raw.githubusercontent.com/johnuopini/secret-gate/main/install.sh | bash -s -- \
  --server https://your-server --tool claude-code
```

## Client Configuration

The client reads its configuration from `~/.config/secret-gate/config.json`. Environment variables override file values.

```json
{
  "server_url": "https://your-server",
  "cache_ttl": "1h",
  "daemon_idle_timeout": "5m",
  "ssh_agent_integration": true
}
```

| Field | Default | Description |
|-------|---------|-------------|
| `server_url` | — | Secret Gate server URL (also set via `SECRET_GATE_URL` env var) |
| `cache_ttl` | `1h` | How long secrets are cached locally by the daemon |
| `daemon_idle_timeout` | `5m` | Daemon exits after this period of inactivity |
| `ssh_agent_integration` | `true` | Automatically add SSH keys to ssh-agent on retrieval |

## Daemon (Caching)

The client includes a background daemon that caches approved secrets in memory, eliminating redundant approval prompts for recently used credentials.

- The daemon starts automatically on the first secret request
- Secrets are cached for the configured `cache_ttl` (default: 1 hour)
- The daemon exits automatically after `daemon_idle_timeout` of inactivity (default: 5 minutes). It stays up while it still holds a cached secret or an open [approval window](#approval-window)
- Communication between the client and daemon uses a Unix socket with `0600` permissions

**Daemon commands:**

```bash
secret-gate daemon status    # Check daemon status, cache entries and open approval windows
secret-gate daemon flush     # Clear all cached secrets and forget approval windows
secret-gate daemon stop      # Stop the daemon
```

## Approval Window

Approving every secret one by one gets tiring during a long working session. When a request comes from a client with a daemon, the Telegram message has a second row of buttons, one per window length: **8h**, **1 day** and **1 week** by default. Each approves that request and opens an approval window of that length for the requesting machine:

- Until the window closes, later requests from that machine are released without a new tap, whatever secret they ask for.
- Releases do not notify you. Each one updates the approval message where you picked the window length: it counts the releases and lists the latest five, with time, every secret and its vault, reason, and an IP when it differs from the one that opened the window. When large batches would not fit in one message, older releases are left out first. An edited message makes no sound and shows no banner.
- That message keeps the **End approval window** button. Tapping it closes every window of that machine at once; requests already released stay released.
- If the approval message is gone, for example because you deleted it, the report moves to one new silent message and later releases update that one. If Telegram refuses the update for another reason, such as too many updates at once, the release is refused and the request can be sent again.
- A plain **Approve** still approves only the one request and opens nothing.
- The window is a random token that the daemon keeps in memory and presents with each request. It is bound to the machine name the client reports and to one gate server URL.
- `daemon flush` and `daemon stop` make the machine forget the token, but the window stays open on the gate until it expires or you end it from Telegram.
- Windows live in the server's memory, so a server restart closes all of them.
- A release that cannot be shown in full in Telegram is refused, for example a batch too large for one message.
- Under a window, a secret requested without a vault must be named by its exact title, and that title must belong to one item only across all vaults. A name that only comes close is listed in the window's message but nothing is handed out; the error names the closest title.
- If the approval message cannot be updated to show the window and its end button, the tap approves that one request and opens no window.
- If the secret whose approval opened the window cannot be fetched, that window is closed again and the chat says so. Other windows of the machine stay open.
- `--no-cache` neither asks for a window nor uses an open one.

The lengths on offer are set on the server with `SESSION_TTL`, a comma separated list of Go durations such as `8h,24h,168h` (the default), at most 4. A single value such as `8h` gives one **Approve for 8h** button; `SESSION_TTL=0` removes the buttons. Pick the length per request: a week long window keeps a machine's token valid for a week.

## API Reference

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `POST` | `/search` | None | Search for secrets across all vaults (no approval required) |
| `POST` | `/fields` | None | Get field metadata for a secret without exposing values |
| `POST` | `/request` | None | Request access to one or more secrets (triggers Telegram approval) |
| `GET` | `/status/{token}` | Token | Check approval status of a pending request |
| `GET` | `/secret/{token}` | Token | Retrieve the approved secret (one-time use) |
| `GET` | `/client/{os}/{arch}` | None | Download the pre-compiled client binary (linux/darwin, amd64/arm64) |
| `GET` | `/health` | None | Health check |
| `GET` | `/openapi.json` | None | Full OpenAPI 3.0 specification |

A client that can hold an approval window sends `"session": true` with `/request`, and `"session_token"` once it holds one. `/secret/{token}` returns the window as `"session": {"token", "expires_at"}` with the secret whose approval opened it. If the gate no longer honours a presented token, `/request` answers with `"session_invalid": true` and waits for approval as usual.

For detailed request/response schemas, see the OpenAPI spec at `/openapi.json` on a running server.

## Security

- **No secrets on disk.** Secrets are cached only in the daemon's in-process memory. The one exception is SSH keys, which pass through a short-lived owner-only temp file (see below).
- **No secrets in agent context.** MCP tools execute commands with secrets injected as env vars — the agent never sees the actual values.
- **Unix socket IPC.** The daemon listens on a Unix socket with `0600` permissions, accessible only to the owning user.
- **SSH agent integration.** SSH keys are added to ssh-agent with a TTL that matches the cache expiry, so they are automatically removed. If the agent is unavailable or disabled, `ssh_with_secret` gives the key to `ssh -i` through a temp file that is deleted when the command ends.
- **Telegram approval gate.** Every secret access requires explicit human approval through Telegram inline buttons, unless you opened an approval window for that machine.
- **Approval windows are a trade-off.** While a window is open, whoever holds its token and reports the same machine name can get any secret the gate can reach, without a tap. The token lives only in the daemon's memory, every release is counted in the window's Telegram message and the latest are listed in full, and one tap ends the window. Releases are silent, so you see them when you look at the chat, not when they happen. Use plain **Approve**, or set `SESSION_TTL=0`, where that trade is not acceptable.
- **One-time tokens.** Secret retrieval tokens can only be used once. A second fetch returns an error.
- **Configurable TTL.** All approval requests expire after a configurable duration (default: 15 minutes).

## Contributing

Contributions are welcome.

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/my-change`)
3. Commit your changes
4. Push to the branch and open a Pull Request

Please include tests for new functionality and ensure existing tests pass (`go test ./...`).

## License

MIT — see [LICENSE](LICENSE) for details.
