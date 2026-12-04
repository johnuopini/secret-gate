# Changelog

## v0.4.0 — Approval Window Lengths

### Changed

- **Pick the window length.** The Telegram message now offers one button per window length, **8h**, **1 day** and **1 week**, on a row below **Approve** and **Deny**. Each approves the request and opens a window of that length.
- **`SESSION_TTL`** takes a comma separated list of lengths, at most 4, and defaults to `8h,24h,168h`. A single value such as `8h` still gives one **Approve for 8h** button, and `0` still turns windows off.
- **Upgrading:** a server that never set `SESSION_TTL` now offers windows of up to a week. Set `SESSION_TTL=8h` to keep the single 8 hour window.
- The window report in Telegram, the command line client and the MCP server show the day a window closes, not only the time, and the report shows the day of each release.
- `docker-compose.yml` passes `SESSION_TTL` to the server.
- A window button from before this version answers "Unknown action". Restarting the server ends pending requests anyway.

## v0.3.1 — Silent Approval Window

### Changed

- **Releases under an approval window no longer notify.** Instead of a new Telegram message per release, the gate updates the approval message where the window was opened: it counts the releases, lists the latest five with time, every secret and its vault, and reason, and keeps the **End approval window** button. Editing a message does not notify, so a busy window stays quiet.
- If that message is gone, for example because it was deleted, the report moves to one new silent message and later releases update that one. If Telegram refuses the update for another reason, or the release can be shown in full in neither, it is refused, as before. When large batches would not fit in one message, older releases are left out first.
- A release whose window is ended while it is being shown is taken back from the message and asked about instead.

## v0.3.0 — Approval Window

### Added

- **Approval window** — a third Telegram button, **Approve for 8h**, approves the request and lets later requests from the same machine through without a new tap until the window closes. Every such release is reported in the chat with an **End approval window** button. See the README section "Approval Window" for what this trades away.
- Under an approval window a secret requested without a vault is handed out only when exactly one item has exactly that title, so the release message always names the item that was released.
- A window opens only when the approval message could be updated to show it with its end button; otherwise the tap approves that one request. If the secret whose approval opened the window cannot be fetched, that window is closed again and the chat says so; other windows of the machine stay open.
- **`SESSION_TTL`** server setting — length of an approval window (default `8h`); `0` turns the feature off.
- The command line client, the MCP server and the daemon hold and present the window. `daemon status` lists open windows and `daemon flush` forgets them on the machine.
- OpenAPI spec 1.2.0 describes the new `session`, `session_token` and `session_invalid` fields.

### Fixed

- **Exact title match** — a secret requested from a named vault is looked up by its exact title, so a name holding a double quote can no longer release a different item than the one shown in the approval message.
- A request whose Telegram prompt cannot be sent now fails at once with `503 notify_failed` instead of waiting until it expires.
- `OP_CONNECT_HOST` with a trailing slash no longer produces `//v1/...` paths that Connect rejects.
- **Telegram messages are sent as HTML** with every value from the requester escaped. Before, a backtick in a secret name, machine name or the forwarded IP could end its code span and change what the approver read.
- A batch request that names the same secret twice is refused with `400 duplicate_secret`. Two names that find the same item now share one entry with the fields of both, and two items of one title from different vaults fail at retrieval. Before, the reply, which is keyed by name, silently kept only one of them.
- An entry in `secrets[]` without a name is refused with `400 missing_fields` instead of being shown to the approver.
- The approved and denied messages list every secret of a batch, not only the first.
- Without `WEBHOOK_BASE_URL` the gate answers `500 config_error` before it stores the request or asks the approver.

## v0.2.1 — Cross-Platform & SSH Fixes

### Added

- **macOS client binaries** — Docker image and server now build and serve darwin/amd64 and darwin/arm64 binaries alongside Linux. Download via `/client/{os}/{arch}`.
- **OS detection** in setup.sh and SKILL.md — `uname -s` is used to auto-detect platform when downloading the client binary.
- Legacy `/client/{arch}` path still works (assumes Linux) for backwards compatibility.

### Fixed

- **SSH agent fallback** — `ssh_with_secret` MCP tool now falls back to a temp key file with `ssh -i` when `ssh-add` fails (e.g., locked agents), instead of returning an error. The temp file is cleaned up immediately after use.
- **README "Without Secret Gate" section** — rewritten to explain actual alternatives (local 1Password CLI, service accounts, manual copy-paste) and their security tradeoffs.
- Removed OpenFaaS deployment section from public README (internal-only deployment).

## v0.2.0 — MCP Server

### Added

- **MCP server** (`secret-gate mcp`) — built-in [Model Context Protocol](https://modelcontextprotocol.io/) server over stdio. AI agents can now search, request, and use secrets through structured MCP tool calls instead of shell commands.
- **6 MCP tools**: `search_secrets`, `inspect_fields`, `request_secret`, `exec_with_secret`, `ssh_with_secret`, `daemon_status`
- **`exec_with_secret`** — run any shell command with a secret injected as an environment variable. The secret value never appears in the agent's context.
- **`ssh_with_secret`** — SSH to a host using an approved SSH key. The key is added to ssh-agent automatically.
- **`request_secret`** — trigger Telegram approval and cache the result. Returns approval status only, never the secret value.
- Output truncation (1MB cap) for `exec_with_secret` and `ssh_with_secret` to prevent memory issues with large command output.
- SSH `BatchMode=yes` and `StrictHostKeyChecking=accept-new` for non-interactive SSH via MCP.
- Context cancellation support in the approval polling loop.
- Thread-safe daemon client with `sync.Mutex` for concurrent MCP tool calls.

### Changed

- SKILL.md updated with MCP-first workflow — MCP is now the recommended integration path, with CLI as fallback.
- README rewritten with MCP setup instructions, before/after comparison, and updated architecture.

## v0.1.0 — Initial Release

### Added

- Secret Gate server with 1Password Connect integration and Telegram approval flow.
- Client binary with search, field inspection, and secret request commands.
- Background caching daemon with Unix socket IPC and configurable TTL.
- Automatic SSH key detection and ssh-agent integration with TTL-matched expiry.
- Skill files for Claude Code, Codex, OpenCode, Cline, and Roo Code.
- One-time-use tokens for secret retrieval.
- OpenAPI 3.0 specification at `/openapi.json`.
- Docker Compose, Docker, OpenFaaS, and binary deployment options.
- GitHub Actions CI/CD with multi-platform release builds.
