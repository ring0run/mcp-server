# `@ring0/mcp-server`

Model Context Protocol (MCP) server for [`ring0.run`](https://ring0.run) bare-metal Linux microVMs, exposing **184 tools** at 100% parity with the Control Plane REST API and official SDKs.

MCP access requires a subscribed organization.

## Option 1: Hosted MCP Server with Browser OAuth 2.1 (Recommended)

For Claude Desktop, Claude Code, Cursor, ChatGPT, Windsurf, or any remote MCP client, connect directly to the hosted Streamable HTTP endpoint so you can sign in with your browser and approve workspace permissions without creating or pasting API keys:

```text
https://api.ring0.run/mcp
```

- **Claude Code:**
  ```bash
  claude mcp add --transport http ring0 https://api.ring0.run/mcp
  ```
- **Claude Desktop / ChatGPT / Cursor / Windsurf:** add a remote MCP server with URL `https://api.ring0.run/mcp`. Your client automatically discovers OAuth 2.1 metadata, opens your browser to `ring0.run/oauth/authorize`, and stores short-lived rotating tokens. Manage or revoke connected apps anytime under **Console -> API Keys**.
- **Hosted Bearer Token auth (CI and headless automation):** send `Authorization: Bearer ring0_live_...` to `https://api.ring0.run/mcp`.
- **Optional toolset filtering:** append `?toolsets=sandboxes,files,runs,desktop` to expose only specific categories to your model.

## Option 2: Local Stdio MCP Server (`npx -y @ring0/mcp-server`)

Zero third-party dependencies, built on `@ring0/sdk`. Uses `RING0_API_KEY`, `--api-key`, or your existing `~/.ring0/credentials.json` from `ring0 auth login`.

```json
{
  "mcpServers": {
    "ring0": {
      "command": "npx",
      "args": ["-y", "@ring0/mcp-server"],
      "env": {
        "RING0_API_KEY": "ring0_live_..."
      }
    }
  }
}
```

Optionally narrow the exposed toolset list with `--toolsets` or `RING0_MCP_TOOLSETS`:

```bash
RING0_API_KEY=ring0_live_... npx -y @ring0/mcp-server --toolsets sandboxes,files,runs,network
```

## Full API Parity (184 Tools Across 19 Toolsets)

Both the hosted Streamable HTTP server (`https://api.ring0.run/mcp`) and local `@ring0/mcp-server` share the exact same canonical 184-tool catalog:

| Toolset | Tools | Capabilities |
| :--- | :---: | :--- |
| `sandboxes` | 21 | Create, list, inspect, update, resize, destroy, hibernate, wake, stop, live fork, recover, metrics, preview tokens, sync exec, schedules, and semantic checkpoints/rewind |
| `files` | 2 | Read and write UTF-8 or base64 files directly over the out-of-band control channel |
| `runs` | 6 | Disconnect-safe durable runs (`start`, `list`, `get`, cursor-resumable `read_run_output`, `cancel`) and multi-turn `prompt_sandbox` |
| `network` | 22 | Safe YOLO egress policies, auto-tightening observations/lock/allow/relearn, doom-loop guardrails, VCR cassettes/flush, human approvals, private L3 VLANs, and host-side VLAN Tailscale peering |
| `desktop` | 9 | Virtual desktop lifecycle, 1080p PNG/WebP screenshots, mouse/keyboard input, MP4 recording, and managed Chromium browser |
| `storage` | 9 | Disk snapshots and host-side copy-on-write base volumes with immutable revisions and tainted egress DLP settings |
| `stacks` | 7 | Multi-service KVM stacks sharing an isolated private VLAN with joint hibernate, wake, and fork |
| `races` | 6 | Speculative N-way live-fork branching with workspace diff inspection, winner promotion, and automatic loser reaping |
| `receipts` | 10 | Signed Ed25519 DSSE execution receipts, offline verification, JWKS discovery, and live crash debug artifacts/debug-fork |
| `templates` | 6 | Custom sandbox templates, official catalog inspection, versioned builds, and per-org warm pool sizing |
| `evals` | 4 | Batch eval and benchmark runs with bounded concurrency, VCR replay, LLM spend caps, and crash freezing |
| `procedures` | 26 | Governed Go procedures with Event-Bound Authority, offline simulation, operator review and rollback, runtime policies, kill switches, idempotent invocation, human approvals, and signed receipts |
| `config` | 5 | Reusable sandbox environment profiles |
| `secrets` | 5 | Encrypted org secrets vault (write/rotate/delete/metadata; plaintext never returned) |
| `access` | 11 | SSH keys, scoped and auto-scoping API keys, and connected OAuth MCP app grants |
| `automation` | 9 | HMAC-signed lifecycle webhooks and one-tap Slack interactive approvals |
| `orgs` | 5 | Multi-organization workspaces and active org switching |
| `ci` | 11 | Ephemeral bare-metal GitHub Actions runners, jobs, and GitHub App installation linking |
| `account` | 10 | Health, caller identity, console overview, billing balance, plans, checkout/portal links, nodes, audit logs, and WebSocket tickets |

## Using with AI Agents

- Interactive MCP docs: [`https://ring0.run/docs/mcp`](https://ring0.run/docs/mcp)
- Concise LLM index: [`https://ring0.run/llms.txt`](https://ring0.run/llms.txt)
- Full platform reference: [`https://ring0.run/llms-full.txt`](https://ring0.run/llms-full.txt)

## Development

```bash
npm install
npm run typecheck
npm run build
npm test
```
