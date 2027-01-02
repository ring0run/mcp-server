# `@ring0/mcp-server`

Model Context Protocol (MCP) server for [`ring0.run`](https://ring0.run) bare-metal Linux microVMs, exposing **231 tools** at 100% parity with the Control Plane REST API and official SDKs.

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

Optionally narrow the exposed toolset list with `--toolsets` (`RING0_MCP_TOOLSETS`), including the compact 16-tool `core` preset, or pin a session strictly to one sandbox with `--sandbox` (`RING0_MCP_SANDBOX`):

```bash
RING0_API_KEY=ring0_live_... npx -y @ring0/mcp-server --toolsets core
RING0_API_KEY=ring0_live_... npx -y @ring0/mcp-server --toolsets sandboxes,files,runs,network
RING0_API_KEY=ring0_live_... npx -y @ring0/mcp-server --sandbox sbx-demo
```

### Operator Tools Opt-In (`--allow-admin-tools`)

By default, local stdio sessions only expose agent-privilege tools (even when credentials are provided via `RING0_API_KEY` or `--api-key`). Operator-privilege tools (such as resolving Safe YOLO approval holds, approving procedure revisions, managing observability alarms, mutating network policies, or creating/rotating API keys and secrets) are hidden and blocked by default so an agent inheriting a broad key cannot escalate privileges.

When an operator intentionally needs administrative tools in a local MCP session, opt in explicitly with `--allow-admin-tools` or `RING0_MCP_ALLOW_ADMIN_TOOLS=true`:

```bash
RING0_API_KEY=ring0_live_... npx -y @ring0/mcp-server --allow-admin-tools
RING0_API_KEY=ring0_live_... RING0_MCP_ALLOW_ADMIN_TOOLS=true npx -y @ring0/mcp-server
```

## Full API Parity (231 Tools Across 19 Toolsets)

Both the hosted Streamable HTTP server (`https://api.ring0.run/mcp`) and local `@ring0/mcp-server` share the exact same canonical 231-tool catalog:

| Toolset | Tools | Capabilities |
| :--- | :---: | :--- |
| `sandboxes` | 32 | Create, atomic named get-or-create/get, list, inspect, update, resize, destroy, hibernate, wake (with optional disk-only reboot), keep-awake leases, lifecycle timeline, stop, live fork, recover, metrics, right-sizing advice, preview tokens, per-port preview auth policies, OIDC workload tokens, sync exec, schedules, and semantic checkpoints/rewind |
| `files` | 2 | Read and write UTF-8 or base64 files directly over the out-of-band control channel |
| `runs` | 7 | Disconnect-safe durable runs (`start`, `list`, `get`, blocking `wait`, cursor-resumable `read_run_output`, `cancel`) and multi-turn `prompt_sandbox` |
| `network` | 28 | Safe YOLO egress policies, BYO upstream egress proxy connectivity checks, auto-tightening observations/lock/allow/relearn, doom-loop guardrails, VCR cassettes/flush, human approvals, bounded temporary approval leases, private L3 VLANs, per-port Wake-on-TCP VLAN service grants, and host-side VLAN Tailscale peering |
| `desktop` | 9 | Virtual desktop lifecycle, 1080p PNG/WebP screenshots, mouse/keyboard input, MP4 recording, and managed Chromium browser |
| `storage` | 9 | Disk snapshots and host-side copy-on-write base volumes with immutable revisions and tainted egress DLP settings |
| `stacks` | 7 | Multi-service KVM stacks sharing an isolated private VLAN with joint hibernate, wake, and fork |
| `races` | 6 | Speculative N-way live-fork branching with workspace diff inspection, winner promotion, and automatic loser reaping |
| `receipts` | 10 | Signed Ed25519 DSSE execution receipts, offline verification, JWKS discovery, and live crash debug artifacts/debug-fork |
| `templates` | 6 | Custom sandbox templates, official catalog inspection, versioned builds, and per-org warm pool sizing |
| `evals` | 4 | Batch eval and benchmark runs with bounded concurrency, VCR replay, LLM spend caps, and crash freezing |
| `procedures` | 26 | Governed Go procedures with Event-Bound Authority, offline simulation, operator review and rollback, runtime policies, kill switches, idempotent invocation, human approvals, and signed receipts |
| `config` | 5 | Reusable sandbox environment profiles |
| `secrets` | 6 | Encrypted org secrets vault (typed secret engines, write/rotate/delete/metadata; plaintext never returned) and managed credential pack readiness discovery |
| `access` | 16 | SSH keys, scoped/sandbox-pinned/auto-scoping API keys with grace-period rotation, reversible disable/enable, per-key usage telemetry, self-introspection, monotonic attenuation, and connected OAuth MCP app grants |
| `automation` | 21 | Observability alarms (`egress_inactivity`, `egress_error_spike`, mute, test, event history), HMAC-signed lifecycle webhooks, one-tap Slack interactive approvals, and org OpenTelemetry OTLP/HTTP trace export |
| `orgs` | 5 | Multi-organization workspaces and active org switching |
| `ci` | 13 | Ephemeral bare-metal GitHub Actions runners, jobs, secret-free Safe YOLO CI job debug sandboxes, right-sizing advice, and GitHub App installation linking |
| `account` | 19 | Health, caller identity, console overview, billing balance, 90-day compute & LLM usage attribution, per-sandbox cost breakdown, plans, checkout/portal links, nodes, audit logs, WebSocket tickets, offline docs ask, OIDC JWKS, inbound OIDC trust bindings, and WebAuthn passkeys |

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
