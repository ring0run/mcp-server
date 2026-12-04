# `@ring0/mcp-server`

Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 stdio server exposing [`ring0.run`](https://ring0.run) bare-metal Linux microVMs to Claude Desktop, Claude Code, Cursor, and any MCP-compatible agent harness.

## Using with AI Agents

If you are using an AI coding agent with this repository, point it to [`AGENTS.md`](./AGENTS.md) and the live platform reference rather than relying on static README lists:

- Concise index: [`https://ring0.run/llms.txt`](https://ring0.run/llms.txt)
- Full platform reference: [`https://ring0.run/llms-full.txt`](https://ring0.run/llms-full.txt)
- Interactive docs: [`https://ring0.run/docs`](https://ring0.run/docs)

## Quick Start (MCP Client Configuration)

Only `RING0_API_KEY` is required. The server targets `https://api.ring0.run` and `https://on.ring0.run` by default (override optionally with `RING0_API_URL` and `RING0_EDGE_URL`).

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

Or run from a local build:

```json
{
  "mcpServers": {
    "ring0": {
      "command": "node",
      "args": ["/path/to/mcp-server/dist/cli.js"],
      "env": {
        "RING0_API_KEY": "ring0_live_..."
      }
    }
  }
}
```

## Exposed Tools (10)

| Tool | Description |
| :--- | :--- |
| `ring0_create_sandbox` | Provision a new Ubuntu microVM sandbox (`micro` to `xlarge`, optional `/dev/kvm`, Safe YOLO egress) |
| `ring0_list_sandboxes` | List active, hibernated, and stopped sandboxes |
| `ring0_exec` | Run shell commands inside a sandbox |
| `ring0_hibernate` | Snapshot live RAM and disk state and pause compute billing |
| `ring0_wake` | Restore a hibernated sandbox in ~350-500ms with PIDs and sockets intact |
| `ring0_fork` | Fork a sandbox (`live_ram_and_disk` live clone or `disk_only`) |
| `ring0_list_approvals` | List pending Safe YOLO human-in-the-loop approval gates |
| `ring0_resolve_approval` | Approve or reject a held outbound API request |
| `ring0_desktop_screenshot` | Capture a 1080p PNG/WebP screenshot returned as an MCP `image` block |
| `ring0_destroy_sandbox` | Destroy a sandbox and stop billing |

See [`ring0.run`](https://ring0.run) for sizing tiers, hardware specs, and current pricing.

## Development

```bash
npm install
npm run typecheck
npm run build
npm test
```
