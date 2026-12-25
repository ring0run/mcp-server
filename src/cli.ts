#!/usr/bin/env node
/**
 * ring0-mcp: Zero-dependency MCP stdio server binary for ring0.run.
 *
 * For browser OAuth 2.1 login (no manual API key required), connect directly to the
 * hosted Streamable HTTP endpoint: https://api.ring0.run/mcp
 *
 * Local stdio configuration via CLI flags, environment variables, or `~/.ring0/credentials.json`:
 *   --api-key / RING0_API_KEY
 *   --toolsets / RING0_MCP_TOOLSETS (comma-separated toolset filter or `core` preset)
 *   --sandbox / RING0_MCP_SANDBOX (pin session to a single sandbox ID)
 */

import { Ring0McpServer, TOOLSETS, type Ring0McpServerOptions } from "./server.js";

function parseArgs(argv: string[]): Ring0McpServerOptions {
  const opts: Ring0McpServerOptions = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--api-url" && argv[i + 1]) {
      opts.apiUrl = argv[++i];
    } else if (arg === "--edge-url" && argv[i + 1]) {
      opts.edgeUrl = argv[++i];
    } else if (arg === "--api-key" && argv[i + 1]) {
      opts.apiKey = argv[++i];
    } else if (arg === "--sandbox" && argv[i + 1]) {
      opts.sandbox = argv[++i];
    } else if (arg === "--toolsets" && argv[i + 1]) {
      opts.toolsets = argv[++i]
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
    } else if (arg === "--help" || arg === "-h") {
      process.stderr.write(
        "Usage: ring0-mcp [--api-key KEY] [--toolsets LIST|core] [--sandbox SANDBOX_ID]\n" +
          "Speaks Model Context Protocol (MCP) JSON-RPC 2.0 over stdio with full ring0.run API parity.\n" +
          "For OAuth 2.1 browser login without API keys, connect to https://api.ring0.run/mcp.\n" +
          `Available toolsets: core, ${TOOLSETS.join(", ")}\n`,
      );
      process.exit(0);
    }
  }
  return opts;
}

const opts = parseArgs(process.argv.slice(2));
const server = new Ring0McpServer(opts);
await server.serveStdio(process.stdin, process.stdout);
