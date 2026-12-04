#!/usr/bin/env node
/**
 * ring0-mcp: Zero-dependency MCP stdio server binary for ring0.run.
 *
 * Configuration via CLI flags or environment variables:
 *   --api-url / RING0_API_URL   (default: https://api.ring0.run)
 *   --edge-url / RING0_EDGE_URL (default: https://on.ring0.run)
 *   --api-key / RING0_API_KEY
 */

import { Ring0McpServer, type Ring0McpServerOptions } from "./server.js";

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
    } else if (arg === "--help" || arg === "-h") {
      process.stderr.write(
        "Usage: ring0-mcp [--api-url URL] [--edge-url URL] [--api-key KEY]\n" +
          "Speaks Model Context Protocol (MCP) JSON-RPC 2.0 over stdio.\n",
      );
      process.exit(0);
    }
  }
  return opts;
}

const opts = parseArgs(process.argv.slice(2));
const server = new Ring0McpServer(opts);
await server.serveStdio(process.stdin, process.stdout);
