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

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs as nodeParseArgs } from "node:util";
import { Ring0McpServer, TOOLSETS, type Ring0McpServerOptions } from "./server.js";

export interface ParsedCliResult {
  help: boolean;
  options: Ring0McpServerOptions;
}

function requireNonEmptyOption(flag: string, value: string): string {
  const trimmed = value.trim();
  if (!trimmed) {
    throw new Error(`Flag ${flag} requires a non-empty value`);
  }
  return trimmed;
}

export function parseCliArgs(argv: string[]): ParsedCliResult {
  const { values } = nodeParseArgs({
    args: argv,
    strict: true,
    allowPositionals: false,
    options: {
      "api-url": { type: "string" },
      "edge-url": { type: "string" },
      "api-key": { type: "string" },
      sandbox: { type: "string" },
      toolsets: { type: "string" },
      "allow-admin-tools": { type: "boolean" },
      help: { type: "boolean", short: "h" },
    },
  });

  if (values.help) {
    return { help: true, options: {} };
  }

  const opts: Ring0McpServerOptions = {};
  if (values["api-url"] !== undefined) {
    opts.apiUrl = requireNonEmptyOption("--api-url", values["api-url"]);
  }
  if (values["edge-url"] !== undefined) {
    opts.edgeUrl = requireNonEmptyOption("--edge-url", values["edge-url"]);
  }
  if (values["api-key"] !== undefined) {
    opts.apiKey = requireNonEmptyOption("--api-key", values["api-key"]);
  }
  if (values.sandbox !== undefined) {
    const sandbox = requireNonEmptyOption("--sandbox", values.sandbox);
    if (sandbox.startsWith("-")) {
      throw new Error(`Flag --sandbox requires a sandbox ID value (got '${sandbox}')`);
    }
    opts.sandbox = sandbox;
  }
  if (values.toolsets !== undefined) {
    const rawToolsets = requireNonEmptyOption("--toolsets", values.toolsets);
    const parsedToolsets = rawToolsets
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (parsedToolsets.length === 0) {
      throw new Error("Flag --toolsets requires at least one non-empty toolset name");
    }
    opts.toolsets = parsedToolsets;
  }
  if (values["allow-admin-tools"]) {
    opts.allowAdminTools = true;
  }

  return { help: false, options: opts };
}

function printHelp(): void {
  process.stderr.write(
    "Usage: ring0-mcp [--api-key KEY] [--toolsets LIST|core] [--sandbox SANDBOX_ID] [--allow-admin-tools]\n" +
      "Speaks Model Context Protocol (MCP) JSON-RPC 2.0 over stdio with full ring0.run API parity.\n" +
      "For OAuth 2.1 browser login without API keys, connect to https://api.ring0.run/mcp.\n" +
      `Available toolsets: core, ${TOOLSETS.join(", ")}\n`,
  );
}

function isMainModule(): boolean {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
  }
}

if (isMainModule()) {
  let parsed: ParsedCliResult;
  try {
    parsed = parseCliArgs(process.argv.slice(2));
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`ring0-mcp: ${msg}\n`);
    process.exit(1);
  }

  if (parsed.help) {
    printHelp();
    process.exit(0);
  }

  const server = new Ring0McpServer(parsed.options);
  await server.serveStdio(process.stdin, process.stdout);
}
