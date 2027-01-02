/**
 * @ring0/mcp-server: MCP JSON-RPC 2.0 stdio server for ring0.run (zero third-party dependencies).
 *
 * Drives all 231 tools directly from the canonical `tools.json` manifest so local stdio
 * and hosted Streamable HTTP (`https://api.ring0.run/mcp`) stay at 100% API parity.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Ring0Client, Ring0Error } from "@ring0/sdk";
import * as ring0Sdk from "@ring0/sdk";

export const SERVER_INFO = {
  name: "ring0-mcp-server",
  version: "0.11.0", // x-release-please-version
} as const;

/**
 * Initialize-handshake protocol revisions this server implements, newest first.
 * A client requesting any other version is answered with the newest one, as the
 * MCP lifecycle specification requires.
 */
export const SUPPORTED_PROTOCOL_VERSIONS = [
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
] as const;
export const DEFAULT_PROTOCOL_VERSION = SUPPORTED_PROTOCOL_VERSIONS[0];

export interface McpToolAnnotations {
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
}

export interface McpToolDefinition {
  name: string;
  description: string;
  annotations?: McpToolAnnotations;
  inputSchema: {
    type: "object";
    required?: string[];
    properties: Record<string, unknown>;
    additionalProperties: boolean;
  };
}

export const IMPLEMENTED_HTTP_SPEC_KEYS = [
  "method",
  "path",
  "pathParams",
  "queryParams",
  "headerParams",
  "bodyFields",
  "bodyRootArg",
  "responseMode",
] as const;

interface CatalogHttpSpec {
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  path: string;
  pathParams: Record<string, string>;
  queryParams: Record<string, string>;
  headerParams: Record<string, string>;
  bodyFields: Record<string, string>;
  bodyRootArg?: string;
  responseMode: "json" | "image" | "sse_collect" | "empty";
}

export type McpToolPrivilege = "agent" | "operator";

interface CatalogToolEntry extends McpToolDefinition {
  toolset: string;
  privilege: McpToolPrivilege;
  http: CatalogHttpSpec;
}

/**
 * Deny-by-default privilege check: only tools explicitly classified as `"agent"` in the
 * canonical catalog may be listed or invoked under ambient CLI fallback credentials.
 */
export function isAgentToolPrivilege(entry: { privilege?: unknown } | undefined): boolean {
  return entry?.privilege === "agent";
}

interface ToolCatalogFile {
  version: string;
  tools: CatalogToolEntry[];
}

export interface McpTextContent {
  type: "text";
  text: string;
}

export interface McpImageContent {
  type: "image";
  data: string;
  mimeType: string;
}

export type McpContentBlock = McpTextContent | McpImageContent;

export interface McpCallToolResult {
  content: McpContentBlock[];
  isError: boolean;
}

export interface JsonRpcErrorObject {
  code: number;
  message: string;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: JsonRpcErrorObject;
}

export interface Ring0McpServerOptions {
  client?: Ring0Client;
  apiUrl?: string;
  edgeUrl?: string;
  apiKey?: string;
  toolsets?: string[];
  sandbox?: string;
  allowAdminTools?: boolean;
}

const CATALOG: ToolCatalogFile = JSON.parse(
  fs.readFileSync(new URL("./tools.json", import.meta.url), "utf8"),
) as ToolCatalogFile;

export const TOOL_CATALOG_VERSION = CATALOG.version;

const ALL_CATALOG_ENTRIES: readonly CatalogToolEntry[] = CATALOG.tools;
const ENTRY_BY_NAME = new Map<string, CatalogToolEntry>(
  ALL_CATALOG_ENTRIES.map((entry) => [entry.name, entry]),
);

/**
 * Operator-privilege tools disabled by default unless `--allow-admin-tools` /
 * `RING0_MCP_ALLOW_ADMIN_TOOLS=true` / `allowAdminTools: true` is explicitly passed.
 * Derived deny-by-default from `tools.json`: any tool whose `privilege !== "agent"` is restricted.
 */
export const RESTRICTED_OPERATOR_TOOLS: ReadonlySet<string> = new Set(
  ALL_CATALOG_ENTRIES.filter((entry) => !isAgentToolPrivilege(entry)).map((entry) => entry.name),
);

/**
 * Agent-privilege tools that can bypass idle hibernation or lifecycle caps (for example
 * looping 24h keep-awake leases). Disabled under ambient CLI fallback credentials unless
 * `allowAdminTools` is explicitly enabled, and excluded in single-sandbox pinned mode.
 */
export const RESTRICTED_AMBIENT_AGENT_TOOLS: ReadonlySet<string> = new Set([
  "ring0_set_keep_awake",
]);

/**
 * Policy-override and limit-relaxation arguments on agent-privilege tools that derive a microVM
 * or update sandbox lifecycle caps. Disabled under ambient CLI fallback credentials so a
 * prompt-injected agent cannot relax egress, approval, compute cost, or TTL guardrails.
 */
export const RESTRICTED_DERIVED_VM_POLICY_ARGS: Readonly<Record<string, readonly string[]>> = {
  ring0_fork: ["network_policy"],
  ring0_start_race: ["network_policy", "budgets", "max_llm_spend_usd"],
  ring0_rewind_sandbox: ["network_policy"],
  ring0_debug_fork_receipt: ["network_policy"],
  ring0_debug_gha_job: ["network_policy"],
  ring0_update_sandbox: [
    "max_compute_cost_usd",
    "compute_cost_action",
    "hard_ttl_secs",
    "idle_hibernate_secs",
  ],
};

/**
 * Arguments rejected in single-sandbox pinned mode (`--sandbox <id>`) so a pinned agent cannot
 * clear/raise compute cost caps, disable lifecycle limits, or schedule auto-destruction of the
 * pinned sandbox via TTL or hibernation retention timers.
 */
export const PINNED_SANDBOX_RESTRICTED_ARGS: Readonly<Record<string, readonly string[]>> = {
  ring0_update_sandbox: [
    "max_compute_cost_usd",
    "compute_cost_action",
    "hard_ttl_secs",
    "idle_hibernate_secs",
    "sleep_ttl_secs",
  ],
  ring0_hibernate: ["sleep_ttl_secs"],
};

const MAX_RUN_OUTPUT_LONG_POLL_WAIT_MS = 15_000;

/**
 * Snapshot-capable creation tools where combining `from_snapshot` with `network_policy`,
 * `environment`, or `max_llm_spend_usd` under ambient CLI fallback credentials could boot a
 * restricted snapshot with a relaxed egress policy or higher spend cap.
 */
export const RESTRICTED_SNAPSHOT_POLICY_TOOLS: ReadonlySet<string> = new Set([
  "ring0_create_sandbox",
  "ring0_get_or_create_named_sandbox",
  "ring0_create_eval",
]);

/**
 * Per-tool minimum HTTP client timeout overrides (milliseconds), aligned with `@ring0/sdk`
 * long-running mutation and exec headroom so completed server operations are not aborted at 60s.
 */
export const TOOL_DEFAULT_TIMEOUT_MS: Readonly<Record<string, number>> = {
  ring0_create_sandbox: 120_000,
  ring0_get_or_create_named_sandbox: 120_000,
  ring0_resize_sandbox: 120_000,
  ring0_hibernate: 120_000,
  ring0_wake: 120_000,
  ring0_stop_sandbox: 120_000,
  ring0_fork: 120_000,
  ring0_recover_sandbox: 120_000,
  ring0_exec: 75_000,
  ring0_start_run: 120_000,
  ring0_wait_run: 75_000,
  ring0_create_snapshot: 300_000,
  ring0_snapshot_volume: 180_000,
  ring0_start_race: 180_000,
  ring0_promote_race: 120_000,
  ring0_create_stack: 180_000,
  ring0_hibernate_stack: 120_000,
  ring0_wake_stack: 120_000,
  ring0_fork_stack: 180_000,
  ring0_debug_gha_job: 180_000,
  ring0_freeze_debug_artifact: 120_000,
  ring0_debug_fork_receipt: 120_000,
  ring0_create_checkpoint: 120_000,
  ring0_rewind_sandbox: 120_000,
  ring0_create_template: 240_000,
  ring0_build_template: 240_000,
  ring0_create_eval: 180_000,
  simulate_procedure: 180_000,
  test_procedure_input: 120_000,
  invoke_procedure: 120_000,
  decide_procedure_approval: 120_000,
  act_on_procedure_invocation: 120_000,
};

/**
 * Compute the effective HTTP client timeout in milliseconds for an MCP tool invocation.
 * Returns `0` to disable client timeout for `sse_collect` streams when `timeout_secs` is omitted,
 * or `undefined` to fall back to `clientTimeoutMs`.
 */
export function resolveToolTimeoutMs(
  entry: { name: string; http: { responseMode: string } },
  args: Record<string, unknown>,
  clientTimeoutMs: number,
): number | undefined {
  const rawTimeoutSecs =
    typeof args.timeout_secs === "number" &&
    Number.isFinite(args.timeout_secs) &&
    args.timeout_secs > 0
      ? args.timeout_secs
      : undefined;

  if (entry.http.responseMode === "sse_collect") {
    if (rawTimeoutSecs !== undefined) {
      return Math.max(clientTimeoutMs, (rawTimeoutSecs + 15) * 1000);
    }
    return 0;
  }

  if (clientTimeoutMs <= 0) {
    return 0;
  }

  const toolDefault = TOOL_DEFAULT_TIMEOUT_MS[entry.name] ?? 0;
  const argTimeout = rawTimeoutSecs !== undefined ? (rawTimeoutSecs + 15) * 1000 : 0;
  let waitTimeout = 0;
  if (entry.name === "ring0_read_run_output") {
    const rawWaitMs =
      typeof args.wait_ms === "number" && Number.isFinite(args.wait_ms) && args.wait_ms > 0
        ? Math.min(Math.trunc(args.wait_ms), MAX_RUN_OUTPUT_LONG_POLL_WAIT_MS)
        : args.follow === true
          ? MAX_RUN_OUTPUT_LONG_POLL_WAIT_MS
          : 0;
    if (rawWaitMs > 0) {
      waitTimeout = rawWaitMs + 15_000;
    }
  }
  const desired = Math.max(toolDefault, argTimeout, waitTimeout);
  if (desired > 0) {
    return Math.max(clientTimeoutMs, desired);
  }
  return undefined;
}

/**
 * Crisp essential workflow preset selected via `--toolsets core` / `RING0_MCP_TOOLSETS=core`
 * (or `?toolsets=core` on hosted Streamable HTTP MCP).
 */
export const CORE_TOOLSET_TOOLS: ReadonlySet<string> = new Set([
  "ring0_create_sandbox",
  "ring0_list_sandboxes",
  "ring0_get_sandbox",
  "ring0_exec",
  "ring0_read_file",
  "ring0_write_file",
  "ring0_hibernate",
  "ring0_wake",
  "ring0_fork",
  "ring0_destroy_sandbox",
  "ring0_create_preview_token",
  "ring0_start_run",
  "ring0_list_runs",
  "ring0_read_run_output",
  "ring0_list_approvals",
  "ring0_list_secrets",
]);

/**
 * Tools that accept `sandbox_id` in pathParams but destroy the sandbox, create new fleet
 * sandboxes outside a single-sandbox pinned scope, or bypass idle hibernation / auto-destroy.
 */
export const SINGLE_SANDBOX_EXCLUDED_TOOLS: ReadonlySet<string> = new Set([
  "ring0_destroy_sandbox",
  "ring0_fork",
  "ring0_start_race",
  "ring0_recover_sandbox",
  "ring0_set_keep_awake",
]);

const SENSITIVE_OUTPUT_KEYS: ReadonlySet<string> = new Set([
  "authorization",
  "cookie",
  "set-cookie",
  "set_cookie",
  "jwt",
  "dsn",
  "otp",
  "totp",
  "password",
  "private_key",
  "private-key",
]);

const SCHEMA_CONTAINER_KEYS: ReadonlySet<string> = new Set([
  "input_schema",
  "output_schema",
]);

const TOKEN_MINTING_TOOLS: ReadonlySet<string> = new Set([
  "ring0_create_api_key",
  "ring0_attenuate_api_key",
  "ring0_rotate_api_key",
  "ring0_create_preview_token",
  "ring0_set_preview_ports",
  "ring0_mint_sandbox_oidc_token",
  "ring0_create_ws_ticket",
  "ring0_create_webhook",
  "ring0_rotate_webhook",
  "create_authority_source",
  "rotate_authority_source_secret",
  "mint_authority_event",
]);

/**
 * Returns true if a catalog tool is an in-sandbox agent tool permitted under `--sandbox <id>`.
 */
export function isSingleSandboxTool(entry: {
  name: string;
  privilege?: unknown;
  http: { pathParams: Record<string, string> };
}): boolean {
  return (
    isAgentToolPrivilege(entry) &&
    Object.values(entry.http.pathParams).includes("sandbox_id") &&
    !SINGLE_SANDBOX_EXCLUDED_TOOLS.has(entry.name)
  );
}

export function scrubBearerToken(text: string, bearerToken: string): string {
  if (!bearerToken || !text.includes(bearerToken)) return text;
  return text.split(bearerToken).join("[redacted]");
}

export function scrubMcpOutputValue(
  value: unknown,
  bearerToken: string,
  scrubSensitiveKeys: boolean,
): unknown {
  if (typeof value === "string") {
    return scrubBearerToken(value, bearerToken);
  }
  if (Array.isArray(value)) {
    return value.map((item) => scrubMcpOutputValue(item, bearerToken, scrubSensitiveKeys));
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const normalizedKey = k.trim().toLowerCase();
      if (SCHEMA_CONTAINER_KEYS.has(normalizedKey)) {
        // Preserve JSON Schema definitions (e.g. properties.password = { type: "string" }) while
        // still scrubbing any accidental bearer token strings inside descriptions or examples.
        out[k] = scrubMcpOutputValue(v, bearerToken, false);
      } else if (scrubSensitiveKeys && SENSITIVE_OUTPUT_KEYS.has(normalizedKey) && typeof v === "string") {
        out[k] = "[redacted]";
      } else {
        out[k] = scrubMcpOutputValue(v, bearerToken, scrubSensitiveKeys);
      }
    }
    return out;
  }
  return value;
}

function toPublicToolDefinition(
  entry: CatalogToolEntry,
  pinnedSandbox?: string,
  restrictOperatorTools = false,
): McpToolDefinition {
  const restrictedSet = new Set<string>();
  if (restrictOperatorTools) {
    for (const arg of RESTRICTED_DERIVED_VM_POLICY_ARGS[entry.name] ?? []) {
      restrictedSet.add(arg);
    }
  }
  if (pinnedSandbox) {
    for (const arg of PINNED_SANDBOX_RESTRICTED_ARGS[entry.name] ?? []) {
      restrictedSet.add(arg);
    }
  }
  const shouldStripProps = restrictedSet.size > 0;
  const restrictPinnedTtlAction =
    Boolean(pinnedSandbox) &&
    entry.name === "ring0_update_sandbox" &&
    isPlainObject(entry.inputSchema.properties.ttl_action);
  if (!pinnedSandbox && !shouldStripProps) {
    return {
      name: entry.name,
      description: entry.description,
      annotations: entry.annotations,
      inputSchema: entry.inputSchema,
    };
  }
  const properties: Record<string, unknown> = shouldStripProps
    ? Object.fromEntries(
        Object.entries(entry.inputSchema.properties).filter(([key]) => !restrictedSet.has(key)),
      )
    : { ...entry.inputSchema.properties };
  if (restrictPinnedTtlAction && isPlainObject(properties.ttl_action)) {
    const ttlSchema = properties.ttl_action;
    if (Array.isArray(ttlSchema.enum)) {
      properties.ttl_action = {
        ...ttlSchema,
        enum: ttlSchema.enum.filter((val) => val !== "destroy"),
      };
    }
  }
  let required = entry.inputSchema.required;
  if (pinnedSandbox && required !== undefined) {
    required = required.filter((r) => r !== "sandbox_id");
  }
  if (shouldStripProps && required !== undefined) {
    required = required.filter((r) => !restrictedSet.has(r));
  }
  return {
    name: entry.name,
    description: entry.description,
    annotations: entry.annotations,
    inputSchema: {
      ...entry.inputSchema,
      properties,
      ...(required !== undefined ? { required } : {}),
    },
  };
}

/**
 * Complete canonical catalog of all ring0.run MCP tools (100% API parity).
 */
export const TOOLS: readonly McpToolDefinition[] = ALL_CATALOG_ENTRIES.map((entry) =>
  toPublicToolDefinition(entry),
);

/**
 * Distinct toolset names available for optional `--toolsets` / `RING0_MCP_TOOLSETS` filtering.
 */
export const TOOLSETS: readonly string[] = Array.from(
  new Set(ALL_CATALOG_ENTRIES.map((entry) => entry.toolset)),
);

interface PropertySchema {
  type?: string | readonly string[];
  enum?: readonly string[];
  items?: { type?: string };
  additionalProperties?: { type?: string } | boolean;
}

function jsonType(value: unknown): string {
  if (Array.isArray(value)) return "array";
  if (typeof value === "number") {
    return Number.isInteger(value) ? "integer" : "number";
  }
  return typeof value;
}

function matchesSchemaType(expected: string | readonly string[], actual: string): boolean {
  if (Array.isArray(expected)) {
    return expected.some((candidate) => matchesSchemaType(candidate, actual));
  }
  if (expected === actual) return true;
  if (expected === "number" && actual === "integer") return true;
  return false;
}

/**
 * Enforce the tool's declared inputSchema so a mistyped, misspelled, missing, or out-of-enum
 * argument comes back as a tool error the model can correct, instead of being silently dropped.
 * `null` counts as absent for optional fields.
 */
function validateArguments(tool: CatalogToolEntry, args: Record<string, unknown>): void {
  for (const reqField of tool.inputSchema.required ?? []) {
    const val = args[reqField];
    if (val === undefined || val === null) {
      throw new Error(`Missing required argument '${reqField}' for ${tool.name}`);
    }
    if (typeof val === "string" && val.trim().length === 0) {
      throw new Error(`Missing required string argument '${reqField}'`);
    }
  }

  for (const [field, value] of Object.entries(args)) {
    const schema = tool.inputSchema.properties[field] as PropertySchema | undefined;
    if (!schema) {
      const known = Object.keys(tool.inputSchema.properties).join(", ") || "none";
      throw new Error(`Unknown argument '${field}' for ${tool.name} (accepted: ${known})`);
    }
    if (value === null || value === undefined) continue;
    const actual = jsonType(value);
    if (schema.type && !matchesSchemaType(schema.type, actual)) {
      throw new Error(`Argument '${field}' must be of type ${schema.type}, got ${actual}`);
    }
    if (schema.enum && !schema.enum.includes(value as string)) {
      throw new Error(`Argument '${field}' must be one of: ${schema.enum.join(", ")}`);
    }
    const itemType = schema.items?.type;
    if (
      itemType &&
      (value as unknown[]).some((item) => !matchesSchemaType(itemType, jsonType(item)))
    ) {
      throw new Error(`Argument '${field}' must contain only ${itemType} items`);
    }
    const valueType =
      typeof schema.additionalProperties === "object" ? schema.additionalProperties.type : undefined;
    if (
      valueType &&
      Object.values(value as object).some((v) => !matchesSchemaType(valueType, jsonType(v)))
    ) {
      throw new Error(`Argument '${field}' must map keys to ${valueType} values`);
    }
  }

  if (tool.name === "ring0_write_file") {
    const hasContent = typeof args.content === "string";
    const hasBase64 = typeof args.content_base64 === "string";
    if (!hasContent && !hasBase64) {
      throw new Error("Provide either 'content' or 'content_base64' for ring0_write_file");
    }
  }

  if (tool.name === "ring0_desktop_input") {
    const action = typeof args.action === "string" ? args.action : "";
    if (
      (action === "mouse_move" || action === "mouse_click" || action === "double_click") &&
      (typeof args.x !== "number" || typeof args.y !== "number")
    ) {
      throw new Error(`${action} requires integer arguments 'x' and 'y'`);
    }
    if (action === "mouse_down" || action === "mouse_up") {
      const hasX = typeof args.x === "number";
      const hasY = typeof args.y === "number";
      if (hasX !== hasY) {
        throw new Error(`${action} requires both 'x' and 'y' when coordinates are specified`);
      }
    }
    if (
      action === "mouse_drag" &&
      (typeof args.x !== "number" ||
        typeof args.y !== "number" ||
        typeof args.end_x !== "number" ||
        typeof args.end_y !== "number")
    ) {
      throw new Error("mouse_drag requires integer arguments 'x', 'y', 'end_x', and 'end_y'");
    }
    if (action === "type_text" && typeof args.text !== "string") {
      throw new Error("type_text requires string argument 'text'");
    }
    if (
      (action === "key_press" || action === "key_down" || action === "key_up") &&
      typeof args.key !== "string"
    ) {
      throw new Error(`${action} requires string argument 'key'`);
    }
    if (action === "scroll") {
      const dy = typeof args.delta_y === "number" ? args.delta_y : 0;
      const dx = typeof args.delta_x === "number" ? args.delta_x : 0;
      if (typeof args.x !== "number" || typeof args.y !== "number" || (dy === 0 && dx === 0)) {
        throw new Error(
          "scroll requires integer arguments 'x', 'y', and a non-zero 'delta_y' or 'delta_x'",
        );
      }
    }
  }
}

const DEFAULT_CREDENTIAL_API_URL = "https://api.ring0.run";
const ENCODED_TRAVERSAL_RE = /%(?:2e|2f|5c|00)/i;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

function normalizeOptionalString(value: string | undefined): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function isTruthyEnv(value: string | undefined): boolean {
  if (typeof value !== "string") return false;
  const normalized = value.trim().toLowerCase();
  return normalized === "1" || normalized === "true" || normalized === "yes";
}

function normalizeApiUrl(raw: string): string {
  let clean = raw.trim().replace(/\/+$/, "");
  if (clean.endsWith("/api/v1")) {
    clean = clean.slice(0, -"/api/v1".length);
  }
  try {
    const parsed = new URL(clean);
    if (parsed.username || parsed.password || parsed.search || parsed.hash) {
      return clean;
    }
    const pathname = parsed.pathname.replace(/\/+$/, "");
    return pathname && pathname !== "/" ? `${parsed.origin}${pathname}` : parsed.origin;
  } catch {
    return clean;
  }
}

/**
 * Validate a single URL path segment before percent-encoding it into an API request path.
 * Rejects empty strings, `.`, `..`, path separators, query/fragment delimiters, control
 * characters (including NUL), and pre-encoded traversal sequences (`%2e`, `%2f`, `%5c`, `%00`).
 */
export function validatePathSegment(name: string, value: unknown): string {
  if (value === undefined || value === null) {
    throw new Error(`Missing required path parameter '${name}'`);
  }
  if (typeof value !== "string" && typeof value !== "number") {
    throw new Error(`Invalid path parameter '${name}': expected string`);
  }
  if (typeof value === "number" && !Number.isFinite(value)) {
    throw new Error(`Invalid path parameter '${name}': must be a finite number`);
  }
  const str = typeof value === "number" ? String(value) : value;
  const trimmed = str.trim();
  if (trimmed.length === 0) {
    throw new Error(`Invalid path parameter '${name}': must not be empty`);
  }
  if (str === "." || str === ".." || trimmed === "." || trimmed === "..") {
    throw new Error(
      `Invalid path parameter '${name}': path traversal segments '.' and '..' are not allowed`,
    );
  }
  if (
    str.includes("/") ||
    str.includes("\\") ||
    str.includes("?") ||
    str.includes("#") ||
    CONTROL_CHAR_RE.test(str) ||
    ENCODED_TRAVERSAL_RE.test(str)
  ) {
    throw new Error(
      `Invalid path parameter '${name}': contains disallowed path separator, control, or encoded traversal characters`,
    );
  }
  return str;
}

/**
 * Validate a snapshot identifier (which may be a slash-delimited dataset snapshot path such as
 * `ring0/user-snapshots/sbx-abc@label`) before percent-encoding it into a single URL segment.
 * Delegates to `@ring0/sdk`'s exported `validateSnapshotId` when available, with an identical
 * local fallback for older `@ring0/sdk` releases.
 */
export function validateSnapshotId(name: string, value: unknown): string {
  const sdkValidate = (
    ring0Sdk as unknown as {
      validateSnapshotId?: (val: unknown, paramName?: string) => string;
    }
  ).validateSnapshotId;
  if (typeof sdkValidate === "function") {
    return sdkValidate(value, name);
  }
  if (value === undefined || value === null) {
    throw new Ring0Error(`${name} is required`, { code: "invalid_argument" });
  }
  if (typeof value !== "string") {
    throw new Ring0Error(`Invalid ${name}: expected string`, { code: "invalid_argument" });
  }
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed !== value) {
    throw new Ring0Error(`Invalid ${name}: must not be empty or have surrounding whitespace`, {
      code: "invalid_argument",
    });
  }
  if (
    value.startsWith("/") ||
    value.endsWith("/") ||
    value.includes("\\") ||
    value.includes("?") ||
    value.includes("#") ||
    /\s/.test(value) ||
    CONTROL_CHAR_RE.test(value) ||
    ENCODED_TRAVERSAL_RE.test(value)
  ) {
    throw new Ring0Error(
      `Invalid ${name}: contains disallowed separator, whitespace, control, or encoded traversal characters`,
      { code: "invalid_argument" },
    );
  }
  for (const part of value.split("/")) {
    if (!part || part === "." || part === "..") {
      throw new Ring0Error(
        `Invalid ${name}: path traversal or empty segments are not allowed`,
        { code: "invalid_argument" },
      );
    }
  }
  return value;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function resolveLocalCredentialsPaths(
  env: NodeJS.ProcessEnv = process.env,
  homeDir: string = os.homedir(),
): string[] {
  const candidates: string[] = [];
  const pushUnique = (p: string) => {
    if (p && !candidates.includes(p)) candidates.push(p);
  };

  const configDir = env.RING0_CONFIG_DIR?.trim();
  if (configDir) {
    pushUnique(path.join(configDir, "credentials.json"));
  }
  const xdgConfigHome = env.XDG_CONFIG_HOME?.trim();
  if (xdgConfigHome) {
    pushUnique(path.join(xdgConfigHome, "ring0", "credentials.json"));
  }
  const resolvedHome = env.HOME?.trim() || homeDir?.trim();
  if (resolvedHome) {
    pushUnique(path.join(resolvedHome, ".config", "ring0", "credentials.json"));
    pushUnique(path.join(resolvedHome, ".ring0", "credentials.json"));
  }
  return candidates;
}

export function readLocalCredentialsFallback(
  requestedApiUrl?: string,
  env: NodeJS.ProcessEnv = process.env,
  homeDir: string = os.homedir(),
): { apiKey?: string; apiUrl?: string } {
  const cleanedRequested = normalizeOptionalString(requestedApiUrl);
  const targetUrl = cleanedRequested ? normalizeApiUrl(cleanedRequested) : undefined;

  for (const credPath of resolveLocalCredentialsPaths(env, homeDir)) {
    try {
      if (!fs.existsSync(credPath)) continue;
      const parsed: unknown = JSON.parse(fs.readFileSync(credPath, "utf8"));
      if (!isPlainObject(parsed)) continue;

      // Current ring0-cli schema: { version, profiles: { "<normalized_api_url>": { api_key } } }
      if (isPlainObject(parsed.profiles)) {
        const validProfiles: Array<{ apiUrl: string; apiKey: string }> = [];
        for (const [rawUrl, rawEntry] of Object.entries(parsed.profiles)) {
          if (!isPlainObject(rawEntry)) continue;
          const rawKey = rawEntry.api_key;
          if (typeof rawKey !== "string" || !rawKey.trim()) continue;
          const normUrl = normalizeApiUrl(rawUrl);
          if (!normUrl) continue;
          validProfiles.push({ apiUrl: normUrl, apiKey: rawKey.trim() });
        }

        if (targetUrl) {
          const matched = validProfiles.find((p) => p.apiUrl === targetUrl);
          if (matched) {
            return { apiKey: matched.apiKey, apiUrl: matched.apiUrl };
          }
          continue;
        }

        const defaultProfile = validProfiles.find(
          (p) => p.apiUrl === DEFAULT_CREDENTIAL_API_URL,
        );
        if (defaultProfile) {
          return { apiKey: defaultProfile.apiKey, apiUrl: defaultProfile.apiUrl };
        }
        if (validProfiles.length === 1) {
          return { apiKey: validProfiles[0].apiKey, apiUrl: validProfiles[0].apiUrl };
        }
        continue;
      }

      // Legacy flat schema: { api_key, api_url? }
      // Legacy files with no api_url are bound strictly to DEFAULT_CREDENTIAL_API_URL.
      const legacyKey =
        typeof parsed.api_key === "string" && parsed.api_key.trim()
          ? parsed.api_key.trim()
          : undefined;
      if (!legacyKey) continue;
      const legacyUrl =
        typeof parsed.api_url === "string" && parsed.api_url.trim()
          ? normalizeApiUrl(parsed.api_url)
          : DEFAULT_CREDENTIAL_API_URL;
      if (targetUrl && legacyUrl !== targetUrl) {
        continue;
      }
      return { apiKey: legacyKey, apiUrl: legacyUrl };
    } catch {
      // Ignore malformed or unreadable candidate and continue fallback chain.
    }
  }
  return {};
}

export interface ParsedSsePayload {
  events: Array<{ event: string; data: unknown }>;
  text: string;
  stderr?: string;
  thread_id?: string;
  exit_code?: number;
  error?: string;
}

export function parseSsePayload(rawText: string): ParsedSsePayload {
  const events: Array<{ event: string; data: unknown }> = [];
  const textParts: string[] = [];
  const stderrParts: string[] = [];
  let threadId: string | undefined;
  let exitCode: number | undefined;
  let errorMessage: string | undefined;
  let eventName = "message";
  let dataLines: string[] = [];

  const flush = () => {
    if (dataLines.length === 0) {
      eventName = "message";
      return;
    }
    const raw = dataLines.join("\n");
    let parsed: unknown = raw;
    try {
      parsed = JSON.parse(raw);
    } catch {
      // plain text frame
    }
    events.push({ event: eventName, data: parsed });
    if (typeof parsed === "string") {
      if (eventName === "stderr") {
        stderrParts.push(parsed);
      } else if (eventName === "error") {
        if (!errorMessage && parsed.trim().length > 0) {
          errorMessage = parsed.trim();
        }
      } else if (eventName !== "exit") {
        textParts.push(parsed);
      }
    } else if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const obj = parsed as Record<string, unknown>;
      if (threadId === undefined && typeof obj.thread_id === "string" && obj.thread_id.length > 0) {
        threadId = obj.thread_id;
      }
      if (typeof obj.delta === "string") {
        textParts.push(obj.delta);
      } else if (typeof obj.text === "string") {
        textParts.push(obj.text);
      } else if (typeof obj.content === "string") {
        textParts.push(obj.content);
      } else if (typeof obj.stdout === "string") {
        textParts.push(obj.stdout);
      } else if (eventName === "stdout" && typeof obj.data === "string") {
        textParts.push(obj.data);
      } else if (eventName === "stderr" && typeof obj.data === "string") {
        stderrParts.push(obj.data);
      } else if (eventName === "error") {
        const candidate =
          typeof obj.message === "string"
            ? obj.message
            : typeof obj.error === "string"
              ? obj.error
              : typeof obj.data === "string"
                ? obj.data
                : undefined;
        if (!errorMessage && candidate && candidate.trim().length > 0) {
          errorMessage = candidate.trim();
        }
      }

      if (eventName === "exit" || obj.done === true) {
        if (typeof obj.exit_code === "number" && Number.isFinite(obj.exit_code)) {
          exitCode = obj.exit_code;
          if (
            obj.exit_code !== 0 &&
            !errorMessage &&
            typeof obj.data === "string" &&
            obj.data.trim().length > 0
          ) {
            errorMessage = obj.data.trim();
          }
        }
      }
    }
    eventName = "message";
    dataLines = [];
  };

  for (const line of rawText.split(/\r?\n/)) {
    if (line === "") {
      flush();
      continue;
    }
    if (line.startsWith(":")) continue;
    const idx = line.indexOf(":");
    const field = idx === -1 ? line : line.slice(0, idx);
    let val = idx === -1 ? "" : line.slice(idx + 1);
    if (val.startsWith(" ")) val = val.slice(1);
    if (field === "event") eventName = val.trim() || "message";
    else if (field === "data") dataLines.push(val);
  }
  flush();

  const stderr = stderrParts.join("");
  const payload: ParsedSsePayload = {
    events,
    text: textParts.join(""),
  };
  if (stderr.length > 0) payload.stderr = stderr;
  if (threadId !== undefined) payload.thread_id = threadId;
  if (exitCode !== undefined) payload.exit_code = exitCode;
  if (errorMessage !== undefined) payload.error = errorMessage;
  return payload;
}

function jsonTextResult(payload: unknown): McpCallToolResult {
  return {
    content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
    isError: false,
  };
}

/**
 * MCP JSON-RPC 2.0 message handler backed by a Ring0Client.
 */
export class Ring0McpServer {
  readonly client: Ring0Client;
  readonly activeTools: readonly McpToolDefinition[];
  readonly pinnedSandbox?: string;
  readonly usedFallbackCredentials: boolean;
  readonly allowAdminTools: boolean;
  private readonly _restrictOperatorTools: boolean;
  private readonly _restrictAmbientAgentPolicies: boolean;
  private readonly _activeToolEntries: Map<string, CatalogToolEntry>;
  initialized: boolean;

  constructor(options: Ring0McpServerOptions = {}) {
    let usedFallbackCredentials = false;
    if (options.client) {
      this.client = options.client;
    } else {
      const explicitApiKey =
        normalizeOptionalString(options.apiKey) ??
        normalizeOptionalString(process.env.RING0_API_KEY);
      const explicitApiUrl =
        normalizeOptionalString(options.apiUrl) ??
        normalizeOptionalString(process.env.RING0_API_URL);
      const normalizedRequestedApiUrl = explicitApiUrl
        ? normalizeApiUrl(explicitApiUrl)
        : undefined;
      const edgeUrl =
        normalizeOptionalString(options.edgeUrl) ??
        normalizeOptionalString(process.env.RING0_EDGE_URL);

      let resolvedApiUrl: string | undefined;
      let resolvedApiKey: string | undefined;

      if (explicitApiKey) {
        resolvedApiKey = explicitApiKey;
        resolvedApiUrl = normalizedRequestedApiUrl;
      } else {
        const fallback = readLocalCredentialsFallback(normalizedRequestedApiUrl);
        if (fallback.apiKey) {
          const fallbackUrl = fallback.apiUrl
            ? normalizeApiUrl(fallback.apiUrl)
            : DEFAULT_CREDENTIAL_API_URL;
          if (!normalizedRequestedApiUrl || normalizedRequestedApiUrl === fallbackUrl) {
            resolvedApiKey = fallback.apiKey;
            resolvedApiUrl = fallbackUrl;
            usedFallbackCredentials = true;
          } else {
            resolvedApiUrl = normalizedRequestedApiUrl;
          }
        } else {
          resolvedApiUrl = normalizedRequestedApiUrl;
        }
      }

      this.client = new Ring0Client({
        apiUrl: resolvedApiUrl ?? DEFAULT_CREDENTIAL_API_URL,
        edgeUrl,
        apiKey: resolvedApiKey ?? "",
      });
    }

    const rawSandbox =
      normalizeOptionalString(options.sandbox) ??
      normalizeOptionalString(process.env.RING0_MCP_SANDBOX);
    this.pinnedSandbox = rawSandbox ? validatePathSegment("sandbox", rawSandbox) : undefined;

    const allowAdminTools =
      options.allowAdminTools ??
      (isTruthyEnv(process.env.RING0_MCP_ALLOW_ADMIN_TOOLS) ||
        process.argv.slice(2).includes("--allow-admin-tools"));
    this.usedFallbackCredentials = usedFallbackCredentials;
    this.allowAdminTools = allowAdminTools;
    // Operator-privilege tools are opt-in across ALL credential sources (including RING0_API_KEY
    // and --api-key) so a prompt-injected agent inheriting a broad key cannot approve its own
    // holds or mutate alarms, secrets, or keys unless the operator passes --allow-admin-tools.
    this._restrictOperatorTools = !allowAdminTools;
    // Ambient CLI credentials additionally restrict derived-VM policy overrides, lifecycle cap
    // relaxation, and keep-awake lease renewal on agent-privilege tools.
    this._restrictAmbientAgentPolicies = usedFallbackCredentials && !allowAdminTools;

    const rawToolsets =
      options.toolsets ??
      (process.env.RING0_MCP_TOOLSETS
        ? process.env.RING0_MCP_TOOLSETS.split(",")
            .map((s) => s.trim())
            .filter(Boolean)
        : undefined);

    const normalizedToolsets = rawToolsets
      ? rawToolsets.map((s) => s.trim().toLowerCase()).filter(Boolean)
      : [];
    const unfiltered =
      normalizedToolsets.length === 0 ||
      normalizedToolsets.includes("all") ||
      normalizedToolsets.includes("*");
    const includeCorePreset = !unfiltered && normalizedToolsets.includes("core");
    const toolsetSet = unfiltered
      ? null
      : new Set(normalizedToolsets.filter((s) => s !== "core"));

    const toolsetEntries = unfiltered
      ? ALL_CATALOG_ENTRIES
      : ALL_CATALOG_ENTRIES.filter(
          (entry) =>
            (toolsetSet !== null && toolsetSet.has(entry.toolset.toLowerCase())) ||
            (includeCorePreset && CORE_TOOLSET_TOOLS.has(entry.name)),
        );
    const sandboxFiltered = this.pinnedSandbox
      ? toolsetEntries.filter((entry) => isSingleSandboxTool(entry))
      : toolsetEntries;
    const operatorFiltered = this._restrictOperatorTools
      ? sandboxFiltered.filter((entry) => isAgentToolPrivilege(entry))
      : sandboxFiltered;
    const entries = this._restrictAmbientAgentPolicies
      ? operatorFiltered.filter((entry) => !RESTRICTED_AMBIENT_AGENT_TOOLS.has(entry.name))
      : operatorFiltered;

    this._activeToolEntries = new Map(entries.map((entry) => [entry.name, entry]));
    this.activeTools = entries.map((entry) =>
      toPublicToolDefinition(entry, this.pinnedSandbox, this._restrictAmbientAgentPolicies),
    );
    this.initialized = false;
  }

  /**
   * Dispatch a single parsed JSON-RPC 2.0 message.
   * Returns a JSON-RPC response object, or `null` for notifications.
   */
  async handleMessage(message: unknown): Promise<JsonRpcResponse | null> {
    if (!message || typeof message !== "object" || Array.isArray(message)) {
      return {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "Invalid Request" },
      };
    }

    const msg = message as Record<string, unknown>;
    const rawId = msg.id;
    const isNotification = rawId === undefined;
    const id: string | number | null =
      typeof rawId === "string" || typeof rawId === "number" ? rawId : null;
    const method = msg.method;
    const params =
      msg.params && typeof msg.params === "object" && !Array.isArray(msg.params)
        ? (msg.params as Record<string, unknown>)
        : undefined;

    if (!isNotification && id === null) {
      // MCP request ids MUST be a string or a number (null is not allowed either).
      return {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "Invalid Request: id must be a string or number" },
      };
    }

    if (typeof method !== "string" || !method) {
      if (isNotification) return null;
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32600, message: "Invalid Request: missing method" },
      };
    }

    if (isNotification) {
      if (method === "notifications/initialized") {
        this.initialized = true;
      }
      return null;
    }

    try {
      let result: unknown;
      if (method === "initialize") {
        const requested = typeof params?.protocolVersion === "string" ? params.protocolVersion : "";
        const protocolVersion = (SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(
          requested,
        )
          ? requested
          : DEFAULT_PROTOCOL_VERSION;
        result = {
          protocolVersion,
          capabilities: {
            tools: { listChanged: false },
          },
          serverInfo: SERVER_INFO,
        };
      } else if (method === "ping") {
        result = {};
      } else if (method === "tools/list") {
        result = { tools: this.activeTools };
      } else if (method === "tools/call") {
        const toolName = params?.name;
        const toolArgs =
          params?.arguments &&
          typeof params.arguments === "object" &&
          !Array.isArray(params.arguments)
            ? (params.arguments as Record<string, unknown>)
            : {};
        const catalogEntry = typeof toolName === "string" ? ENTRY_BY_NAME.get(toolName) : undefined;
        if (this.pinnedSandbox && catalogEntry && !isSingleSandboxTool(catalogEntry)) {
          return {
            jsonrpc: "2.0",
            id,
            error: {
              code: -32602,
              message: `Tool '${catalogEntry.name}' is outside single-sandbox scope (pinned to '${this.pinnedSandbox}')`,
            },
          };
        }
        if (this._restrictOperatorTools && catalogEntry && !isAgentToolPrivilege(catalogEntry)) {
          result = this._restrictedOperatorToolError(catalogEntry.name);
        } else if (
          this._restrictAmbientAgentPolicies &&
          catalogEntry &&
          RESTRICTED_AMBIENT_AGENT_TOOLS.has(catalogEntry.name)
        ) {
          result = this._restrictedAmbientToolError(catalogEntry.name);
        } else if (typeof toolName !== "string" || !this._activeToolEntries.has(toolName)) {
          return {
            jsonrpc: "2.0",
            id,
            error: {
              code: -32602,
              message: `Unknown tool: ${String(toolName)}`,
            },
          };
        } else {
          let effectiveArgs = toolArgs;
          if (this.pinnedSandbox) {
            const supplied = toolArgs.sandbox_id;
            if (supplied === undefined || supplied === null) {
              effectiveArgs = { ...toolArgs, sandbox_id: this.pinnedSandbox };
            } else if (supplied !== this.pinnedSandbox) {
              return {
                jsonrpc: "2.0",
                id,
                error: {
                  code: -32602,
                  message: `Sandbox scope violation: MCP server is pinned to sandbox '${this.pinnedSandbox}'`,
                },
              };
            }
            const pinnedViolation = await this._checkPinnedSandboxViolation(toolName, effectiveArgs);
            if (pinnedViolation) {
              return {
                jsonrpc: "2.0",
                id,
                error: {
                  code: -32602,
                  message: pinnedViolation,
                },
              };
            }
          }
          result = await this._callTool(toolName, effectiveArgs);
        }
      } else {
        return {
          jsonrpc: "2.0",
          id,
          error: {
            code: -32601,
            message: `Method not found: ${method}`,
          },
        };
      }

      return { jsonrpc: "2.0", id, result };
    } catch (err: unknown) {
      const errMsg = err instanceof Error ? err.message : String(err);
      return {
        jsonrpc: "2.0",
        id,
        error: {
          code: -32603,
          message: errMsg,
        },
      };
    }
  }

  /**
   * Dispatch one parsed stdio payload: a single JSON-RPC message or a JSON-RPC batch
   * (protocol revision 2025-03-26 requires servers to accept batches).
   * Returns `null` when nothing must be written back (notifications only).
   */
  async handlePayload(payload: unknown): Promise<JsonRpcResponse | JsonRpcResponse[] | null> {
    if (!Array.isArray(payload)) {
      return this.handleMessage(payload);
    }
    if (payload.length === 0) {
      return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } };
    }
    const responses = await Promise.all(payload.map((message) => this.handleMessage(message)));
    const answered = responses.filter((resp): resp is JsonRpcResponse => resp !== null);
    return answered.length > 0 ? answered : null;
  }

  private _restrictedOperatorToolError(name: string): McpCallToolResult {
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(
            {
              error: "operator_tool_restricted",
              tool: name,
              message: `Tool '${name}' is an operator-privilege tool and is disabled by default (including with RING0_API_KEY, --api-key, or ambient CLI credentials). Explicitly opt in with --allow-admin-tools (or RING0_MCP_ALLOW_ADMIN_TOOLS=true / allowAdminTools: true).`,
            },
            null,
            2,
          ),
        },
      ],
      isError: true,
    };
  }

  private _restrictedAmbientToolError(name: string): McpCallToolResult {
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(
            {
              error: "operator_tool_restricted",
              tool: name,
              message: `Tool '${name}' is disabled when using ambient CLI credentials (~/.config/ring0/credentials.json) so agents cannot bypass idle hibernation or lifecycle limits. Pass a dedicated scoped RING0_API_KEY (or --api-key), or explicitly opt in with --allow-admin-tools (or RING0_MCP_ALLOW_ADMIN_TOOLS=true / allowAdminTools: true).`,
            },
            null,
            2,
          ),
        },
      ],
      isError: true,
    };
  }

  private _restrictedOperatorArgError(
    name: string,
    argument: string,
    reason?: string,
  ): McpCallToolResult {
    const why =
      reason ??
      (name === "ring0_update_sandbox"
        ? "so agents cannot relax compute cost caps or lifecycle limits"
        : "so derived sandboxes inherit their source policy");
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify(
            {
              error: "operator_tool_restricted",
              tool: name,
              argument,
              message: `Argument '${argument}' on '${name}' is disabled when using ambient CLI credentials (~/.config/ring0/credentials.json) ${why}. Pass a dedicated scoped RING0_API_KEY (or --api-key), or explicitly opt in with --allow-admin-tools (or RING0_MCP_ALLOW_ADMIN_TOOLS=1 / allowAdminTools: true).`,
            },
            null,
            2,
          ),
        },
      ],
      isError: true,
    };
  }

  private async _checkPinnedSandboxViolation(
    toolName: string,
    args: Record<string, unknown>,
  ): Promise<string | undefined> {
    const pinned = this.pinnedSandbox;
    if (!pinned) return undefined;

    if (
      toolName === "ring0_rewind_sandbox" &&
      typeof args.fork_name === "string" &&
      args.fork_name.trim().length > 0
    ) {
      return `Sandbox scope violation: branching via fork_name is not allowed when pinned to '${pinned}'`;
    }

    const restrictedArgs = PINNED_SANDBOX_RESTRICTED_ARGS[toolName];
    if (restrictedArgs) {
      for (const argName of restrictedArgs) {
        if (Object.prototype.hasOwnProperty.call(args, argName) && args[argName] !== undefined) {
          return `Sandbox scope violation: argument '${argName}' on '${toolName}' is not allowed when pinned to '${pinned}'`;
        }
      }
    }

    if (
      toolName === "ring0_update_sandbox" &&
      typeof args.ttl_action === "string" &&
      args.ttl_action.trim().toLowerCase() === "destroy"
    ) {
      return `Sandbox scope violation: setting ttl_action='destroy' on 'ring0_update_sandbox' is not allowed when pinned to '${pinned}'`;
    }

    if (toolName === "ring0_stop_sandbox") {
      try {
        const sbx = await this._rawRequest<unknown>(
          "GET",
          `/sandboxes/${encodeURIComponent(pinned)}`,
          { responseType: "json" },
        );
        if (!isPlainObject(sbx)) {
          return `Sandbox scope violation: unable to verify whether pinned sandbox '${pinned}' is ephemeral before stopping`;
        }
        if (sbx.ephemeral === true) {
          return `Sandbox scope violation: stopping ephemeral pinned sandbox '${pinned}' is not allowed because it destroys the sandbox`;
        }
      } catch {
        return `Sandbox scope violation: unable to verify whether pinned sandbox '${pinned}' is ephemeral before stopping`;
      }
    }

    return undefined;
  }

  private _findRestrictedOperatorArg(
    entry: CatalogToolEntry,
    args: Record<string, unknown>,
  ): string | undefined {
    const derivedRestricted = RESTRICTED_DERIVED_VM_POLICY_ARGS[entry.name];
    if (derivedRestricted) {
      for (const argName of derivedRestricted) {
        if (
          Object.prototype.hasOwnProperty.call(args, argName) &&
          args[argName] !== undefined &&
          (args[argName] !== null || entry.name === "ring0_update_sandbox")
        ) {
          return argName;
        }
      }
    }
    if (RESTRICTED_SNAPSHOT_POLICY_TOOLS.has(entry.name)) {
      const hasSnapshot =
        typeof args.from_snapshot === "string" && args.from_snapshot.trim().length > 0;
      if (hasSnapshot) {
        if (args.network_policy !== undefined && args.network_policy !== null) {
          return "network_policy";
        }
        if (
          typeof args.environment === "string"
            ? args.environment.trim().length > 0
            : args.environment !== undefined && args.environment !== null
        ) {
          return "environment";
        }
        if (args.max_llm_spend_usd !== undefined && args.max_llm_spend_usd !== null) {
          return "max_llm_spend_usd";
        }
      }
    }
    if (entry.name === "ring0_create_stack" && Array.isArray(args.services)) {
      for (const svc of args.services) {
        if (isPlainObject(svc)) {
          const hasSnapshot =
            typeof svc.from_snapshot === "string" && svc.from_snapshot.trim().length > 0;
          if (hasSnapshot) {
            if (svc.network_policy !== undefined && svc.network_policy !== null) {
              return "services[].network_policy";
            }
            if (
              typeof svc.environment === "string"
                ? svc.environment.trim().length > 0
                : svc.environment !== undefined && svc.environment !== null
            ) {
              return "services[].environment";
            }
            if (svc.max_llm_spend_usd !== undefined && svc.max_llm_spend_usd !== null) {
              return "services[].max_llm_spend_usd";
            }
          }
        }
      }
    }
    return undefined;
  }

  private async _checkAmbientSnapshotSourceRestriction(
    entry: CatalogToolEntry,
    args: Record<string, unknown>,
  ): Promise<McpCallToolResult | undefined> {
    const snapshotRefs: Array<{
      argName: string;
      snapshotId: string;
      expectedSandboxId?: string;
    }> = [];

    if (entry.name === "ring0_recover_sandbox") {
      const snapshotId = typeof args.snapshot_id === "string" ? args.snapshot_id.trim() : "";
      const sandboxId = typeof args.sandbox_id === "string" ? args.sandbox_id.trim() : "";
      if (snapshotId) {
        snapshotRefs.push({
          argName: "snapshot_id",
          snapshotId,
          expectedSandboxId: sandboxId || undefined,
        });
      }
    } else if (RESTRICTED_SNAPSHOT_POLICY_TOOLS.has(entry.name)) {
      const snapshotId = typeof args.from_snapshot === "string" ? args.from_snapshot.trim() : "";
      if (snapshotId) {
        snapshotRefs.push({ argName: "from_snapshot", snapshotId });
      }
    } else if (entry.name === "ring0_create_stack" && Array.isArray(args.services)) {
      for (const svc of args.services) {
        if (isPlainObject(svc) && typeof svc.from_snapshot === "string") {
          const snapshotId = svc.from_snapshot.trim();
          if (snapshotId) {
            snapshotRefs.push({ argName: "services[].from_snapshot", snapshotId });
          }
        }
      }
    }

    if (snapshotRefs.length === 0) {
      return undefined;
    }

    let rawSnapshots: unknown;
    try {
      rawSnapshots = await this._rawRequest<unknown>("GET", "/snapshots", {
        responseType: "json",
      });
    } catch {
      return this._restrictedOperatorArgError(
        entry.name,
        snapshotRefs[0].argName,
        "because the snapshot's source sandbox could not be verified as active",
      );
    }

    if (!Array.isArray(rawSnapshots)) {
      return this._restrictedOperatorArgError(
        entry.name,
        snapshotRefs[0].argName,
        "because the snapshot's source sandbox could not be verified as active",
      );
    }

    const snapshotById = new Map<string, Record<string, unknown>>();
    for (const item of rawSnapshots) {
      if (isPlainObject(item) && typeof item.snapshot_id === "string") {
        snapshotById.set(item.snapshot_id, item);
      }
    }

    const verifiedSandboxes = new Map<string, boolean>();
    for (const ref of snapshotRefs) {
      const snapRecord = snapshotById.get(ref.snapshotId);
      if (!snapRecord) {
        return this._restrictedOperatorArgError(
          entry.name,
          ref.argName,
          "because the snapshot's source sandbox could not be verified as active",
        );
      }
      const sourceSandboxId =
        typeof snapRecord.sandbox_id === "string" ? snapRecord.sandbox_id.trim() : "";
      if (!sourceSandboxId) {
        return this._restrictedOperatorArgError(
          entry.name,
          ref.argName,
          "because the snapshot has no active source sandbox record to inherit policy from",
        );
      }
      if (ref.expectedSandboxId && sourceSandboxId !== ref.expectedSandboxId) {
        return this._restrictedOperatorArgError(
          entry.name,
          ref.argName,
          "because the snapshot does not match the target sandbox record",
        );
      }
      let safeSourceSandboxId: string;
      try {
        safeSourceSandboxId = validatePathSegment("sandbox_id", sourceSandboxId);
      } catch {
        return this._restrictedOperatorArgError(
          entry.name,
          ref.argName,
          "because the snapshot's source sandbox identifier is invalid",
        );
      }
      if (!verifiedSandboxes.has(safeSourceSandboxId)) {
        try {
          const sourceSandbox = await this._rawRequest<unknown>(
            "GET",
            `/sandboxes/${encodeURIComponent(safeSourceSandboxId)}`,
            { responseType: "json" },
          );
          const exists =
            isPlainObject(sourceSandbox) &&
            typeof sourceSandbox.id === "string" &&
            sourceSandbox.id.trim().length > 0;
          verifiedSandboxes.set(safeSourceSandboxId, exists);
        } catch {
          verifiedSandboxes.set(safeSourceSandboxId, false);
        }
      }
      if (!verifiedSandboxes.get(safeSourceSandboxId)) {
        return this._restrictedOperatorArgError(
          entry.name,
          ref.argName,
          "because the snapshot's source sandbox no longer exists and policy inheritance cannot be guaranteed",
        );
      }
    }

    return undefined;
  }

  private async _callTool(
    name: string,
    args: Record<string, unknown>,
  ): Promise<McpCallToolResult> {
    try {
      const entry = this._activeToolEntries.get(name) ?? ENTRY_BY_NAME.get(name);
      if (!entry) {
        throw new Error(`Unsupported tool: ${name}`);
      }
      if (this._restrictOperatorTools && !isAgentToolPrivilege(entry)) {
        return this._restrictedOperatorToolError(entry.name);
      }
      if (this._restrictAmbientAgentPolicies && RESTRICTED_AMBIENT_AGENT_TOOLS.has(entry.name)) {
        return this._restrictedAmbientToolError(entry.name);
      }
      if (this._restrictAmbientAgentPolicies) {
        const restrictedArg = this._findRestrictedOperatorArg(entry, args);
        if (restrictedArg) {
          return this._restrictedOperatorArgError(entry.name, restrictedArg);
        }
      }
      validateArguments(entry, args);
      if (this._restrictAmbientAgentPolicies) {
        const snapshotRestriction = await this._checkAmbientSnapshotSourceRestriction(entry, args);
        if (snapshotRestriction) {
          return snapshotRestriction;
        }
      }

      const consumed = new Set<string>();
      const pathValues: Record<string, string> = {};
      let resolvedPath = entry.http.path;
      for (const [placeholder, argKey] of Object.entries(entry.http.pathParams)) {
        const strVal =
          argKey === "snapshot_id" || placeholder === "snapshot_id"
            ? validateSnapshotId(argKey, args[argKey])
            : validatePathSegment(argKey, args[argKey]);
        pathValues[argKey] = strVal;
        consumed.add(argKey);
        resolvedPath = resolvedPath.replace(`{${placeholder}}`, encodeURIComponent(strVal));
      }

      const query: Record<string, string | number | boolean | undefined> = {};
      let hasQuery = false;
      for (const [wireKey, argKey] of Object.entries(entry.http.queryParams)) {
        consumed.add(argKey);
        const val = args[argKey];
        if (val !== undefined && val !== null) {
          if (typeof val === "string" || typeof val === "number" || typeof val === "boolean") {
            query[wireKey] = val;
            hasQuery = true;
          }
        }
      }
      if (entry.name === "ring0_read_run_output") {
        const requestedFollow = query.follow === true;
        delete query.follow;
        if (requestedFollow) {
          const existingWait =
            typeof query.wait_ms === "number" &&
            Number.isFinite(query.wait_ms) &&
            query.wait_ms > 0
              ? Math.min(Math.trunc(query.wait_ms), MAX_RUN_OUTPUT_LONG_POLL_WAIT_MS)
              : MAX_RUN_OUTPUT_LONG_POLL_WAIT_MS;
          query.wait_ms = existingWait;
        } else if (typeof query.wait_ms === "number" && Number.isFinite(query.wait_ms)) {
          query.wait_ms = Math.min(
            Math.max(0, Math.trunc(query.wait_ms)),
            MAX_RUN_OUTPUT_LONG_POLL_WAIT_MS,
          );
        }
        hasQuery = Object.keys(query).length > 0;
      }

      const headers: Record<string, string> = {};
      for (const [headerName, argKey] of Object.entries(entry.http.headerParams)) {
        consumed.add(argKey);
        const val = args[argKey];
        if (typeof val === "string" && val.trim().length > 0) {
          headers[headerName] = val.trim();
        }
      }

      const allowsBody =
        entry.http.method === "POST" ||
        entry.http.method === "PUT" ||
        entry.http.method === "PATCH";
      let body: Record<string, unknown> | undefined;
      if (allowsBody) {
        if (entry.http.bodyRootArg) {
          const rootArgName = entry.http.bodyRootArg;
          const rootVal = args[rootArgName];
          if (!isPlainObject(rootVal)) {
            throw new Error(
              `Argument '${rootArgName}' for ${entry.name} must be a non-null JSON object`,
            );
          }
          consumed.add(rootArgName);
          body = rootVal;
        } else {
          const payload: Record<string, unknown> = {};
          for (const [argKey, val] of Object.entries(args)) {
            if (consumed.has(argKey) || val === undefined) continue;
            if (val === null) {
              const propSchema = entry.inputSchema.properties[argKey] as PropertySchema | undefined;
              const allowsNull =
                Array.isArray(propSchema?.type) && propSchema.type.includes("null");
              if (!allowsNull) continue;
            }
            const wireKey = entry.http.bodyFields[argKey] ?? argKey;
            payload[wireKey] = val;
          }
          body = payload;
        }
      }

      const timeoutMs = resolveToolTimeoutMs(entry, args, this.client.timeoutMs);

      const bearerToken = this.client.apiKey ?? "";
      const scrubSensitiveKeys = !TOKEN_MINTING_TOOLS.has(entry.name);

      if (entry.http.responseMode === "sse_collect") {
        const resp = await this._rawRequest<Response>(entry.http.method, resolvedPath, {
          body,
          query: hasQuery ? query : undefined,
          headers: { ...headers, Accept: "text/event-stream" },
          responseType: "raw",
          timeoutMs,
        });
        const rawText = await resp.text();
        const parsedSse = parseSsePayload(rawText);
        const isError =
          parsedSse.error !== undefined ||
          (parsedSse.exit_code !== undefined && parsedSse.exit_code !== 0);
        const scrubbedSse = scrubMcpOutputValue(parsedSse, bearerToken, scrubSensitiveKeys);
        return {
          content: [{ type: "text", text: JSON.stringify(scrubbedSse, null, 2) }],
          isError,
        };
      }

      const data = await this._rawRequest<unknown>(entry.http.method, resolvedPath, {
        body,
        query: hasQuery ? query : undefined,
        headers,
        responseType: entry.http.responseMode === "empty" ? "empty" : "json",
        timeoutMs,
      });

      if (entry.http.responseMode === "image" && data && typeof data === "object") {
        const shot = data as {
          format?: string;
          image_base64?: string;
          bytes?: number;
          duration_ms?: number;
        };
        if (typeof shot.image_base64 === "string" && shot.image_base64.length > 0) {
          const fmt = String(shot.format || args.format || "png").toLowerCase();
          const mimeType = fmt === "webp" ? "image/webp" : "image/png";
          const meta = scrubMcpOutputValue(
            {
              sandbox_id: pathValues.sandbox_id ?? args.sandbox_id,
              format: shot.format ?? fmt,
              bytes: shot.bytes,
              duration_ms: shot.duration_ms,
            },
            bearerToken,
            scrubSensitiveKeys,
          );
          return {
            content: [
              {
                type: "image",
                data: shot.image_base64,
                mimeType,
              },
              {
                type: "text",
                text: JSON.stringify(meta, null, 2),
              },
            ],
            isError: false,
          };
        }
      }

      if (data === undefined || data === null) {
        if (entry.name === "ring0_destroy_sandbox") {
          return jsonTextResult({ sandbox_id: pathValues.sandbox_id, destroyed: true });
        }
        return jsonTextResult({ ok: true, ...pathValues });
      }

      return jsonTextResult(scrubMcpOutputValue(data, bearerToken, scrubSensitiveKeys));
    } catch (err: unknown) {
      const bearerToken = this.client.apiKey ?? "";
      const rawDetail =
        err instanceof Ring0Error
          ? {
              error: err.code,
              status: err.status,
              message: err.message,
            }
          : {
              error: "tool_error",
              message: err instanceof Error ? err.message : String(err),
            };
      const detail = scrubMcpOutputValue(rawDetail, bearerToken, false);
      return {
        content: [{ type: "text", text: JSON.stringify(detail, null, 2) }],
        isError: true,
      };
    }
  }

  private async _rawRequest<T>(
    method: string,
    apiPath: string,
    opts: {
      body?: Record<string, unknown>;
      query?: Record<string, string | number | boolean | undefined>;
      headers?: Record<string, string>;
      responseType: "json" | "raw" | "empty";
      timeoutMs?: number;
    },
  ): Promise<T> {
    const capable = this.client as Ring0Client & {
      rawRequest?: <R = unknown>(
        method: string,
        path: string,
        options?: {
          body?: unknown;
          query?: Record<string, string | number | boolean | undefined>;
          headers?: Record<string, string>;
          responseType?: "json" | "raw" | "bytes" | "text" | "void";
          timeoutMs?: number;
        },
      ) => Promise<R>;
    };

    if (typeof capable.rawRequest === "function") {
      return capable.rawRequest<T>(method, apiPath, opts);
    }

    // Backwards-compatible fallback when paired with @ring0/sdk 0.5.x before rawRequest is published.
    const cleanPath = apiPath.startsWith("/") ? apiPath : `/${apiPath}`;
    const fullPath =
      cleanPath === "/api/v1" || cleanPath.startsWith("/api/v1/")
        ? cleanPath
        : `/api/v1${cleanPath}`;
    const url = new URL(`${this.client.apiUrl}${fullPath}`);
    if (opts.query) {
      for (const [k, v] of Object.entries(opts.query)) {
        if (v !== undefined) {
          url.searchParams.set(k, String(v));
        }
      }
    }

    const reqHeaders: Record<string, string> = {
      Accept: "application/json",
      ...(opts.headers ?? {}),
    };
    if (this.client.apiKey && !reqHeaders.Authorization && !reqHeaders.authorization) {
      reqHeaders.Authorization = `Bearer ${this.client.apiKey}`;
    }

    let encodedBody: string | undefined;
    if (opts.body !== undefined) {
      reqHeaders["Content-Type"] = reqHeaders["Content-Type"] ?? "application/json";
      encodedBody = JSON.stringify(opts.body);
    }

    const timeoutMs = opts.timeoutMs ?? this.client.timeoutMs;
    const controller = new AbortController();
    const timer =
      timeoutMs > 0
        ? setTimeout(() => controller.abort(new Error(`Request timed out after ${timeoutMs}ms`)), timeoutMs)
        : undefined;
    const fetchFn =
      (this.client as unknown as { _fetch?: typeof globalThis.fetch })._fetch ?? globalThis.fetch;

    try {
      const resp = await fetchFn(url.toString(), {
        method,
        headers: reqHeaders,
        body: encodedBody,
        redirect: "manual",
        signal: controller.signal,
      });

      if (resp.type === "opaqueredirect" || (resp.status >= 300 && resp.status < 400)) {
        await resp.body?.cancel().catch(() => {});
        throw new Ring0Error(
          `HTTP redirect (${resp.status || "opaque"}) is not permitted by Ring0McpServer`,
          {
            status: resp.status,
            code: "redirect_not_allowed",
            method,
            path: cleanPath,
          },
        );
      }

      if (!resp.ok) {
        const text = await resp.text().catch(() => "");
        let parsed: Record<string, unknown> | undefined;
        try {
          const obj = text ? (JSON.parse(text) as unknown) : undefined;
          if (obj && typeof obj === "object" && !Array.isArray(obj)) {
            parsed = obj as Record<string, unknown>;
          }
        } catch {
          // non-JSON error body
        }
        const code =
          typeof parsed?.error === "string" ? parsed.error : `http_${resp.status}`;
        const message =
          typeof parsed?.message === "string"
            ? parsed.message
            : typeof parsed?.detail === "string"
              ? parsed.detail
              : text.trim() || `HTTP ${resp.status}`;
        throw new Ring0Error(message, {
          status: resp.status,
          code,
          body: parsed ?? text,
          method,
          path: cleanPath,
        });
      }

      if (opts.responseType === "raw") {
        return resp as unknown as T;
      }

      if (opts.responseType === "empty" || resp.status === 204) {
        return undefined as unknown as T;
      }

      const text = await resp.text();
      if (!text.trim()) {
        return undefined as unknown as T;
      }
      return JSON.parse(text) as T;
    } finally {
      if (timer !== undefined) {
        clearTimeout(timer);
      }
    }
  }

  /**
   * Attach this server to newline-delimited JSON-RPC 2.0 stdio streams.
   * Requests are handled concurrently, so a slow tool call never delays `ping` or
   * other requests; responses are correlated by `id`. Resolves once stdin ends and
   * every in-flight request has been answered.
   */
  serveStdio(
    input: NodeJS.ReadableStream = process.stdin,
    output: NodeJS.WritableStream = process.stdout,
  ): Promise<void> {
    return new Promise((resolve) => {
      let buffer = "";
      const inFlight = new Set<Promise<void>>();

      const writeResponse = (resp: JsonRpcResponse | JsonRpcResponse[] | null | undefined) => {
        if (resp !== null && resp !== undefined) {
          output.write(`${JSON.stringify(resp)}\n`);
        }
      };

      const enqueueLine = (rawLine: string) => {
        const trimmed = rawLine.trim();
        if (!trimmed) return;

        let parsed: unknown;
        try {
          parsed = JSON.parse(trimmed);
        } catch {
          writeResponse({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32700, message: "Parse error" },
          });
          return;
        }

        const pending = this.handlePayload(parsed).then(writeResponse);
        inFlight.add(pending);
        void pending.finally(() => inFlight.delete(pending));
      };

      input.setEncoding("utf8");
      input.on("data", (chunk: string | Buffer) => {
        buffer += typeof chunk === "string" ? chunk : chunk.toString("utf8");
        let newlineIdx: number;
        while ((newlineIdx = buffer.indexOf("\n")) !== -1) {
          const line = buffer.slice(0, newlineIdx);
          buffer = buffer.slice(newlineIdx + 1);
          enqueueLine(line);
        }
      });

      input.on("end", () => {
        if (buffer.trim()) {
          enqueueLine(buffer);
          buffer = "";
        }
        void Promise.all(inFlight).then(() => resolve());
      });
    });
  }
}

export function createMcpServer(options?: Ring0McpServerOptions): Ring0McpServer {
  return new Ring0McpServer(options);
}
