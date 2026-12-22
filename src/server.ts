/**
 * @ring0/mcp-server: MCP JSON-RPC 2.0 stdio server for ring0.run (zero third-party dependencies).
 *
 * Drives all 184 tools directly from the canonical `tools.json` manifest so local stdio
 * and hosted Streamable HTTP (`https://api.ring0.run/mcp`) stay at 100% API parity.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Ring0Client, Ring0Error } from "@ring0/sdk";

export const SERVER_INFO = {
  name: "ring0-mcp-server",
  version: "0.9.0", // x-release-please-version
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
 * Operator-privilege tools disabled by default when the stdio MCP server falls back to
 * ambient CLI credentials (`~/.config/ring0/credentials.json`). Derived deny-by-default
 * from `tools.json`: any tool whose `privilege !== "agent"` is restricted.
 */
export const RESTRICTED_OPERATOR_TOOLS: ReadonlySet<string> = new Set(
  ALL_CATALOG_ENTRIES.filter((entry) => !isAgentToolPrivilege(entry)).map((entry) => entry.name),
);

function toPublicToolDefinition(entry: CatalogToolEntry): McpToolDefinition {
  return {
    name: entry.name,
    description: entry.description,
    annotations: entry.annotations,
    inputSchema: entry.inputSchema,
  };
}

/**
 * Complete canonical catalog of all ring0.run MCP tools (100% API parity).
 */
export const TOOLS: readonly McpToolDefinition[] = ALL_CATALOG_ENTRIES.map(toPublicToolDefinition);

/**
 * Distinct toolset names available for optional `--toolsets` / `RING0_MCP_TOOLSETS` filtering.
 */
export const TOOLSETS: readonly string[] = Array.from(
  new Set(ALL_CATALOG_ENTRIES.map((entry) => entry.toolset)),
);

interface PropertySchema {
  type?: string;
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

function matchesSchemaType(expected: string, actual: string): boolean {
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
      (action === "mouse_move" || action === "mouse_click") &&
      (typeof args.x !== "number" || typeof args.y !== "number")
    ) {
      throw new Error(`${action} requires integer arguments 'x' and 'y'`);
    }
    if (action === "type_text" && typeof args.text !== "string") {
      throw new Error("type_text requires string argument 'text'");
    }
    if (action === "key_press" && typeof args.key !== "string") {
      throw new Error("key_press requires string argument 'key'");
    }
    if (
      action === "scroll" &&
      (typeof args.x !== "number" ||
        typeof args.y !== "number" ||
        typeof args.delta_y !== "number")
    ) {
      throw new Error("scroll requires integer arguments 'x', 'y', and 'delta_y'");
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

function parseSsePayload(rawText: string): {
  events: Array<{ event: string; data: unknown }>;
  text: string;
} {
  const events: Array<{ event: string; data: unknown }> = [];
  const textParts: string[] = [];
  let eventName = "message";
  let dataLines: string[] = [];

  const flush = () => {
    if (dataLines.length === 0) return;
    const raw = dataLines.join("\n");
    let parsed: unknown = raw;
    try {
      parsed = JSON.parse(raw);
    } catch {
      // plain text frame
    }
    events.push({ event: eventName, data: parsed });
    if (typeof parsed === "string") {
      textParts.push(parsed);
    } else if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const obj = parsed as Record<string, unknown>;
      if (typeof obj.delta === "string") textParts.push(obj.delta);
      else if (typeof obj.text === "string") textParts.push(obj.text);
      else if (typeof obj.content === "string") textParts.push(obj.content);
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
    if (field === "event") eventName = val || "message";
    else if (field === "data") dataLines.push(val);
  }
  flush();

  return { events, text: textParts.join("") };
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
  readonly usedFallbackCredentials: boolean;
  readonly allowAdminTools: boolean;
  private readonly _restrictOperatorTools: boolean;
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

    const allowAdminTools =
      options.allowAdminTools ??
      (isTruthyEnv(process.env.RING0_MCP_ALLOW_ADMIN_TOOLS) ||
        process.argv.slice(2).includes("--allow-admin-tools"));
    this.usedFallbackCredentials = usedFallbackCredentials;
    this.allowAdminTools = allowAdminTools;
    this._restrictOperatorTools = usedFallbackCredentials && !allowAdminTools;

    const rawToolsets =
      options.toolsets ??
      (process.env.RING0_MCP_TOOLSETS
        ? process.env.RING0_MCP_TOOLSETS.split(",")
            .map((s) => s.trim())
            .filter(Boolean)
        : undefined);

    const filterSet =
      rawToolsets && rawToolsets.length > 0
        ? new Set(rawToolsets.map((s) => s.toLowerCase()))
        : null;

    const toolsetEntries = filterSet
      ? ALL_CATALOG_ENTRIES.filter((entry) => filterSet.has(entry.toolset.toLowerCase()))
      : ALL_CATALOG_ENTRIES;
    const entries = this._restrictOperatorTools
      ? toolsetEntries.filter((entry) => isAgentToolPrivilege(entry))
      : toolsetEntries;

    this._activeToolEntries = new Map(entries.map((entry) => [entry.name, entry]));
    this.activeTools = entries.map(toPublicToolDefinition);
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
        if (this._restrictOperatorTools && catalogEntry && !isAgentToolPrivilege(catalogEntry)) {
          result = this._restrictedOperatorToolError(catalogEntry.name);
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
          result = await this._callTool(toolName, toolArgs);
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
              message: `Tool '${name}' is disabled when using ambient CLI credentials (~/.config/ring0/credentials.json). Pass a dedicated scoped RING0_API_KEY (or --api-key), or explicitly opt in with --allow-admin-tools (or RING0_MCP_ALLOW_ADMIN_TOOLS=1 / allowAdminTools: true).`,
            },
            null,
            2,
          ),
        },
      ],
      isError: true,
    };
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
      validateArguments(entry, args);

      const consumed = new Set<string>();
      const pathValues: Record<string, string> = {};
      let resolvedPath = entry.http.path;
      for (const [placeholder, argKey] of Object.entries(entry.http.pathParams)) {
        const strVal = validatePathSegment(argKey, args[argKey]);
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
            if (consumed.has(argKey) || val === undefined || val === null) continue;
            const wireKey = entry.http.bodyFields[argKey] ?? argKey;
            payload[wireKey] = val;
          }
          body = payload;
        }
      }

      const timeoutSecs = typeof args.timeout_secs === "number" ? args.timeout_secs : undefined;
      const timeoutMs =
        timeoutSecs !== undefined && timeoutSecs > 0
          ? Math.max(this.client.timeoutMs, (timeoutSecs + 15) * 1000)
          : undefined;

      if (entry.http.responseMode === "sse_collect") {
        const resp = await this._rawRequest<Response>(entry.http.method, resolvedPath, {
          body,
          query: hasQuery ? query : undefined,
          headers: { ...headers, Accept: "text/event-stream" },
          responseType: "raw",
          timeoutMs,
        });
        const rawText = await resp.text();
        return jsonTextResult(parseSsePayload(rawText));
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
          return {
            content: [
              {
                type: "image",
                data: shot.image_base64,
                mimeType,
              },
              {
                type: "text",
                text: JSON.stringify(
                  {
                    sandbox_id: pathValues.sandbox_id ?? args.sandbox_id,
                    format: shot.format ?? fmt,
                    bytes: shot.bytes,
                    duration_ms: shot.duration_ms,
                  },
                  null,
                  2,
                ),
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

      return jsonTextResult(data);
    } catch (err: unknown) {
      const detail =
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
        signal: controller.signal,
      });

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
