/**
 * @ring0/mcp-server: MCP JSON-RPC 2.0 stdio server for ring0.run (zero third-party dependencies).
 */

import {
  Ring0Client,
  Ring0Error,
  type DesktopInputAction,
  type ForkMode,
  type NetworkPolicy,
  type SandboxSize,
  type ScreenshotFormat,
  type TtlAction,
  type WakeReason,
} from "@ring0/sdk";

export const SERVER_INFO = {
  name: "ring0-mcp-server",
  version: "0.3.0", // x-release-please-version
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

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: {
    type: "object";
    required?: string[];
    properties: Record<string, unknown>;
    additionalProperties: boolean;
  };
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
}

/**
 * Complete catalog of the 17 ring0.run MCP tools.
 */
export const TOOLS: readonly McpToolDefinition[] = [
  {
    name: "ring0_create_sandbox",
    description:
      "Create a new ring0.run Ubuntu microVM sandbox with optional size tier, opt-in /dev/kvm, env vars, and Safe YOLO network policy.",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string", description: "Optional human-readable sandbox name." },
        size: {
          type: "string",
          enum: ["micro", "small", "default", "large", "xlarge"],
          description:
            "Compute size tier (micro, small, default, large, xlarge). See https://ring0.run for hardware specs and current pricing.",
        },
        nested_kvm: {
          type: "boolean",
          description: "Expose /dev/kvm inside the VM (disables live RAM snapshots).",
        },
        from_snapshot: {
          type: "string",
          description: "Optional source snapshot ID to clone disk from.",
        },
        idle_hibernate_secs: {
          type: "integer",
          description: "Auto-hibernate idle timeout in seconds (default: 0, disabled).",
        },
        hard_ttl_secs: {
          type: "integer",
          description:
            "Longest continuous run in seconds before TTL enforcement; time spent hibernated does not count (0 disables).",
        },
        ttl_action: {
          type: "string",
          enum: ["stop", "hibernate", "destroy"],
          description: "Action when hard_ttl_secs expires (default: stop).",
        },
        idempotency_key: {
          type: "string",
          description:
            "Optional caller-generated Idempotency-Key (24h retention) so retries return the original sandbox without duplicates.",
        },
        env_vars: {
          type: "object",
          additionalProperties: { type: "string" },
          description: "Environment variables injected at boot.",
        },
        ssh_authorized_keys: {
          type: "array",
          items: { type: "string" },
          description: "SSH public keys authorized for root.",
        },
        network_policy: {
          type: "object",
          description:
            "Host-enforced Safe YOLO egress/ingress policy (allow_domains, credentials, budgets, approvals).",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "ring0_list_sandboxes",
    description: "List all ring0.run sandboxes and their current states, preview URLs, and nodes.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "ring0_exec",
    description: "Execute a shell command inside a ring0.run sandbox.",
    inputSchema: {
      type: "object",
      required: ["sandbox_id", "cmd"],
      properties: {
        sandbox_id: { type: "string", description: "Target sandbox ID." },
        cmd: { type: "string", description: "Command string to execute inside the sandbox." },
        cwd: { type: "string", description: "Working directory inside the sandbox." },
        env: {
          type: "object",
          additionalProperties: { type: "string" },
          description: "Additional environment variables for this command.",
        },
        timeout_secs: {
          type: "integer",
          description: "Execution timeout in seconds (default: 60).",
        },
        stdin: { type: "string", description: "Optional stdin text fed to the process." },
        max_output_bytes: {
          type: "integer",
          description: "Maximum captured stdout/stderr bytes.",
        },
        idempotency_key: {
          type: "string",
          description:
            "Optional caller-generated Idempotency-Key (24h retention) so retries return the original command result.",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "ring0_start_run",
    description:
      "Start a durable detached command run that survives disconnects and exposes cursor-resumable stdout/stderr and exit status.",
    inputSchema: {
      type: "object",
      required: ["sandbox_id", "cmd"],
      properties: {
        sandbox_id: { type: "string", description: "Target sandbox ID." },
        cmd: { type: "string", description: "Command string to execute inside the sandbox." },
        cwd: { type: "string", description: "Working directory inside the sandbox." },
        env: {
          type: "object",
          additionalProperties: { type: "string" },
          description: "Additional environment variables for this run.",
        },
        timeout_secs: {
          type: "integer",
          description: "Execution timeout in seconds (default: 60).",
        },
        max_output_bytes: {
          type: "integer",
          description: "Optional retained output cap in bytes (default: 16 MiB).",
        },
        idempotency_key: {
          type: "string",
          description:
            "Optional caller-generated Idempotency-Key (24h retention) so retries return the original run_id without duplicate execution.",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "ring0_get_run",
    description:
      "Inspect the persisted status, exit code, output byte offset, and terminal state (including host_lost) of a durable run.",
    inputSchema: {
      type: "object",
      required: ["sandbox_id", "run_id"],
      properties: {
        sandbox_id: { type: "string", description: "Target sandbox ID." },
        run_id: { type: "string", description: "Durable run ID returned by ring0_start_run." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "ring0_read_run_output",
    description:
      "Read ordered stdout/stderr chunks of a durable run starting at an exact byte offset cursor, reporting any retention gap explicitly.",
    inputSchema: {
      type: "object",
      required: ["sandbox_id", "run_id"],
      properties: {
        sandbox_id: { type: "string", description: "Target sandbox ID." },
        run_id: { type: "string", description: "Durable run ID returned by ring0_start_run." },
        offset: {
          type: "integer",
          description: "Byte offset cursor to resume reading from (default: 0).",
        },
        limit: {
          type: "integer",
          description: "Maximum bytes to return in this read (default: 262144).",
        },
        wait_ms: {
          type: "integer",
          description: "Optional long-poll wait in milliseconds (up to 15000).",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "ring0_cancel_run",
    description: "Cancel a currently running durable command run and terminate its guest process.",
    inputSchema: {
      type: "object",
      required: ["sandbox_id", "run_id"],
      properties: {
        sandbox_id: { type: "string", description: "Target sandbox ID." },
        run_id: { type: "string", description: "Durable run ID to cancel." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "ring0_read_file",
    description: "Read a file from inside a running ring0.run sandbox.",
    inputSchema: {
      type: "object",
      required: ["sandbox_id", "path"],
      properties: {
        sandbox_id: { type: "string", description: "Target sandbox ID." },
        path: { type: "string", description: "Absolute file path inside the sandbox." },
        max_bytes: {
          type: "integer",
          description: "Optional maximum number of bytes to read.",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "ring0_write_file",
    description: "Write UTF-8 text or base64-encoded binary content to a file inside a sandbox.",
    inputSchema: {
      type: "object",
      required: ["sandbox_id", "path"],
      properties: {
        sandbox_id: { type: "string", description: "Target sandbox ID." },
        path: { type: "string", description: "Absolute destination path inside the sandbox." },
        content: { type: "string", description: "UTF-8 file content to write." },
        content_base64: {
          type: "string",
          description: "Base64-encoded binary content (use instead of content).",
        },
        mode: {
          type: "integer",
          description: "Optional Unix file mode as integer (e.g. 420 for 0644).",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "ring0_hibernate",
    description:
      "Hibernate a running sandbox (save live RAM and disk snapshot, pausing compute billing).",
    inputSchema: {
      type: "object",
      required: ["sandbox_id"],
      properties: {
        sandbox_id: { type: "string", description: "Target sandbox ID." },
        archive: {
          type: "boolean",
          description:
            "Also archive the compressed RAM and disk snapshot to off-host object storage.",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "ring0_wake",
    description:
      "Wake a hibernated sandbox in ~350-500ms with live RAM, PIDs, and sockets intact.",
    inputSchema: {
      type: "object",
      required: ["sandbox_id"],
      properties: {
        sandbox_id: { type: "string", description: "Target sandbox ID." },
        reason: {
          type: "string",
          enum: ["clean_hibernate", "crash_rollback", "live_fork"],
          description: "Restore reason signal passed to the sandbox.",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "ring0_fork",
    description:
      "Fork an existing sandbox via sub-second live RAM+disk CoW clone or disk-only clone.",
    inputSchema: {
      type: "object",
      required: ["sandbox_id"],
      properties: {
        sandbox_id: { type: "string", description: "Source sandbox ID to fork from." },
        name: { type: "string", description: "Optional name for the forked child sandbox." },
        mode: {
          type: "string",
          enum: ["live_ram_and_disk", "disk_only"],
          description: "Fork mode (default: live_ram_and_disk).",
        },
        network_policy: {
          type: "object",
          description: "Optional Safe YOLO network policy override for the forked child.",
        },
        idempotency_key: {
          type: "string",
          description:
            "Optional caller-generated Idempotency-Key (24h retention) so retries return the original child sandbox.",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "ring0_list_approvals",
    description: "List pending Safe YOLO human-in-the-loop approval gates held outside the VM.",
    inputSchema: {
      type: "object",
      required: ["sandbox_id"],
      properties: {
        sandbox_id: { type: "string", description: "Target sandbox ID." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "ring0_resolve_approval",
    description:
      "Approve or reject a held outbound API request gated by a Safe YOLO approval rule.",
    inputSchema: {
      type: "object",
      required: ["sandbox_id", "approval_id", "approved"],
      properties: {
        sandbox_id: { type: "string", description: "Target sandbox ID." },
        approval_id: { type: "string", description: "Pending approval ID." },
        approved: {
          type: "boolean",
          description: "True to release the held request, false to reject it.",
        },
        reason: { type: "string", description: "Optional audit note explaining the decision." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "ring0_desktop_screenshot",
    description: "Capture a 1080p screenshot from the sandbox's virtual desktop.",
    inputSchema: {
      type: "object",
      required: ["sandbox_id"],
      properties: {
        sandbox_id: { type: "string", description: "Target sandbox ID." },
        format: {
          type: "string",
          enum: ["png", "webp"],
          description: "Image encoding format (default: png).",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "ring0_desktop_input",
    description:
      "Send mouse or keyboard input (mouse_move, mouse_click, type_text, key_press, scroll) to the sandbox virtual desktop.",
    inputSchema: {
      type: "object",
      required: ["sandbox_id", "action"],
      properties: {
        sandbox_id: { type: "string", description: "Target sandbox ID." },
        action: {
          type: "string",
          enum: ["mouse_move", "mouse_click", "type_text", "key_press", "scroll"],
          description: "Desktop input action type.",
        },
        x: { type: "integer", description: "X pixel coordinate for mouse/scroll actions." },
        y: { type: "integer", description: "Y pixel coordinate for mouse/scroll actions." },
        button: {
          type: "integer",
          description: "Mouse button (1=left, 2=middle, 3=right) for mouse_click.",
        },
        count: { type: "integer", description: "Click count (e.g. 2 for double-click)." },
        text: { type: "string", description: "Text string to type for type_text." },
        key: { type: "string", description: "Key symbol (e.g. Return, Ctrl+s) for key_press." },
        delta_y: { type: "integer", description: "Vertical scroll delta for scroll." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "ring0_destroy_sandbox",
    description: "Permanently destroy a ring0.run sandbox and stop all compute billing.",
    inputSchema: {
      type: "object",
      required: ["sandbox_id"],
      properties: {
        sandbox_id: { type: "string", description: "Target sandbox ID to destroy." },
      },
      additionalProperties: false,
    },
  },
];

const TOOL_NAMES = new Set(TOOLS.map((t) => t.name));

interface PropertySchema {
  type?: string;
  enum?: readonly string[];
  items?: { type?: string };
  additionalProperties?: { type?: string } | boolean;
}

function jsonType(value: unknown): string {
  if (Array.isArray(value)) return "array";
  if (Number.isInteger(value)) return "integer";
  return typeof value;
}

/**
 * Enforce the tool's declared inputSchema so a mistyped, misspelled, or out-of-enum
 * argument comes back as a tool error the model can correct, instead of being
 * silently dropped (which would run the call with defaults). `null` counts as absent.
 */
function validateArguments(tool: McpToolDefinition, args: Record<string, unknown>): void {
  for (const [field, value] of Object.entries(args)) {
    const schema = tool.inputSchema.properties[field] as PropertySchema | undefined;
    if (!schema) {
      const known = Object.keys(tool.inputSchema.properties).join(", ") || "none";
      throw new Error(`Unknown argument '${field}' for ${tool.name} (accepted: ${known})`);
    }
    if (value === null || value === undefined) continue;
    const actual = jsonType(value);
    if (schema.type && actual !== schema.type) {
      throw new Error(`Argument '${field}' must be of type ${schema.type}, got ${actual}`);
    }
    if (schema.enum && !schema.enum.includes(value as string)) {
      throw new Error(`Argument '${field}' must be one of: ${schema.enum.join(", ")}`);
    }
    const itemType = schema.items?.type;
    if (itemType && (value as unknown[]).some((item) => jsonType(item) !== itemType)) {
      throw new Error(`Argument '${field}' must contain only ${itemType} items`);
    }
    const valueType =
      typeof schema.additionalProperties === "object" ? schema.additionalProperties.type : undefined;
    if (valueType && Object.values(value as object).some((v) => jsonType(v) !== valueType)) {
      throw new Error(`Argument '${field}' must map keys to ${valueType} values`);
    }
  }
}

function requireString(args: Record<string, unknown>, field: string): string {
  const value = args[field];
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error(`Missing required string argument '${field}'`);
  }
  return value;
}

function optionalString(args: Record<string, unknown>, field: string): string | undefined {
  const value = args[field];
  return typeof value === "string" ? value : undefined;
}

function optionalNumber(args: Record<string, unknown>, field: string): number | undefined {
  const value = args[field];
  return typeof value === "number" ? value : undefined;
}

function optionalBoolean(args: Record<string, unknown>, field: string): boolean | undefined {
  const value = args[field];
  return typeof value === "boolean" ? value : undefined;
}

function optionalStringRecord(
  args: Record<string, unknown>,
  field: string,
): Record<string, string> | undefined {
  const value = args[field];
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return undefined;
  }
  return value as Record<string, string>;
}

function optionalStringArray(args: Record<string, unknown>, field: string): string[] | undefined {
  const value = args[field];
  if (!Array.isArray(value)) {
    return undefined;
  }
  return value.filter((item): item is string => typeof item === "string");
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
  initialized: boolean;

  constructor(options: Ring0McpServerOptions = {}) {
    this.client =
      options.client ??
      new Ring0Client({
        apiUrl: options.apiUrl,
        edgeUrl: options.edgeUrl,
        apiKey: options.apiKey,
      });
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
        result = { tools: TOOLS };
      } else if (method === "tools/call") {
        const toolName = params?.name;
        const toolArgs =
          params?.arguments &&
          typeof params.arguments === "object" &&
          !Array.isArray(params.arguments)
            ? (params.arguments as Record<string, unknown>)
            : {};
        if (typeof toolName !== "string" || !TOOL_NAMES.has(toolName)) {
          return {
            jsonrpc: "2.0",
            id,
            error: {
              code: -32602,
              message: `Unknown tool: ${String(toolName)}`,
            },
          };
        }
        result = await this._callTool(toolName, toolArgs);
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

  private async _callTool(
    name: string,
    args: Record<string, unknown>,
  ): Promise<McpCallToolResult> {
    try {
      const tool = TOOLS.find((t) => t.name === name);
      if (tool) validateArguments(tool, args);
      switch (name) {
        case "ring0_create_sandbox": {
          const sbx = await this.client.createSandbox({
            name: optionalString(args, "name"),
            size: optionalString(args, "size") as SandboxSize | undefined,
            nested_kvm: optionalBoolean(args, "nested_kvm"),
            from_snapshot: optionalString(args, "from_snapshot"),
            idle_hibernate_secs: optionalNumber(args, "idle_hibernate_secs"),
            hard_ttl_secs: optionalNumber(args, "hard_ttl_secs"),
            ttl_action: optionalString(args, "ttl_action") as TtlAction | undefined,
            env_vars: optionalStringRecord(args, "env_vars"),
            ssh_authorized_keys: optionalStringArray(args, "ssh_authorized_keys"),
            network_policy: args.network_policy as NetworkPolicy | undefined,
            idempotency_key: optionalString(args, "idempotency_key"),
          });
          return jsonTextResult(sbx);
        }

        case "ring0_list_sandboxes": {
          const list = await this.client.listSandboxes();
          return jsonTextResult(list);
        }

        case "ring0_exec": {
          const sandboxId = requireString(args, "sandbox_id");
          const cmd = requireString(args, "cmd");
          const res = await this.client.exec(sandboxId, {
            cmd,
            cwd: optionalString(args, "cwd"),
            env: optionalStringRecord(args, "env"),
            timeout_secs: optionalNumber(args, "timeout_secs"),
            stdin: optionalString(args, "stdin"),
            max_output_bytes: optionalNumber(args, "max_output_bytes"),
            idempotency_key: optionalString(args, "idempotency_key"),
          });
          return jsonTextResult(res);
        }

        case "ring0_start_run": {
          const sandboxId = requireString(args, "sandbox_id");
          const cmd = requireString(args, "cmd");
          const res = await this.client.startRun(sandboxId, {
            cmd,
            cwd: optionalString(args, "cwd"),
            env: optionalStringRecord(args, "env"),
            timeout_secs: optionalNumber(args, "timeout_secs"),
            max_output_bytes: optionalNumber(args, "max_output_bytes"),
            idempotency_key: optionalString(args, "idempotency_key"),
          });
          return jsonTextResult(res);
        }

        case "ring0_get_run": {
          const sandboxId = requireString(args, "sandbox_id");
          const runId = requireString(args, "run_id");
          const res = await this.client.getRun(sandboxId, runId);
          return jsonTextResult(res);
        }

        case "ring0_read_run_output": {
          const sandboxId = requireString(args, "sandbox_id");
          const runId = requireString(args, "run_id");
          const res = await this.client.readRunOutput(sandboxId, runId, {
            offset: optionalNumber(args, "offset"),
            limit: optionalNumber(args, "limit"),
            wait_ms: optionalNumber(args, "wait_ms"),
          });
          return jsonTextResult(res);
        }

        case "ring0_cancel_run": {
          const sandboxId = requireString(args, "sandbox_id");
          const runId = requireString(args, "run_id");
          const res = await this.client.cancelRun(sandboxId, runId);
          return jsonTextResult(res);
        }

        case "ring0_read_file": {
          const sandboxId = requireString(args, "sandbox_id");
          const filePath = requireString(args, "path");
          const res = await this.client.readFile(sandboxId, filePath, {
            max_bytes: optionalNumber(args, "max_bytes"),
            raw: false,
          });
          return jsonTextResult(res);
        }

        case "ring0_write_file": {
          const sandboxId = requireString(args, "sandbox_id");
          const filePath = requireString(args, "path");
          const content = optionalString(args, "content");
          const contentBase64 = optionalString(args, "content_base64");
          if (content === undefined && contentBase64 === undefined) {
            throw new Error("Provide either 'content' or 'content_base64' for ring0_write_file");
          }
          const res = await this.client.writeFile(sandboxId, {
            path: filePath,
            content,
            content_base64: contentBase64,
            mode: optionalNumber(args, "mode"),
          });
          return jsonTextResult(res);
        }

        case "ring0_hibernate": {
          const sandboxId = requireString(args, "sandbox_id");
          const res = await this.client.hibernateSandbox(sandboxId, {
            archive: optionalBoolean(args, "archive"),
          });
          return jsonTextResult(res);
        }

        case "ring0_wake": {
          const sandboxId = requireString(args, "sandbox_id");
          const res = await this.client.wakeSandbox(sandboxId, {
            reason: optionalString(args, "reason") as WakeReason | undefined,
          });
          return jsonTextResult(res);
        }

        case "ring0_fork": {
          const sandboxId = requireString(args, "sandbox_id");
          const forked = await this.client.forkSandbox(sandboxId, {
            name: optionalString(args, "name"),
            mode: optionalString(args, "mode") as ForkMode | undefined,
            network_policy: args.network_policy as NetworkPolicy | undefined,
            idempotency_key: optionalString(args, "idempotency_key"),
          });
          return jsonTextResult(forked);
        }

        case "ring0_list_approvals": {
          const sandboxId = requireString(args, "sandbox_id");
          const approvals = await this.client.listApprovals(sandboxId);
          return jsonTextResult(approvals);
        }

        case "ring0_resolve_approval": {
          const sandboxId = requireString(args, "sandbox_id");
          const approvalId = requireString(args, "approval_id");
          if (typeof args.approved !== "boolean") {
            throw new Error("Missing required boolean argument 'approved'");
          }
          const res = await this.client.resolveApproval(sandboxId, approvalId, {
            approved: args.approved,
            reason: optionalString(args, "reason"),
          });
          return jsonTextResult(res);
        }

        case "ring0_desktop_screenshot": {
          const sandboxId = requireString(args, "sandbox_id");
          const format = (optionalString(args, "format") ?? "png") as ScreenshotFormat;
          const shot = await this.client.desktopScreenshot(sandboxId, { format, raw: false });
          const mimeType =
            String(shot.format || format).toLowerCase() === "webp" ? "image/webp" : "image/png";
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
                    sandbox_id: sandboxId,
                    format: shot.format,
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

        case "ring0_desktop_input": {
          const sandboxId = requireString(args, "sandbox_id");
          const action = requireString(args, "action");
          let payload: DesktopInputAction;
          switch (action) {
            case "mouse_move": {
              const x = optionalNumber(args, "x");
              const y = optionalNumber(args, "y");
              if (x === undefined || y === undefined) {
                throw new Error("mouse_move requires integer arguments 'x' and 'y'");
              }
              payload = { action: "mouse_move", x, y };
              break;
            }
            case "mouse_click": {
              const x = optionalNumber(args, "x");
              const y = optionalNumber(args, "y");
              if (x === undefined || y === undefined) {
                throw new Error("mouse_click requires integer arguments 'x' and 'y'");
              }
              payload = {
                action: "mouse_click",
                x,
                y,
                button: optionalNumber(args, "button"),
                count: optionalNumber(args, "count"),
              };
              break;
            }
            case "type_text": {
              payload = { action: "type_text", text: requireString(args, "text") };
              break;
            }
            case "key_press": {
              payload = { action: "key_press", key: requireString(args, "key") };
              break;
            }
            case "scroll": {
              const x = optionalNumber(args, "x");
              const y = optionalNumber(args, "y");
              const delta_y = optionalNumber(args, "delta_y");
              if (x === undefined || y === undefined || delta_y === undefined) {
                throw new Error("scroll requires integer arguments 'x', 'y', and 'delta_y'");
              }
              payload = { action: "scroll", x, y, delta_y };
              break;
            }
            default:
              throw new Error(`Unsupported desktop input action '${action}'`);
          }
          const res = await this.client.desktopInput(sandboxId, payload);
          return jsonTextResult(res);
        }

        case "ring0_destroy_sandbox": {
          const sandboxId = requireString(args, "sandbox_id");
          await this.client.destroySandbox(sandboxId);
          return jsonTextResult({ sandbox_id: sandboxId, destroyed: true });
        }

        default:
          throw new Error(`Unsupported tool: ${name}`);
      }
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
