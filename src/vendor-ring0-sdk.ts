/**
 * @ring0/sdk: Zero-dependency TypeScript client for the ring0.run Control Plane API (/api/v1).
 * Built on Node 20+ native fetch.
 */

export const DEFAULT_API_URL = "https://api.ring0.run";
export const DEFAULT_EDGE_URL = "https://on.ring0.run";

/** Command timeout the API applies when `ExecRequest.timeout_secs` is omitted or 0. */
const SERVER_DEFAULT_EXEC_TIMEOUT_SECS = 60;

export type SandboxSize = "micro" | "small" | "default" | "large" | "xlarge";
export type SandboxState = "creating" | "running" | "hibernated" | "stopped" | "error";
export type OutboundMode = "open" | "deny" | "allow";
export type InboundMode = "ring0-only" | "open";
export type ForkMode = "live_ram_and_disk" | "disk_only";
export type WakeReason = "clean_hibernate" | "crash_rollback" | "live_fork";
export type ScreenshotFormat = "png" | "webp";
export type SandboxMetricsRange = "1h" | "24h" | "7d";
export type GitHubActionsScope = "repo" | "org";

export interface CredentialRule {
  domain: string;
  methods?: string[];
  path_prefix?: string;
  header_name: string;
  placeholder: string;
  secret_ref: string;
  forward_url?: string;
  attach_oidc_token?: boolean;
}

export interface BudgetRule {
  id: string;
  domain: string;
  methods?: string[];
  path_prefix?: string;
  max_requests: number;
  window_secs: number;
}

export interface ApprovalRule {
  id: string;
  domain: string;
  methods?: string[];
  path_prefix?: string;
  webhook_url?: string;
  timeout_secs?: number;
}

export interface NetworkPolicy {
  outbound?: OutboundMode;
  inbound?: InboundMode;
  allow_domains?: string[];
  credentials?: CredentialRule[];
  budgets?: BudgetRule[];
  approvals?: ApprovalRule[];
}

export interface HealthResponse {
  status: string;
  service: string;
  version: string;
}

export interface WsTicketResponse {
  ticket: string;
  expires_in_secs: number;
  ws_url: string;
}

export interface SecretFileSpec {
  path: string;
  content?: string;
  content_base64?: string;
  mode?: number;
}

export interface SecretFileView {
  path: string;
  mode: number;
  /** Always `true`: secret file contents are never returned after write. */
  redacted: boolean;
}

export interface CreateSandboxRequest {
  name?: string;
  size?: SandboxSize;
  region?: string;
  nested_kvm?: boolean;
  from_snapshot?: string;
  environment?: string;
  third_party?: boolean;
  idle_hibernate_secs?: number;
  hard_ttl_secs?: number;
  env_vars?: Record<string, string>;
  secret_files?: SecretFileSpec[];
  setup_script?: string;
  ssh_authorized_keys?: string[];
  network_policy?: NetworkPolicy;
}

export interface UpdateSandboxRequest {
  name?: string;
  idle_hibernate_secs?: number;
  hard_ttl_secs?: number;
}

export interface RecoverSandboxRequest {
  snapshot_id: string;
  name?: string;
}

export interface Sandbox {
  id: string;
  name?: string;
  size: SandboxSize;
  region: string;
  state: SandboxState;
  nested_kvm: boolean;
  generation: number;
  node_id: string;
  guest_ip?: string;
  ssh_command: string;
  preview_base_url: string;
  idle_hibernate_secs: number;
  hard_ttl_secs: number;
  last_state_change_unix: number;
  created_at: string;
}

export interface ProcessMetric {
  pid: number;
  name: string;
  cpu_pct: number;
  ram_mb: number;
}

export interface SandboxMetricPoint {
  ts: number;
  cpu_pct: number;
  ram_used_mib: number;
  ram_total_mib: number;
  disk_used_gib: number;
  disk_total_gib: number;
  io_read_kbps: number;
  io_write_kbps: number;
}

export interface SandboxMetricSample {
  sampled_at: number;
  cpu_pct: number;
  ram_used_mib: number;
  ram_total_mib: number;
  disk_used_gib: number;
  disk_total_gib: number;
  io_read_kbps: number;
  io_write_kbps: number;
  top_processes: ProcessMetric[];
}

export interface SandboxMetricsQuery {
  range?: SandboxMetricsRange;
}

export interface SandboxMetricsResponse {
  sandbox_id: string;
  range: SandboxMetricsRange;
  points: SandboxMetricPoint[];
  top_processes: ProcessMetric[];
  latest: SandboxMetricSample | null;
}

export interface HibernateRequest {
  archive?: boolean;
  upload_to_r2?: boolean;
}

export interface HibernateResponse {
  sandbox: Sandbox;
  snapshot_id: string;
  snapshot_ms: number;
  local_nvme_mib: number;
  r2_zstd_mib: number;
}

export interface WakeRequest {
  reason?: WakeReason;
}

export interface WakeResponse {
  sandbox: Sandbox;
  wake_ms: number;
  generation: number;
}

export interface ForkRequest {
  name?: string;
  mode?: ForkMode;
  network_policy?: NetworkPolicy;
}

export interface StopRequest {
  take_final_snapshot?: boolean;
}

export interface StopResponse {
  sandbox: Sandbox;
  snapshot_id: string;
}

export interface ExecRequest {
  cmd: string;
  cwd?: string;
  env?: Record<string, string>;
  timeout_secs?: number;
  stdin?: string;
  max_output_bytes?: number;
}

export interface ExecResponse {
  exit_code: number;
  stdout: string;
  stderr: string;
  duration_ms: number;
  truncated: boolean;
}

export interface ReadFileOptions {
  max_bytes?: number;
  raw?: boolean;
}

export interface ReadFileResponse {
  path: string;
  mode: number;
  size_bytes: number;
  content_base64: string;
  content_utf8: string | null;
}

export interface WriteFileRequest {
  path: string;
  content?: string | Uint8Array | ArrayBuffer;
  content_base64?: string;
  mode?: number;
}

export interface WriteFileOptions {
  content_base64?: string;
  mode?: number;
}

export interface WriteFileResponse {
  path: string;
  bytes_written: number;
}

export interface UpdateNetworkPolicyResponse {
  applied: boolean;
}

export interface PendingApproval {
  approval_id: string;
  sandbox_id: string;
  sandbox_name?: string | null;
  rule_id: string;
  method: string;
  domain: string;
  path: string;
  created_unix: number;
}

export interface ResolveApprovalRequest {
  approved: boolean;
  reason?: string;
}

export interface ResolveApprovalResponse {
  resolved: boolean;
  approval_id: string;
  approved: boolean;
}

export interface DesktopStartRequest {
  width?: number;
  height?: number;
  fps?: number;
}

export interface DesktopStartResponse {
  sandbox_id: string;
  websocket_port: number;
  display: string;
  viewer_url: string;
}

export interface DesktopStopResponse {
  stopped: boolean;
}

export interface DesktopScreenshotOptions {
  format?: ScreenshotFormat;
  raw?: boolean;
}

export interface DesktopScreenshotResponse {
  format: string;
  duration_ms: number;
  bytes: number;
  image_base64: string;
}

export type DesktopInputAction =
  | { action: "mouse_move"; x: number; y: number }
  | { action: "mouse_click"; x: number; y: number; button?: number; count?: number }
  | { action: "type_text"; text: string }
  | { action: "key_press"; key: string }
  | { action: "scroll"; x: number; y: number; delta_y: number };

export interface DesktopInputResponse {
  duration_ms: number;
}

export interface CreateSnapshotRequest {
  label?: string;
  archive?: boolean;
  upload_to_r2?: boolean;
}

export interface SnapshotRecord {
  snapshot_id: string;
  sandbox_id: string;
  label: string;
  delta_mib: number;
  uploaded_to_r2: boolean;
  created_at: string;
}

export interface CreateScheduleRequest {
  interval_secs: number;
  cmd: string;
  rehibernate_after?: boolean;
}

export interface ScheduleRecord {
  id: string;
  sandbox_id: string;
  interval_secs: number;
  cmd: string;
  rehibernate_after: boolean;
  enabled: boolean;
  created_at: string;
  last_run_unix: number | null;
  next_run_unix: number;
  last_exit_code: number | null;
  last_output: string | null;
  run_count: number;
}

export interface SandboxUsage {
  sandbox_id: string;
  name: string | null;
  size: SandboxSize;
  state: SandboxState;
  running_secs: number;
  cost_usd: number;
  rate_usd_per_hr: number;
}

export interface LedgerEntry {
  timestamp_unix: number;
  sandbox_id: string;
  size: SandboxSize;
  running_secs: number;
  cost_usd: number;
  reason: string;
}

export interface BalanceSummary {
  starting_credits_usd: number;
  spent_usd: number;
  settled_spent_usd: number;
  accrued_unsettled_usd: number;
  remaining_credits_usd: number;
  running_sandboxes: number;
  hibernated_sandboxes: number;
  stopped_sandboxes: number;
  current_burn_rate_usd_per_hr: number;
  total_running_secs: number;
  per_sandbox: SandboxUsage[];
  recent_entries: LedgerEntry[];
}

export interface NodeInfo {
  node_id: string;
  region: string;
  total_threads: number;
  allocated_vcpus: number;
  total_ram_mib: number;
  allocated_ram_mib: number;
  zfs_free_gib: number;
  running_sandboxes: number;
  hibernated_sandboxes: number;
  warm_pool_ready?: number;
  grpc_endpoint: string;
}

export interface SecretView {
  id: string;
  name: string;
  description: string;
  allowed_domains: string[];
  value_preview: string;
  version: number;
  last_used_at?: string | null;
  created_at: string;
  updated_at: string;
}

export interface SecretsListResponse {
  secrets: SecretView[];
}

export interface CreateSecretRequest {
  name: string;
  value: string;
  description?: string;
  allowed_domains?: string[];
}

export interface RotateSecretRequest {
  value?: string;
  description?: string;
  allowed_domains?: string[];
}

export interface ApprovalsListResponse {
  approvals: PendingApproval[];
}

export interface UpsertEnvironmentRequest {
  name?: string;
  repos?: string[];
  env_vars?: Record<string, string>;
  secret_files?: SecretFileSpec[];
  setup_script?: string;
  safe_for_third_parties?: boolean;
  network_policy?: NetworkPolicy;
}

export interface EnvironmentView {
  name: string;
  repos: string[];
  env_vars: Record<string, string>;
  secret_files: SecretFileView[];
  setup_script: string;
  safe_for_third_parties: boolean;
  network_policy?: NetworkPolicy;
  created_at: string;
  updated_at: string;
}

export interface SshKeyView {
  id: string;
  name: string;
  key_type: string;
  fingerprint: string;
  public_key_preview: string;
  created_at: string;
}

export interface SshKeysListResponse {
  ssh_keys: SshKeyView[];
}

export interface AddSshKeyRequest {
  name: string;
  public_key: string;
}

export interface WebhookTestResult {
  webhook_id: string;
  delivered: boolean;
  http_status: number | null;
  latency_ms: number;
  error: string | null;
}

export interface AuditLogRecord {
  id: string;
  org_id: string;
  sandbox_id?: string | null;
  action: string;
  resource_type: string;
  resource_id: string;
  actor: string;
  summary: string;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface AuditLogsQuery {
  /** Page size (server default 50, max 200). */
  limit?: number;
  /** Number of newest entries to skip. */
  offset?: number;
  sandbox_id?: string;
  action?: string;
}

export interface AuditLogsListResponse {
  audit_logs: AuditLogRecord[];
}

export interface ConsoleOrgSummary {
  id: string;
  slug?: string;
  name: string;
  plan_tier?: string;
  plan?: string;
  max_concurrent_sandboxes?: number;
  allow_xlarge?: boolean;
  [key: string]: unknown;
}

export interface ConsoleResourceCounts {
  sandboxes_total: number;
  running: number;
  hibernated: number;
  stopped: number;
  secrets: number;
  environments: number;
  snapshots: number;
  schedules: number;
  webhooks: number;
  api_keys: number;
  ssh_keys: number;
  [key: string]: unknown;
}

export interface ConsoleBillingSummary {
  credits_remaining_usd: number;
  current_burn_rate_usd_per_hr: number;
  free_tier_weekly_used_secs?: number;
  /** `null` on paid plans without a weekly free-tier cap. */
  free_tier_weekly_limit_secs?: number | null;
  [key: string]: unknown;
}

export interface ConsoleOverview {
  org: ConsoleOrgSummary;
  counts: ConsoleResourceCounts;
  billing: ConsoleBillingSummary;
  recent_audit_logs: AuditLogRecord[];
}

export interface GitHubActionsIntegration {
  id: string;
  org_id?: string;
  name: string;
  scope: GitHubActionsScope;
  owner: string;
  repo?: string | null;
  auth_mode?: string;
  github_installation_id?: number | null;
  selected_repos?: string[];
  has_github_token?: boolean;
  github_token_secret_name?: string | null;
  default_size: SandboxSize;
  required_labels: string[];
  cache_snapshot_id?: string | null;
  enable_nested_kvm: boolean;
  runner_group_id?: number | null;
  runner_version?: string | null;
  auto_terminate_on_complete: boolean;
  enabled: boolean;
  webhook_url?: string;
  jobs_dispatched?: number;
  jobs_completed?: number;
  jobs_failed?: number;
  last_event_at?: string | null;
  created_at?: string;
  updated_at?: string;
  created_at_unix?: number;
  updated_at_unix?: number;
  [key: string]: unknown;
}

export interface GitHubActionsJob {
  id: string;
  integration_id: string;
  integration_name?: string | null;
  org_id?: string;
  github_job_id: number;
  github_run_id?: number | null;
  repo_full_name?: string | null;
  repository?: string | null;
  workflow_name?: string | null;
  job_name?: string | null;
  runner_name?: string | null;
  sandbox_id?: string | null;
  size?: SandboxSize;
  nested_kvm?: boolean;
  labels?: string[];
  status: string;
  conclusion?: string | null;
  github_html_url?: string | null;
  running_secs?: number;
  cost_usd?: number;
  has_logs?: boolean;
  error?: string | null;
  error_message?: string | null;
  queued_at?: string | null;
  started_at?: string | null;
  completed_at?: string | null;
  created_at?: string;
  updated_at?: string;
  created_at_unix?: number;
  completed_at_unix?: number | null;
  [key: string]: unknown;
}

export interface ListGhaJobsQuery {
  /** Page size (server default 50, max 200). */
  limit?: number;
  /** Number of newest jobs to skip. */
  offset?: number;
}

export interface GitHubActionsJobDetail extends GitHubActionsJob {
  logs_excerpt?: string | null;
  integration?: GitHubActionsIntegration | null;
  timeline: AuditLogRecord[];
}

export interface CreateGitHubActionsIntegrationRequest {
  name: string;
  scope: GitHubActionsScope;
  owner: string;
  repo?: string;
  github_token_secret_name?: string;
  github_token?: string;
  webhook_secret?: string;
  default_size?: SandboxSize;
  required_labels?: string[];
  cache_snapshot_id?: string;
  enable_nested_kvm?: boolean;
  runner_group_id?: number;
  runner_version?: string;
  auto_terminate_on_complete?: boolean;
}

export interface CreateGitHubActionsIntegrationResponse {
  integration: GitHubActionsIntegration;
  webhook_url: string;
  webhook_secret: string;
}

export interface GetGitHubActionsIntegrationResponse {
  integration: GitHubActionsIntegration;
  jobs: GitHubActionsJob[];
}

export interface UpdateGitHubActionsIntegrationRequest {
  name?: string;
  enabled?: boolean;
  scope?: GitHubActionsScope;
  owner?: string;
  repo?: string;
  github_token_secret_name?: string | null;
  github_token?: string;
  webhook_secret?: string;
  rotate_webhook_secret?: boolean;
  default_size?: SandboxSize;
  required_labels?: string[];
  cache_snapshot_id?: string | null;
  enable_nested_kvm?: boolean;
  runner_group_id?: number | null;
  runner_version?: string | null;
  auto_terminate_on_complete?: boolean;
}

export interface UpdateGitHubActionsIntegrationResponse {
  integration: GitHubActionsIntegration;
  /** New one-time webhook signing secret, present only when `rotate_webhook_secret` was requested. */
  webhook_secret?: string;
}

export interface DeleteGitHubActionsIntegrationResponse {
  deleted: boolean;
  id: string;
}

export interface Ring0ClientOptions {
  apiUrl?: string;
  edgeUrl?: string;
  apiKey?: string;
  timeoutMs?: number;
  fetch?: typeof globalThis.fetch;
}

export interface Ring0ErrorDetails {
  status?: number;
  code?: string;
  body?: unknown;
  method?: string;
  path?: string;
  cause?: unknown;
}

interface InternalRequestOptions {
  body?: unknown;
  query?: Record<string, string | number | boolean | undefined>;
  headers?: Record<string, string>;
  auth?: boolean;
  responseType?: "json" | "bytes" | "empty";
  timeoutMs?: number;
}

/**
 * Structured error thrown when the ring0.run Control Plane API returns a non-2xx response.
 */
export class Ring0Error extends Error {
  readonly status: number;
  readonly code: string;
  readonly body: unknown;
  readonly method?: string;
  readonly path?: string;

  constructor(message: string, details: Ring0ErrorDetails = {}) {
    super(message, details.cause !== undefined ? { cause: details.cause } : undefined);
    this.name = "Ring0Error";
    this.status = details.status ?? 0;
    this.code = details.code ?? "unknown_error";
    this.body = details.body;
    this.method = details.method;
    this.path = details.path;
  }
}

function normalizeApiBase(url?: string): string {
  let clean = String(url || DEFAULT_API_URL).trim().replace(/\/+$/, "");
  if (clean.endsWith("/api/v1")) {
    clean = clean.slice(0, -"/api/v1".length);
  }
  return clean;
}

function normalizeEdgeBase(url?: string): string {
  return String(url || DEFAULT_EDGE_URL).trim().replace(/\/+$/, "");
}

function stripUndefined(obj: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v !== undefined) {
      out[k] = v;
    }
  }
  return out;
}

/**
 * The API serves GitHub Actions integration views flattened at the top level
 * (`{ id, name, ..., webhook_secret }` or `{ id, name, ..., jobs }`), while the SDK exposes
 * the documented `{ integration, ... }` envelope. Accepts either form and returns the
 * integration view without the envelope-level `webhook_secret` and `jobs` fields.
 */
function unwrapGhaIntegration(data: Record<string, unknown>): GitHubActionsIntegration {
  const nested = data.integration;
  if (nested !== null && typeof nested === "object" && !Array.isArray(nested)) {
    return nested as GitHubActionsIntegration;
  }
  const { webhook_secret: _webhookSecret, jobs: _jobs, ...integration } = data;
  return integration as GitHubActionsIntegration;
}

function encodeBase64(data: Uint8Array | ArrayBuffer): string {
  const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("base64");
  }
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

/**
 * Official zero-dependency TypeScript client for the ring0.run Control Plane API (`/api/v1`).
 */
export class Ring0Client {
  readonly apiUrl: string;
  readonly edgeUrl: string;
  readonly apiKey: string;
  readonly timeoutMs: number;
  private readonly _fetch: typeof globalThis.fetch;

  constructor(options: Ring0ClientOptions = {}) {
    const env: Record<string, string | undefined> =
      typeof process !== "undefined" && process.env ? process.env : {};
    this.apiUrl = normalizeApiBase(options.apiUrl ?? env.RING0_API_URL ?? DEFAULT_API_URL);
    this.edgeUrl = normalizeEdgeBase(options.edgeUrl ?? env.RING0_EDGE_URL ?? DEFAULT_EDGE_URL);
    this.apiKey = options.apiKey ?? env.RING0_API_KEY ?? "";
    this.timeoutMs = options.timeoutMs ?? 60_000;
    this._fetch = options.fetch ?? globalThis.fetch;

    if (typeof this._fetch !== "function") {
      throw new Ring0Error("No fetch implementation available (requires Node 20+ or custom fetch)", {
        code: "missing_fetch",
      });
    }
  }

  /**
   * Build the Wake-on-HTTP/WebSocket preview URL for a sandbox port.
   */
  previewUrl(sandboxId: string, port: number, subpath = ""): string {
    if (!sandboxId) {
      throw new Ring0Error("sandboxId is required", { code: "invalid_argument" });
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Ring0Error(`invalid port: ${port}`, { code: "invalid_argument" });
    }
    const cleanSubpath = subpath
      ? subpath.startsWith("/")
        ? subpath
        : `/${subpath}`
      : "";
    return `${this.edgeUrl}/s/${encodeURIComponent(sandboxId)}/${port}${cleanSubpath}`;
  }

  private async _request<T = unknown>(
    method: string,
    path: string,
    opts: InternalRequestOptions = {},
  ): Promise<T> {
    const {
      body,
      query,
      headers: extraHeaders = {},
      auth = true,
      responseType = "json",
      timeoutMs = this.timeoutMs,
    } = opts;

    let url = `${this.apiUrl}/api/v1${path}`;
    if (query) {
      const params = new URLSearchParams();
      for (const [key, val] of Object.entries(query)) {
        if (val !== undefined && val !== null) {
          params.set(key, String(val));
        }
      }
      const qs = params.toString();
      if (qs) {
        url += `?${qs}`;
      }
    }

    const headers: Record<string, string> = { ...extraHeaders };
    if (auth && this.apiKey) {
      headers["Authorization"] = `Bearer ${this.apiKey}`;
    }

    const init: RequestInit = { method, headers };
    if (body !== undefined) {
      headers["Content-Type"] = headers["Content-Type"] ?? "application/json";
      init.body = JSON.stringify(body);
    }

    if (
      timeoutMs > 0 &&
      typeof AbortSignal !== "undefined" &&
      typeof AbortSignal.timeout === "function"
    ) {
      init.signal = AbortSignal.timeout(timeoutMs);
    }

    let response: Response;
    try {
      response = await this._fetch(url, init);
    } catch (err: unknown) {
      const errMsg = err instanceof Error ? err.message : String(err);
      throw new Ring0Error(`Network request failed (${method} ${path}): ${errMsg}`, {
        status: 0,
        code: "network_error",
        method,
        path,
        cause: err,
      });
    }

    if (!response.ok) {
      await this._throwApiError(response, method, path);
    }

    if (responseType === "empty" || response.status === 204) {
      return undefined as T;
    }

    if (responseType === "bytes") {
      const buf = await response.arrayBuffer();
      return new Uint8Array(buf) as T;
    }

    const text = await response.text();
    if (!text) {
      return undefined as T;
    }
    try {
      return JSON.parse(text) as T;
    } catch (err: unknown) {
      throw new Ring0Error(`Failed to parse JSON response for ${method} ${path}`, {
        status: response.status,
        code: "invalid_json",
        body: text,
        method,
        path,
        cause: err,
      });
    }
  }

  private async _throwApiError(response: Response, method: string, path: string): Promise<never> {
    const rawText = await response.text().catch(() => "");
    let parsed: unknown;
    try {
      parsed = rawText ? JSON.parse(rawText) : undefined;
    } catch {
      parsed = undefined;
    }

    const parsedObj =
      parsed !== null && typeof parsed === "object"
        ? (parsed as Record<string, unknown>)
        : undefined;
    const code =
      typeof parsedObj?.error === "string" ? parsedObj.error : `http_${response.status}`;
    const message =
      typeof parsedObj?.message === "string"
        ? parsedObj.message
        : rawText || response.statusText || `HTTP ${response.status}`;

    throw new Ring0Error(`ring0 API error (${response.status} ${code}): ${message}`, {
      status: response.status,
      code,
      body: parsed ?? rawText,
      method,
      path,
    });
  }

  // -------------------------------------------------------------------------
  // Health, WebSocket Auth & Infrastructure
  // -------------------------------------------------------------------------

  /** GET /api/v1/health (unauthenticated) */
  async health(): Promise<HealthResponse> {
    return this._request<HealthResponse>("GET", "/health", { auth: false });
  }

  /** POST /api/v1/ws/ticket (issue short-lived single-use WebSocket ticket) */
  async createWsTicket(): Promise<WsTicketResponse> {
    return this._request<WsTicketResponse>("POST", "/ws/ticket");
  }

  /** GET /api/v1/console/overview */
  async getConsoleOverview(): Promise<ConsoleOverview> {
    return this._request<ConsoleOverview>("GET", "/console/overview");
  }

  /** GET /api/v1/billing/balance */
  async getBalance(): Promise<BalanceSummary> {
    return this._request<BalanceSummary>("GET", "/billing/balance");
  }

  /** GET /api/v1/nodes */
  async listNodes(): Promise<NodeInfo[]> {
    return this._request<NodeInfo[]>("GET", "/nodes");
  }

  // -------------------------------------------------------------------------
  // Sandbox Lifecycle & Telemetry
  // -------------------------------------------------------------------------

  /** POST /api/v1/sandboxes */
  async createSandbox(req: CreateSandboxRequest = {}): Promise<Sandbox> {
    const payload = stripUndefined({
      name: req.name,
      size: req.size,
      region: req.region,
      nested_kvm: req.nested_kvm,
      from_snapshot: req.from_snapshot,
      environment: req.environment,
      third_party: req.third_party,
      idle_hibernate_secs: req.idle_hibernate_secs,
      hard_ttl_secs: req.hard_ttl_secs,
      env_vars: req.env_vars,
      secret_files: req.secret_files,
      setup_script: req.setup_script,
      ssh_authorized_keys: req.ssh_authorized_keys,
      network_policy: req.network_policy,
    });
    return this._request<Sandbox>("POST", "/sandboxes", { body: payload });
  }

  /** GET /api/v1/sandboxes */
  async listSandboxes(): Promise<Sandbox[]> {
    return this._request<Sandbox[]>("GET", "/sandboxes");
  }

  /** GET /api/v1/sandboxes/{id} */
  async getSandbox(id: string): Promise<Sandbox> {
    return this._request<Sandbox>("GET", `/sandboxes/${encodeURIComponent(id)}`);
  }

  /** PATCH /api/v1/sandboxes/{id} */
  async updateSandbox(id: string, patch: UpdateSandboxRequest = {}): Promise<Sandbox> {
    const payload = stripUndefined({
      name: patch.name,
      idle_hibernate_secs: patch.idle_hibernate_secs,
      hard_ttl_secs: patch.hard_ttl_secs,
    });
    return this._request<Sandbox>("PATCH", `/sandboxes/${encodeURIComponent(id)}`, {
      body: payload,
    });
  }

  /** DELETE /api/v1/sandboxes/{id} (204 No Content) */
  async destroySandbox(id: string): Promise<void> {
    await this._request<void>("DELETE", `/sandboxes/${encodeURIComponent(id)}`, {
      responseType: "empty",
    });
  }

  /** POST /api/v1/sandboxes/{id}/hibernate */
  async hibernateSandbox(id: string, opts: HibernateRequest = {}): Promise<HibernateResponse> {
    const payload = stripUndefined({
      upload_to_r2: opts.archive ?? opts.upload_to_r2,
    });
    const hasBody = Object.keys(payload).length > 0;
    return this._request<HibernateResponse>(
      "POST",
      `/sandboxes/${encodeURIComponent(id)}/hibernate`,
      {
        body: hasBody ? payload : undefined,
      },
    );
  }

  /** POST /api/v1/sandboxes/{id}/wake */
  async wakeSandbox(id: string, opts: WakeRequest = {}): Promise<WakeResponse> {
    const payload = stripUndefined({
      reason: opts.reason,
    });
    const hasBody = Object.keys(payload).length > 0;
    return this._request<WakeResponse>("POST", `/sandboxes/${encodeURIComponent(id)}/wake`, {
      body: hasBody ? payload : undefined,
    });
  }

  /** POST /api/v1/sandboxes/{id}/fork */
  async forkSandbox(id: string, opts: ForkRequest = {}): Promise<Sandbox> {
    const payload = stripUndefined({
      name: opts.name,
      mode: opts.mode,
      network_policy: opts.network_policy,
    });
    const hasBody = Object.keys(payload).length > 0;
    return this._request<Sandbox>("POST", `/sandboxes/${encodeURIComponent(id)}/fork`, {
      body: hasBody ? payload : undefined,
    });
  }

  /** POST /api/v1/sandboxes/{id}/recover */
  async recoverSandbox(id: string, req: RecoverSandboxRequest): Promise<Sandbox> {
    const payload = stripUndefined({
      snapshot_id: req.snapshot_id,
      name: req.name,
    });
    return this._request<Sandbox>("POST", `/sandboxes/${encodeURIComponent(id)}/recover`, {
      body: payload,
    });
  }

  /** GET /api/v1/sandboxes/{id}/metrics */
  async getSandboxMetrics(
    id: string,
    query: SandboxMetricsQuery = {},
  ): Promise<SandboxMetricsResponse> {
    return this._request<SandboxMetricsResponse>(
      "GET",
      `/sandboxes/${encodeURIComponent(id)}/metrics`,
      {
        query: {
          range: query.range,
        },
      },
    );
  }

  /** POST /api/v1/sandboxes/{id}/stop */
  async stopSandbox(id: string, opts: StopRequest = {}): Promise<StopResponse> {
    const payload = stripUndefined({
      take_final_snapshot: opts.take_final_snapshot,
    });
    const hasBody = Object.keys(payload).length > 0;
    return this._request<StopResponse>("POST", `/sandboxes/${encodeURIComponent(id)}/stop`, {
      body: hasBody ? payload : undefined,
    });
  }

  // -------------------------------------------------------------------------
  // Execution & Filesystem
  // -------------------------------------------------------------------------

  /** POST /api/v1/sandboxes/{id}/commands */
  async exec(id: string, req: ExecRequest): Promise<ExecResponse>;
  async exec(id: string, cmd: string, opts?: Omit<ExecRequest, "cmd">): Promise<ExecResponse>;
  async exec(
    id: string,
    cmdOrReq: string | ExecRequest,
    extraOpts: Omit<ExecRequest, "cmd"> = {},
  ): Promise<ExecResponse> {
    const req: ExecRequest =
      typeof cmdOrReq === "string" ? { cmd: cmdOrReq, ...extraOpts } : { ...cmdOrReq };

    const payload = stripUndefined({
      cmd: req.cmd,
      cwd: req.cwd,
      env: req.env,
      timeout_secs: req.timeout_secs,
      stdin: req.stdin,
      max_output_bytes: req.max_output_bytes,
    });
    // The server applies SERVER_DEFAULT_EXEC_TIMEOUT_SECS when timeout_secs is omitted or 0, so the
    // client request timeout always needs headroom over the effective server-side command timeout.
    const serverTimeoutSecs =
      typeof req.timeout_secs === "number" && req.timeout_secs > 0
        ? req.timeout_secs
        : SERVER_DEFAULT_EXEC_TIMEOUT_SECS;
    const timeoutMs =
      this.timeoutMs > 0
        ? Math.max(this.timeoutMs, (serverTimeoutSecs + 15) * 1000)
        : this.timeoutMs;

    return this._request<ExecResponse>("POST", `/sandboxes/${encodeURIComponent(id)}/commands`, {
      body: payload,
      timeoutMs,
    });
  }

  /**
   * GET /api/v1/sandboxes/{id}/files?path=...
   * Returns JSON metadata and contents by default, or raw `Uint8Array` when `opts.raw === true`.
   */
  async readFile(
    id: string,
    path: string,
    opts?: { max_bytes?: number; raw?: false },
  ): Promise<ReadFileResponse>;
  async readFile(
    id: string,
    path: string,
    opts: { max_bytes?: number; raw: true },
  ): Promise<Uint8Array>;
  async readFile(
    id: string,
    path: string,
    opts: ReadFileOptions = {},
  ): Promise<ReadFileResponse | Uint8Array> {
    const raw = Boolean(opts.raw);
    return this._request<ReadFileResponse | Uint8Array>(
      "GET",
      `/sandboxes/${encodeURIComponent(id)}/files`,
      {
        query: {
          path,
          max_bytes: opts.max_bytes,
        },
        headers: raw ? { Accept: "application/octet-stream" } : undefined,
        responseType: raw ? "bytes" : "json",
      },
    );
  }

  /** PUT /api/v1/sandboxes/{id}/files */
  async writeFile(id: string, req: WriteFileRequest): Promise<WriteFileResponse>;
  async writeFile(
    id: string,
    path: string,
    content: string | Uint8Array | ArrayBuffer,
    opts?: WriteFileOptions,
  ): Promise<WriteFileResponse>;
  async writeFile(
    id: string,
    pathOrReq: string | WriteFileRequest,
    content?: string | Uint8Array | ArrayBuffer,
    opts: WriteFileOptions = {},
  ): Promise<WriteFileResponse> {
    let payload: Record<string, unknown>;
    if (typeof pathOrReq === "string") {
      if (content instanceof Uint8Array || content instanceof ArrayBuffer) {
        payload = stripUndefined({
          path: pathOrReq,
          content_base64: encodeBase64(content),
          mode: opts.mode,
        });
      } else {
        payload = stripUndefined({
          path: pathOrReq,
          content: typeof content === "string" ? content : undefined,
          content_base64: opts.content_base64,
          mode: opts.mode,
        });
      }
    } else {
      const req = pathOrReq;
      if (req.content instanceof Uint8Array || req.content instanceof ArrayBuffer) {
        payload = stripUndefined({
          path: req.path,
          content_base64: encodeBase64(req.content),
          mode: req.mode,
        });
      } else {
        payload = stripUndefined({
          path: req.path,
          content: req.content,
          content_base64: req.content_base64,
          mode: req.mode,
        });
      }
    }

    return this._request<WriteFileResponse>("PUT", `/sandboxes/${encodeURIComponent(id)}/files`, {
      body: payload,
    });
  }

  // -------------------------------------------------------------------------
  // Safe YOLO Network Policy & Human-in-the-Loop Approvals
  // -------------------------------------------------------------------------

  /** PUT /api/v1/sandboxes/{id}/network-policy */
  async updateNetworkPolicy(
    id: string,
    policy: NetworkPolicy,
  ): Promise<UpdateNetworkPolicyResponse> {
    return this._request<UpdateNetworkPolicyResponse>(
      "PUT",
      `/sandboxes/${encodeURIComponent(id)}/network-policy`,
      {
        body: policy,
      },
    );
  }

  /** GET /api/v1/approvals (org-wide pending approvals) */
  async listAllApprovals(): Promise<PendingApproval[]> {
    const data = await this._request<PendingApproval[] | ApprovalsListResponse>(
      "GET",
      "/approvals",
    );
    return Array.isArray(data) ? data : (data?.approvals ?? []);
  }

  /** GET /api/v1/sandboxes/{id}/approvals */
  async listApprovals(id: string): Promise<PendingApproval[]> {
    return this._request<PendingApproval[]>(
      "GET",
      `/sandboxes/${encodeURIComponent(id)}/approvals`,
    );
  }

  /** POST /api/v1/sandboxes/{id}/approvals/{approval_id} */
  async resolveApproval(
    id: string,
    approvalId: string,
    decision: ResolveApprovalRequest,
  ): Promise<ResolveApprovalResponse>;
  async resolveApproval(
    id: string,
    approvalId: string,
    approved: boolean,
    reason?: string,
  ): Promise<ResolveApprovalResponse>;
  async resolveApproval(
    id: string,
    approvalId: string,
    decision: ResolveApprovalRequest | boolean,
    reason?: string,
  ): Promise<ResolveApprovalResponse> {
    const payload =
      typeof decision === "boolean"
        ? stripUndefined({ approved: decision, reason })
        : stripUndefined({
            approved: Boolean(decision.approved),
            reason: decision.reason,
          });
    return this._request<ResolveApprovalResponse>(
      "POST",
      `/sandboxes/${encodeURIComponent(id)}/approvals/${encodeURIComponent(approvalId)}`,
      { body: payload },
    );
  }

  // -------------------------------------------------------------------------
  // On-Demand Virtual Desktop & Computer Use
  // -------------------------------------------------------------------------

  /** POST /api/v1/sandboxes/{id}/desktop */
  async startDesktop(id: string, opts: DesktopStartRequest = {}): Promise<DesktopStartResponse> {
    const payload = stripUndefined({
      width: opts.width,
      height: opts.height,
      fps: opts.fps,
    });
    const hasBody = Object.keys(payload).length > 0;
    return this._request<DesktopStartResponse>(
      "POST",
      `/sandboxes/${encodeURIComponent(id)}/desktop`,
      {
        body: hasBody ? payload : undefined,
      },
    );
  }

  /** DELETE /api/v1/sandboxes/{id}/desktop */
  async stopDesktop(id: string): Promise<DesktopStopResponse> {
    return this._request<DesktopStopResponse>(
      "DELETE",
      `/sandboxes/${encodeURIComponent(id)}/desktop`,
    );
  }

  /**
   * POST /api/v1/sandboxes/{id}/desktop/screenshot
   * Returns JSON metadata and base64 image by default, or raw `Uint8Array` when `opts.raw === true`.
   */
  async desktopScreenshot(
    id: string,
    opts?: { format?: ScreenshotFormat; raw?: false },
  ): Promise<DesktopScreenshotResponse>;
  async desktopScreenshot(
    id: string,
    opts: { format?: ScreenshotFormat; raw: true },
  ): Promise<Uint8Array>;
  async desktopScreenshot(
    id: string,
    opts: DesktopScreenshotOptions = {},
  ): Promise<DesktopScreenshotResponse | Uint8Array> {
    const format: ScreenshotFormat = opts.format ?? "png";
    const raw = Boolean(opts.raw);
    const payload = stripUndefined({
      format,
      raw,
    });
    const accept = format.toLowerCase() === "webp" ? "image/webp" : "image/png";
    return this._request<DesktopScreenshotResponse | Uint8Array>(
      "POST",
      `/sandboxes/${encodeURIComponent(id)}/desktop/screenshot`,
      {
        body: payload,
        headers: raw ? { Accept: accept } : undefined,
        responseType: raw ? "bytes" : "json",
      },
    );
  }

  /** POST /api/v1/sandboxes/{id}/desktop/input */
  async desktopInput(id: string, input: DesktopInputAction): Promise<DesktopInputResponse> {
    return this._request<DesktopInputResponse>(
      "POST",
      `/sandboxes/${encodeURIComponent(id)}/desktop/input`,
      {
        body: input,
      },
    );
  }

  // -------------------------------------------------------------------------
  // Snapshots & Wake-on-Cron Schedules
  // -------------------------------------------------------------------------

  /** POST /api/v1/sandboxes/{id}/snapshots */
  async createSnapshot(id: string, opts: CreateSnapshotRequest = {}): Promise<SnapshotRecord> {
    const payload = stripUndefined({
      label: opts.label,
      upload_to_r2: opts.archive ?? opts.upload_to_r2,
    });
    const hasBody = Object.keys(payload).length > 0;
    return this._request<SnapshotRecord>(
      "POST",
      `/sandboxes/${encodeURIComponent(id)}/snapshots`,
      {
        body: hasBody ? payload : undefined,
      },
    );
  }

  /** GET /api/v1/snapshots */
  async listSnapshots(): Promise<SnapshotRecord[]> {
    return this._request<SnapshotRecord[]>("GET", "/snapshots");
  }

  /** DELETE /api/v1/snapshots/{snapshot_id} (204 No Content) */
  async deleteSnapshot(snapshotId: string): Promise<void> {
    await this._request<void>("DELETE", `/snapshots/${encodeURIComponent(snapshotId)}`, {
      responseType: "empty",
    });
  }

  /** POST /api/v1/sandboxes/{id}/schedules */
  async createSchedule(id: string, req: CreateScheduleRequest): Promise<ScheduleRecord> {
    const payload = stripUndefined({
      interval_secs: req.interval_secs,
      cmd: req.cmd,
      rehibernate_after: req.rehibernate_after,
    });
    return this._request<ScheduleRecord>(
      "POST",
      `/sandboxes/${encodeURIComponent(id)}/schedules`,
      {
        body: payload,
      },
    );
  }

  /** GET /api/v1/sandboxes/{id}/schedules */
  async listSchedules(id: string): Promise<ScheduleRecord[]> {
    return this._request<ScheduleRecord[]>(
      "GET",
      `/sandboxes/${encodeURIComponent(id)}/schedules`,
    );
  }

  /** DELETE /api/v1/sandboxes/{id}/schedules/{schedule_id} (204 No Content) */
  async deleteSchedule(sandboxId: string, scheduleId: string): Promise<void> {
    await this._request<void>(
      "DELETE",
      `/sandboxes/${encodeURIComponent(sandboxId)}/schedules/${encodeURIComponent(scheduleId)}`,
      { responseType: "empty" },
    );
  }

  // -------------------------------------------------------------------------
  // Encrypted Organization Secrets Vault
  // -------------------------------------------------------------------------

  /** GET /api/v1/secrets */
  async listSecrets(): Promise<SecretView[]> {
    const data = await this._request<SecretView[] | SecretsListResponse>("GET", "/secrets");
    return Array.isArray(data) ? data : (data?.secrets ?? []);
  }

  /** POST /api/v1/secrets */
  async createSecret(input: CreateSecretRequest): Promise<SecretView> {
    const payload = stripUndefined({
      name: input.name,
      value: input.value,
      description: input.description,
      allowed_domains: input.allowed_domains,
    });
    return this._request<SecretView>("POST", "/secrets", { body: payload });
  }

  /** GET /api/v1/secrets/{name} */
  async getSecret(name: string): Promise<SecretView> {
    return this._request<SecretView>("GET", `/secrets/${encodeURIComponent(name)}`);
  }

  /** PUT /api/v1/secrets/{name} */
  async rotateSecret(name: string, input: RotateSecretRequest = {}): Promise<SecretView> {
    const payload = stripUndefined({
      value: input.value,
      description: input.description,
      allowed_domains: input.allowed_domains,
    });
    return this._request<SecretView>("PUT", `/secrets/${encodeURIComponent(name)}`, {
      body: payload,
    });
  }

  /** DELETE /api/v1/secrets/{name} (204 No Content) */
  async deleteSecret(name: string): Promise<void> {
    await this._request<void>("DELETE", `/secrets/${encodeURIComponent(name)}`, {
      responseType: "empty",
    });
  }

  // -------------------------------------------------------------------------
  // Reusable Environments, SSH Keys, Webhooks & Audit Logs
  // -------------------------------------------------------------------------

  /** PUT /api/v1/environments/{name} */
  async upsertEnvironment(
    name: string,
    input: UpsertEnvironmentRequest = {},
  ): Promise<EnvironmentView> {
    const payload = stripUndefined({
      name: input.name ?? name,
      repos: input.repos,
      env_vars: input.env_vars,
      secret_files: input.secret_files,
      setup_script: input.setup_script,
      safe_for_third_parties: input.safe_for_third_parties,
      network_policy: input.network_policy,
    });
    return this._request<EnvironmentView>("PUT", `/environments/${encodeURIComponent(name)}`, {
      body: payload,
    });
  }

  /** GET /api/v1/ssh-keys */
  async listSshKeys(): Promise<SshKeyView[]> {
    const data = await this._request<SshKeyView[] | SshKeysListResponse>("GET", "/ssh-keys");
    return Array.isArray(data) ? data : (data?.ssh_keys ?? []);
  }

  /** POST /api/v1/ssh-keys */
  async addSshKey(input: AddSshKeyRequest): Promise<SshKeyView> {
    const payload = stripUndefined({
      name: input.name,
      public_key: input.public_key,
    });
    return this._request<SshKeyView>("POST", "/ssh-keys", { body: payload });
  }

  /** DELETE /api/v1/ssh-keys/{id} (204 No Content) */
  async deleteSshKey(id: string): Promise<void> {
    await this._request<void>("DELETE", `/ssh-keys/${encodeURIComponent(id)}`, {
      responseType: "empty",
    });
  }

  /** POST /api/v1/webhooks/{id}/test */
  async testWebhook(id: string): Promise<WebhookTestResult> {
    return this._request<WebhookTestResult>("POST", `/webhooks/${encodeURIComponent(id)}/test`);
  }

  /** GET /api/v1/audit-logs */
  async listAuditLogs(query: AuditLogsQuery = {}): Promise<AuditLogRecord[]> {
    const data = await this._request<AuditLogRecord[] | AuditLogsListResponse>(
      "GET",
      "/audit-logs",
      {
        query: {
          limit: query.limit,
          offset: query.offset,
          sandbox_id: query.sandbox_id,
          action: query.action,
        },
      },
    );
    return Array.isArray(data) ? data : (data?.audit_logs ?? []);
  }

  // -------------------------------------------------------------------------
  // GitHub Actions Ephemeral Runners
  // -------------------------------------------------------------------------

  /** GET /api/v1/integrations/github-actions */
  async listGitHubActionsIntegrations(): Promise<GitHubActionsIntegration[]> {
    const data = await this._request<
      GitHubActionsIntegration[] | { integrations?: GitHubActionsIntegration[] }
    >("GET", "/integrations/github-actions");
    return Array.isArray(data) ? data : (data?.integrations ?? []);
  }

  /** POST /api/v1/integrations/github-actions */
  async createGitHubActionsIntegration(
    req: CreateGitHubActionsIntegrationRequest,
  ): Promise<CreateGitHubActionsIntegrationResponse> {
    const payload = stripUndefined({
      name: req.name,
      scope: req.scope,
      owner: req.owner,
      repo: req.repo,
      github_token_secret_name: req.github_token_secret_name,
      github_token: req.github_token,
      webhook_secret: req.webhook_secret,
      default_size: req.default_size,
      required_labels: req.required_labels,
      cache_snapshot_id: req.cache_snapshot_id,
      enable_nested_kvm: req.enable_nested_kvm,
      runner_group_id: req.runner_group_id,
      runner_version: req.runner_version,
      auto_terminate_on_complete: req.auto_terminate_on_complete,
    });
    const data = await this._request<Record<string, unknown>>(
      "POST",
      "/integrations/github-actions",
      { body: payload },
    );
    const integration = unwrapGhaIntegration(data);
    return {
      integration,
      webhook_url:
        typeof data.webhook_url === "string" ? data.webhook_url : (integration.webhook_url ?? ""),
      webhook_secret: typeof data.webhook_secret === "string" ? data.webhook_secret : "",
    };
  }

  /** GET /api/v1/integrations/github-actions/{id} */
  async getGitHubActionsIntegration(id: string): Promise<GetGitHubActionsIntegrationResponse> {
    const data = await this._request<Record<string, unknown>>(
      "GET",
      `/integrations/github-actions/${encodeURIComponent(id)}`,
    );
    return {
      integration: unwrapGhaIntegration(data),
      jobs: Array.isArray(data.jobs) ? (data.jobs as GitHubActionsJob[]) : [],
    };
  }

  /** PATCH /api/v1/integrations/github-actions/{id} */
  async updateGitHubActionsIntegration(
    id: string,
    req: UpdateGitHubActionsIntegrationRequest = {},
  ): Promise<UpdateGitHubActionsIntegrationResponse> {
    const payload = stripUndefined({
      name: req.name,
      enabled: req.enabled,
      scope: req.scope,
      owner: req.owner,
      repo: req.repo,
      github_token_secret_name: req.github_token_secret_name,
      github_token: req.github_token,
      webhook_secret: req.webhook_secret,
      rotate_webhook_secret: req.rotate_webhook_secret,
      default_size: req.default_size,
      required_labels: req.required_labels,
      cache_snapshot_id: req.cache_snapshot_id,
      enable_nested_kvm: req.enable_nested_kvm,
      runner_group_id: req.runner_group_id,
      runner_version: req.runner_version,
      auto_terminate_on_complete: req.auto_terminate_on_complete,
    });
    const data = await this._request<Record<string, unknown>>(
      "PATCH",
      `/integrations/github-actions/${encodeURIComponent(id)}`,
      { body: payload },
    );
    const res: UpdateGitHubActionsIntegrationResponse = { integration: unwrapGhaIntegration(data) };
    if (typeof data.webhook_secret === "string") {
      res.webhook_secret = data.webhook_secret;
    }
    return res;
  }

  /** DELETE /api/v1/integrations/github-actions/{id} */
  async deleteGitHubActionsIntegration(id: string): Promise<DeleteGitHubActionsIntegrationResponse> {
    const res = await this._request<DeleteGitHubActionsIntegrationResponse | undefined>(
      "DELETE",
      `/integrations/github-actions/${encodeURIComponent(id)}`,
    );
    return res ?? { deleted: true, id };
  }

  /** GET /api/v1/integrations/github-actions/{id}/jobs */
  async listGitHubActionsJobs(id: string): Promise<GitHubActionsJob[]> {
    const data = await this._request<GitHubActionsJob[] | { jobs?: GitHubActionsJob[] }>(
      "GET",
      `/integrations/github-actions/${encodeURIComponent(id)}/jobs`,
    );
    return Array.isArray(data) ? data : (data?.jobs ?? []);
  }

  /** GET /api/v1/integrations/github-actions/jobs */
  async listAllGhaJobs(query: ListGhaJobsQuery = {}): Promise<GitHubActionsJob[]> {
    const data = await this._request<GitHubActionsJob[] | { jobs?: GitHubActionsJob[] }>(
      "GET",
      "/integrations/github-actions/jobs",
      {
        query: {
          limit: query.limit,
          offset: query.offset,
        },
      },
    );
    return Array.isArray(data) ? data : (data?.jobs ?? []);
  }

  /** GET /api/v1/integrations/github-actions/jobs/{job_id} */
  async getGhaJobDetail(jobId: string): Promise<GitHubActionsJobDetail> {
    return this._request<GitHubActionsJobDetail>(
      "GET",
      `/integrations/github-actions/jobs/${encodeURIComponent(jobId)}`,
    );
  }
}

/**
 * Convenience factory for creating a Ring0Client.
 */
export function createClient(options?: Ring0ClientOptions): Ring0Client {
  return new Ring0Client(options);
}
