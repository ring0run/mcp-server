import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import type { AddressInfo } from "node:net";
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  IMPLEMENTED_HTTP_SPEC_KEYS,
  RESTRICTED_OPERATOR_TOOLS,
  Ring0McpServer,
  readLocalCredentialsFallback,
  validatePathSegment,
} from "../src/server.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT =
  path.basename(path.resolve(__dirname, "..")) === ".test-dist"
    ? path.resolve(__dirname, "..", "..")
    : path.resolve(__dirname, "..");
const BIN_PATH = path.join(PKG_ROOT, "dist", "cli.js");
const VALID_KEY = "ring0_mcp_test_key";
const FAKE_PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

interface MockApi {
  server: http.Server;
  baseUrl: string;
  networkPolicyPuts: Array<{ sandboxId: string; body: Record<string, any> }>;
  listSandboxesQueries: Array<Record<string, string>>;
}

function startMockApi(): Promise<MockApi> {
  const sandboxes = new Map<string, Record<string, any>>();
  const networkPolicyPuts: Array<{ sandboxId: string; body: Record<string, any> }> = [];
  const listSandboxesQueries: Array<Record<string, string>> = [];
  let seq = 1;

  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const bodyText = Buffer.concat(chunks).toString("utf8");
      const body = bodyText ? (JSON.parse(bodyText) as Record<string, any>) : {};
      const method = req.method ?? "GET";
      const reqUrl = req.url ?? "/";

      const send = (status: number, data: unknown) => {
        const str = JSON.stringify(data);
        res.writeHead(status, {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(str),
        });
        res.end(str);
      };

      if (req.headers.authorization !== `Bearer ${VALID_KEY}`) {
        send(401, { error: "unauthorized", message: "bad token" });
        return;
      }

      const pathname = new URL(reqUrl, "http://127.0.0.1").pathname;

      if (method === "POST" && pathname === "/api/v1/sandboxes") {
        const id = `sbx-mcp-${seq++}`;
        const sbx = {
          id,
          name: body.name ?? id,
          size: body.size ?? "default",
          region: body.region ?? "us-east",
          state: "running",
          nested_kvm: Boolean(body.nested_kvm),
          generation: 1,
          node_id: "node-us-east-1",
          guest_ip: "198.51.100.5",
          ssh_command: `ring0 ssh ${id}`,
          preview_base_url: `https://on.ring0.run/s/${id}`,
          idle_hibernate_secs: body.idle_hibernate_secs ?? 0,
          hard_ttl_secs: body.hard_ttl_secs ?? 86400,
          last_state_change_unix: 1700000000,
          created_at: "2026-01-01T00:00:00Z",
        };
        sandboxes.set(id, sbx);
        send(201, sbx);
        return;
      }

      if (method === "GET" && pathname === "/api/v1/sandboxes") {
        const parsed = new URL(reqUrl, "http://127.0.0.1");
        const queryObj: Record<string, string> = {};
        for (const [k, v] of parsed.searchParams.entries()) {
          queryObj[k] = v;
        }
        listSandboxesQueries.push(queryObj);
        send(200, Array.from(sandboxes.values()));
        return;
      }

      const match = pathname.match(/^\/api\/v1\/sandboxes\/([^/]+)(?:\/(.*))?$/);
      if (match) {
        const [, id, rest = ""] = match;
        const sbx = sandboxes.get(id);
        if (!sbx) {
          send(404, { error: "not_found", message: `sandbox '${id}' not found` });
          return;
        }

        if (method === "PATCH" && rest === "resize") {
          const previousSize = sbx.size;
          const nextSize = body.size;
          const tiers: Record<string, { vcpus: number; memory_mib: number; disk_gib: number }> = {
            micro: { vcpus: 1, memory_mib: 2048, disk_gib: 25 },
            small: { vcpus: 2, memory_mib: 4096, disk_gib: 50 },
            default: { vcpus: 4, memory_mib: 8192, disk_gib: 80 },
            large: { vcpus: 8, memory_mib: 16384, disk_gib: 160 },
            xlarge: { vcpus: 16, memory_mib: 32768, disk_gib: 300 },
          };
          const spec = tiers[String(nextSize)];
          if (!spec || previousSize === nextSize) {
            send(400, { error: "same_size", message: "invalid or unchanged size" });
            return;
          }
          sbx.size = nextSize;
          send(200, {
            sandbox: sbx,
            previous_size: previousSize,
            size: nextSize,
            vcpus: spec.vcpus,
            memory_mib: spec.memory_mib,
            disk_gib: spec.disk_gib,
            resized_live: true,
            restarted: false,
            disk_expanded: true,
            detail: "Resized microVM in place without restart.",
          });
          return;
        }

        if (method === "POST" && rest === "commands") {
          send(200, {
            exit_code: 0,
            stdout: `mcp-exec: ${body.cmd}\n`,
            stderr: "",
            duration_ms: 9,
            truncated: false,
          });
          return;
        }

        if (method === "POST" && rest === "runs") {
          send(201, {
            run_id: "run-mcp-1",
            sandbox_id: id,
            cmd: body.cmd,
            cwd: body.cwd ?? "",
            state: "exited",
            exit_code: 0,
            started_at_unix: 1700000000,
            finished_at_unix: 1700000001,
            duration_ms: 14,
            total_bytes: 12,
            retained_from_offset: 0,
            truncated: false,
            error: null,
            output_retention_bytes: 16777216,
            output_retention_secs: 86400,
          });
          return;
        }

        if (method === "GET" && rest === "runs/run-mcp-1") {
          send(200, {
            run_id: "run-mcp-1",
            sandbox_id: id,
            cmd: "npm test",
            cwd: "/workspace",
            state: "exited",
            exit_code: 0,
            started_at_unix: 1700000000,
            finished_at_unix: 1700000001,
            duration_ms: 14,
            total_bytes: 12,
            retained_from_offset: 0,
            truncated: false,
            error: null,
            output_retention_bytes: 16777216,
            output_retention_secs: 86400,
          });
          return;
        }

        if (method === "GET" && rest === "runs/run-mcp-1/output") {
          send(200, {
            run: {
              run_id: "run-mcp-1",
              sandbox_id: id,
              cmd: "npm test",
              cwd: "/workspace",
              state: "exited",
              exit_code: 0,
              started_at_unix: 1700000000,
              finished_at_unix: 1700000001,
              duration_ms: 14,
              total_bytes: 12,
              retained_from_offset: 0,
              truncated: false,
              error: null,
              output_retention_bytes: 16777216,
              output_retention_secs: 86400,
            },
            chunks: [
              {
                offset: 0,
                end_offset: 12,
                stream: "stdout",
                data: "all passing\n",
                data_base64: Buffer.from("all passing\n").toString("base64"),
              },
            ],
            requested_offset: 0,
            next_offset: 12,
            retained_from_offset: 0,
            gap: null,
            done: true,
          });
          return;
        }

        if (method === "POST" && rest === "runs/run-mcp-1/cancel") {
          send(200, {
            run_id: "run-mcp-1",
            sandbox_id: id,
            cmd: "npm test",
            cwd: "/workspace",
            state: "cancelled",
            exit_code: null,
            started_at_unix: 1700000000,
            finished_at_unix: 1700000001,
            duration_ms: 14,
            total_bytes: 12,
            retained_from_offset: 0,
            truncated: false,
            error: "cancelled by caller",
            output_retention_bytes: 16777216,
            output_retention_secs: 86400,
          });
          return;
        }

        if (method === "PUT" && rest === "files") {
          send(200, {
            path: body.path,
            bytes_written: Buffer.byteLength(body.content ?? ""),
          });
          return;
        }

        if (method === "GET" && rest === "files") {
          const parsedUrl = new URL(reqUrl, "http://127.0.0.1");
          const filePath = parsedUrl.searchParams.get("path") ?? "/tmp/a.txt";
          send(200, {
            path: filePath,
            mode: 420,
            size_bytes: 5,
            content_base64: Buffer.from("hello").toString("base64"),
            content_utf8: "hello",
          });
          return;
        }

        if (method === "POST" && rest === "desktop/input") {
          send(200, { duration_ms: 7 });
          return;
        }

        if (method === "POST" && rest === "hibernate") {
          sbx.state = "hibernated";
          send(200, {
            sandbox: sbx,
            snapshot_id: "snap-mcp-1",
            snapshot_ms: 410,
            local_nvme_mib: 256,
            r2_zstd_mib: 0,
          });
          return;
        }

        if (method === "POST" && rest === "wake") {
          sbx.state = "running";
          sbx.generation += 1;
          send(200, {
            sandbox: sbx,
            wake_ms: 344,
            generation: sbx.generation,
          });
          return;
        }

        if (method === "POST" && rest === "fork") {
          const childId = `sbx-mcp-${seq++}`;
          const child = {
            ...sbx,
            id: childId,
            name: body.name ?? `${sbx.name}-fork`,
            generation: sbx.generation + 1,
          };
          sandboxes.set(childId, child);
          send(201, child);
          return;
        }

        if (method === "GET" && rest === "approvals") {
          send(200, [
            {
              approval_id: "appr-7",
              sandbox_id: id,
              rule_id: "prod-deploy",
              method: "POST",
              domain: "api.vercel.com",
              path: "/v13/deployments",
              created_unix: 1700000100,
            },
          ]);
          return;
        }

        if (method === "POST" && rest === "approvals/appr-7") {
          send(200, {
            resolved: true,
            approval_id: "appr-7",
            approved: Boolean(body.approved),
          });
          return;
        }

        if (method === "POST" && rest === "desktop/screenshot") {
          send(200, {
            format: body.format ?? "png",
            duration_ms: 15,
            bytes: FAKE_PNG.length,
            image_base64: FAKE_PNG.toString("base64"),
          });
          return;
        }

        if (method === "POST" && rest === "checkpoints") {
          send(201, {
            checkpoint: {
              id: "ckpt-mcp-1",
              org_id: "org-1",
              sandbox_id: id,
              step_index: 1,
              trigger: body.trigger ?? "manual",
              label: body.label ?? "",
              includes_ram: body.include_ram ?? true,
              size_mib: 64,
              zfs_snapshot_name: `tank/${id}@ckpt-mcp-1`,
              created_at: "2026-01-01T00:00:00Z",
              created_at_unix: 1700000010,
            },
            capture_ms: 42,
            evicted_checkpoint_ids: [],
          });
          return;
        }

        if (method === "DELETE" && rest === "checkpoints/ckpt-mcp-1") {
          res.writeHead(204);
          res.end();
          return;
        }

        if (method === "PUT" && rest === "network-policy") {
          networkPolicyPuts.push({ sandboxId: id, body });
          sbx.network_policy = body;
          send(200, { sandbox_id: id, network_policy: body });
          return;
        }

        if (method === "DELETE" && rest === "") {
          sandboxes.delete(id);
          res.writeHead(204);
          res.end();
          return;
        }
      }

      if (method === "GET" && pathname === "/api/v1/oauth/grants") {
        send(200, {
          grants: [
            {
              id: "og-1",
              client_id: "r0_cid_test",
              client_name: "Claude Desktop",
              user_email: "dev@ring0.run",
              org_id: "org-1",
              scopes: ["sandboxes:read"],
              resource: "https://api.ring0.run/mcp",
              created_at_unix: 1700000000,
            },
          ],
        });
        return;
      }

      if (method === "DELETE" && pathname === "/api/v1/oauth/grants/og-1") {
        send(200, { revoked: true, id: "og-1", client_name: "Claude Desktop" });
        return;
      }

      if (method === "GET" && pathname === "/api/v1/billing/balance") {
        send(200, { credits_remaining_usd: 42.5, plan_tier: "pro" });
        return;
      }

      // Wave 3 mock endpoints
      if (method === "GET" && pathname === "/api/v1/evals") {
        send(200, { evals: [{ id: "eval-mcp-1", name: "bench", status: "completed" }] });
        return;
      }
      if (method === "POST" && pathname === "/api/v1/evals") {
        send(201, { eval: { id: "eval-mcp-1", name: body.name, status: "running", task_count: body.tasks?.length ?? 0 } });
        return;
      }
      if (method === "GET" && pathname === "/api/v1/evals/eval-mcp-1") {
        send(200, { eval: { id: "eval-mcp-1", name: "bench", status: "completed" } });
        return;
      }
      if (method === "DELETE" && pathname === "/api/v1/evals/eval-mcp-1") {
        send(200, { deleted: true, eval_id: "eval-mcp-1" });
        return;
      }
      if (method === "GET" && pathname === "/api/v1/integrations/slack-approvals") {
        send(200, {
          integration: { configured: true, enabled: true, channel_id: "C123" },
          interact_url: "https://api.ring0.run/api/v1/integrations/slack-approvals/interact",
        });
        return;
      }
      if (method === "PUT" && pathname === "/api/v1/integrations/slack-approvals") {
        send(200, {
          integration: { configured: true, enabled: Boolean(body.enabled), channel_id: body.channel_id ?? "" },
          interact_url: "https://api.ring0.run/api/v1/integrations/slack-approvals/interact",
        });
        return;
      }
      if (method === "POST" && pathname === "/api/v1/integrations/slack-approvals/test") {
        send(200, { ok: true, channel_id: "C123" });
        return;
      }
      if (method === "DELETE" && pathname === "/api/v1/integrations/slack-approvals") {
        send(200, { deleted: true });
        return;
      }
      if (method === "GET" && pathname === "/api/v1/templates") {
        send(200, { templates: [{ id: "tpl-mcp-1", slug: "py-agent" }], official_templates: [{ slug: "ubuntu-24.04" }] });
        return;
      }
      if (method === "POST" && pathname === "/api/v1/templates") {
        send(201, { template: { id: "tpl-mcp-1", slug: body.slug ?? "py-agent", name: body.name, build_status: "ready" } });
        return;
      }
      if (method === "GET" && pathname === "/api/v1/templates/tpl-mcp-1") {
        send(200, { template: { id: "tpl-mcp-1", slug: "py-agent" }, official: false });
        return;
      }
      if (method === "PATCH" && pathname === "/api/v1/templates/tpl-mcp-1") {
        send(200, { template: { id: "tpl-mcp-1", slug: "py-agent", warm_pool_size: body.warm_pool_size ?? 1 } });
        return;
      }
      if (method === "POST" && pathname === "/api/v1/templates/tpl-mcp-1/build") {
        send(200, { template: { id: "tpl-mcp-1", latest_version: 2, build_status: "ready" } });
        return;
      }
      if (method === "DELETE" && pathname === "/api/v1/templates/tpl-mcp-1") {
        send(200, { deleted: true, template_id: "tpl-mcp-1", slug: "py-agent" });
        return;
      }
      if (method === "GET" && pathname === "/api/v1/vlans/vlan-mcp-1/tailscale") {
        send(200, { vlan_id: "vlan-mcp-1", configured: true, status: { state: "connected" } });
        return;
      }
      if (method === "PUT" && pathname === "/api/v1/vlans/vlan-mcp-1/tailscale") {
        send(200, {
          vlan_id: "vlan-mcp-1",
          configured: true,
          config: { hostname: body.hostname ?? "ring0-vlan", allowed_tailnet_cidrs: body.allowed_tailnet_cidrs ?? [] },
          status: { state: "connected" },
        });
        return;
      }
      if (method === "DELETE" && pathname === "/api/v1/vlans/vlan-mcp-1/tailscale") {
        send(200, { disconnected: true, vlan_id: "vlan-mcp-1" });
        return;
      }
      if (method === "POST" && pathname === "/api/v1/volumes") {
        send(201, {
          id: "vol-mcp-1",
          name: body.name,
          tainted: Boolean(body.tainted),
          dlp_action: body.dlp_action ?? "approval_hold",
        });
        return;
      }
      if (method === "PATCH" && pathname === "/api/v1/volumes/vol-mcp-1") {
        send(200, {
          id: "vol-mcp-1",
          tainted: body.tainted ?? true,
          dlp_action: body.dlp_action ?? "block",
          reindex_requested: Boolean(body.reindex),
        });
        return;
      }
      if (method === "DELETE" && pathname === "/api/v1/races/race-mcp-1") {
        const parsedUrl = new URL(reqUrl, "http://127.0.0.1");
        send(200, {
          race_id: "race-mcp-1",
          deleted: parsedUrl.searchParams.get("purge") === "true",
          purged: parsedUrl.searchParams.get("purge") === "true",
        });
        return;
      }

      send(404, { error: "not_found", message: `unhandled ${method} ${pathname}` });
    });
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address() as AddressInfo;
      resolve({
        server,
        baseUrl: `http://127.0.0.1:${addr.port}`,
        networkPolicyPuts,
        listSandboxesQueries,
      });
    });
  });
}

function spawnMcpProcess(apiUrl: string, apiKey: string) {
  const proc = spawn(process.execPath, [BIN_PATH, "--api-url", apiUrl, "--api-key", apiKey], {
    stdio: ["pipe", "pipe", "pipe"],
  });

  let stdoutBuf = "";
  let stderrText = "";
  const pending = new Map<number, { resolve: (msg: Record<string, any>) => void }>();

  proc.stderr.setEncoding("utf8");
  proc.stderr.on("data", (d: string) => {
    stderrText += d;
  });

  proc.stdout.setEncoding("utf8");
  proc.stdout.on("data", (chunk: string) => {
    stdoutBuf += chunk;
    let idx: number;
    while ((idx = stdoutBuf.indexOf("\n")) !== -1) {
      const line = stdoutBuf.slice(0, idx).trim();
      stdoutBuf = stdoutBuf.slice(idx + 1);
      if (!line) continue;
      const msg = JSON.parse(line) as Record<string, any>;
      const waiter = pending.get(msg.id as number);
      if (waiter) {
        pending.delete(msg.id as number);
        waiter.resolve(msg);
      }
    }
  });

  const sendRequest = (
    id: number,
    method: string,
    params: Record<string, unknown>,
  ): Promise<Record<string, any>> =>
    new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(
          new Error(`Timeout waiting for MCP response id=${id} (${method}); stderr=${stderrText}`),
        );
      }, 5000);
      pending.set(id, {
        resolve: (msg) => {
          clearTimeout(timer);
          resolve(msg);
        },
      });
      proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });

  const sendNotification = (method: string, params: Record<string, unknown>) => {
    proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method, params })}\n`);
  };

  const close = (): Promise<string> =>
    new Promise((resolve) => {
      proc.once("exit", () => resolve(stderrText));
      proc.stdin.end();
    });

  return { proc, sendRequest, sendNotification, close };
}

describe("@ring0/mcp-server stdio JSON-RPC 2.0", () => {
  let mock: MockApi;
  let mcp: ReturnType<typeof spawnMcpProcess>;

  before(async () => {
    mock = await startMockApi();
    mcp = spawnMcpProcess(mock.baseUrl, VALID_KEY);
  });

  after(async () => {
    await mcp.close();
    await new Promise<void>((resolve) => mock.server.close(() => resolve()));
  });

  it("completes MCP handshake, lists all 158 parity tools (preserving all 17 legacy names), stays synced with contracts/mcp/tools.json, and executes flows", async () => {
    const initResp = await mcp.sendRequest(1, "initialize", {
      protocolVersion: "2024-11-05",
      capabilities: {},
      clientInfo: { name: "test-harness", version: "1.0.0" },
    });
    assert.equal(initResp.jsonrpc, "2.0");
    assert.equal(initResp.id, 1);
    assert.equal(initResp.result.protocolVersion, "2024-11-05");
    assert.equal(initResp.result.serverInfo.name, "ring0-mcp-server");
    assert.ok(initResp.result.capabilities.tools);

    mcp.sendNotification("notifications/initialized", {});

    const listResp = await mcp.sendRequest(2, "tools/list", {});
    assert.equal(listResp.id, 2);
    const listedTools = listResp.result.tools as Array<{
      name: string;
      annotations?: Record<string, boolean>;
      inputSchema: { properties: Record<string, unknown> };
    }>;
    assert.equal(listedTools.length, 158, `expected 158 canonical MCP tools, got ${listedTools.length}`);
    const toolNames = new Set(listedTools.map((t) => t.name));
    assert.equal(toolNames.size, listedTools.length, "tool names must be unique");
    for (const legacy of [
      "ring0_create_sandbox",
      "ring0_list_sandboxes",
      "ring0_exec",
      "ring0_start_run",
      "ring0_get_run",
      "ring0_read_run_output",
      "ring0_cancel_run",
      "ring0_read_file",
      "ring0_write_file",
      "ring0_hibernate",
      "ring0_wake",
      "ring0_fork",
      "ring0_list_approvals",
      "ring0_resolve_approval",
      "ring0_desktop_screenshot",
      "ring0_desktop_input",
      "ring0_destroy_sandbox",
      "ring0_list_oauth_grants",
      "ring0_revoke_oauth_grant",
      "ring0_get_balance",
      "ring0_list_races",
      "ring0_list_stacks",
      "ring0_list_volumes",
      "ring0_list_org_receipts",
      "ring0_freeze_debug_artifact",
      "ring0_debug_fork_receipt",
      "ring0_list_debug_artifacts",
      "ring0_delete_debug_artifact",
      "ring0_reset_doom_loop",
      "ring0_create_checkpoint",
      "ring0_list_checkpoints",
      "ring0_rewind_sandbox",
      "ring0_delete_checkpoint",
      "ring0_list_cassettes",
      "ring0_create_cassette",
      "ring0_get_cassette",
      "ring0_delete_cassette",
      "ring0_flush_vcr",
      "ring0_list_evals",
      "ring0_create_eval",
      "ring0_get_eval",
      "ring0_delete_eval",
      "ring0_get_slack_approvals",
      "ring0_configure_slack_approvals",
      "ring0_delete_slack_approvals",
      "ring0_test_slack_approvals",
      "ring0_list_templates",
      "ring0_create_template",
      "ring0_get_template",
      "ring0_update_template",
      "ring0_delete_template",
      "ring0_build_template",
      "ring0_get_vlan_tailscale",
      "ring0_configure_vlan_tailscale",
      "ring0_disconnect_vlan_tailscale",
      "ring0_update_volume",
      "ring0_resize_sandbox",
    ]) {
      assert.ok(toolNames.has(legacy), `missing expected tool '${legacy}'`);
    }
    for (const t of listedTools) {
      assert.ok(t.annotations && typeof t.annotations.readOnlyHint === "boolean", `missing annotations on ${t.name}`);
    }

    // Verify local tools.json is byte-for-byte identical to canonical contracts/mcp/tools.json in monorepo
    const canonicalPath = path.resolve(PKG_ROOT, "..", "..", "contracts", "mcp", "tools.json");
    if (fs.existsSync(canonicalPath)) {
      const canonical = fs.readFileSync(canonicalPath, "utf8");
      const local = fs.readFileSync(path.join(PKG_ROOT, "src", "tools.json"), "utf8");
      assert.equal(local, canonical, "packages/mcp-server/src/tools.json must match contracts/mcp/tools.json byte-for-byte");
    }

    const createTool = listedTools.find((t) => t.name === "ring0_create_sandbox");
    assert.ok(createTool);
    assert.equal("region" in createTool.inputSchema.properties, false);
    assert.equal("template" in createTool.inputSchema.properties, true);
    assert.equal("max_llm_spend_usd" in createTool.inputSchema.properties, true);
    assert.equal("rewind_buffer_size" in createTool.inputSchema.properties, true);
    assert.equal("auto_checkpoint_on_exec" in createTool.inputSchema.properties, true);

    const forkTool = listedTools.find((t) => t.name === "ring0_fork");
    assert.ok(forkTool);
    assert.equal("from_checkpoint_id" in forkTool.inputSchema.properties, true);

    const raceTool = listedTools.find((t) => t.name === "ring0_start_race");
    assert.ok(raceTool);
    assert.equal("from_checkpoint_id" in raceTool.inputSchema.properties, true);
    assert.equal("max_llm_spend_usd" in raceTool.inputSchema.properties, true);

    const cancelRaceTool = listedTools.find((t) => t.name === "ring0_cancel_race");
    assert.ok(cancelRaceTool);
    assert.equal("purge" in cancelRaceTool.inputSchema.properties, true);

    const createVolTool = listedTools.find((t) => t.name === "ring0_create_volume");
    assert.ok(createVolTool);
    for (const k of ["tainted", "dlp_action", "dlp_detect_pii", "dlp_exempt_domains", "dlp_canaries"]) {
      assert.equal(k in createVolTool.inputSchema.properties, true, `missing ${k} on ring0_create_volume`);
    }

    const startRunTool = listedTools.find((t) => t.name === "ring0_start_run");
    assert.ok(startRunTool);
    assert.equal("freeze_on_failure" in startRunTool.inputSchema.properties, true);
    assert.equal("freeze_ttl_hours" in startRunTool.inputSchema.properties, true);

    const resizeTool = listedTools.find((t) => t.name === "ring0_resize_sandbox");
    assert.ok(resizeTool);
    assert.equal("sandbox_id" in resizeTool.inputSchema.properties, true);
    assert.equal("size" in resizeTool.inputSchema.properties, true);

    const createResp = await mcp.sendRequest(3, "tools/call", {
      name: "ring0_create_sandbox",
      arguments: { name: "mcp-worker", size: "small" },
    });
    assert.equal(createResp.result.isError, false);
    const created = JSON.parse(createResp.result.content[0].text as string);
    assert.equal(created.id, "sbx-mcp-1");
    assert.equal(created.size, "small");

    const resizeResp = await mcp.sendRequest(301, "tools/call", {
      name: "ring0_resize_sandbox",
      arguments: { sandbox_id: created.id, size: "default" },
    });
    assert.equal(resizeResp.result.isError, false);
    const resized = JSON.parse(resizeResp.result.content[0].text as string);
    assert.equal(resized.previous_size, "small");
    assert.equal(resized.size, "default");
    assert.equal(resized.vcpus, 4);
    assert.equal(resized.memory_mib, 8192);
    assert.equal(resized.disk_gib, 80);
    assert.equal(resized.resized_live, true);
    assert.equal(resized.restarted, false);
    assert.equal(resized.disk_expanded, true);
    assert.equal(resized.sandbox.size, "default");

    const execResp = await mcp.sendRequest(4, "tools/call", {
      name: "ring0_exec",
      arguments: { sandbox_id: created.id, cmd: "echo hello-from-mcp" },
    });
    assert.equal(execResp.result.isError, false);
    const execOut = JSON.parse(execResp.result.content[0].text as string);
    assert.equal(execOut.exit_code, 0);
    assert.equal(execOut.stdout, "mcp-exec: echo hello-from-mcp\n");

    const hibResp = await mcp.sendRequest(5, "tools/call", {
      name: "ring0_hibernate",
      arguments: { sandbox_id: created.id },
    });
    assert.equal(JSON.parse(hibResp.result.content[0].text as string).sandbox.state, "hibernated");

    const wakeResp = await mcp.sendRequest(6, "tools/call", {
      name: "ring0_wake",
      arguments: { sandbox_id: created.id },
    });
    assert.equal(JSON.parse(wakeResp.result.content[0].text as string).wake_ms, 344);

    const forkResp = await mcp.sendRequest(7, "tools/call", {
      name: "ring0_fork",
      arguments: { sandbox_id: created.id, name: "mcp-fork", mode: "live_ram_and_disk" },
    });
    const forked = JSON.parse(forkResp.result.content[0].text as string);
    assert.equal(forked.name, "mcp-fork");

    const apprList = await mcp.sendRequest(8, "tools/call", {
      name: "ring0_list_approvals",
      arguments: { sandbox_id: created.id },
    });
    assert.equal(JSON.parse(apprList.result.content[0].text as string)[0].approval_id, "appr-7");

    const apprResolve = await mcp.sendRequest(9, "tools/call", {
      name: "ring0_resolve_approval",
      arguments: {
        sandbox_id: created.id,
        approval_id: "appr-7",
        approved: true,
        reason: "approved via MCP",
      },
    });
    assert.equal(JSON.parse(apprResolve.result.content[0].text as string).approved, true);

    const shotResp = await mcp.sendRequest(10, "tools/call", {
      name: "ring0_desktop_screenshot",
      arguments: { sandbox_id: created.id, format: "png" },
    });
    assert.equal(shotResp.result.isError, false);
    assert.equal(shotResp.result.content[0].type, "image");
    assert.equal(shotResp.result.content[0].mimeType, "image/png");
    assert.equal(shotResp.result.content[0].data, FAKE_PNG.toString("base64"));

    const inputResp = await mcp.sendRequest(101, "tools/call", {
      name: "ring0_desktop_input",
      arguments: { sandbox_id: created.id, action: "mouse_click", x: 120, y: 240, button: 1 },
    });
    assert.equal(inputResp.result.isError, false);
    assert.equal(JSON.parse(inputResp.result.content[0].text as string).duration_ms, 7);

    const writeResp = await mcp.sendRequest(102, "tools/call", {
      name: "ring0_write_file",
      arguments: { sandbox_id: created.id, path: "/workspace/a.txt", content: "hello" },
    });
    assert.equal(writeResp.result.isError, false);
    assert.equal(JSON.parse(writeResp.result.content[0].text as string).bytes_written, 5);

    const readResp = await mcp.sendRequest(103, "tools/call", {
      name: "ring0_read_file",
      arguments: { sandbox_id: created.id, path: "/workspace/a.txt" },
    });
    assert.equal(readResp.result.isError, false);
    assert.equal(JSON.parse(readResp.result.content[0].text as string).content_utf8, "hello");

    const runStartResp = await mcp.sendRequest(104, "tools/call", {
      name: "ring0_start_run",
      arguments: {
        sandbox_id: created.id,
        cmd: "npm test",
        idempotency_key: "mcp-run-idem-1",
      },
    });
    assert.equal(runStartResp.result.isError, false);
    const runMeta = JSON.parse(runStartResp.result.content[0].text as string);
    assert.equal(runMeta.run_id, "run-mcp-1");

    const runGetResp = await mcp.sendRequest(105, "tools/call", {
      name: "ring0_get_run",
      arguments: { sandbox_id: created.id, run_id: "run-mcp-1" },
    });
    assert.equal(runGetResp.result.isError, false);
    assert.equal(JSON.parse(runGetResp.result.content[0].text as string).exit_code, 0);

    const runOutResp = await mcp.sendRequest(106, "tools/call", {
      name: "ring0_read_run_output",
      arguments: { sandbox_id: created.id, run_id: "run-mcp-1", offset: 0 },
    });
    assert.equal(runOutResp.result.isError, false);
    assert.equal(JSON.parse(runOutResp.result.content[0].text as string).next_offset, 12);

    const runCancelResp = await mcp.sendRequest(107, "tools/call", {
      name: "ring0_cancel_run",
      arguments: { sandbox_id: created.id, run_id: "run-mcp-1" },
    });
    assert.equal(runCancelResp.result.isError, false);
    assert.equal(JSON.parse(runCancelResp.result.content[0].text as string).state, "cancelled");

    const ckptCreateResp = await mcp.sendRequest(108, "tools/call", {
      name: "ring0_create_checkpoint",
      arguments: { sandbox_id: created.id, label: "before-migration", include_ram: true },
    });
    assert.equal(ckptCreateResp.result.isError, false);
    assert.equal(JSON.parse(ckptCreateResp.result.content[0].text as string).checkpoint.id, "ckpt-mcp-1");

    const ckptDeleteResp = await mcp.sendRequest(109, "tools/call", {
      name: "ring0_delete_checkpoint",
      arguments: { sandbox_id: created.id, checkpoint_id: "ckpt-mcp-1" },
    });
    assert.equal(ckptDeleteResp.result.isError, false);
    assert.equal(JSON.parse(ckptDeleteResp.result.content[0].text as string).ok, true);

    const sandboxesResp = await mcp.sendRequest(11, "tools/call", {
      name: "ring0_list_sandboxes",
      arguments: {},
    });
    assert.equal(JSON.parse(sandboxesResp.result.content[0].text as string).length, 2);
    assert.deepEqual(mock.listSandboxesQueries.at(-1), {});

    const filteredSandboxesResp = await mcp.sendRequest(110, "tools/call", {
      name: "ring0_list_sandboxes",
      arguments: {
        state: "running",
        size: "small",
        name: "mcp",
        limit: 10,
        offset: 1,
      },
    });
    assert.equal(filteredSandboxesResp.result.isError, false);
    assert.deepEqual(mock.listSandboxesQueries.at(-1), {
      state: "running",
      size: "small",
      name: "mcp",
      limit: "10",
      offset: "1",
    });

    const destroyResp = await mcp.sendRequest(12, "tools/call", {
      name: "ring0_destroy_sandbox",
      arguments: { sandbox_id: created.id },
    });
    assert.equal(JSON.parse(destroyResp.result.content[0].text as string).destroyed, true);

    const missingResp = await mcp.sendRequest(13, "tools/call", {
      name: "ring0_exec",
      arguments: { sandbox_id: created.id, cmd: "ls" },
    });
    assert.equal(missingResp.result.isError, true);
    assert.equal(JSON.parse(missingResp.result.content[0].text as string).status, 404);

    // Exercise newly synced parity tools (OAuth grants + billing balance)
    const grantsResp = await mcp.sendRequest(15, "tools/call", {
      name: "ring0_list_oauth_grants",
      arguments: {},
    });
    assert.equal(grantsResp.result.isError, false);
    assert.equal(JSON.parse(grantsResp.result.content[0].text as string).grants[0].client_name, "Claude Desktop");

    const revokeGrantResp = await mcp.sendRequest(16, "tools/call", {
      name: "ring0_revoke_oauth_grant",
      arguments: { grant_id: "og-1" },
    });
    assert.equal(revokeGrantResp.result.isError, false);
    assert.equal(JSON.parse(revokeGrantResp.result.content[0].text as string).revoked, true);

    const balResp = await mcp.sendRequest(17, "tools/call", {
      name: "ring0_get_balance",
      arguments: {},
    });
    assert.equal(balResp.result.isError, false);
    assert.equal(JSON.parse(balResp.result.content[0].text as string).plan_tier, "pro");

    const unknownResp = await mcp.sendRequest(14, "unknown/method", {});
    assert.equal(unknownResp.error.code, -32601);
  });

  it("executes all 18 Wave 3 MCP tools and enhanced race/volume params end-to-end", async () => {
    const callOk = async (id: number, name: string, args: Record<string, unknown>) => {
      const resp = await mcp.sendRequest(id, "tools/call", { name, arguments: args });
      assert.equal(resp.result.isError, false, `${name} failed: ${JSON.stringify(resp.result)}`);
      return JSON.parse(resp.result.content[0].text as string);
    };

    // Batch Evals (4)
    const createdEval = await callOk(301, "ring0_create_eval", {
      name: "bench",
      tasks: [{ command: "pytest -q" }],
      max_concurrency: 2,
      max_llm_spend_usd: 1.5,
      freeze_on_failure: true,
    });
    assert.equal(createdEval.eval.id, "eval-mcp-1");
    assert.equal((await callOk(302, "ring0_list_evals", {})).evals.length, 1);
    assert.equal((await callOk(303, "ring0_get_eval", { eval_id: "eval-mcp-1" })).eval.status, "completed");
    assert.equal((await callOk(304, "ring0_delete_eval", { eval_id: "eval-mcp-1" })).deleted, true);

    // Slack Approvals (4)
    const slackCfg = await callOk(305, "ring0_configure_slack_approvals", {
      enabled: true,
      channel_id: "C123",
      workspace_name: "Ops",
      bot_token: "xoxb-example-token-1234",
      signing_secret: "secret-key-example-1234",
    });
    assert.equal(slackCfg.integration.enabled, true);
    assert.equal((await callOk(306, "ring0_get_slack_approvals", {})).integration.channel_id, "C123");
    assert.equal((await callOk(307, "ring0_test_slack_approvals", {})).ok, true);
    assert.equal((await callOk(308, "ring0_delete_slack_approvals", {})).deleted, true);

    // Custom Templates (6)
    const tplCreated = await callOk(309, "ring0_create_template", {
      name: "Py Agent",
      dockerfile: "FROM ubuntu-24.04\nRUN echo ok",
      warm_pool_size: 1,
      warm_pool_tier: "micro",
    });
    assert.equal(tplCreated.template.id, "tpl-mcp-1");
    assert.equal((await callOk(310, "ring0_list_templates", {})).templates.length, 1);
    assert.equal((await callOk(311, "ring0_get_template", { template_id: "tpl-mcp-1" })).official, false);
    assert.equal(
      (await callOk(312, "ring0_update_template", { template_id: "tpl-mcp-1", warm_pool_size: 2 })).template
        .warm_pool_size,
      2,
    );
    assert.equal(
      (await callOk(313, "ring0_build_template", { template_id: "tpl-mcp-1", build_async: false })).template
        .latest_version,
      2,
    );
    assert.equal((await callOk(314, "ring0_delete_template", { template_id: "tpl-mcp-1" })).deleted, true);

    // VLAN Tailscale (3)
    const tsCfg = await callOk(315, "ring0_configure_vlan_tailscale", {
      vlan_id: "vlan-mcp-1",
      auth_key: "tskey-auth-12345678",
      hostname: "ring0-prod",
      allowed_tailnet_cidrs: ["100.64.0.0/10"],
    });
    assert.equal(tsCfg.config.hostname, "ring0-prod");
    assert.equal((await callOk(316, "ring0_get_vlan_tailscale", { vlan_id: "vlan-mcp-1" })).configured, true);
    assert.equal(
      (await callOk(317, "ring0_disconnect_vlan_tailscale", { vlan_id: "vlan-mcp-1" })).disconnected,
      true,
    );

    // Tainted Volumes + PATCH /volumes/{id} + purge race
    const taintedVol = await callOk(318, "ring0_create_volume", {
      name: "sensitive-data",
      size_gib: 10,
      tainted: true,
      dlp_action: "block",
      dlp_detect_pii: true,
      dlp_exempt_domains: ["api.internal.example"],
      dlp_canaries: ["CANARY-123456"],
    });
    assert.equal(taintedVol.tainted, true);
    const updatedVol = await callOk(319, "ring0_update_volume", {
      volume_id: "vol-mcp-1",
      dlp_action: "approval_hold",
      reindex: true,
    });
    assert.equal(updatedVol.dlp_action, "approval_hold");
    assert.equal(updatedVol.reindex_requested, true);

    const purgedRace = await callOk(320, "ring0_cancel_race", {
      race_id: "race-mcp-1",
      purge: true,
    });
    assert.equal(purgedRace.purged, true);
  });

  it("unwraps bodyRootArg for ring0_update_network_policy and validates all tools.json http spec keys", async () => {
    // (a) Verify ring0_update_network_policy sends the exact unwrapped policy object, NOT { policy: ... }
    const createResp = await mcp.sendRequest(201, "tools/call", {
      name: "ring0_create_sandbox",
      arguments: { name: "policy-target" },
    });
    assert.equal(createResp.result.isError, false);
    const created = JSON.parse(createResp.result.content[0].text as string);

    const expectedPolicy = {
      outbound: "allow",
      inbound: "ring0-only",
      allow_domains: ["api.github.com", "registry.npmjs.org", "grpc.billing.example.com"],
      credentials: [
        {
          domain: "grpc.billing.example.com",
          methods: ["POST"],
          path_prefix: "/acme.billing.v1.BillingService/",
          header_name: "authorization",
          placeholder: "Bearer placeholder_billing",
          secret_ref: "secret:BILLING_GRPC_TOKEN",
        },
      ],
      approvals: [
        {
          id: "grpc-charge-gate",
          domain: "grpc.billing.example.com",
          methods: ["POST"],
          path_prefix: "/acme.billing.v1.BillingService/CreateCharge",
          timeout_secs: 300,
          hibernate_after_secs: 60,
        },
      ],
      ssh_rules: [
        {
          id: "ssh-github",
          host_alias: "ssh.internal",
          listen_port: 22,
          upstream_host: "github.com",
          upstream_port: 22,
          upstream_user: "git",
          credential_value: "secret:GITHUB_DEPLOY_KEY",
          dummy_user: "git",
          upstream_host_key_sha256: "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU",
          allow_commands: [],
          allow_ref_prefixes: ["refs/heads/feat/"],
          protected_refs: ["refs/heads/main", "refs/heads/master"],
          require_approval_on_protected: true,
          require_approval_on_delete: true,
          require_approval_on_unknown_cmd: false,
          approval_timeout_secs: 300,
          approval_hibernate_after_secs: 60,
          approval_webhook_url: "",
        },
      ],
      redis_rules: [
        {
          id: "redis-staging",
          host_alias: "redis.internal",
          listen_port: 6379,
          upstream_host: "redis.staging.example.com",
          upstream_port: 6379,
          upstream_username: "agent_ro",
          upstream_password: "secret:STAGING_REDIS_PASS",
          upstream_tls: true,
          upstream_db: 2,
          dummy_password: "dummy_redis_pw",
          mode: "approve_writes",
          allow_key_prefixes: ["agent:", "cache:"],
          approval_timeout_secs: 300,
          approval_hibernate_after_secs: 60,
          approval_webhook_url: "",
        },
      ],
      mysql_rules: [
        {
          id: "mysql-staging",
          host_alias: "mysql.internal",
          listen_port: 3306,
          upstream_host: "mysql.staging.example.com",
          upstream_port: 3306,
          upstream_database: "staging_app",
          upstream_user: "app_svc",
          upstream_password: "secret:STAGING_MYSQL_PASS",
          upstream_tls: true,
          dummy_user: "agent",
          dummy_password: "dummy_mysql_pw",
          mode: "approve_destructive",
          approval_timeout_secs: 300,
          approval_hibernate_after_secs: 60,
          approval_webhook_url: "",
        },
      ],
      mongo_rules: [
        {
          id: "mongo-staging",
          host_alias: "mongo.internal",
          listen_port: 27017,
          upstream_host: "mongo.staging.example.com",
          upstream_port: 27017,
          upstream_database: "staging_app",
          auth_source: "admin",
          upstream_user: "app_svc",
          upstream_password: "secret:STAGING_MONGO_PASS",
          upstream_tls: true,
          dummy_user: "agent",
          dummy_password: "dummy_mongo_pw",
          mode: "approve_writes",
          approval_timeout_secs: 300,
          approval_hibernate_after_secs: 60,
          approval_webhook_url: "",
        },
      ],
      kafka_rules: [
        {
          id: "kafka-staging",
          host_alias: "kafka.internal",
          listen_port: 9092,
          upstream_host: "kafka.staging.example.com",
          upstream_port: 9092,
          sasl_mechanism: "SCRAM-SHA-256",
          sasl_username: "kafka_svc",
          sasl_password: "secret:STAGING_KAFKA_PASS",
          upstream_tls: true,
          dummy_username: "agent",
          dummy_password: "dummy_kafka_pw",
          mode: "approve_writes",
          allow_topics: ["events.staging", "agent-tasks"],
          approval_timeout_secs: 300,
          approval_hibernate_after_secs: 60,
          approval_webhook_url: "",
        },
      ],
      doom_loop_guard: {
        enabled: true,
        max_spend_usd: 5,
        action: "hibernate",
      },
    };
    const putCountBefore = mock.networkPolicyPuts.length;
    const updateResp = await mcp.sendRequest(202, "tools/call", {
      name: "ring0_update_network_policy",
      arguments: {
        sandbox_id: created.id,
        policy: expectedPolicy,
      },
    });
    assert.equal(updateResp.result.isError, false);
    assert.equal(mock.networkPolicyPuts.length, putCountBefore + 1);
    const recorded = mock.networkPolicyPuts[mock.networkPolicyPuts.length - 1];
    assert.equal(recorded.sandboxId, created.id);
    assert.deepEqual(recorded.body, expectedPolicy);
    assert.equal(
      (recorded.body.redis_rules as Array<Record<string, unknown>>)?.[0]?.host_alias,
      "redis.internal",
    );
    assert.equal(
      (recorded.body.mysql_rules as Array<Record<string, unknown>>)?.[0]?.host_alias,
      "mysql.internal",
    );
    assert.equal(
      (recorded.body.mongo_rules as Array<Record<string, unknown>>)?.[0]?.host_alias,
      "mongo.internal",
    );
    assert.equal(
      (recorded.body.mongo_rules as Array<Record<string, unknown>>)?.[0]?.auth_source,
      "admin",
    );
    assert.equal(
      (recorded.body.kafka_rules as Array<Record<string, unknown>>)?.[0]?.host_alias,
      "kafka.internal",
    );
    assert.equal(
      (recorded.body.kafka_rules as Array<Record<string, unknown>>)?.[0]?.sasl_mechanism,
      "SCRAM-SHA-256",
    );
    assert.deepEqual(
      (recorded.body.kafka_rules as Array<Record<string, unknown>>)?.[0]?.allow_topics,
      ["events.staging", "agent-tasks"],
    );
    assert.equal("policy" in recorded.body, false, "PUT body must NOT wrap policy inside { policy: ... }");

    // Non-plain-object policy values must fail validation without hitting the API
    for (const [reqId, badPolicy] of [
      [203, ["api.github.com"]],
      [204, null],
      [205, "deny"],
    ] as const) {
      const badResp = await mcp.sendRequest(reqId, "tools/call", {
        name: "ring0_update_network_policy",
        arguments: {
          sandbox_id: created.id,
          policy: badPolicy,
        },
      });
      assert.equal(badResp.result.isError, true, `expected validation error for policy=${JSON.stringify(badPolicy)}`);
    }
    assert.equal(mock.networkPolicyPuts.length, putCountBefore + 1);

    // (b) Every key in any tool's http spec in src/tools.json must be implemented by server.ts
    const catalogRaw = JSON.parse(
      fs.readFileSync(path.join(PKG_ROOT, "src", "tools.json"), "utf8"),
    ) as { tools: Array<{ name: string; http: Record<string, unknown> }> };
    const knownKeys = new Set<string>(IMPLEMENTED_HTTP_SPEC_KEYS);
    for (const tool of catalogRaw.tools) {
      for (const key of Object.keys(tool.http)) {
        assert.ok(
          knownKeys.has(key),
          `tools.json entry '${tool.name}' uses unimplemented http spec key '${key}'`,
        );
      }
    }
  });

  it("resolves local credentials fallback in ring0-cli order for CLI profiles and legacy schema", async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "ring0-mcp-creds-"));
    try {
      const homeDir = path.join(tmpRoot, "home");
      const xdgDir = path.join(tmpRoot, "xdg");
      const customConfigDir = path.join(tmpRoot, "custom-config");
      const defaultConfigDir = path.join(homeDir, ".config", "ring0");
      const legacyDir = path.join(homeDir, ".ring0");
      fs.mkdirSync(path.join(xdgDir, "ring0"), { recursive: true });
      fs.mkdirSync(customConfigDir, { recursive: true });
      fs.mkdirSync(defaultConfigDir, { recursive: true });
      fs.mkdirSync(legacyDir, { recursive: true });

      // 1. Legacy ~/.ring0/credentials.json works when newer paths do not exist
      fs.writeFileSync(
        path.join(legacyDir, "credentials.json"),
        JSON.stringify({ api_key: "ring0_legacy_key", api_url: "https://legacy.ring0.test/" }),
      );
      assert.deepEqual(
        readLocalCredentialsFallback(undefined, { HOME: homeDir }, homeDir),
        { apiKey: "ring0_legacy_key", apiUrl: "https://legacy.ring0.test" },
      );

      // 2. ~/.config/ring0/credentials.json (real CLI schema) takes precedence over legacy
      fs.writeFileSync(
        path.join(defaultConfigDir, "credentials.json"),
        JSON.stringify({
          version: 1,
          profiles: {
            "https://api.ring0.run": {
              api_key: "ring0_prod_profile_key",
              auth_method: "browser_login",
              key_id: "key-1",
              saved_at_unix: 1760000000,
            },
            "http://127.0.0.1:8080": {
              api_key: "ring0_local_profile_key",
              auth_method: "api_key",
              saved_at_unix: 1760000001,
            },
          },
        }),
      );
      assert.deepEqual(
        readLocalCredentialsFallback(undefined, { HOME: homeDir }, homeDir),
        { apiKey: "ring0_prod_profile_key", apiUrl: "https://api.ring0.run" },
      );
      assert.deepEqual(
        readLocalCredentialsFallback("http://127.0.0.1:8080/", { HOME: homeDir }, homeDir),
        { apiKey: "ring0_local_profile_key", apiUrl: "http://127.0.0.1:8080" },
      );
      // Unmatched explicit apiUrl must not leak a different profile's API key
      assert.deepEqual(
        readLocalCredentialsFallback("https://other.example.com", { HOME: homeDir }, homeDir),
        {},
      );

      // 3. $XDG_CONFIG_HOME/ring0/credentials.json takes precedence over ~/.config/ring0 (sole profile)
      fs.writeFileSync(
        path.join(xdgDir, "ring0", "credentials.json"),
        JSON.stringify({
          version: 1,
          profiles: {
            "https://staging.ring0.test/": {
              api_key: "ring0_xdg_sole_key",
              auth_method: "browser_login",
            },
          },
        }),
      );
      assert.deepEqual(
        readLocalCredentialsFallback(undefined, { HOME: homeDir, XDG_CONFIG_HOME: xdgDir }, homeDir),
        { apiKey: "ring0_xdg_sole_key", apiUrl: "https://staging.ring0.test" },
      );

      // 4. $RING0_CONFIG_DIR/credentials.json wins over XDG_CONFIG_HOME and works end-to-end with Ring0McpServer
      fs.writeFileSync(
        path.join(customConfigDir, "credentials.json"),
        JSON.stringify({
          version: 1,
          profiles: {
            [mock.baseUrl]: {
              api_key: VALID_KEY,
              auth_method: "browser_login",
              key_id: "key-live",
              saved_at_unix: 1760000002,
            },
          },
        }),
      );
      assert.deepEqual(
        readLocalCredentialsFallback(
          `${mock.baseUrl}/`,
          { HOME: homeDir, XDG_CONFIG_HOME: xdgDir, RING0_CONFIG_DIR: customConfigDir },
          homeDir,
        ),
        { apiKey: VALID_KEY, apiUrl: mock.baseUrl },
      );

      const savedConfigDir = process.env.RING0_CONFIG_DIR;
      const savedApiKey = process.env.RING0_API_KEY;
      const savedApiUrl = process.env.RING0_API_URL;
      try {
        process.env.RING0_CONFIG_DIR = customConfigDir;
        delete process.env.RING0_API_KEY;
        delete process.env.RING0_API_URL;
        const fallbackServer = new Ring0McpServer({});
        assert.equal(fallbackServer.client.apiKey, VALID_KEY);
        assert.equal(fallbackServer.client.apiUrl, mock.baseUrl);
        const balResp = await fallbackServer.handleMessage({
          jsonrpc: "2.0",
          id: 901,
          method: "tools/call",
          params: { name: "ring0_get_balance", arguments: {} },
        });
        assert.ok(balResp && balResp.result);
        const result = balResp.result as { isError: boolean; content: Array<{ text: string }> };
        assert.equal(result.isError, false);
        assert.equal(JSON.parse(result.content[0].text).plan_tier, "pro");
      } finally {
        if (savedConfigDir === undefined) delete process.env.RING0_CONFIG_DIR;
        else process.env.RING0_CONFIG_DIR = savedConfigDir;
        if (savedApiKey === undefined) delete process.env.RING0_API_KEY;
        else process.env.RING0_API_KEY = savedApiKey;
        if (savedApiUrl === undefined) delete process.env.RING0_API_URL;
        else process.env.RING0_API_URL = savedApiUrl;
      }
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it("normalizes empty env vars, binds fallback credentials strictly to their origin, rejects path traversal, and guards operator tools on fallback credentials", async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "ring0-mcp-deepsec-"));
    const savedConfigDir = process.env.RING0_CONFIG_DIR;
    const savedApiKey = process.env.RING0_API_KEY;
    const savedApiUrl = process.env.RING0_API_URL;
    const savedAllowAdmin = process.env.RING0_MCP_ALLOW_ADMIN_TOOLS;
    try {
      const configDir = path.join(tmpRoot, "cfg");
      const legacyHome = path.join(tmpRoot, "legacy-home");
      fs.mkdirSync(configDir, { recursive: true });
      fs.mkdirSync(path.join(legacyHome, ".ring0"), { recursive: true });

      // 1. Legacy credentials file with NO api_url binds strictly to https://api.ring0.run
      fs.writeFileSync(
        path.join(legacyHome, ".ring0", "credentials.json"),
        JSON.stringify({ api_key: "ring0_legacy_prod_only" }),
      );
      assert.deepEqual(
        readLocalCredentialsFallback(undefined, { HOME: legacyHome }, legacyHome),
        { apiKey: "ring0_legacy_prod_only", apiUrl: "https://api.ring0.run" },
      );
      assert.deepEqual(
        readLocalCredentialsFallback("https://api.ring0.run/", { HOME: legacyHome }, legacyHome),
        { apiKey: "ring0_legacy_prod_only", apiUrl: "https://api.ring0.run" },
      );
      assert.deepEqual(
        readLocalCredentialsFallback("https://evil.example.com", { HOME: legacyHome }, legacyHome),
        {},
      );

      // 2. Empty/whitespace RING0_API_KEY and RING0_API_URL normalize to undefined and bind cleanly to the profile origin
      fs.writeFileSync(
        path.join(configDir, "credentials.json"),
        JSON.stringify({
          version: 1,
          profiles: {
            [mock.baseUrl]: {
              api_key: VALID_KEY,
              auth_method: "browser_login",
            },
          },
        }),
      );
      process.env.RING0_CONFIG_DIR = configDir;
      process.env.RING0_API_KEY = "   ";
      process.env.RING0_API_URL = "";
      delete process.env.RING0_MCP_ALLOW_ADMIN_TOOLS;

      const emptyEnvServer = new Ring0McpServer({ apiKey: "", apiUrl: "  " });
      assert.equal(emptyEnvServer.usedFallbackCredentials, true);
      assert.equal(emptyEnvServer.client.apiKey, VALID_KEY);
      assert.equal(emptyEnvServer.client.apiUrl, mock.baseUrl);

      // Explicit mismatched apiUrl must NOT receive the fallback key for another origin
      process.env.RING0_API_URL = "https://other.example.com";
      const mismatchedServer = new Ring0McpServer({});
      assert.equal(mismatchedServer.usedFallbackCredentials, false);
      assert.equal(mismatchedServer.client.apiKey, "");
      assert.equal(mismatchedServer.client.apiUrl, "https://other.example.com");

      // 3. Fallback CLI credentials block RESTRICTED_OPERATOR_TOOLS by default unless allowAdminTools is enabled
      process.env.RING0_API_URL = "";
      const guardedServer = new Ring0McpServer({});
      assert.equal(guardedServer.usedFallbackCredentials, true);
      assert.equal(guardedServer.allowAdminTools, false);

      const guardedList = await guardedServer.handleMessage({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/list",
        params: {},
      });
      const guardedToolNames = new Set(
        ((guardedList?.result as { tools: Array<{ name: string }> }).tools).map((t) => t.name),
      );
      for (const restricted of RESTRICTED_OPERATOR_TOOLS) {
        assert.equal(
          guardedToolNames.has(restricted),
          false,
          `fallback server must hide restricted tool ${restricted} from tools/list`,
        );
      }

      const createSbxResp = await guardedServer.handleMessage({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "ring0_create_sandbox", arguments: { name: "guard-test" } },
      });
      const createSbxRes = createSbxResp?.result as { isError: boolean; content: Array<{ text: string }> };
      assert.equal(createSbxRes.isError, false);
      const sbxId = (JSON.parse(createSbxRes.content[0].text) as { id: string }).id;

      for (const [reqId, toolName, toolArgs] of [
        [
          3,
          "ring0_resolve_approval",
          { sandbox_id: sbxId, approval_id: "appr-7", approved: true },
        ],
        [4, "ring0_create_api_key", { name: "escalated-key", scopes: ["*"] }],
      ] as const) {
        const blocked = await guardedServer.handleMessage({
          jsonrpc: "2.0",
          id: reqId,
          method: "tools/call",
          params: { name: toolName, arguments: toolArgs },
        });
        const res = blocked?.result as { isError: boolean; content: Array<{ text: string }> };
        assert.equal(res.isError, true, `${toolName} must be blocked on fallback credentials`);
        const body = JSON.parse(res.content[0].text) as { error: string; message: string };
        assert.equal(body.error, "operator_tool_restricted");
        assert.match(body.message, /RING0_API_KEY/);
        assert.match(body.message, /--allow-admin-tools/);
      }

      // Explicit allowAdminTools: true restores full catalog and allows ring0_resolve_approval
      const optedInServer = new Ring0McpServer({ allowAdminTools: true });
      assert.equal(optedInServer.usedFallbackCredentials, true);
      assert.equal(optedInServer.allowAdminTools, true);
      const optedInList = await optedInServer.handleMessage({
        jsonrpc: "2.0",
        id: 5,
        method: "tools/list",
        params: {},
      });
      const optedInNames = new Set(
        ((optedInList?.result as { tools: Array<{ name: string }> }).tools).map((t) => t.name),
      );
      assert.equal(optedInNames.has("ring0_resolve_approval"), true);
      assert.equal(optedInNames.has("ring0_create_api_key"), true);

      const allowedResolve = await optedInServer.handleMessage({
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: {
          name: "ring0_resolve_approval",
          arguments: { sandbox_id: sbxId, approval_id: "appr-7", approved: true },
        },
      });
      const allowedRes = allowedResolve?.result as { isError: boolean; content: Array<{ text: string }> };
      assert.equal(allowedRes.isError, false);
      assert.equal(JSON.parse(allowedRes.content[0].text).approved, true);

      // Env opt-in RING0_MCP_ALLOW_ADMIN_TOOLS=1 also unlocks operator tools
      process.env.RING0_MCP_ALLOW_ADMIN_TOOLS = "1";
      const envOptInServer = new Ring0McpServer({});
      assert.equal(envOptInServer.allowAdminTools, true);
      assert.equal(
        envOptInServer.activeTools.some((t) => t.name === "ring0_resolve_approval"),
        true,
      );

      // 4. Reject '.', '..', empty, slash, NUL, and encoded traversal segments in path parameters
      for (const bad of [
        "",
        "  ",
        ".",
        "..",
        " .. ",
        "../secrets/PROD",
        "sbx/evil",
        "sbx\\evil",
        "sbx\0id",
        "%2e%2e",
        "sbx%2fevil",
      ]) {
        assert.throws(() => validatePathSegment("sandbox_id", bad));
        const badCall = await optedInServer.handleMessage({
          jsonrpc: "2.0",
          id: 70,
          method: "tools/call",
          params: { name: "ring0_get_sandbox", arguments: { sandbox_id: bad } },
        });
        const badRes = badCall?.result as { isError: boolean; content: Array<{ text: string }> };
        assert.equal(badRes.isError, true, `ring0_get_sandbox must reject sandbox_id=${JSON.stringify(bad)}`);
        const detail = JSON.parse(badRes.content[0].text) as { error: string; message: string };
        assert.equal(detail.error, "tool_error");
      }
      assert.equal(validatePathSegment("template_id", "ubuntu-24.04"), "ubuntu-24.04");
    } finally {
      if (savedConfigDir === undefined) delete process.env.RING0_CONFIG_DIR;
      else process.env.RING0_CONFIG_DIR = savedConfigDir;
      if (savedApiKey === undefined) delete process.env.RING0_API_KEY;
      else process.env.RING0_API_KEY = savedApiKey;
      if (savedApiUrl === undefined) delete process.env.RING0_API_URL;
      else process.env.RING0_API_URL = savedApiUrl;
      if (savedAllowAdmin === undefined) delete process.env.RING0_MCP_ALLOW_ADMIN_TOOLS;
      else process.env.RING0_MCP_ALLOW_ADMIN_TOOLS = savedAllowAdmin;
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});
