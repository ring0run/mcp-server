import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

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
}

function startMockApi(): Promise<MockApi> {
  const sandboxes = new Map<string, Record<string, any>>();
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

      send(404, { error: "not_found", message: `unhandled ${method} ${pathname}` });
    });
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address() as AddressInfo;
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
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

  it("completes MCP handshake, lists all 125 parity tools (preserving all 17 legacy names), stays synced with contracts/mcp/tools.json, and executes flows", async () => {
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
    assert.equal(listedTools.length, 125, `expected 125 canonical MCP tools, got ${listedTools.length}`);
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

    const createResp = await mcp.sendRequest(3, "tools/call", {
      name: "ring0_create_sandbox",
      arguments: { name: "mcp-worker", size: "small" },
    });
    assert.equal(createResp.result.isError, false);
    const created = JSON.parse(createResp.result.content[0].text as string);
    assert.equal(created.id, "sbx-mcp-1");
    assert.equal(created.size, "small");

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

    const sandboxesResp = await mcp.sendRequest(11, "tools/call", {
      name: "ring0_list_sandboxes",
      arguments: {},
    });
    assert.equal(JSON.parse(sandboxesResp.result.content[0].text as string).length, 2);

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
});
