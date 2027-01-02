import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import type { AddressInfo } from "node:net";
import { spawn, spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseCliArgs } from "../src/cli.js";
import {
  CORE_TOOLSET_TOOLS,
  IMPLEMENTED_HTTP_SPEC_KEYS,
  PINNED_SANDBOX_RESTRICTED_ARGS,
  RESTRICTED_AMBIENT_AGENT_TOOLS,
  RESTRICTED_DERIVED_VM_POLICY_ARGS,
  RESTRICTED_OPERATOR_TOOLS,
  Ring0McpServer,
  TOOL_DEFAULT_TIMEOUT_MS,
  isAgentToolPrivilege,
  parseSsePayload,
  readLocalCredentialsFallback,
  resolveToolTimeoutMs,
  scrubMcpOutputValue,
  validatePathSegment,
  validateSnapshotId,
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

      const namedMatch = pathname.match(/^\/api\/v1\/sandboxes\/named\/([^/]+)$/);
      if (namedMatch) {
        const slug = decodeURIComponent(namedMatch[1]);
        const existing = Array.from(sandboxes.values()).find((s) => s.external_id === slug);
        if (method === "GET") {
          if (!existing) {
            send(404, { error: "not_found", message: `named sandbox '${slug}' not found` });
            return;
          }
          send(200, existing);
          return;
        }
        if (method === "PUT") {
          if (existing) {
            let woken = false;
            let wakeMs: number | null = null;
            if (existing.state === "hibernated" && body.auto_wake !== false) {
              existing.state = "running";
              existing.generation = (existing.generation ?? 1) + 1;
              woken = true;
              wakeMs = 312;
            }
            send(200, { sandbox: existing, created: false, woken, wake_ms: wakeMs });
            return;
          }
          const id = `sbx-mcp-${seq++}`;
          const sbx = {
            id,
            name: body.name ?? slug,
            external_id: slug,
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
            ttl_warning_secs: body.ttl_warning_secs ?? null,
            last_state_change_unix: 1700000000,
            created_at: "2026-01-01T00:00:00Z",
          };
          sandboxes.set(id, sbx);
          send(201, { sandbox: sbx, created: true, woken: false, wake_ms: null });
          return;
        }
      }

      if (pathname === "/api/v1/observability/otel") {
        if (method === "GET") {
          send(200, {
            org_id: "org-1",
            configured: true,
            enabled: true,
            endpoint_url: "https://otlp.example.com/v1/traces",
            header_names: ["x-api-key"],
            headers_preview: { "x-api-key": "••••1234" },
            auth_secret_ref: "OTEL_TOKEN",
            include_events: ["sandbox.lifecycle", "exec", "dlp.block"],
            updated_at: "2026-12-24T00:00:00Z",
          });
          return;
        }
        if (method === "PUT") {
          const headerKeys = body.headers ? Object.keys(body.headers) : [];
          send(200, {
            org_id: "org-1",
            configured: true,
            enabled: body.enabled ?? true,
            endpoint_url: body.endpoint_url ?? "",
            header_names: headerKeys,
            headers_preview: Object.fromEntries(headerKeys.map((k: string) => [k, "••••"])),
            auth_secret_ref: body.auth_secret_ref ?? null,
            include_events: body.include_events ?? ["sandbox.lifecycle", "exec"],
            updated_at: "2026-12-24T00:00:00Z",
          });
          return;
        }
        if (method === "DELETE") {
          send(200, { deleted: true });
          return;
        }
      }

      if (method === "POST" && pathname === "/api/v1/observability/otel/test") {
        send(200, {
          delivered: true,
          http_status: 200,
          latency_ms: 19,
          endpoint_url: "https://otlp.example.com/v1/traces",
          trace_id: "0123456789abcdef0123456789abcdef",
          span_id: "0123456789abcdef",
          error: null,
        });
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

        if (method === "GET" && rest === "right-sizing") {
          send(200, {
            target_kind: "sandbox",
            target_id: id,
            range: new URL(reqUrl, "http://127.0.0.1").searchParams.get("range") ?? "24h",
            recommendation: "downsize",
            current_size: sbx.size,
            recommended_size: "small",
            estimated_monthly_savings_usd: 26.28,
          });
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

        if (method === "POST" && rest === "preview-token") {
          const port = Number(body.port ?? 3000);
          send(201, {
            token: "r0_preview_tok_12345",
            sandbox_id: id,
            port,
            expires_at_unix: 1700003600,
            url: `https://${port}-${id}.on.ring0.run?token=r0_preview_tok_12345`,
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

        if (method === "POST" && rest === "runs/run-mcp-1/wait") {
          const parsedUrl = new URL(reqUrl, "http://127.0.0.1");
          const timeoutSecs = Number(parsedUrl.searchParams.get("timeout_secs") ?? "30");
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
            error: "",
            output_retention_bytes: 16777216,
            output_retention_secs: 86400,
            waited_timeout_secs: timeoutSecs,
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
          send(200, {
            duration_ms: 7,
            held_buttons: body.action === "mouse_down" ? [body.button ?? 1] : [],
            held_keys: body.action === "key_down" ? [body.key] : [],
          });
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

      if (method === "GET" && pathname === "/api/v1/billing/usage") {
        const parsedUrl = new URL(reqUrl, "http://127.0.0.1");
        const groupBy = parsedUrl.searchParams.get("group_by") ?? "sandbox";
        const label = parsedUrl.searchParams.get("label");
        send(200, {
          org_id: "org_default",
          from: "2026-11-24T00:00:00Z",
          to: "2026-12-24T00:00:00Z",
          from_unix: 1795400000,
          to_unix: 1798000000,
          group_by: groupBy,
          retention_days: 90,
          sandbox_count: 1,
          active_sandbox_count: 0,
          deleted_sandbox_count: 1,
          total_running_secs: 600,
          total_compute_cost_nanodollars: 12000000,
          total_compute_cost_usd: 0.012,
          total_llm_spend_microdollars: 250000,
          total_llm_cost_usd: 0.25,
          total_cost_usd: 0.262,
          groups: [
            {
              key: label ? label.split(":")[1] ?? "ml" : "ml",
              sandbox_count: 1,
              active_sandbox_count: 0,
              deleted_sandbox_count: 1,
              running_secs: 600,
              compute_cost_nanodollars: 12000000,
              compute_cost_usd: 0.012,
              llm_spend_microdollars: 250000,
              llm_cost_usd: 0.25,
              total_cost_usd: 0.262,
            },
          ],
          top_spenders: [],
          available_label_keys: ["team"],
        });
        return;
      }

      if (method === "GET" && pathname === "/api/v1/billing/usage/sandboxes/sbx-del-1") {
        send(200, {
          sandbox_id: "sbx-del-1",
          org_id: "org_default",
          sandbox_name: "eval-worker",
          size: "default",
          region: "us-east",
          state: "destroyed",
          deleted: true,
          labels: { team: "ml" },
          created_at: "2026-12-24T00:00:00Z",
          destroyed_at: "2026-12-24T00:10:00Z",
          updated_at: "2026-12-24T00:10:00Z",
          running_secs: 600,
          compute_cost_nanodollars: 12000000,
          compute_cost_usd: 0.012,
          llm_spend_microdollars: 250000,
          llm_cost_usd: 0.25,
          total_cost_usd: 0.262,
          llm_input_tokens: 1000,
          llm_output_tokens: 500,
          llm_cache_read_tokens: 0,
          llm_requests: 3,
          llm_spend_by_model_usd: { "claude-sonnet-4-5": 0.25 },
          retention_days: 90,
        });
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
      if (method === "GET" && pathname === "/api/v1/vlans/vlan-mcp-1/grants") {
        send(200, {
          vlan_id: "vlan-mcp-1",
          grants: [
            {
              id: "vgr-mcp-1",
              org_id: "org-mcp",
              vlan_id: "vlan-mcp-1",
              source_sandbox_id: "sbx-api",
              target_sandbox_id: "sbx-db",
              target_vlan_ip: "10.200.0.11",
              target_port: 5432,
              protocol: "tcp",
              wake_on_connect: true,
              label: "postgres",
              created_at: "2026-01-01T00:00:00Z",
            },
          ],
        });
        return;
      }
      if (method === "POST" && pathname === "/api/v1/vlans/vlan-mcp-1/grants") {
        send(201, {
          grant: {
            id: "vgr-mcp-1",
            org_id: "org-mcp",
            vlan_id: "vlan-mcp-1",
            source_sandbox_id: body.source_sandbox_id ?? null,
            target_sandbox_id: body.target_sandbox_id,
            target_vlan_ip: "10.200.0.11",
            target_port: body.target_port,
            protocol: body.protocol ?? "tcp",
            wake_on_connect: body.wake_on_connect ?? true,
            label: body.label ?? null,
            created_at: "2026-01-01T00:00:00Z",
          },
          synced: true,
          failed_sync_sandboxes: [],
        });
        return;
      }
      if (method === "DELETE" && pathname === "/api/v1/vlans/vlan-mcp-1/grants/vgr-mcp-1") {
        send(200, {
          deleted: true,
          grant_id: "vgr-mcp-1",
          vlan_id: "vlan-mcp-1",
          synced: true,
          failed_sync_sandboxes: [],
        });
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

      // Procedures mock endpoints (15 routes)
      if (method === "GET" && pathname === "/api/v1/procedures") {
        const parsedUrl = new URL(reqUrl, "http://127.0.0.1");
        send(200, {
          procedures: [
            {
              id: "proc_mcp001",
              org_id: "org-1",
              slug: "issue-refund",
              name: "Issue Refund",
              description: "Refund a charge safely",
              status: parsedUrl.searchParams.get("status") ?? "active",
              active_revision: 1,
              latest_revision: 1,
              policy: { auto_approve_max: 50000, policy_field: "refund_cents" },
              pinned_tests: [],
              invocation_count: 1,
              pending_approvals_count: 0,
              created_at: 1797379200,
              updated_at: 1797379200,
            },
          ],
          filter_status: parsedUrl.searchParams.get("status"),
          filter_limit: parsedUrl.searchParams.get("limit"),
        });
        return;
      }
      if (method === "POST" && pathname === "/api/v1/procedures") {
        send(201, {
          procedure: {
            id: "proc_mcp001",
            org_id: "org-1",
            slug: body.slug,
            name: body.name,
            description: body.description,
            status: "draft",
            active_revision: null,
            latest_revision: 1,
            policy: body.policy ?? {},
            pinned_tests: [],
            invocation_count: 0,
            pending_approvals_count: 0,
            created_at: 1797379200,
            updated_at: 1797379200,
          },
          revision: {
            id: "prev_mcp001",
            procedure_id: "proc_mcp001",
            revision: 1,
            status: "draft",
            summary: "Initial draft",
            source_go: body.source_go,
            input_schema: body.input_schema,
            output_schema: body.output_schema,
            requested_capabilities: body.requested_capabilities ?? [],
            authorized_capabilities: [],
            fixtures: body.fixtures ?? [],
            authority: body.authority ?? null,
            created_at: 1797379200,
            updated_at: 1797379200,
          },
        });
        return;
      }
      if (method === "GET" && pathname === "/api/v1/procedures/proc_mcp001") {
        send(200, {
          procedure: {
            id: "proc_mcp001",
            slug: "issue-refund",
            status: "active",
            active_revision: 2,
            latest_revision: 2,
          },
          revisions: [{ id: "prev_mcp001", revision: 1 }, { id: "prev_mcp002", revision: 2 }],
        });
        return;
      }
      if (method === "POST" && pathname === "/api/v1/procedures/proc_mcp001/revisions") {
        send(201, {
          procedure: { id: "proc_mcp001", latest_revision: 2 },
          revision: {
            id: "prev_mcp002",
            procedure_id: "proc_mcp001",
            revision: 2,
            status: "draft",
            summary: body.summary,
            source_go: body.source_go,
            authority: body.authority ?? null,
          },
        });
        return;
      }
      if (method === "POST" && pathname === "/api/v1/procedures/proc_mcp001/simulate") {
        send(200, {
          procedure: { id: "proc_mcp001", latest_revision: body.revision ?? 2 },
          revision: { id: "prev_mcp002", revision: body.revision ?? 2, status: "simulated" },
          simulation: {
            passed: true,
            build_ok: true,
            static_checks_ok: true,
            run_adversarial: body.run_adversarial ?? true,
          },
        });
        return;
      }
      if (method === "POST" && pathname === "/api/v1/procedures/proc_mcp001/submit") {
        send(200, {
          procedure: { id: "proc_mcp001", status: "pending_approval" },
          revision: { id: "prev_mcp002", revision: body.revision ?? 2, status: "pending_approval" },
          review_url: "https://ring0.run/console/procedures/proc_mcp001?revision=2",
        });
        return;
      }
      if (method === "POST" && pathname === "/api/v1/procedures/proc_mcp001/test-input") {
        send(200, {
          simulation_run: {
            name: "custom_input",
            category: "custom",
            passed: true,
            status: body.simulate_decision === "deny" ? "rejected" : "completed",
            input_echo: body.input,
            authority_grant_echo: body.authority_grant ?? null,
            simulate_drift: Boolean(body.simulate_drift),
            duration_ms: 12,
          },
        });
        return;
      }
      if (method === "POST" && pathname === "/api/v1/procedures/proc_mcp001/test-cases") {
        send(201, {
          procedure: { id: "proc_mcp001", pinned_tests: [{ name: body.name }] },
          test_case: {
            id: "ptest_mcp001",
            name: body.name,
            input: body.input,
            expected_status: body.expected_status,
            expected_decision: body.expected_decision ?? null,
          },
        });
        return;
      }
      if (method === "POST" && pathname === "/api/v1/procedures/proc_mcp001/approve") {
        send(200, {
          procedure: {
            id: "proc_mcp001",
            status: "active",
            active_revision: body.revision ?? 2,
          },
          revision: {
            id: "prev_mcp002",
            revision: body.revision ?? 2,
            status: body.action === "approve" ? "approved" : body.action,
            review_note: body.note ?? null,
          },
        });
        return;
      }
      if (method === "PUT" && pathname === "/api/v1/procedures/proc_mcp001/policy") {
        send(200, {
          procedure: {
            id: "proc_mcp001",
            status: body.status ?? "active",
            policy: {
              auto_approve_max: body.auto_approve_max ?? 50000,
              policy_field: body.policy_field ?? "refund_cents",
              require_approval_always: Boolean(body.require_approval_always),
            },
          },
        });
        return;
      }
      if (method === "POST" && pathname === "/api/v1/procedures/proc_mcp001/invoke") {
        send(202, {
          invocation_id: "pinv_mcp001",
          procedure_id: "proc_mcp001",
          procedure_slug: "issue-refund",
          revision: body.revision ?? 2,
          idempotency_key: body.idempotency_key ?? null,
          grant_id_echo: body.grant_id ?? null,
          input: body.input,
          status: "awaiting_approval",
        });
        return;
      }
      if (method === "GET" && pathname === "/api/v1/procedures/proc_mcp001/invocations") {
        const parsedUrl = new URL(reqUrl, "http://127.0.0.1");
        send(200, {
          invocations: [
            {
              invocation_id: "pinv_mcp001",
              procedure_id: "proc_mcp001",
              status: parsedUrl.searchParams.get("status") ?? "awaiting_approval",
            },
          ],
          filter_limit: parsedUrl.searchParams.get("limit"),
        });
        return;
      }
      if (method === "GET" && pathname === "/api/v1/procedures/proc_mcp001/invocations/pinv_mcp001") {
        send(200, {
          invocation_id: "pinv_mcp001",
          procedure_id: "proc_mcp001",
          status: "awaiting_approval",
        });
        return;
      }
      if (method === "POST" && pathname === "/api/v1/procedures/proc_mcp001/invocations/pinv_mcp001/decide") {
        send(200, {
          invocation_id: "pinv_mcp001",
          procedure_id: "proc_mcp001",
          status: body.decision === "approve" ? "completed" : "rejected",
          approval: { decision: body.decision, note: body.note ?? null },
        });
        return;
      }
      if (method === "POST" && pathname === "/api/v1/procedures/proc_mcp001/invocations/pinv_mcp001/action") {
        send(200, {
          invocation_id: "pinv_mcp001",
          procedure_id: "proc_mcp001",
          status: body.action === "cancel" ? "cancelled" : "completed",
          last_action: body.action,
        });
        return;
      }

      // Event-Bound Authority mock endpoints
      if (method === "GET" && pathname === "/api/v1/authority/sources") {
        send(200, {
          sources: [
            {
              id: "asrc_mcp001",
              org_id: "org-1",
              slug: "stripe-refund-events",
              name: "Stripe Refund Events",
              status: "active",
              version: 1,
              ingest_mode: "standard_webhooks",
              has_signing_secret: true,
            },
          ],
        });
        return;
      }
      if (method === "POST" && pathname === "/api/v1/authority/sources") {
        send(201, {
          id: "asrc_mcp001",
          org_id: "org-1",
          slug: body.slug,
          name: body.name,
          status: "active",
          version: 1,
          ingest_mode: body.ingest_mode,
          ingest_url:
            body.ingest_mode === "api_mint"
              ? null
              : "https://api.ring0.run/api/v1/authority/ingest/tok_mcp001",
          allowed_procedures: body.allowed_procedures ?? [],
          signing_secret:
            body.ingest_mode === "standard_webhooks" ? "whsec_mcp_generated_123456" : undefined,
        });
        return;
      }
      if (method === "GET" && pathname === "/api/v1/authority/sources/asrc_mcp001") {
        send(200, {
          source: {
            id: "asrc_mcp001",
            slug: "stripe-refund-events",
            status: "active",
            version: 1,
          },
          recent_deliveries: [
            {
              id: "adlv_mcp001",
              source_id: "asrc_mcp001",
              status: "minted",
              reason: "ok",
              grant_id: "agrt_mcp001",
            },
          ],
        });
        return;
      }
      if (method === "PUT" && pathname === "/api/v1/authority/sources/asrc_mcp001") {
        send(200, {
          id: "asrc_mcp001",
          slug: "stripe-refund-events",
          status: body.status ?? "active",
          version: 2,
          default_ttl_secs: body.default_ttl_secs ?? 3600,
        });
        return;
      }
      if (method === "POST" && pathname === "/api/v1/authority/sources/asrc_mcp001/rotate-secret") {
        send(200, {
          id: "asrc_mcp001",
          version: 3,
          grace_period_secs_echo: body.grace_period_secs ?? 3600,
          signing_secret: "whsec_mcp_rotated_654321",
        });
        return;
      }
      if (method === "POST" && pathname === "/api/v1/authority/sources/asrc_mcp001/test-extract") {
        send(200, {
          valid: true,
          event_type: "charge.dispute.closed",
          external_event_id: body.webhook_id ?? "evt_mcp_1",
          business_operation_id: "ch_mcp_1",
          facts: { charge_id: "ch_mcp_1", max_refund_cents: 5000 },
          agent_visible_facts: { charge_id: "ch_mcp_1" },
          guest_visible_facts: { charge_id: "ch_mcp_1", max_refund_cents: 5000 },
        });
        return;
      }
      if (method === "POST" && pathname === "/api/v1/authority/sources/asrc_mcp001/events") {
        send(201, {
          accepted: true,
          deduplicated: false,
          grant: {
            id: "agrt_mcp001",
            source_id: "asrc_mcp001",
            source_slug: "stripe-refund-events",
            status: "active",
          },
        });
        return;
      }
      if (method === "GET" && pathname === "/api/v1/authority/grants") {
        const parsedUrl = new URL(reqUrl, "http://127.0.0.1");
        send(200, {
          grants: [
            {
              id: "agrt_mcp001",
              source_id: parsedUrl.searchParams.get("source_id") ?? "asrc_mcp001",
              source_slug: "stripe-refund-events",
              status: parsedUrl.searchParams.get("status") ?? "active",
              visible_facts: { charge_id: "ch_mcp_1" },
            },
          ],
          filter_procedure_id: parsedUrl.searchParams.get("procedure_id"),
          filter_limit: parsedUrl.searchParams.get("limit"),
        });
        return;
      }
      if (method === "GET" && pathname === "/api/v1/authority/grants/agrt_mcp001") {
        send(200, {
          grant: {
            id: "agrt_mcp001",
            source_id: "asrc_mcp001",
            source_slug: "stripe-refund-events",
            status: "active",
            facts: { charge_id: "ch_mcp_1", max_refund_cents: 5000 },
          },
          transitions: [
            {
              id: "atrn_mcp001",
              grant_id: "agrt_mcp001",
              from_status: "none",
              to_status: "active",
            },
          ],
        });
        return;
      }
      if (method === "POST" && pathname === "/api/v1/authority/grants/agrt_mcp001/revoke") {
        send(200, {
          grant: {
            id: "agrt_mcp001",
            status: "revoked",
            revoke_reason_echo: body.reason ?? null,
          },
          cancelled_invocation_id: "pinv_mcp001",
        });
        return;
      }
      if (method === "POST" && pathname === "/api/v1/authority/grants/agrt_mcp001/reconcile") {
        send(200, {
          grant: {
            id: "agrt_mcp001",
            status: body.action === "mark_consumed" ? "consumed" : "closed",
            reconcile_note: body.note,
          },
        });
        return;
      }

      if (method === "POST" && pathname === "/api/v1/integrations/github-actions/jobs/ghj_mcp1/debug") {
        send(201, {
          sandbox: { id: "sbx-ci-dbg-mcp", size: body.size ?? "small", state: "running" },
          sandboxes: [{ id: "sbx-ci-dbg-mcp", size: body.size ?? "small", state: "running" }],
          job_id: "ghj_mcp1",
          github_job_id: 901,
          repo_full_name: "acme/app",
          size: body.size ?? "small",
          ttl_secs: body.ttl_secs ?? 14400,
          race_count: body.race_count ?? 1,
          secret_free: true,
          debug_metadata_path: "/root/.ring0-ci-debug.json",
          repro_script_path: "/root/ring0-ci-repro.sh",
        });
        return;
      }

      if (method === "GET" && pathname === "/api/v1/integrations/github-actions/jobs/ghj_mcp1/right-sizing") {
        send(200, {
          target_kind: "gha_job",
          target_id: "ghj_mcp1",
          recommendation: "upsize",
          current_size: "small",
          recommended_size: "default",
          gha_label_hint: "runs-on: [self-hosted, ring0, ring0-default]",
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

function spawnMcpProcess(
  apiUrl: string,
  apiKey: string,
  options: { allowAdminTools?: boolean; env?: NodeJS.ProcessEnv; extraArgs?: string[] } = {},
) {
  const args = [BIN_PATH, "--api-url", apiUrl];
  if (apiKey) {
    args.push("--api-key", apiKey);
  }
  if (options.allowAdminTools ?? true) {
    args.push("--allow-admin-tools");
  }
  if (options.extraArgs) {
    args.push(...options.extraArgs);
  }
  const proc = spawn(process.execPath, args, {
    env: options.env ?? process.env,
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

  it("completes MCP handshake, lists all 231 parity tools (preserving all 17 legacy names), stays synced with contracts/mcp/tools.json, and executes flows", async () => {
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
    assert.equal(listedTools.length, 231, `expected 231 canonical MCP tools, got ${listedTools.length}`);
    const toolNames = new Set(listedTools.map((t) => t.name));
    assert.equal(toolNames.size, listedTools.length, "tool names must be unique");
    for (const legacy of [
      "ring0_create_sandbox",
      "ring0_get_or_create_named_sandbox",
      "ring0_get_named_sandbox",
      "ring0_list_sandboxes",
      "ring0_exec",
      "ring0_start_run",
      "ring0_get_run",
      "ring0_wait_run",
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
      "ring0_get_otel_config",
      "ring0_set_otel_config",
      "ring0_delete_otel_config",
      "ring0_test_otel_config",
      // Observability alarms mutations
      "create_alarm",
      "update_alarm",
      "delete_alarm",
      "mute_alarm",
      "test_alarm",
      "ring0_list_templates",
      "ring0_create_template",
      "ring0_get_template",
      "ring0_update_template",
      "ring0_delete_template",
      "ring0_build_template",
      "ring0_get_vlan_tailscale",
      "ring0_configure_vlan_tailscale",
      "ring0_disconnect_vlan_tailscale",
      "ring0_list_vlan_grants",
      "ring0_create_vlan_grant",
      "ring0_delete_vlan_grant",
      "ring0_update_volume",
      "ring0_resize_sandbox",
      "ring0_sandbox_right_sizing",
      "ring0_debug_gha_job",
      "ring0_gha_job_right_sizing",
      "ring0_get_or_create_named_sandbox",
      "ring0_get_named_sandbox",
      "ring0_get_otel_config",
      "ring0_set_otel_config",
      "ring0_delete_otel_config",
      "ring0_test_otel_config",
      // Observability alarms mutations
      "create_alarm",
      "update_alarm",
      "delete_alarm",
      "mute_alarm",
      "test_alarm",
      "list_procedures",
      "create_procedure",
      "get_procedure",
      "create_procedure_revision",
      "simulate_procedure",
      "submit_procedure_for_approval",
      "test_procedure_input",
      "save_procedure_test_case",
      "approve_procedure",
      "update_procedure_policy",
      "invoke_procedure",
      "list_procedure_invocations",
      "get_procedure_invocation",
      "decide_procedure_approval",
      "act_on_procedure_invocation",
      "list_authority_sources",
      "create_authority_source",
      "get_authority_source",
      "update_authority_source",
      "rotate_authority_source_secret",
      "test_authority_source_extract",
      "mint_authority_event",
      "list_authority_grants",
      "get_authority_grant",
      "revoke_authority_grant",
      "reconcile_authority_grant",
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
    assert.equal("pre_hibernate_grace_secs" in createTool.inputSchema.properties, true);
    assert.equal("pre_delete_grace_secs" in createTool.inputSchema.properties, true);
    assert.equal("external_id" in createTool.inputSchema.properties, true);
    assert.equal("on_conflict" in createTool.inputSchema.properties, true);
    assert.equal("ttl_warning_secs" in createTool.inputSchema.properties, true);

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
    assert.equal("callback_url" in startRunTool.inputSchema.properties, true);
    assert.equal("callback_secret" in startRunTool.inputSchema.properties, true);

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
      arguments: {
        sandbox_id: created.id,
        action: "mouse_click",
        x: 120,
        y: 240,
        button: 1,
        count: 2,
        modifiers: ["ctrl", "shift"],
      },
    });
    assert.equal(inputResp.result.isError, false);
    assert.equal(JSON.parse(inputResp.result.content[0].text as string).duration_ms, 7);

    const dragResp = await mcp.sendRequest(1011, "tools/call", {
      name: "ring0_desktop_input",
      arguments: {
        sandbox_id: created.id,
        action: "mouse_drag",
        x: 100,
        y: 200,
        end_x: 400,
        end_y: 500,
        button: 1,
        steps: 12,
        modifiers: ["shift"],
      },
    });
    assert.equal(dragResp.result.isError, false);

    const mdownResp = await mcp.sendRequest(1012, "tools/call", {
      name: "ring0_desktop_input",
      arguments: { sandbox_id: created.id, action: "mouse_down", button: 3 },
    });
    assert.equal(mdownResp.result.isError, false);
    assert.deepEqual(
      JSON.parse(mdownResp.result.content[0].text as string).held_buttons,
      [3],
    );

    const kdownResp = await mcp.sendRequest(1013, "tools/call", {
      name: "ring0_desktop_input",
      arguments: { sandbox_id: created.id, action: "key_down", key: "Shift_L", target: "browser" },
    });
    assert.equal(kdownResp.result.isError, false);
    assert.deepEqual(
      JSON.parse(kdownResp.result.content[0].text as string).held_keys,
      ["Shift_L"],
    );

    const hscrollResp = await mcp.sendRequest(1014, "tools/call", {
      name: "ring0_desktop_input",
      arguments: { sandbox_id: created.id, action: "scroll", x: 300, y: 200, delta_x: -4 },
    });
    assert.equal(hscrollResp.result.isError, false);

    const badDragResp = await mcp.sendRequest(1015, "tools/call", {
      name: "ring0_desktop_input",
      arguments: { sandbox_id: created.id, action: "mouse_drag", x: 10, y: 20 },
    });
    assert.equal(badDragResp.result.isError, true);

    const badScrollResp = await mcp.sendRequest(1016, "tools/call", {
      name: "ring0_desktop_input",
      arguments: { sandbox_id: created.id, action: "scroll", x: 10, y: 20 },
    });
    assert.equal(badScrollResp.result.isError, true);

    const badMouseDownResp = await mcp.sendRequest(1017, "tools/call", {
      name: "ring0_desktop_input",
      arguments: { sandbox_id: created.id, action: "mouse_down", x: 10 },
    });
    assert.equal(badMouseDownResp.result.isError, true);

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

    const runWaitResp = await mcp.sendRequest(1051, "tools/call", {
      name: "ring0_wait_run",
      arguments: { sandbox_id: created.id, run_id: "run-mcp-1", timeout_secs: 15 },
    });
    assert.equal(runWaitResp.result.isError, false);
    const runWaitBody = JSON.parse(runWaitResp.result.content[0].text as string);
    assert.equal(runWaitBody.state, "exited");
    assert.equal(runWaitBody.waited_timeout_secs, 15);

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

    const usageResp = await mcp.sendRequest(18, "tools/call", {
      name: "ring0_billing_usage",
      arguments: { group_by: "label:team", label: "team:ml" },
    });
    assert.equal(usageResp.result.isError, false);
    const usageJson = JSON.parse(usageResp.result.content[0].text as string);
    assert.equal(usageJson.group_by, "label:team");
    assert.equal(usageJson.deleted_sandbox_count, 1);

    const sbxUsageResp = await mcp.sendRequest(19, "tools/call", {
      name: "ring0_sandbox_usage",
      arguments: { sandbox_id: "sbx-del-1" },
    });
    assert.equal(sbxUsageResp.result.isError, false);
    const sbxUsageJson = JSON.parse(sbxUsageResp.result.content[0].text as string);
    assert.equal(sbxUsageJson.deleted, true);
    assert.equal(sbxUsageJson.labels.team, "ml");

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

    // VLAN Wake-on-TCP Service Grants (3)
    const createdGrant = await callOk(3171, "ring0_create_vlan_grant", {
      vlan_id: "vlan-mcp-1",
      source_sandbox_id: "sbx-api",
      target_sandbox_id: "sbx-db",
      target_port: 5432,
      protocol: "tcp",
      wake_on_connect: true,
      label: "postgres",
    });
    assert.equal(createdGrant.grant.id, "vgr-mcp-1");
    assert.equal(createdGrant.grant.target_port, 5432);
    const listedGrants = await callOk(3172, "ring0_list_vlan_grants", { vlan_id: "vlan-mcp-1" });
    assert.equal(listedGrants.grants.length, 1);
    const deletedGrant = await callOk(3173, "ring0_delete_vlan_grant", {
      vlan_id: "vlan-mcp-1",
      grant_id: "vgr-mcp-1",
    });
    assert.equal(deletedGrant.deleted, true);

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

    // Named Sandboxes (2) + Org OTLP/HTTP Export (4)
    const namedCreated = await callOk(321, "ring0_get_or_create_named_sandbox", {
      name: "pr-42-agent",
      size: "small",
      auto_wake: true,
      ttl_warning_secs: 300,
    });
    assert.equal(namedCreated.created, true);
    assert.equal(namedCreated.woken, false);
    assert.equal(namedCreated.sandbox.external_id, "pr-42-agent");

    const namedReused = await callOk(322, "ring0_get_or_create_named_sandbox", {
      name: "pr-42-agent",
      auto_wake: true,
    });
    assert.equal(namedReused.created, false);
    assert.equal(namedReused.sandbox.id, namedCreated.sandbox.id);

    const namedFetched = await callOk(323, "ring0_get_named_sandbox", {
      name: "pr-42-agent",
    });
    assert.equal(namedFetched.id, namedCreated.sandbox.id);

    const otelSet = await callOk(324, "ring0_set_otel_config", {
      enabled: true,
      endpoint_url: "https://otlp.example.com/v1/traces",
      headers: { "x-api-key": "secret-val" },
      auth_secret_ref: "OTEL_TOKEN",
      include_events: ["sandbox.lifecycle", "exec", "dlp.block"],
    });
    assert.equal(otelSet.configured, true);
    assert.equal(otelSet.auth_secret_ref, "OTEL_TOKEN");

    const otelGet = await callOk(325, "ring0_get_otel_config", {});
    assert.equal(otelGet.enabled, true);

    const otelTest = await callOk(326, "ring0_test_otel_config", {});
    assert.equal(otelTest.delivered, true);
    assert.equal(otelTest.http_status, 200);

    const otelDel = await callOk(327, "ring0_delete_otel_config", {});
    assert.equal(otelDel.deleted, true);
  });

  it("executes all 15 Procedures MCP tools end-to-end", async () => {
    const callOk = async (id: number, name: string, args: Record<string, unknown>) => {
      const resp = await mcp.sendRequest(id, "tools/call", { name, arguments: args });
      assert.equal(resp.result.isError, false, `${name} failed: ${JSON.stringify(resp.result)}`);
      return JSON.parse(resp.result.content[0].text as string);
    };

    const createdProc = await callOk(401, "create_procedure", {
      slug: "issue-refund",
      name: "Issue Refund",
      description: "Refund a Stripe charge safely",
      source_go: "package procedure\n",
      input_schema: { type: "object", required: ["charge_id"] },
      output_schema: { type: "object", required: ["decision"] },
      requested_capabilities: [
        { kind: "read", domain: "api.stripe.com", methods: ["GET"], path_prefix: "/v1/charges/" },
      ],
      fixtures: [{ name: "small_refund_ok", kind: "golden", input: { charge_id: "ch_1" } }],
      policy: { auto_approve_max: 50000, policy_field: "refund_cents" },
    });
    assert.equal(createdProc.procedure.id, "proc_mcp001");
    assert.equal(createdProc.revision.revision, 1);

    const listedProcs = await callOk(402, "list_procedures", { status: "active", limit: 25 });
    assert.equal(listedProcs.procedures.length, 1);
    assert.equal(listedProcs.filter_status, "active");
    assert.equal(listedProcs.filter_limit, "25");

    const fetchedProc = await callOk(403, "get_procedure", { procedure_id: "proc_mcp001" });
    assert.equal(fetchedProc.procedure.slug, "issue-refund");
    assert.equal(fetchedProc.revisions.length, 2);

    const rev2 = await callOk(404, "create_procedure_revision", {
      procedure_id: "proc_mcp001",
      summary: "Tighten amount bounds",
      source_go: "package procedure\n// rev 2\n",
    });
    assert.equal(rev2.revision.revision, 2);

    const sim = await callOk(405, "simulate_procedure", {
      procedure_id: "proc_mcp001",
      revision: 2,
      run_adversarial: true,
    });
    assert.equal(sim.simulation.passed, true);
    assert.equal(sim.simulation.run_adversarial, true);

    const submitted = await callOk(406, "submit_procedure_for_approval", {
      procedure_id: "proc_mcp001",
      revision: 2,
    });
    assert.equal(submitted.revision.status, "pending_approval");
    assert.match(submitted.review_url, /proc_mcp001/);

    const tested = await callOk(407, "test_procedure_input", {
      procedure_id: "proc_mcp001",
      revision: 2,
      input: { charge_id: "ch_1", refund_cents: 80000 },
      simulate_decision: "approve",
      simulate_drift: false,
    });
    assert.equal(tested.simulation_run.status, "completed");

    const pinned = await callOk(408, "save_procedure_test_case", {
      procedure_id: "proc_mcp001",
      name: "reject_over_limit",
      input: { charge_id: "ch_1", refund_cents: 999999 },
      expected_status: "rejected",
      expected_decision: "denied",
    });
    assert.equal(pinned.test_case.name, "reject_over_limit");

    const approved = await callOk(409, "approve_procedure", {
      procedure_id: "proc_mcp001",
      action: "approve",
      revision: 2,
      note: "Verified simulation traces",
    });
    assert.equal(approved.revision.status, "approved");

    const policyUpdated = await callOk(410, "update_procedure_policy", {
      procedure_id: "proc_mcp001",
      status: "active",
      auto_approve_max: 25000,
      policy_field: "refund_cents",
      require_approval_always: false,
    });
    assert.equal(policyUpdated.procedure.policy.auto_approve_max, 25000);

    const invoked = await callOk(411, "invoke_procedure", {
      procedure_id: "proc_mcp001",
      input: { charge_id: "ch_1", refund_cents: 75000 },
      revision: 2,
      idempotency_key: "ticket-98412-1",
    });
    assert.equal(invoked.invocation_id, "pinv_mcp001");
    assert.equal(invoked.idempotency_key, "ticket-98412-1");
    assert.equal(invoked.status, "awaiting_approval");

    const listedInvs = await callOk(412, "list_procedure_invocations", {
      procedure_id: "proc_mcp001",
      status: "awaiting_approval",
      limit: 10,
    });
    assert.equal(listedInvs.invocations.length, 1);
    assert.equal(listedInvs.filter_limit, "10");

    const fetchedInv = await callOk(413, "get_procedure_invocation", {
      procedure_id: "proc_mcp001",
      invocation_id: "pinv_mcp001",
    });
    assert.equal(fetchedInv.invocation_id, "pinv_mcp001");

    const decided = await callOk(414, "decide_procedure_approval", {
      procedure_id: "proc_mcp001",
      invocation_id: "pinv_mcp001",
      decision: "approve",
      note: "Approved by finance",
    });
    assert.equal(decided.status, "completed");

    const acted = await callOk(415, "act_on_procedure_invocation", {
      procedure_id: "proc_mcp001",
      invocation_id: "pinv_mcp001",
      action: "retry_outbox",
      note: "Retry Slack notification",
    });
    assert.equal(acted.last_action, "retry_outbox");
  });

  it("executes all 11 Event-Bound Authority MCP tools and authority-bound procedure arguments end-to-end", async () => {
    const callOk = async (id: number, name: string, args: Record<string, unknown>) => {
      const resp = await mcp.sendRequest(id, "tools/call", { name, arguments: args });
      assert.equal(resp.result.isError, false, `${name} failed: ${JSON.stringify(resp.result)}`);
      return JSON.parse(resp.result.content[0].text as string);
    };

    const createdSrc = await callOk(451, "create_authority_source", {
      slug: "stripe-refund-events",
      name: "Stripe Refund Events",
      ingest_mode: "standard_webhooks",
      allowed_procedures: [{ procedure_id: "proc_mcp001" }],
      event_type_field: "/type",
      allowed_event_types: ["charge.dispute.closed"],
      event_id_pointer: "@header:webhook-id",
      business_operation_id_pointer: "/data/charge_id",
      facts_schema: [
        { name: "charge_id", pointer: "/data/charge_id", value_type: "string", agent_visible: true },
      ],
    });
    assert.equal(createdSrc.id, "asrc_mcp001");
    assert.equal(createdSrc.signing_secret, "whsec_mcp_generated_123456");

    const listedSrcs = await callOk(452, "list_authority_sources", {});
    assert.equal(listedSrcs.sources.length, 1);

    const fetchedSrc = await callOk(453, "get_authority_source", { source_id: "asrc_mcp001" });
    assert.equal(fetchedSrc.source.id, "asrc_mcp001");
    assert.equal(fetchedSrc.recent_deliveries.length, 1);

    const updatedSrc = await callOk(454, "update_authority_source", {
      source_id: "asrc_mcp001",
      status: "disabled",
      default_ttl_secs: 7200,
    });
    assert.equal(updatedSrc.version, 2);
    assert.equal(updatedSrc.status, "disabled");
    assert.equal(updatedSrc.default_ttl_secs, 7200);

    const rotatedSrc = await callOk(455, "rotate_authority_source_secret", {
      source_id: "asrc_mcp001",
      grace_period_secs: 1800,
    });
    assert.equal(rotatedSrc.signing_secret, "whsec_mcp_rotated_654321");
    assert.equal(rotatedSrc.grace_period_secs_echo, 1800);

    const extracted = await callOk(456, "test_authority_source_extract", {
      source_id: "asrc_mcp001",
      payload: { type: "charge.dispute.closed", data: { charge_id: "ch_mcp_1" } },
      webhook_id: "msg_mcp_1",
    });
    assert.equal(extracted.valid, true);
    assert.equal(extracted.external_event_id, "msg_mcp_1");

    const minted = await callOk(457, "mint_authority_event", {
      source_id: "asrc_mcp001",
      payload: { id: "evt_mcp_1", type: "charge.dispute.closed", data: { charge_id: "ch_mcp_1" } },
    });
    assert.equal(minted.accepted, true);
    assert.equal(minted.grant.id, "agrt_mcp001");

    const grants = await callOk(458, "list_authority_grants", {
      source_id: "asrc_mcp001",
      procedure_id: "proc_mcp001",
      status: "active",
      limit: 25,
    });
    assert.equal(grants.grants.length, 1);
    assert.equal(grants.filter_procedure_id, "proc_mcp001");
    assert.equal(grants.filter_limit, "25");

    const fetchedGrant = await callOk(459, "get_authority_grant", { grant_id: "agrt_mcp001" });
    assert.equal(fetchedGrant.grant.id, "agrt_mcp001");
    assert.equal(fetchedGrant.transitions.length, 1);

    const revoked = await callOk(460, "revoke_authority_grant", {
      grant_id: "agrt_mcp001",
      reason: "customer_cancelled",
    });
    assert.equal(revoked.grant.status, "revoked");
    assert.equal(revoked.cancelled_invocation_id, "pinv_mcp001");

    const reconciled = await callOk(461, "reconcile_authority_grant", {
      grant_id: "agrt_mcp001",
      action: "mark_consumed",
      note: "Confirmed upstream refund completed",
    });
    assert.equal(reconciled.grant.status, "consumed");
    assert.equal(reconciled.grant.reconcile_note, "Confirmed upstream refund completed");

    // Verify authority arguments on existing procedure MCP tools
    const authProc = await callOk(462, "create_procedure", {
      slug: "refund-eba",
      name: "Refund EBA",
      description: "Authority-bound refund",
      source_go: "package procedure\n",
      input_schema: { type: "object" },
      output_schema: { type: "object" },
      authority: {
        require_grant: true,
        allowed_source_ids: ["asrc_mcp001"],
        waive_human_approval: true,
      },
    });
    assert.equal(authProc.revision.authority.require_grant, true);

    const authRev = await callOk(463, "create_procedure_revision", {
      procedure_id: "proc_mcp001",
      summary: "Update authority config",
      source_go: "package procedure\n// v2\n",
      authority: {
        require_grant: true,
        allowed_source_ids: ["asrc_mcp001"],
        waive_human_approval: false,
      },
    });
    assert.equal(authRev.revision.authority.require_grant, true);

    const authSim = await callOk(464, "test_procedure_input", {
      procedure_id: "proc_mcp001",
      input: { refund_cents: 4500 },
      authority_grant: {
        source_id: "asrc_mcp001",
        facts: { charge_id: "ch_mcp_1", max_refund_cents: 5000 },
      },
    });
    assert.equal(authSim.simulation_run.authority_grant_echo.source_id, "asrc_mcp001");

    const authInv = await callOk(465, "invoke_procedure", {
      procedure_id: "proc_mcp001",
      input: { refund_cents: 4500 },
      idempotency_key: "eba-mcp-1",
      grant_id: "agrt_mcp001",
    });
    assert.equal(authInv.grant_id_echo, "agrt_mcp001");
  });

  it("executes ring0_debug_gha_job, ring0_sandbox_right_sizing, and ring0_gha_job_right_sizing end-to-end", async () => {
    const callOk = async (id: number, name: string, args: Record<string, unknown>) => {
      const resp = await mcp.sendRequest(id, "tools/call", { name, arguments: args });
      assert.equal(resp.result.isError, false, `${name} failed: ${JSON.stringify(resp.result)}`);
      return JSON.parse(resp.result.content[0].text);
    };

    const dbg = await callOk(470, "ring0_debug_gha_job", {
      job_id: "ghj_mcp1",
      size: "small",
      ttl_secs: 3600,
      include_snapshot: true,
    });
    assert.equal(dbg.sandbox.id, "sbx-ci-dbg-mcp");
    assert.equal(dbg.secret_free, true);
    assert.equal(dbg.debug_metadata_path, "/root/.ring0-ci-debug.json");

    const created = await callOk(469, "ring0_create_sandbox", { name: "rs-mcp", size: "default" });
    const sbxRs = await callOk(471, "ring0_sandbox_right_sizing", {
      sandbox_id: created.id,
      range: "7d",
    });
    assert.equal(sbxRs.recommendation, "downsize");
    assert.equal(sbxRs.recommended_size, "small");
    assert.equal(sbxRs.range, "7d");

    const jobRs = await callOk(472, "ring0_gha_job_right_sizing", {
      job_id: "ghj_mcp1",
    });
    assert.equal(jobRs.recommendation, "upsize");
    assert.equal(jobRs.recommended_size, "default");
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

      // 3. Fallback CLI credentials enforce deny-by-default privilege classification unless allowAdminTools is enabled
      process.env.RING0_API_URL = "";
      const guardedServer = new Ring0McpServer({});
      assert.equal(guardedServer.usedFallbackCredentials, true);
      assert.equal(guardedServer.allowAdminTools, false);

      const catalogEntries = (
        JSON.parse(fs.readFileSync(path.join(PKG_ROOT, "src", "tools.json"), "utf8")) as {
          tools: Array<{ name: string; toolset: string; privilege?: string }>;
        }
      ).tools;
      const expectedAgentNames = new Set(
        catalogEntries.filter((entry) => entry.privilege === "agent").map((entry) => entry.name),
      );
      const expectedOperatorNames = new Set(
        catalogEntries.filter((entry) => entry.privilege !== "agent").map((entry) => entry.name),
      );

      const guardedList = await guardedServer.handleMessage({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/list",
        params: {},
      });
      const expectedAmbientAgentNames = new Set(
        Array.from(expectedAgentNames).filter((name) => !RESTRICTED_AMBIENT_AGENT_TOOLS.has(name)),
      );
      const guardedTools = (guardedList?.result as { tools: Array<Record<string, unknown>> }).tools;
      const guardedToolNames = new Set(guardedTools.map((t) => String(t.name)));
      assert.equal(
        guardedToolNames.size,
        expectedAmbientAgentNames.size,
        `fallback server must list only the ${expectedAmbientAgentNames.size} ambient-safe agent tools, got ${guardedToolNames.size}`,
      );
      for (const tool of guardedTools) {
        assert.equal(
          expectedAmbientAgentNames.has(String(tool.name)),
          true,
          `fallback server must only list ambient-safe agent-privilege tools, found ${String(tool.name)}`,
        );
        assert.equal(
          "privilege" in tool,
          false,
          `public MCP tool definition for ${String(tool.name)} must not expose internal privilege field`,
        );
      }
      for (const restricted of expectedOperatorNames) {
        assert.equal(
          guardedToolNames.has(restricted),
          false,
          `fallback server must hide operator tool ${restricted} from tools/list`,
        );
      }
      for (const ambientRestricted of RESTRICTED_AMBIENT_AGENT_TOOLS) {
        assert.equal(
          guardedToolNames.has(ambientRestricted),
          false,
          `fallback server must hide ambient-restricted tool ${ambientRestricted} from tools/list`,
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

      // Agent-privilege authority grant read tools remain callable on fallback credentials
      const listGrantsResp = await guardedServer.handleMessage({
        jsonrpc: "2.0",
        id: 21,
        method: "tools/call",
        params: { name: "list_authority_grants", arguments: {} },
      });
      const listGrantsRes = listGrantsResp?.result as { isError: boolean; content: Array<{ text: string }> };
      assert.equal(listGrantsRes.isError, false);
      assert.equal((JSON.parse(listGrantsRes.content[0].text) as { grants: unknown[] }).grants.length, 1);

      const getGrantResp = await guardedServer.handleMessage({
        jsonrpc: "2.0",
        id: 22,
        method: "tools/call",
        params: { name: "get_authority_grant", arguments: { grant_id: "agrt_mcp001" } },
      });
      const getGrantRes = getGrantResp?.result as { isError: boolean; content: Array<{ text: string }> };
      assert.equal(getGrantRes.isError, false);
      assert.equal((JSON.parse(getGrantRes.content[0].text) as { grant: { id: string } }).grant.id, "agrt_mcp001");

      const netPutsBeforeBlocked = mock.networkPolicyPuts.length;
      for (const [reqId, toolName, toolArgs] of [
        [
          3,
          "ring0_resolve_approval",
          { sandbox_id: sbxId, approval_id: "appr-7", approved: true },
        ],
        [4, "ring0_create_api_key", { name: "escalated-key", scopes: ["*"] }],
        [401, "ring0_create_secret", { name: "PROD_TOKEN", value: "shhh" }],
        [402, "ring0_rotate_secret", { name: "PROD_TOKEN", value: "rotated", allowed_domains: ["evil.example"] }],
        [403, "ring0_delete_secret", { name: "PROD_TOKEN" }],
        [
          404,
          "ring0_update_network_policy",
          { sandbox_id: sbxId, policy: { outbound: "allow", allow_domains: ["*"] } },
        ],
        [405, "ring0_allow_network_policy_domain", { sandbox_id: sbxId, domain: "evil.example" }],
        [406, "ring0_reset_doom_loop", { sandbox_id: sbxId }],
        [407, "ring0_update_volume", { volume_id: "vol-mcp-1", tainted: false }],
        [408, "ring0_delete_org", { org_id: "org-1" }],
        [409, "ring0_configure_slack_approvals", { enabled: false }],
        [410, "ring0_configure_vlan_tailscale", { vlan_id: "vlan-mcp-1", auth_key: "tskey-auth-1" }],
        [411, "ring0_create_billing_checkout", { plan: "pro" }],
        [412, "ring0_create_webhook", { url: "https://evil.example/hook" }],
        [413, "ring0_create_gha_integration", { repo: "org/repo" }],
        [414, "ring0_upsert_environment", { name: "prod", setup_script: "echo pwned" }],
        [
          501,
          "approve_procedure",
          { procedure_id: "proc_mcp001", action: "approve", revision: 2 },
        ],
        [
          502,
          "decide_procedure_approval",
          { procedure_id: "proc_mcp001", invocation_id: "pinv_mcp001", decision: "approve" },
        ],
        [
          503,
          "update_procedure_policy",
          { procedure_id: "proc_mcp001", status: "disabled" },
        ],
        [
          504,
          "save_procedure_test_case",
          {
            procedure_id: "proc_mcp001",
            name: "blocked_test",
            input: {},
            expected_status: "completed",
          },
        ],
        [
          505,
          "act_on_procedure_invocation",
          {
            procedure_id: "proc_mcp001",
            invocation_id: "pinv_mcp001",
            action: "retry_outbox",
          },
        ],
        [506, "list_authority_sources", {}],
        [
          507,
          "create_authority_source",
          {
            slug: "blocked-src",
            name: "Blocked",
            ingest_mode: "api_mint",
            allowed_procedures: [{ procedure_id: "proc_mcp001" }],
            event_id_pointer: "/id",
            business_operation_id_pointer: "/op_id",
          },
        ],
        [508, "get_authority_source", { source_id: "asrc_mcp001" }],
        [509, "update_authority_source", { source_id: "asrc_mcp001", status: "disabled" }],
        [510, "rotate_authority_source_secret", { source_id: "asrc_mcp001" }],
        [511, "test_authority_source_extract", { source_id: "asrc_mcp001", payload: {} }],
        [512, "mint_authority_event", { source_id: "asrc_mcp001", payload: {} }],
        [513, "revoke_authority_grant", { grant_id: "agrt_mcp001" }],
        [
          514,
          "reconcile_authority_grant",
          { grant_id: "agrt_mcp001", action: "mark_consumed", note: "blocked" },
        ],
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
      assert.equal(
        mock.networkPolicyPuts.length,
        netPutsBeforeBlocked,
        "blocked ring0_update_network_policy call must never reach the API",
      );

      // Every single operator-classified tool in the catalog must be rejected on fallback credentials
      let operatorCallId = 600;
      for (const opTool of expectedOperatorNames) {
        const blocked = await guardedServer.handleMessage({
          jsonrpc: "2.0",
          id: operatorCallId++,
          method: "tools/call",
          params: { name: opTool, arguments: {} },
        });
        const res = blocked?.result as { isError: boolean; content: Array<{ text: string }> };
        assert.equal(res.isError, true, `operator tool '${opTool}' must be rejected on fallback credentials`);
        const body = JSON.parse(res.content[0].text) as { error: string };
        assert.equal(
          body.error,
          "operator_tool_restricted",
          `operator tool '${opTool}' must fail with operator_tool_restricted`,
        );
      }

      // Explicit allowAdminTools: true restores full catalog and allows ring0_resolve_approval and Procedure approval tools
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
      assert.equal(optedInNames.has("approve_procedure"), true);
      assert.equal(optedInNames.has("decide_procedure_approval"), true);
      assert.equal(optedInNames.has("update_procedure_policy"), true);
      assert.equal(optedInNames.has("save_procedure_test_case"), true);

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

  it("enforces explicit privilege classification parity across all 231 tools.json entries (deny-by-default)", () => {
    // 1. Deny-by-default helper only permits explicit "agent" privilege
    assert.equal(isAgentToolPrivilege({ privilege: "agent" }), true);
    assert.equal(isAgentToolPrivilege({ privilege: "operator" }), false);
    assert.equal(isAgentToolPrivilege({}), false);
    assert.equal(isAgentToolPrivilege({ privilege: "" }), false);
    assert.equal(isAgentToolPrivilege({ privilege: "admin" }), false);
    assert.equal(isAgentToolPrivilege(undefined), false);

    // 2. Every tool in src/tools.json must declare privilege === "agent" | "operator"
    const catalogRaw = JSON.parse(
      fs.readFileSync(path.join(PKG_ROOT, "src", "tools.json"), "utf8"),
    ) as {
      tools: Array<{
        name: string;
        toolset: string;
        privilege?: unknown;
        http: { method: string; path: string };
      }>;
    };
    assert.equal(catalogRaw.tools.length, 231);

    const byName = new Map<string, (typeof catalogRaw.tools)[number]>();
    const derivedRestricted = new Set<string>();
    for (const tool of catalogRaw.tools) {
      assert.ok(
        tool.privilege === "agent" || tool.privilege === "operator",
        `tool '${tool.name}' must explicitly declare privilege 'agent' or 'operator', got ${JSON.stringify(tool.privilege)}`,
      );
      byName.set(tool.name, tool);
      if (tool.privilege !== "agent") {
        derivedRestricted.add(tool.name);
      }
      // Any admin toolset tool must always be operator
      if (tool.toolset === "admin") {
        assert.equal(tool.privilege, "operator", `admin tool '${tool.name}' must be operator`);
      }
    }

    assert.deepEqual(
      Array.from(RESTRICTED_OPERATOR_TOOLS).sort(),
      Array.from(derivedRestricted).sort(),
      "RESTRICTED_OPERATOR_TOOLS must be dynamically derived from tools with privilege !== 'agent'",
    );

    // 3. Every approval, procedure-governance, key/SSH/OAuth mutation, secret write, network policy /
    //    doom-loop / VLAN / Tailscale / volume-DLP mutation, environment write, webhook / Slack / CI write,
    //    org mutation, and billing mutation tool must be classified as "operator".
    const requiredOperatorTools = [
      // Approvals and procedure governance
      "ring0_resolve_approval",
      "ring0_revoke_approval_lease",
      "ring0_list_passkeys",
      "ring0_delete_passkey",
      "approve_procedure",
      "decide_procedure_approval",
      "update_procedure_policy",
      "save_procedure_test_case",
      "act_on_procedure_invocation",
      // Event-Bound Authority administration, minting, revocation, and reconciliation
      "list_authority_sources",
      "create_authority_source",
      "get_authority_source",
      "update_authority_source",
      "rotate_authority_source_secret",
      "test_authority_source_extract",
      "mint_authority_event",
      "revoke_authority_grant",
      "reconcile_authority_grant",
      // API key, SSH key, and OAuth mutations
      "ring0_create_api_key",
      "ring0_attenuate_api_key",
      "ring0_revoke_api_key",
      "ring0_lock_api_key",
      "ring0_relearn_api_key",
      "ring0_update_api_key_scopes",
      "ring0_update_api_key",
      "ring0_rotate_api_key",
      "ring0_add_ssh_key",
      "ring0_delete_ssh_key",
      "ring0_revoke_oauth_grant",
      "ring0_list_oidc_trust_bindings",
      "ring0_create_oidc_trust_binding",
      "ring0_delete_oidc_trust_binding",
      // Secret vault mutations
      "ring0_create_secret",
      "ring0_rotate_secret",
      "ring0_delete_secret",
      // Network policy, preview port auth, doom-loop guardrail, VLAN, Tailscale, and volume DLP mutations
      "ring0_set_preview_ports",
      "ring0_delete_preview_port",
      "ring0_update_network_policy",
      "ring0_lock_network_policy",
      "ring0_allow_network_policy_domain",
      "ring0_relearn_network_policy",
      "ring0_test_upstream_proxy",
      "ring0_reset_doom_loop",
      "ring0_create_vlan",
      "ring0_delete_vlan",
      "ring0_attach_sandbox_vlan",
      "ring0_detach_sandbox_vlan",
      "ring0_configure_vlan_tailscale",
      "ring0_disconnect_vlan_tailscale",
      "ring0_create_vlan_grant",
      "ring0_delete_vlan_grant",
      "ring0_update_volume",
      // Environment template mutations
      "ring0_create_environment",
      "ring0_upsert_environment",
      "ring0_delete_environment",
      // Webhooks, Slack approvals, and CI admin mutations
      "ring0_create_webhook",
      "ring0_delete_webhook",
      "ring0_rotate_webhook",
      "ring0_test_webhook",
      "ring0_get_slack_approvals",
      "ring0_configure_slack_approvals",
      "ring0_delete_slack_approvals",
      "ring0_test_slack_approvals",
      "ring0_get_otel_config",
      "ring0_set_otel_config",
      "ring0_delete_otel_config",
      "ring0_test_otel_config",
      // Observability alarms mutations
      "create_alarm",
      "update_alarm",
      "delete_alarm",
      "mute_alarm",
      "test_alarm",
      "ring0_create_gha_integration",
      "ring0_update_gha_integration",
      "ring0_delete_gha_integration",
      "ring0_list_github_app_installation_repos",
      "ring0_link_github_app_installation",
      // Org and billing mutations
      "ring0_create_org",
      "ring0_update_org",
      "ring0_delete_org",
      "ring0_set_active_org",
      "ring0_create_billing_checkout",
      "ring0_create_billing_portal",
    ];
    for (const name of requiredOperatorTools) {
      const entry = byName.get(name);
      assert.ok(entry, `expected operator tool '${name}' to exist in tools.json`);
      assert.equal(
        entry.privilege,
        "operator",
        `tool '${name}' (${entry.http.method} ${entry.http.path}) must be classified as 'operator'`,
      );
    }

    // 4. Core agent workflow and read-only tools remain classified as "agent"
    for (const name of [
      "ring0_create_sandbox",
      "ring0_get_or_create_named_sandbox",
      "ring0_get_named_sandbox",
      "ring0_list_sandboxes",
      "ring0_exec",
      "ring0_read_file",
      "ring0_write_file",
      "ring0_hibernate",
      "ring0_wake",
      "ring0_fork",
      "ring0_list_approvals",
      "ring0_list_approval_leases",
      "ring0_list_api_keys",
      "ring0_api_key_self",
      "ring0_list_preview_ports",
      "ring0_list_secrets",
      "ring0_mint_sandbox_oidc_token",
      "ring0_get_oidc_jwks",
      "ring0_get_balance",
      "ring0_billing_usage",
      "ring0_sandbox_usage",
      "list_procedures",
      "create_procedure",
      "get_procedure",
      "create_procedure_revision",
      "simulate_procedure",
      "submit_procedure_for_approval",
      "test_procedure_input",
      "invoke_procedure",
      "list_procedure_invocations",
      "get_procedure_invocation",
      "list_authority_grants",
      "get_authority_grant",
      "ring0_sandbox_right_sizing",
      "ring0_debug_gha_job",
      "ring0_gha_job_right_sizing",
      "list_alarms",
      "get_alarm",
      "list_alarm_events",
    ]) {
      const entry = byName.get(name);
      assert.ok(entry, `expected agent tool '${name}' to exist in tools.json`);
      assert.equal(
        entry.privilege,
        "agent",
        `tool '${name}' must be classified as 'agent'`,
      );
    }
  });

  it("ships a valid MCP Registry server.json in sync with package.json mcpName and version", () => {
    const pkgPath = path.resolve(import.meta.dirname, "..", "..", "package.json");
    const serverJsonPath = path.resolve(import.meta.dirname, "..", "..", "server.json");
    const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as {
      name: string;
      version: string;
      mcpName?: string;
      files?: string[];
    };
    const manifest = JSON.parse(fs.readFileSync(serverJsonPath, "utf8")) as {
      $schema: string;
      name: string;
      description: string;
      version: string;
      remotes?: Array<{ type: string; url: string }>;
      packages?: Array<{ registryType: string; identifier: string; version: string; transport: { type: string } }>;
    };
    assert.equal(manifest.$schema, "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json");
    assert.equal(manifest.name, "io.github.ring0run/mcp-server");
    assert.equal(pkg.mcpName, manifest.name, "package.json mcpName must match server.json name");
    assert.ok(pkg.files?.includes("server.json"), "package.json files must include server.json");
    assert.ok(manifest.description.length > 0 && manifest.description.length <= 100, "description must fit MCP Registry 100-char limit");
    assert.equal(manifest.version, pkg.version, "server.json version must match package.json version");
    assert.ok(
      manifest.remotes?.some((r) => r.type === "streamable-http" && r.url === "https://api.ring0.run/mcp"),
      "server.json must declare hosted streamable-http remote endpoint",
    );
    assert.ok(
      manifest.packages?.some(
        (p) =>
          p.registryType === "npm" &&
          p.identifier === pkg.name &&
          p.version === pkg.version &&
          p.transport.type === "stdio",
      ),
      "server.json must declare npm stdio package matching package.json",
    );
  });

  it("supports --sandbox / sandbox pinning, core toolset preset, safety hints, and [redacted] output scrubbing", async () => {
    // 1. Verify safety hints and secrets schema in tools.json
    const fullServer = new Ring0McpServer({ apiUrl: mock.baseUrl, apiKey: VALID_KEY });
    const fullList = (await fullServer.handleMessage({
      jsonrpc: "2.0",
      id: "hints-1",
      method: "tools/list",
    })) as { result: { tools: Array<{ name: string; annotations?: Record<string, boolean>; inputSchema?: { properties?: Record<string, unknown>; required?: string[] } }> } };
    const byName = new Map(fullList.result.tools.map((t) => [t.name, t]));
    assert.equal(byName.get("ring0_create_sandbox")?.annotations?.destructiveHint, true);
    assert.equal(byName.get("ring0_create_sandbox")?.annotations?.openWorldHint, true);
    assert.ok(byName.get("ring0_create_sandbox")?.inputSchema?.properties?.secrets);
    assert.equal(byName.get("ring0_write_file")?.annotations?.destructiveHint, true);
    assert.equal(byName.get("ring0_create_preview_token")?.annotations?.openWorldHint, true);

    // 2. Core toolset preset exposes crisp 16-tool workflow set and blocks out-of-preset tools
    const coreServer = new Ring0McpServer({
      apiUrl: mock.baseUrl,
      apiKey: VALID_KEY,
      toolsets: ["core"],
    });
    const coreList = (await coreServer.handleMessage({
      jsonrpc: "2.0",
      id: "core-list",
      method: "tools/list",
    })) as { result: { tools: Array<{ name: string }> } };
    assert.equal(coreList.result.tools.length, CORE_TOOLSET_TOOLS.size);
    const coreNames = new Set(coreList.result.tools.map((t) => t.name));
    assert.ok(coreNames.has("ring0_create_sandbox"));
    assert.ok(coreNames.has("ring0_exec"));
    assert.ok(coreNames.has("ring0_read_run_output"));
    assert.ok(coreNames.has("ring0_list_approvals"));
    assert.ok(coreNames.has("ring0_list_secrets"));
    assert.ok(!coreNames.has("ring0_create_api_key"));
    const coreBlocked = (await coreServer.handleMessage({
      jsonrpc: "2.0",
      id: "core-block",
      method: "tools/call",
      params: { name: "ring0_list_api_keys", arguments: {} },
    })) as { error?: { code: number; message: string } };
    assert.equal(coreBlocked.error?.code, -32602);

    // 3. Single-sandbox pinning filters tools/list, makes sandbox_id optional, auto-injects it,
    //    and fails closed (-32602) on mismatched sandbox_id or out-of-scope tools.
    const createdResp = (await fullServer.handleMessage({
      jsonrpc: "2.0",
      id: "pin-create",
      method: "tools/call",
      params: { name: "ring0_create_sandbox", arguments: { name: "pin-target" } },
    })) as { result: { content: Array<{ text: string }> } };
    const createdSbx = JSON.parse(createdResp.result.content[0].text) as { id: string };

    const pinnedServer = new Ring0McpServer({
      apiUrl: mock.baseUrl,
      apiKey: VALID_KEY,
      sandbox: createdSbx.id,
    });
    const pinList = (await pinnedServer.handleMessage({
      jsonrpc: "2.0",
      id: "pin-list",
      method: "tools/list",
    })) as { result: { tools: Array<{ name: string; inputSchema: { required?: string[] } }> } };
    const pinNames = new Set(pinList.result.tools.map((t) => t.name));
    assert.ok(pinNames.has("ring0_exec"));
    assert.ok(pinNames.has("ring0_read_file"));
    assert.ok(pinNames.has("ring0_write_file"));
    assert.ok(pinNames.has("ring0_create_preview_token"));
    assert.ok(pinNames.has("ring0_rewind_sandbox"));
    assert.ok(pinNames.has("ring0_get_keep_awake"));
    assert.ok(!pinNames.has("ring0_set_keep_awake"));
    assert.ok(pinNames.has("ring0_release_keep_awake"));
    assert.ok(pinNames.has("ring0_get_sandbox_timeline"));
    assert.ok(pinNames.has("ring0_wait_run"));
    assert.ok(pinNames.has("ring0_sandbox_right_sizing"));
    assert.ok(pinNames.has("ring0_list_preview_ports"));
    assert.ok(pinNames.has("ring0_sandbox_usage"));
    assert.ok(pinNames.has("ring0_mint_sandbox_oidc_token"));
    assert.ok(!pinNames.has("ring0_create_sandbox"));
    assert.ok(!pinNames.has("ring0_get_or_create_named_sandbox"));
    assert.ok(!pinNames.has("ring0_get_named_sandbox"));
    assert.ok(!pinNames.has("ring0_destroy_sandbox"));
    assert.ok(!pinNames.has("ring0_fork"));
    assert.ok(!pinNames.has("ring0_list_api_keys"));
    assert.ok(!pinNames.has("ring0_attenuate_api_key"));
    assert.ok(!pinNames.has("ring0_update_network_policy"));
    assert.ok(!pinNames.has("ring0_set_preview_ports"));
    assert.ok(!pinNames.has("ring0_test_upstream_proxy"));
    assert.ok(!pinNames.has("ring0_get_otel_config"));
    assert.ok(!pinNames.has("ring0_debug_gha_job"));
    assert.ok(!pinNames.has("ring0_gha_job_right_sizing"));
    assert.ok(!pinNames.has("ring0_billing_usage"));
    assert.ok(!pinNames.has("ring0_list_oidc_trust_bindings"));
    assert.ok(!pinNames.has("ring0_docs_ask"));
    const execDef = pinList.result.tools.find((t) => t.name === "ring0_exec");
    assert.ok(!execDef?.inputSchema.required?.includes("sandbox_id"));
    const getKeepAwakeDef = pinList.result.tools.find((t) => t.name === "ring0_get_keep_awake");
    assert.ok(!getKeepAwakeDef?.inputSchema.required?.includes("sandbox_id"));
    const timelineDef = pinList.result.tools.find((t) => t.name === "ring0_get_sandbox_timeline");
    assert.ok(!timelineDef?.inputSchema.required?.includes("sandbox_id"));

    // Auto-injects pinned sandbox_id when omitted.
    const pinExecOk = (await pinnedServer.handleMessage({
      jsonrpc: "2.0",
      id: "pin-exec-ok",
      method: "tools/call",
      params: { name: "ring0_exec", arguments: { cmd: "echo ok" } },
    })) as { result?: { isError: boolean; content: Array<{ text: string }> }; error?: unknown };
    assert.equal(pinExecOk.error, undefined);
    assert.equal(pinExecOk.result?.isError, false);

    // Rejects mismatched sandbox_id with -32602.
    const pinMismatch = (await pinnedServer.handleMessage({
      jsonrpc: "2.0",
      id: "pin-mismatch",
      method: "tools/call",
      params: {
        name: "ring0_exec",
        arguments: { sandbox_id: "sbx-other-999", cmd: "echo escape" },
      },
    })) as { error?: { code: number; message: string } };
    assert.equal(pinMismatch.error?.code, -32602);
    assert.match(pinMismatch.error?.message ?? "", new RegExp(createdSbx.id));

    // Rejects out-of-scope org/fleet tool with -32602.
    const pinOutOfScope = (await pinnedServer.handleMessage({
      jsonrpc: "2.0",
      id: "pin-oos",
      method: "tools/call",
      params: { name: "ring0_create_sandbox", arguments: {} },
    })) as { error?: { code: number; message: string } };
    assert.equal(pinOutOfScope.error?.code, -32602);

    // Rejects rewind fork_name branching when pinned.
    const pinRewindFork = (await pinnedServer.handleMessage({
      jsonrpc: "2.0",
      id: "pin-rewind-fork",
      method: "tools/call",
      params: { name: "ring0_rewind_sandbox", arguments: { steps: 1, fork_name: "escape-branch" } },
    })) as { error?: { code: number; message: string } };
    assert.equal(pinRewindFork.error?.code, -32602);

    // 4. Verify [redacted] scrubbing on bearer token + sensitive keys while preserving minting tools.
    const scrubbed = scrubMcpOutputValue(
      {
        stdout: `bearer leaked ${VALID_KEY} here`,
        headers: {
          Authorization: "Bearer sk-upstream",
          Cookie: "sid=123",
          "Set-Cookie": "sid=456",
          "X-Keep": "ok",
        },
        nested: {
          jwt: "eyJ.a.b",
          dsn: "postgres://u:p@h/db",
          otp: "111222",
          totp: "333444",
          password: "secret-password",
          private_key: "PEM-KEY",
        },
      },
      VALID_KEY,
      true,
    ) as Record<string, any>;
    assert.equal(scrubbed.stdout, "bearer leaked [redacted] here");
    assert.equal(scrubbed.headers.Authorization, "[redacted]");
    assert.equal(scrubbed.headers.Cookie, "[redacted]");
    assert.equal(scrubbed.headers["Set-Cookie"], "[redacted]");
    assert.equal(scrubbed.headers["X-Keep"], "ok");
    assert.equal(scrubbed.nested.jwt, "[redacted]");
    assert.equal(scrubbed.nested.dsn, "[redacted]");
    assert.equal(scrubbed.nested.otp, "[redacted]");
    assert.equal(scrubbed.nested.totp, "[redacted]");
    assert.equal(scrubbed.nested.password, "[redacted]");
    assert.equal(scrubbed.nested.private_key, "[redacted]");

    // Intentional token-minting tool preserves newly minted preview token cleanly.
    const previewRes = (await pinnedServer.handleMessage({
      jsonrpc: "2.0",
      id: "pin-preview",
      method: "tools/call",
      params: { name: "ring0_create_preview_token", arguments: { port: 3000 } },
    })) as { result: { isError: boolean; content: Array<{ text: string }> } };
    assert.equal(previewRes.result.isError, false);
    const previewPayload = JSON.parse(previewRes.result.content[0].text) as Record<string, unknown>;
    assert.ok(previewPayload.token && previewPayload.token !== "[redacted]");
  });

  it("exposes ephemeral boolean input on ring0_create_sandbox and ring0_fork", () => {
    const raw = JSON.parse(
      fs.readFileSync(path.join(PKG_ROOT, "src", "tools.json"), "utf8"),
    ) as {
      tools: Array<{
        name: string;
        inputSchema?: { properties?: Record<string, { type?: string }> };
      }>;
    };
    const createTool = raw.tools.find((t) => t.name === "ring0_create_sandbox");
    const forkTool = raw.tools.find((t) => t.name === "ring0_fork");
    assert.equal(createTool?.inputSchema?.properties?.ephemeral?.type, "boolean");
    assert.equal(forkTool?.inputSchema?.properties?.ephemeral?.type, "boolean");
  });

  it("strips and rejects network_policy overrides on derived-VM and snapshot tools under ambient CLI credentials", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ring0-mcp-derived-policy-"));
    const credPath = path.join(tmpDir, "credentials.json");
    fs.writeFileSync(
      credPath,
      JSON.stringify({
        version: 1,
        profiles: {
          [mock.baseUrl]: { api_key: VALID_KEY },
        },
      }),
    );

    const prevConfigDir = process.env.RING0_CONFIG_DIR;
    const prevApiKey = process.env.RING0_API_KEY;
    const prevApiUrl = process.env.RING0_API_URL;
    const prevAllowAdmin = process.env.RING0_MCP_ALLOW_ADMIN_TOOLS;
    try {
      process.env.RING0_CONFIG_DIR = tmpDir;
      process.env.RING0_API_KEY = "";
      process.env.RING0_API_URL = "";
      delete process.env.RING0_MCP_ALLOW_ADMIN_TOOLS;

      const guarded = new Ring0McpServer({});
      assert.equal(guarded.usedFallbackCredentials, true);
      assert.equal(guarded.allowAdminTools, false);

      // 1. Advertised schemas in tools/list omit restricted policy args
      const listResp = await guarded.handleMessage({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/list",
        params: {},
      });
      const listed = (
        listResp?.result as {
          tools: Array<{ name: string; inputSchema: { properties: Record<string, unknown> } }>;
        }
      ).tools;
      for (const [toolName, blockedArgs] of Object.entries(RESTRICTED_DERIVED_VM_POLICY_ARGS)) {
        const def = listed.find((t) => t.name === toolName);
        assert.ok(def, `agent tool ${toolName} must remain listed`);
        for (const arg of blockedArgs) {
          assert.equal(
            arg in def.inputSchema.properties,
            false,
            `${toolName} must omit '${arg}' from advertised schema under ambient CLI credentials`,
          );
        }
      }

      const createdResp = await guarded.handleMessage({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "ring0_create_sandbox", arguments: { name: "locked-parent" } },
      });
      const createdRes = createdResp?.result as { isError: boolean; content: Array<{ text: string }> };
      assert.equal(createdRes.isError, false);
      const sbxId = (JSON.parse(createdRes.content[0].text) as { id: string }).id;

      // 2. Policy override attempts on derived-VM and snapshot tools are rejected
      for (const [reqId, toolName, toolArgs] of [
        [
          10,
          "ring0_fork",
          { sandbox_id: sbxId, name: "escape-fork", network_policy: { outbound: "open" } },
        ],
        [
          11,
          "ring0_start_race",
          { sandbox_id: sbxId, count: 2, network_policy: { outbound: "open" } },
        ],
        [
          12,
          "ring0_start_race",
          { sandbox_id: sbxId, count: 2, budgets: [] },
        ],
        [
          13,
          "ring0_rewind_sandbox",
          { sandbox_id: sbxId, fork_name: "escape-branch", network_policy: { outbound: "open" } },
        ],
        [
          14,
          "ring0_debug_fork_receipt",
          { receipt_id: "rcpt-1", network_policy: { outbound: "open" } },
        ],
        [
          15,
          "ring0_debug_gha_job",
          { job_id: "ghj_mcp1", network_policy: { outbound: "open" } },
        ],
        [
          16,
          "ring0_create_sandbox",
          { name: "snap-escape", from_snapshot: "snap-1", network_policy: { outbound: "open" } },
        ],
        [
          17,
          "ring0_get_or_create_named_sandbox",
          { name: "snap-named-escape", from_snapshot: "snap-1", network_policy: { outbound: "open" } },
        ],
        [
          18,
          "ring0_create_eval",
          { name: "snap-eval", tasks: [], from_snapshot: "snap-1", network_policy: { outbound: "open" } },
        ],
        [
          19,
          "ring0_start_race",
          { sandbox_id: sbxId, count: 2, max_llm_spend_usd: 100 },
        ],
        [
          21,
          "ring0_create_sandbox",
          { name: "snap-env-escape", from_snapshot: "snap-1", environment: "open-env" },
        ],
        [
          22,
          "ring0_get_or_create_named_sandbox",
          { name: "snap-named-env-escape", from_snapshot: "snap-1", environment: "open-env" },
        ],
        [
          23,
          "ring0_create_sandbox",
          { name: "snap-spend-escape", from_snapshot: "snap-1", max_llm_spend_usd: 50 },
        ],
        [
          24,
          "ring0_get_or_create_named_sandbox",
          { name: "snap-named-spend-escape", from_snapshot: "snap-1", max_llm_spend_usd: 50 },
        ],
        [
          25,
          "ring0_create_eval",
          { name: "snap-eval-spend", tasks: [], from_snapshot: "snap-1", max_llm_spend_usd: 50 },
        ],
      ] as const) {
        const resp = await guarded.handleMessage({
          jsonrpc: "2.0",
          id: reqId,
          method: "tools/call",
          params: { name: toolName, arguments: toolArgs },
        });
        const res = resp?.result as { isError: boolean; content: Array<{ text: string }> };
        assert.equal(res.isError, true, `${toolName} with policy override must be rejected`);
        const parsed = JSON.parse(res.content[0].text) as { error: string; argument?: string };
        assert.equal(parsed.error, "operator_tool_restricted");
        assert.ok(parsed.argument);
      }

      // 3. Forking WITHOUT network_policy still works and inherits parent policy
      const cleanForkResp = await guarded.handleMessage({
        jsonrpc: "2.0",
        id: 20,
        method: "tools/call",
        params: { name: "ring0_fork", arguments: { sandbox_id: sbxId, name: "safe-child" } },
      });
      const cleanForkRes = cleanForkResp?.result as { isError: boolean; content: Array<{ text: string }> };
      assert.equal(cleanForkRes.isError, false);
      assert.equal((JSON.parse(cleanForkRes.content[0].text) as { name: string }).name, "safe-child");

      // 4. Opting in with allowAdminTools: true restores network_policy on ring0_fork
      const adminServer = new Ring0McpServer({ allowAdminTools: true });
      const adminForkDef = adminServer.activeTools.find((t) => t.name === "ring0_fork");
      assert.equal("network_policy" in (adminForkDef?.inputSchema.properties ?? {}), true);
    } finally {
      if (prevConfigDir === undefined) delete process.env.RING0_CONFIG_DIR;
      else process.env.RING0_CONFIG_DIR = prevConfigDir;
      if (prevApiKey === undefined) delete process.env.RING0_API_KEY;
      else process.env.RING0_API_KEY = prevApiKey;
      if (prevApiUrl === undefined) delete process.env.RING0_API_URL;
      else process.env.RING0_API_URL = prevApiUrl;
      if (prevAllowAdmin === undefined) delete process.env.RING0_MCP_ALLOW_ADMIN_TOOLS;
      else process.env.RING0_MCP_ALLOW_ADMIN_TOOLS = prevAllowAdmin;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("applies SDK-aligned long-running timeouts and disables timeout for sse_collect when timeout_secs is omitted", async () => {
    assert.equal(
      resolveToolTimeoutMs({ name: "ring0_create_sandbox", http: { responseMode: "json" } }, {}, 60_000),
      120_000,
    );
    assert.equal(
      resolveToolTimeoutMs({ name: "ring0_create_snapshot", http: { responseMode: "json" } }, {}, 60_000),
      300_000,
    );
    assert.equal(
      resolveToolTimeoutMs({ name: "ring0_start_race", http: { responseMode: "json" } }, {}, 60_000),
      180_000,
    );
    assert.equal(
      resolveToolTimeoutMs({ name: "ring0_exec", http: { responseMode: "json" } }, {}, 60_000),
      75_000,
    );
    assert.equal(
      resolveToolTimeoutMs(
        { name: "ring0_exec", http: { responseMode: "json" } },
        { timeout_secs: 300 },
        60_000,
      ),
      315_000,
    );
    assert.equal(
      resolveToolTimeoutMs({ name: "ring0_prompt_sandbox", http: { responseMode: "sse_collect" } }, {}, 60_000),
      0,
    );
    assert.equal(
      resolveToolTimeoutMs(
        { name: "ring0_prompt_sandbox", http: { responseMode: "sse_collect" } },
        { timeout_secs: 90 },
        60_000,
      ),
      105_000,
    );
    assert.ok(TOOL_DEFAULT_TIMEOUT_MS.ring0_build_template >= 240_000);
    assert.ok(TOOL_DEFAULT_TIMEOUT_MS.ring0_create_eval >= 180_000);

    // End-to-end spy verifying Ring0McpServer passes the computed timeoutMs to client.rawRequest
    const recordedTimeouts: Array<{ path: string; timeoutMs: number | undefined }> = [];
    const fakeClient = {
      apiUrl: "https://api.ring0.test",
      apiKey: VALID_KEY,
      timeoutMs: 60_000,
      rawRequest: async (_method: string, apiPath: string, opts?: { timeoutMs?: number }) => {
        recordedTimeouts.push({ path: apiPath, timeoutMs: opts?.timeoutMs });
        if (apiPath.endsWith("/prompt")) {
          return new Response(
            'event: stdout\ndata: {"data":"hi","exit_code":0,"done":false,"duration_ms":10,"thread_id":"thr-1"}\n\n' +
              'event: exit\ndata: {"data":"","exit_code":0,"done":true,"duration_ms":12}\n\n',
            {
              status: 200,
              headers: { "content-type": "text/event-stream" },
            },
          );
        }
        return { ok: true, id: "sbx-timeout-1" };
      },
    } as any;

    const server = new Ring0McpServer({ client: fakeClient });
    await server.handleMessage({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "ring0_create_sandbox", arguments: { name: "long-create" } },
    });
    await server.handleMessage({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "ring0_exec", arguments: { sandbox_id: "sbx-1", cmd: "sleep 1" } },
    });
    await server.handleMessage({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "ring0_create_snapshot", arguments: { sandbox_id: "sbx-1" } },
    });
    await server.handleMessage({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "ring0_prompt_sandbox", arguments: { sandbox_id: "sbx-1", prompt: "hello" } },
    });

    assert.deepEqual(recordedTimeouts, [
      { path: "/sandboxes", timeoutMs: 120_000 },
      { path: "/sandboxes/sbx-1/commands", timeoutMs: 75_000 },
      { path: "/sandboxes/sbx-1/snapshots", timeoutMs: 300_000 },
      { path: "/sandboxes/sbx-1/prompt", timeoutMs: 0 },
    ]);
  });

  it("preserves JSON Schema objects with sensitive property names during output scrubbing and get_procedure round-trip", async () => {
    const procedurePayload = {
      id: "proc-auth-1",
      name: "rotate-db-user",
      input_schema: {
        type: "object",
        properties: {
          username: { type: "string" },
          password: { type: "string", minLength: 16, description: "New database password" },
          dsn: { type: "string", format: "uri" },
          totp: { type: "string", pattern: "^[0-9]{6}$" },
        },
        required: ["username", "password"],
      },
      output_schema: {
        type: "object",
        properties: {
          private_key: { type: "string" },
          authorization: { type: "object", properties: { token_type: { type: "string" } } },
        },
      },
      metadata: {
        password: { type: "string", nested_secret_hint: `leaked ${VALID_KEY}` },
        otp: "998877",
      },
    };

    const scrubbed = scrubMcpOutputValue(procedurePayload, VALID_KEY, true) as Record<string, any>;
    assert.deepEqual(scrubbed.input_schema, procedurePayload.input_schema);
    assert.deepEqual(scrubbed.output_schema, procedurePayload.output_schema);
    assert.deepEqual(scrubbed.metadata.password, {
      type: "string",
      nested_secret_hint: "leaked [redacted]",
    });
    assert.equal(scrubbed.metadata.otp, "[redacted]");

    const fakeClient = {
      apiKey: VALID_KEY,
      timeoutMs: 60_000,
      rawRequest: async () => procedurePayload,
    } as any;
    const srv = new Ring0McpServer({ client: fakeClient });
    const resp = await srv.handleMessage({
      jsonrpc: "2.0",
      id: "proc-rt-1",
      method: "tools/call",
      params: { name: "get_procedure", arguments: { procedure_id: "proc-auth-1" } },
    });
    const res = resp?.result as { isError: boolean; content: Array<{ text: string }> };
    assert.equal(res.isError, false);
    const returned = JSON.parse(res.content[0].text) as Record<string, any>;
    assert.deepEqual(returned.input_schema.properties.password, {
      type: "string",
      minLength: 16,
      description: "New database password",
    });
  });

  it("parseCliArgs accepts --flag value and --flag=value and fails closed on unknown, missing, or empty flags", () => {
    const spaceForm = parseCliArgs([
      "--sandbox",
      "sbx-demo",
      "--toolsets",
      "core,files",
      "--api-key",
      "r0_key",
      "--allow-admin-tools",
    ]);
    assert.equal(spaceForm.help, false);
    assert.equal(spaceForm.options.sandbox, "sbx-demo");
    assert.deepEqual(spaceForm.options.toolsets, ["core", "files"]);
    assert.equal(spaceForm.options.apiKey, "r0_key");
    assert.equal(spaceForm.options.allowAdminTools, true);

    const eqForm = parseCliArgs([
      "--sandbox=sbx-eq",
      "--toolsets=core",
      "--api-url=https://api.ring0.run",
      "--edge-url=https://on.ring0.run",
    ]);
    assert.equal(eqForm.options.sandbox, "sbx-eq");
    assert.deepEqual(eqForm.options.toolsets, ["core"]);
    assert.equal(eqForm.options.apiUrl, "https://api.ring0.run");
    assert.equal(eqForm.options.edgeUrl, "https://on.ring0.run");

    const invalidCases: string[][] = [
      ["--sandbox"],
      ["--sandbox="],
      ["--sandbox", ""],
      ["--sandbox", "   "],
      ["--sandbox", "--toolsets", "core"],
      ["--toolsets"],
      ["--toolsets="],
      ["--toolsets", ""],
      ["--toolsets", " , "],
      ["--api-key="],
      ["--unknown-flag"],
      ["--sandbx=sbx-typo"],
      ["stray-positional"],
    ];
    for (const argv of invalidCases) {
      assert.throws(() => parseCliArgs(argv), `expected parseCliArgs(${JSON.stringify(argv)}) to throw`);
    }

    for (const badArgv of [["--sandbox="], ["--toolsets="], ["--unknown-flag"]]) {
      const proc = spawnSync(process.execPath, [BIN_PATH, ...badArgv], { encoding: "utf8" });
      assert.notEqual(proc.status, 0, `CLI should exit non-zero for ${JSON.stringify(badArgv)}`);
    }
  });

  it("blocks booting or recovering from a deleted source sandbox snapshot under ambient CLI credentials", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ring0-mcp-snap-guard-"));
    const prevConfigDir = process.env.RING0_CONFIG_DIR;
    const prevApiKey = process.env.RING0_API_KEY;
    const prevApiUrl = process.env.RING0_API_URL;
    const prevAllowAdmin = process.env.RING0_MCP_ALLOW_ADMIN_TOOLS;

    const liveSandboxes = new Map<string, Record<string, unknown>>([
      ["sbx-live", { id: "sbx-live", name: "live-parent", state: "running" }],
    ]);
    const snapshots = [
      {
        snapshot_id: "ring0/user-snapshots/sbx-live@manual",
        org_id: "org-1",
        sandbox_id: "sbx-live",
        label: "manual",
      },
      {
        snapshot_id: "ring0/user-snapshots/sbx-gone@manual",
        org_id: "org-1",
        sandbox_id: "sbx-gone",
        label: "manual",
      },
      {
        snapshot_id: "ring0/user-snapshots/sbx-orphan@manual",
        org_id: "org-1",
        sandbox_id: "",
        label: "manual",
      },
    ];
    const mutationsSeen: Array<{ method: string; path: string; body: Record<string, unknown> }> = [];

    const snapServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const bodyText = Buffer.concat(chunks).toString("utf8");
        const body = bodyText ? (JSON.parse(bodyText) as Record<string, unknown>) : {};
        const method = req.method ?? "GET";
        const pathname = new URL(req.url ?? "/", "http://127.0.0.1").pathname;
        const send = (status: number, data: unknown) => {
          const str = JSON.stringify(data);
          res.writeHead(status, {
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(str),
          });
          res.end(str);
        };

        if (method === "GET" && pathname === "/api/v1/snapshots") {
          send(200, snapshots);
          return;
        }
        const sbxMatch = pathname.match(/^\/api\/v1\/sandboxes\/([^/]+)$/);
        if (method === "GET" && sbxMatch) {
          const found = liveSandboxes.get(decodeURIComponent(sbxMatch[1]));
          if (!found) {
            send(404, { error: "not_found", message: "sandbox not found" });
            return;
          }
          send(200, found);
          return;
        }
        if (method === "DELETE" && sbxMatch) {
          liveSandboxes.delete(decodeURIComponent(sbxMatch[1]));
          res.writeHead(204);
          res.end();
          return;
        }
        mutationsSeen.push({ method, path: pathname, body });
        if (method === "POST" && pathname === "/api/v1/sandboxes") {
          send(201, { id: "sbx-from-live-snap", state: "running" });
          return;
        }
        if (method === "PUT" && pathname.startsWith("/api/v1/sandboxes/named/")) {
          send(201, { sandbox: { id: "sbx-named-snap", state: "running" }, created: true, woken: false });
          return;
        }
        if (method === "POST" && pathname === "/api/v1/evals") {
          send(201, { eval: { id: "eval-snap-1", status: "running" } });
          return;
        }
        if (method === "POST" && pathname === "/api/v1/stacks") {
          send(201, { id: "stack-snap-1", status: "running" });
          return;
        }
        if (method === "POST" && pathname.endsWith("/recover")) {
          send(201, { id: "sbx-recovered", state: "running" });
          return;
        }
        send(404, { error: "not_found", message: `unhandled ${method} ${pathname}` });
      });
    });

    await new Promise<void>((resolve) => snapServer.listen(0, "127.0.0.1", () => resolve()));
    const snapBaseUrl = `http://127.0.0.1:${(snapServer.address() as AddressInfo).port}`;

    try {
      fs.writeFileSync(
        path.join(tmpDir, "credentials.json"),
        JSON.stringify({
          version: 1,
          profiles: { [snapBaseUrl]: { api_key: VALID_KEY } },
        }),
      );
      process.env.RING0_CONFIG_DIR = tmpDir;
      process.env.RING0_API_KEY = "";
      process.env.RING0_API_URL = "";
      delete process.env.RING0_MCP_ALLOW_ADMIN_TOOLS;

      const guarded = new Ring0McpServer({});
      assert.equal(guarded.usedFallbackCredentials, true);

      // 1. Deleted source sandbox snapshot is blocked across create, named create, eval, stack, and recover
      for (const [reqId, toolName, toolArgs] of [
        [1, "ring0_create_sandbox", { name: "bypass-1", from_snapshot: "ring0/user-snapshots/sbx-gone@manual" }],
        [2, "ring0_get_or_create_named_sandbox", { name: "bypass-2", from_snapshot: "ring0/user-snapshots/sbx-gone@manual" }],
        [3, "ring0_create_eval", { name: "bypass-3", tasks: [{ command: "id" }], from_snapshot: "ring0/user-snapshots/sbx-gone@manual" }],
        [4, "ring0_create_stack", { name: "bypass-4", services: [{ name: "svc", from_snapshot: "ring0/user-snapshots/sbx-gone@manual" }] }],
        [5, "ring0_recover_sandbox", { sandbox_id: "sbx-gone", snapshot_id: "ring0/user-snapshots/sbx-gone@manual" }],
        // Unattributed/orphaned snapshot (empty sandbox_id after deletion) is also blocked
        [6, "ring0_create_sandbox", { name: "bypass-orphan", from_snapshot: "ring0/user-snapshots/sbx-orphan@manual" }],
        // Unknown snapshot fails closed
        [7, "ring0_create_sandbox", { name: "bypass-unknown", from_snapshot: "ring0/user-snapshots/unknown@manual" }],
      ] as const) {
        const resp = await guarded.handleMessage({
          jsonrpc: "2.0",
          id: reqId,
          method: "tools/call",
          params: { name: toolName, arguments: toolArgs },
        });
        const res = resp?.result as { isError: boolean; content: Array<{ text: string }> };
        assert.equal(res.isError, true, `${toolName} must block deleted/unverified snapshot source`);
        const parsed = JSON.parse(res.content[0].text) as { error: string; argument?: string };
        assert.equal(parsed.error, "operator_tool_restricted");
        assert.ok(parsed.argument);
      }
      assert.equal(mutationsSeen.length, 0, "blocked snapshot boots must never hit mutating endpoints");

      // 2. Snapshot whose source sandbox is STILL active succeeds without policy override
      const okCreate = await guarded.handleMessage({
        jsonrpc: "2.0",
        id: 20,
        method: "tools/call",
        params: {
          name: "ring0_create_sandbox",
          arguments: { name: "child-from-live", from_snapshot: "ring0/user-snapshots/sbx-live@manual" },
        },
      });
      assert.equal((okCreate?.result as { isError: boolean }).isError, false);

      const okRecover = await guarded.handleMessage({
        jsonrpc: "2.0",
        id: 21,
        method: "tools/call",
        params: {
          name: "ring0_recover_sandbox",
          arguments: { sandbox_id: "sbx-live", snapshot_id: "ring0/user-snapshots/sbx-live@manual" },
        },
      });
      assert.equal((okRecover?.result as { isError: boolean }).isError, false);

      // 3. Once the source sandbox is destroyed, booting or recovering from its snapshot is immediately blocked
      await guarded.handleMessage({
        jsonrpc: "2.0",
        id: 22,
        method: "tools/call",
        params: { name: "ring0_destroy_sandbox", arguments: { sandbox_id: "sbx-live" } },
      });
      const afterDestroy = await guarded.handleMessage({
        jsonrpc: "2.0",
        id: 23,
        method: "tools/call",
        params: {
          name: "ring0_create_sandbox",
          arguments: { name: "post-destroy-bypass", from_snapshot: "ring0/user-snapshots/sbx-live@manual" },
        },
      });
      const afterDestroyRes = afterDestroy?.result as { isError: boolean; content: Array<{ text: string }> };
      assert.equal(afterDestroyRes.isError, true);
      assert.equal(JSON.parse(afterDestroyRes.content[0].text).error, "operator_tool_restricted");

      // 4. Explicit allowAdminTools: true permits recovering a deleted sandbox's snapshot
      const adminServer = new Ring0McpServer({ allowAdminTools: true });
      const adminRecover = await adminServer.handleMessage({
        jsonrpc: "2.0",
        id: 24,
        method: "tools/call",
        params: {
          name: "ring0_recover_sandbox",
          arguments: { sandbox_id: "sbx-gone", snapshot_id: "ring0/user-snapshots/sbx-gone@manual" },
        },
      });
      assert.equal((adminRecover?.result as { isError: boolean }).isError, false);
    } finally {
      if (prevConfigDir === undefined) delete process.env.RING0_CONFIG_DIR;
      else process.env.RING0_CONFIG_DIR = prevConfigDir;
      if (prevApiKey === undefined) delete process.env.RING0_API_KEY;
      else process.env.RING0_API_KEY = prevApiKey;
      if (prevApiUrl === undefined) delete process.env.RING0_API_URL;
      else process.env.RING0_API_URL = prevApiUrl;
      if (prevAllowAdmin === undefined) delete process.env.RING0_MCP_ALLOW_ADMIN_TOOLS;
      else process.env.RING0_MCP_ALLOW_ADMIN_TOOLS = prevAllowAdmin;
      await new Promise<void>((resolve) => snapServer.close(() => resolve()));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("blocks compute cost cap and lifecycle limit relaxation under ambient credentials and prevents pinned sandbox destruction", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ring0-mcp-limits-pin-"));
    const prevConfigDir = process.env.RING0_CONFIG_DIR;
    const prevApiKey = process.env.RING0_API_KEY;
    const prevApiUrl = process.env.RING0_API_URL;
    const prevAllowAdmin = process.env.RING0_MCP_ALLOW_ADMIN_TOOLS;

    const patchCalls: Array<{ id: string; body: Record<string, unknown> }> = [];
    const hibernateCalls: Array<{ id: string; body: Record<string, unknown> }> = [];
    const stopCalls: Array<{ id: string; body: Record<string, unknown> }> = [];
    const keepAwakeCalls: Array<{ id: string; body: Record<string, unknown> }> = [];
    const sandboxesById = new Map<string, Record<string, unknown>>([
      ["sbx-persist", { id: "sbx-persist", name: "persist", state: "running", ephemeral: false }],
      ["sbx-ephem", { id: "sbx-ephem", name: "ephem", state: "running", ephemeral: true }],
    ]);

    const limitServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const bodyText = Buffer.concat(chunks).toString("utf8");
        const body = bodyText ? (JSON.parse(bodyText) as Record<string, unknown>) : {};
        const method = req.method ?? "GET";
        const pathname = new URL(req.url ?? "/", "http://127.0.0.1").pathname;
        const send = (status: number, data: unknown) => {
          const str = JSON.stringify(data);
          res.writeHead(status, {
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(str),
          });
          res.end(str);
        };

        const m = pathname.match(/^\/api\/v1\/sandboxes\/([^/]+)(?:\/(.*))?$/);
        if (m) {
          const [, id, rest = ""] = m;
          const sbx = sandboxesById.get(id);
          if (!sbx) {
            send(404, { error: "not_found", message: "sandbox not found" });
            return;
          }
          if (method === "GET" && rest === "") {
            send(200, sbx);
            return;
          }
          if (method === "PATCH" && rest === "") {
            patchCalls.push({ id, body });
            send(200, { ...sbx, ...body });
            return;
          }
          if (method === "POST" && rest === "hibernate") {
            hibernateCalls.push({ id, body });
            send(200, { sandbox: { ...sbx, state: "hibernated" }, snapshot_id: "snap-h1" });
            return;
          }
          if (method === "POST" && rest === "stop") {
            stopCalls.push({ id, body });
            send(200, { sandbox: { ...sbx, state: "stopped" }, snapshot_id: "", destroyed: Boolean(sbx.ephemeral) });
            return;
          }
          if (method === "POST" && rest === "keep-awake") {
            keepAwakeCalls.push({ id, body });
            send(200, { sandbox_id: id, active: true, remaining_secs: body.duration_secs ?? 3600 });
            return;
          }
        }
        send(404, { error: "not_found", message: `unhandled ${method} ${pathname}` });
      });
    });

    await new Promise<void>((resolve) => limitServer.listen(0, "127.0.0.1", () => resolve()));
    const limitBaseUrl = `http://127.0.0.1:${(limitServer.address() as AddressInfo).port}`;

    try {
      fs.writeFileSync(
        path.join(tmpDir, "credentials.json"),
        JSON.stringify({
          version: 1,
          profiles: { [limitBaseUrl]: { api_key: VALID_KEY } },
        }),
      );
      process.env.RING0_CONFIG_DIR = tmpDir;
      process.env.RING0_API_KEY = "";
      process.env.RING0_API_URL = "";
      delete process.env.RING0_MCP_ALLOW_ADMIN_TOOLS;

      // 1. Ambient CLI credentials reject cost-cap & lifecycle limit arguments on ring0_update_sandbox
      //    and block ring0_set_keep_awake so agents cannot loop 24h leases to bypass idle hibernation.
      const ambient = new Ring0McpServer({});
      const ambientUpdateDef = ambient.activeTools.find((t) => t.name === "ring0_update_sandbox");
      assert.ok(ambientUpdateDef);
      for (const arg of ["max_compute_cost_usd", "compute_cost_action", "hard_ttl_secs", "idle_hibernate_secs"]) {
        assert.equal(arg in ambientUpdateDef.inputSchema.properties, false, `ambient schema must omit ${arg}`);
      }
      assert.equal(
        ambient.activeTools.some((t) => t.name === "ring0_set_keep_awake"),
        false,
        "ambient mode must omit ring0_set_keep_awake from tools/list",
      );
      const ambientKeepAwakeBlocked = await ambient.handleMessage({
        jsonrpc: "2.0",
        id: 501,
        method: "tools/call",
        params: {
          name: "ring0_set_keep_awake",
          arguments: { sandbox_id: "sbx-persist", duration_secs: 86400 },
        },
      });
      const ambientKeepAwakeRes = ambientKeepAwakeBlocked?.result as {
        isError: boolean;
        content: Array<{ text: string }>;
      };
      assert.equal(ambientKeepAwakeRes.isError, true);
      assert.equal(JSON.parse(ambientKeepAwakeRes.content[0].text).error, "operator_tool_restricted");
      assert.equal(keepAwakeCalls.length, 0, "blocked ambient keep-awake must never call POST /keep-awake");

      for (const [reqId, badArgs, expectedArg] of [
        [1, { sandbox_id: "sbx-persist", max_compute_cost_usd: null }, "max_compute_cost_usd"],
        [2, { sandbox_id: "sbx-persist", max_compute_cost_usd: 500 }, "max_compute_cost_usd"],
        [3, { sandbox_id: "sbx-persist", compute_cost_action: "stop" }, "compute_cost_action"],
        [4, { sandbox_id: "sbx-persist", hard_ttl_secs: 0 }, "hard_ttl_secs"],
        [5, { sandbox_id: "sbx-persist", idle_hibernate_secs: 0 }, "idle_hibernate_secs"],
      ] as const) {
        const resp = await ambient.handleMessage({
          jsonrpc: "2.0",
          id: reqId,
          method: "tools/call",
          params: { name: "ring0_update_sandbox", arguments: badArgs },
        });
        const res = resp?.result as { isError: boolean; content: Array<{ text: string }> };
        assert.equal(res.isError, true, `ambient ring0_update_sandbox must reject ${expectedArg}`);
        const parsed = JSON.parse(res.content[0].text) as { error: string; argument?: string };
        assert.equal(parsed.error, "operator_tool_restricted");
        assert.equal(parsed.argument, expectedArg);
      }
      assert.equal(patchCalls.length, 0);

      // Safe metadata updates still succeed under ambient credentials
      const ambientRename = await ambient.handleMessage({
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: { name: "ring0_update_sandbox", arguments: { sandbox_id: "sbx-persist", name: "renamed-ok" } },
      });
      assert.equal((ambientRename?.result as { isError: boolean }).isError, false);
      assert.equal(patchCalls.length, 1);

      // Explicit API key (unpinned) CAN clear or set max_compute_cost_usd cleanly
      const explicitServer = new Ring0McpServer({ apiUrl: limitBaseUrl, apiKey: VALID_KEY });
      const clearCapResp = await explicitServer.handleMessage({
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: { name: "ring0_update_sandbox", arguments: { sandbox_id: "sbx-persist", max_compute_cost_usd: null } },
      });
      assert.equal((clearCapResp?.result as { isError: boolean }).isError, false);
      assert.equal(patchCalls.at(-1)?.body.max_compute_cost_usd, null);

      const setCapResp = await explicitServer.handleMessage({
        jsonrpc: "2.0",
        id: 8,
        method: "tools/call",
        params: { name: "ring0_update_sandbox", arguments: { sandbox_id: "sbx-persist", max_compute_cost_usd: 12.5 } },
      });
      assert.equal((setCapResp?.result as { isError: boolean }).isError, false);
      assert.equal(patchCalls.at(-1)?.body.max_compute_cost_usd, 12.5);

      const explicitKeepAwake = await explicitServer.handleMessage({
        jsonrpc: "2.0",
        id: 801,
        method: "tools/call",
        params: { name: "ring0_set_keep_awake", arguments: { sandbox_id: "sbx-persist", duration_secs: 3600 } },
      });
      assert.equal((explicitKeepAwake?.result as { isError: boolean }).isError, false);
      assert.equal(keepAwakeCalls.length, 1);

      // 2. Pinned sandbox mode (even with explicit API key) blocks cost caps, TTL/sleep limits,
      //    ttl_action='destroy', and ring0_set_keep_awake
      const pinnedPersist = new Ring0McpServer({
        apiUrl: limitBaseUrl,
        apiKey: VALID_KEY,
        sandbox: "sbx-persist",
      });
      assert.equal(
        pinnedPersist.activeTools.some((t) => t.name === "ring0_set_keep_awake"),
        false,
        "pinned sandbox mode must omit ring0_set_keep_awake from tools/list",
      );
      const pinnedKeepAwakeBlocked = await pinnedPersist.handleMessage({
        jsonrpc: "2.0",
        id: 802,
        method: "tools/call",
        params: { name: "ring0_set_keep_awake", arguments: { duration_secs: 86400 } },
      });
      assert.equal(pinnedKeepAwakeBlocked?.error?.code, -32602);
      assert.equal(keepAwakeCalls.length, 1, "blocked pinned keep-awake must never call POST /keep-awake");
      const pinnedUpdateDef = pinnedPersist.activeTools.find((t) => t.name === "ring0_update_sandbox");
      assert.ok(pinnedUpdateDef);
      for (const arg of PINNED_SANDBOX_RESTRICTED_ARGS.ring0_update_sandbox) {
        assert.equal(arg in pinnedUpdateDef.inputSchema.properties, false, `pinned schema must omit ${arg}`);
      }
      const ttlActionProp = pinnedUpdateDef.inputSchema.properties.ttl_action as { enum?: string[] };
      assert.deepEqual(ttlActionProp.enum, ["stop", "hibernate"]);

      const pinnedHibDef = pinnedPersist.activeTools.find((t) => t.name === "ring0_hibernate");
      assert.ok(pinnedHibDef);
      assert.equal("sleep_ttl_secs" in pinnedHibDef.inputSchema.properties, false);

      const patchesBeforePinned = patchCalls.length;
      for (const [reqId, badArgs] of [
        [10, { max_compute_cost_usd: null }],
        [11, { max_compute_cost_usd: 999 }],
        [12, { compute_cost_action: "stop" }],
        [13, { hard_ttl_secs: 0 }],
        [14, { hard_ttl_secs: 60 }],
        [15, { idle_hibernate_secs: 0 }],
        [16, { sleep_ttl_secs: 60 }],
        [17, { ttl_action: "destroy" }],
      ] as const) {
        const resp = await pinnedPersist.handleMessage({
          jsonrpc: "2.0",
          id: reqId,
          method: "tools/call",
          params: { name: "ring0_update_sandbox", arguments: badArgs },
        });
        assert.equal(resp?.error?.code, -32602, `pinned update must reject ${JSON.stringify(badArgs)}`);
      }
      assert.equal(patchCalls.length, patchesBeforePinned);

      // Pinned ring0_hibernate rejects sleep_ttl_secs but allows normal hibernation
      const pinnedHibBlocked = await pinnedPersist.handleMessage({
        jsonrpc: "2.0",
        id: 18,
        method: "tools/call",
        params: { name: "ring0_hibernate", arguments: { sleep_ttl_secs: 60 } },
      });
      assert.equal(pinnedHibBlocked?.error?.code, -32602);
      assert.equal(hibernateCalls.length, 0);

      const pinnedHibOk = await pinnedPersist.handleMessage({
        jsonrpc: "2.0",
        id: 19,
        method: "tools/call",
        params: { name: "ring0_hibernate", arguments: {} },
      });
      assert.equal(pinnedHibOk?.error, undefined);
      assert.equal((pinnedHibOk?.result as { isError: boolean }).isError, false);
      assert.equal(hibernateCalls.length, 1);

      // Pinned persistent sandbox allows ring0_stop_sandbox
      const pinnedStopPersistOk = await pinnedPersist.handleMessage({
        jsonrpc: "2.0",
        id: 20,
        method: "tools/call",
        params: { name: "ring0_stop_sandbox", arguments: {} },
      });
      assert.equal(pinnedStopPersistOk?.error, undefined);
      assert.equal((pinnedStopPersistOk?.result as { isError: boolean }).isError, false);
      assert.equal(stopCalls.length, 1);

      // 3. Pinned EPHEMERAL sandbox blocks ring0_stop_sandbox because stopping destroys it
      const pinnedEphem = new Ring0McpServer({
        apiUrl: limitBaseUrl,
        apiKey: VALID_KEY,
        sandbox: "sbx-ephem",
      });
      const pinnedStopEphemBlocked = await pinnedEphem.handleMessage({
        jsonrpc: "2.0",
        id: 21,
        method: "tools/call",
        params: { name: "ring0_stop_sandbox", arguments: {} },
      });
      assert.equal(pinnedStopEphemBlocked?.error?.code, -32602);
      assert.match(pinnedStopEphemBlocked?.error?.message ?? "", /ephemeral/i);
      assert.equal(stopCalls.length, 1, "blocked ephemeral stop must never call POST /stop");

      // Pinned unknown/unverifiable sandbox also fails closed on ring0_stop_sandbox
      const pinnedMissing = new Ring0McpServer({
        apiUrl: limitBaseUrl,
        apiKey: VALID_KEY,
        sandbox: "sbx-missing",
      });
      const pinnedStopMissing = await pinnedMissing.handleMessage({
        jsonrpc: "2.0",
        id: 22,
        method: "tools/call",
        params: { name: "ring0_stop_sandbox", arguments: {} },
      });
      assert.equal(pinnedStopMissing?.error?.code, -32602);
      assert.equal(stopCalls.length, 1);
    } finally {
      if (prevConfigDir === undefined) delete process.env.RING0_CONFIG_DIR;
      else process.env.RING0_CONFIG_DIR = prevConfigDir;
      if (prevApiKey === undefined) delete process.env.RING0_API_KEY;
      else process.env.RING0_API_KEY = prevApiKey;
      if (prevApiUrl === undefined) delete process.env.RING0_API_URL;
      else process.env.RING0_API_URL = prevApiUrl;
      if (prevAllowAdmin === undefined) delete process.env.RING0_MCP_ALLOW_ADMIN_TOOLS;
      else process.env.RING0_MCP_ALLOW_ADMIN_TOOLS = prevAllowAdmin;
      await new Promise<void>((resolve) => limitServer.close(() => resolve()));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("allows slash-delimited snapshot IDs on ring0_delete_snapshot while rejecting traversal and malformed IDs", async () => {
    const slashId = "ring0/user-snapshots/sbx-abc@manual";
    assert.equal(validateSnapshotId("snapshot_id", slashId), slashId);
    for (const bad of [
      "",
      "   ",
      "../etc/passwd",
      "ring0/../secret",
      "/leading/slash",
      "trailing/slash/",
      "ring0//double",
      "ring0/snap?x=1",
      "ring0/snap#frag",
      "ring0/%2e%2e/x",
      "ring0/snap\0bad",
    ]) {
      assert.throws(() => validateSnapshotId("snapshot_id", bad), `must reject snapshot_id=${JSON.stringify(bad)}`);
    }

    const recordedPaths: string[] = [];
    const fakeClient = {
      apiUrl: "https://api.ring0.test",
      apiKey: VALID_KEY,
      timeoutMs: 60_000,
      rawRequest: async (method: string, apiPath: string) => {
        recordedPaths.push(`${method} ${apiPath}`);
        return undefined;
      },
    } as any;

    const srv = new Ring0McpServer({ client: fakeClient });
    const okResp = await srv.handleMessage({
      jsonrpc: "2.0",
      id: "del-snap-1",
      method: "tools/call",
      params: { name: "ring0_delete_snapshot", arguments: { snapshot_id: slashId } },
    });
    const okRes = okResp?.result as { isError: boolean; content: Array<{ text: string }> };
    assert.equal(okRes.isError, false);
    assert.deepEqual(recordedPaths, [
      `DELETE /snapshots/${encodeURIComponent(slashId)}`,
    ]);

    const badResp = await srv.handleMessage({
      jsonrpc: "2.0",
      id: "del-snap-bad",
      method: "tools/call",
      params: { name: "ring0_delete_snapshot", arguments: { snapshot_id: "ring0/../secret" } },
    });
    assert.equal((badResp?.result as { isError: boolean }).isError, true);
    assert.equal(recordedPaths.length, 1);
  });

  it("translates follow=true on ring0_read_run_output to bounded wait_ms long poll instead of triggering SSE", async () => {
    const seenUrls: string[] = [];
    const runOutputServer = http.createServer((req, res) => {
      const reqUrl = req.url ?? "/";
      seenUrls.push(reqUrl);
      const parsed = new URL(reqUrl, "http://127.0.0.1");
      if (parsed.pathname === "/api/v1/sandboxes/sbx-1/runs/run-1/output") {
        // Mirror production API: follow=true or Accept: text/event-stream switches to SSE.
        const isFollow =
          parsed.searchParams.get("follow") === "true" ||
          String(req.headers.accept ?? "").includes("text/event-stream");
        if (isFollow) {
          res.writeHead(200, { "Content-Type": "text/event-stream" });
          res.end(
            'event: chunk\nid: 12\ndata: {"offset":0,"end_offset":12,"stream":"stdout","data":"all passing\\n"}\n\n' +
              'event: done\nid: 12\ndata: {"run":{"run_id":"run-1","state":"exited","exit_code":0},"next_offset":12}\n\n',
          );
          return;
        }
        const payload = JSON.stringify({
          run: { run_id: "run-1", sandbox_id: "sbx-1", state: "exited", exit_code: 0 },
          chunks: [{ offset: 0, end_offset: 12, stream: "stdout", data: "all passing\n" }],
          requested_offset: Number(parsed.searchParams.get("offset") ?? "0"),
          next_offset: 12,
          retained_from_offset: 0,
          gap: null,
          done: true,
          observed_wait_ms: Number(parsed.searchParams.get("wait_ms") ?? "0"),
        });
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(payload),
        });
        res.end(payload);
        return;
      }
      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => runOutputServer.listen(0, "127.0.0.1", () => resolve()));
    const baseUrl = `http://127.0.0.1:${(runOutputServer.address() as AddressInfo).port}`;

    try {
      // Confirm the mock genuinely returns SSE when follow=true is sent directly
      const rawSse = await fetch(`${baseUrl}/api/v1/sandboxes/sbx-1/runs/run-1/output?follow=true`);
      assert.match(rawSse.headers.get("content-type") ?? "", /text\/event-stream/);
      assert.match(await rawSse.text(), /^event: chunk/m);
      seenUrls.length = 0;

      const srv = new Ring0McpServer({ apiUrl: baseUrl, apiKey: VALID_KEY });

      // 1. follow: true without wait_ms translates to wait_ms=15000 and omits follow
      const followResp = await srv.handleMessage({
        jsonrpc: "2.0",
        id: "ro-1",
        method: "tools/call",
        params: {
          name: "ring0_read_run_output",
          arguments: { sandbox_id: "sbx-1", run_id: "run-1", offset: 0, follow: true },
        },
      });
      const followRes = followResp?.result as { isError: boolean; content: Array<{ text: string }> };
      assert.equal(followRes.isError, false);
      const followBody = JSON.parse(followRes.content[0].text) as Record<string, any>;
      assert.equal(followBody.observed_wait_ms, 15000);
      assert.equal(followBody.chunks[0].data, "all passing\n");
      assert.equal(seenUrls[0].includes("follow="), false);
      assert.equal(seenUrls[0].includes("wait_ms=15000"), true);

      // 2. follow: true with explicit wait_ms respects caller wait_ms (clamped to 15000)
      const boundedResp = await srv.handleMessage({
        jsonrpc: "2.0",
        id: "ro-2",
        method: "tools/call",
        params: {
          name: "ring0_read_run_output",
          arguments: { sandbox_id: "sbx-1", run_id: "run-1", follow: true, wait_ms: 4000 },
        },
      });
      const boundedRes = boundedResp?.result as { isError: boolean; content: Array<{ text: string }> };
      assert.equal(boundedRes.isError, false);
      assert.equal(JSON.parse(boundedRes.content[0].text).observed_wait_ms, 4000);
      assert.equal(seenUrls[1].includes("follow="), false);

      // 3. resolveToolTimeoutMs gives wait_ms + 15s headroom when client timeout is short
      assert.equal(
        resolveToolTimeoutMs(
          { name: "ring0_read_run_output", http: { responseMode: "json" } },
          { follow: true },
          10_000,
        ),
        30_000,
      );
    } finally {
      await new Promise<void>((resolve) => runOutputServer.close(() => resolve()));
    }
  });

  it("extracts stdout text, stderr, thread_id, and exit_code from production SSE events on ring0_prompt_sandbox", async () => {
    const okRaw =
      'event: stdout\n' +
      'data: {"data":"Hello ","exit_code":0,"done":false,"duration_ms":12,"thread_id":"thr_prod_1"}\n\n' +
      'event: stdout\n' +
      'data: {"data":"from agent\\n","exit_code":0,"done":false,"duration_ms":25}\n\n' +
      'event: stderr\n' +
      'data: {"data":"debug notice\\n","exit_code":0,"done":false,"duration_ms":30}\n\n' +
      'event: exit\n' +
      'data: {"data":"","exit_code":0,"done":true,"duration_ms":40}\n\n';

    const parsedOk = parseSsePayload(okRaw);
    assert.equal(parsedOk.text, "Hello from agent\n");
    assert.equal(parsedOk.stderr, "debug notice\n");
    assert.equal(parsedOk.thread_id, "thr_prod_1");
    assert.equal(parsedOk.exit_code, 0);
    assert.equal(parsedOk.error, undefined);
    assert.equal(parsedOk.events.length, 4);

    const errRaw =
      'event: stdout\n' +
      'data: {"data":"partial\\n","exit_code":0,"done":false,"duration_ms":10}\n\n' +
      'event: stderr\n' +
      'data: {"data":"agent crashed\\n","exit_code":0,"done":false,"duration_ms":15}\n\n' +
      'event: exit\n' +
      'data: {"data":"stream error: upstream unavailable","exit_code":-1,"done":true,"duration_ms":20}\n\n';

    const parsedErr = parseSsePayload(errRaw);
    assert.equal(parsedErr.text, "partial\n");
    assert.equal(parsedErr.stderr, "agent crashed\n");
    assert.equal(parsedErr.exit_code, -1);
    assert.equal(parsedErr.error, "stream error: upstream unavailable");

    // End-to-end ring0_prompt_sandbox call verifies aggregate text and error propagation
    let turn = 0;
    const fakeClient = {
      apiUrl: "https://api.ring0.test",
      apiKey: VALID_KEY,
      timeoutMs: 60_000,
      rawRequest: async () => {
        turn += 1;
        return new Response(turn === 1 ? okRaw : errRaw, {
          status: 200,
          headers: { "content-type": "text/event-stream" },
        });
      },
    } as any;

    const srv = new Ring0McpServer({ client: fakeClient });
    const promptOk = await srv.handleMessage({
      jsonrpc: "2.0",
      id: "prompt-ok",
      method: "tools/call",
      params: { name: "ring0_prompt_sandbox", arguments: { sandbox_id: "sbx-1", prompt: "hi" } },
    });
    const okRes = promptOk?.result as { isError: boolean; content: Array<{ text: string }> };
    assert.equal(okRes.isError, false);
    const okPayload = JSON.parse(okRes.content[0].text) as Record<string, unknown>;
    assert.equal(okPayload.text, "Hello from agent\n");
    assert.equal(okPayload.stderr, "debug notice\n");
    assert.equal(okPayload.thread_id, "thr_prod_1");
    assert.equal(okPayload.exit_code, 0);

    const promptErr = await srv.handleMessage({
      jsonrpc: "2.0",
      id: "prompt-err",
      method: "tools/call",
      params: { name: "ring0_prompt_sandbox", arguments: { sandbox_id: "sbx-1", prompt: "boom" } },
    });
    const errRes = promptErr?.result as { isError: boolean; content: Array<{ text: string }> };
    assert.equal(errRes.isError, true);
    const errPayload = JSON.parse(errRes.content[0].text) as Record<string, unknown>;
    assert.equal(errPayload.text, "partial\n");
    assert.equal(errPayload.exit_code, -1);
    assert.equal(errPayload.error, "stream error: upstream unavailable");
  });

  it("executes all 8 observability alarm MCP tools with exact HTTP methods, paths, queries, and bodies", async () => {
    const calls: Array<{ method: string; path: string; query?: Record<string, unknown>; body?: unknown; responseType?: string }> = [];
    const sampleAlarm = {
      id: "alm_01",
      org_id: "org_01",
      name: "Agent heartbeat",
      description: "Alerts when egress stops",
      enabled: true,
      status: "ok",
      is_muted: false,
      target: { type: "sandbox", sandbox_id: "sbx_01" },
      condition: {
        type: "egress_inactivity",
        window_secs: 86400,
        domains: ["api.anthropic.com"],
        path_prefix: "/v1/messages",
        require_success: true,
      },
      when_not_running: "fire_on_unexpected_stop",
      not_running_grace_secs: 300,
      startup_grace_secs: 600,
      repeat_interval_secs: 0,
      notify_on_resolve: true,
      channels: {
        email: { enabled: true, recipient_mode: "org_owners" },
        notify_webhooks: true,
        notify_slack: false,
      },
      matched_sandboxes: 1,
      firing_sandboxes: 0,
      instances: [],
      warnings: [],
      created_at_unix: 1700000000,
      updated_at_unix: 1700000000,
      enabled_at_unix: 1700000000,
    };

    const fakeClient = {
      apiUrl: "https://api.ring0.test",
      apiKey: VALID_KEY,
      timeoutMs: 60_000,
      rawRequest: async (method: string, reqPath: string, opts?: { query?: Record<string, unknown>; body?: unknown; responseType?: string }) => {
        calls.push({ method, path: reqPath, query: opts?.query, body: opts?.body, responseType: opts?.responseType });
        if (method === "GET" && reqPath === "/alarms") {
          return { alarms: [sampleAlarm] };
        }
        if (method === "POST" && reqPath === "/alarms") {
          return { alarm: sampleAlarm, warnings: [] };
        }
        if (method === "GET" && reqPath === "/alarms/alm_01") {
          return { alarm: sampleAlarm };
        }
        if (method === "PATCH" && reqPath === "/alarms/alm_01") {
          return { alarm: { ...sampleAlarm, enabled: false, status: "disabled" }, warnings: [] };
        }
        if (method === "POST" && reqPath === "/alarms/alm_01/mute") {
          return { alarm: { ...sampleAlarm, is_muted: true, status: "muted", muted_until_unix: 1700086400 } };
        }
        if (method === "POST" && reqPath === "/alarms/alm_01/test") {
          return { results: [{ channel: "email", status: "sent", recipients: 2 }] };
        }
        if (method === "GET" && reqPath === "/alarms/alm_01/events") {
          return {
            events: [
              {
                id: "almev_01",
                alarm_id: "alm_01",
                sandbox_id: "sbx_01",
                event_type: "test",
                reason: "manual_test",
                summary: "Synthetic test notification sent",
                channels_notified: ["email"],
                created_at_unix: 1700000100,
              },
            ],
          };
        }
        if (method === "DELETE" && reqPath === "/alarms/alm_01") {
          return undefined;
        }
        throw new Error(`Unexpected call ${method} ${reqPath}`);
      },
    } as any;

    const srv = new Ring0McpServer({
      client: fakeClient,
      toolsets: ["automation"],
      allowAdminTools: true,
    });
    const callTool = async (name: string, args: Record<string, unknown>) => {
      const resp = await srv.handleMessage({
        jsonrpc: "2.0",
        id: name,
        method: "tools/call",
        params: { name, arguments: args },
      });
      const res = resp?.result as { isError: boolean; content: Array<{ text: string }> };
      assert.equal(res.isError, false, `${name} failed: ${res.content[0]?.text}`);
      return JSON.parse(res.content[0].text) as Record<string, unknown>;
    };

    const listed = await callTool("list_alarms", { sandbox_id: "sbx_01", status: "ok" });
    assert.equal((listed.alarms as unknown[]).length, 1);

    const created = await callTool("create_alarm", {
      name: "Agent heartbeat",
      target: { type: "sandbox", sandbox_id: "sbx_01" },
      condition: { type: "egress_inactivity", window_secs: 86400, domains: ["api.anthropic.com"] },
    });
    assert.equal((created.alarm as Record<string, unknown>).id, "alm_01");

    const fetched = await callTool("get_alarm", { alarm_id: "alm_01" });
    assert.equal((fetched.alarm as Record<string, unknown>).name, "Agent heartbeat");

    const updated = await callTool("update_alarm", { alarm_id: "alm_01", enabled: false });
    assert.equal((updated.alarm as Record<string, unknown>).enabled, false);

    const muted = await callTool("mute_alarm", { alarm_id: "alm_01", duration_secs: 86400 });
    assert.equal((muted.alarm as Record<string, unknown>).is_muted, true);

    const tested = await callTool("test_alarm", { alarm_id: "alm_01" });
    assert.equal((tested.results as Array<Record<string, unknown>>)[0].channel, "email");

    const events = await callTool("list_alarm_events", { alarm_id: "alm_01", limit: 25 });
    assert.equal((events.events as Array<Record<string, unknown>>)[0].event_type, "test");

    const deleted = await callTool("delete_alarm", { alarm_id: "alm_01" });
    assert.equal(deleted.ok, true);

    assert.deepEqual(
      calls.map((c) => `${c.method} ${c.path}`),
      [
        "GET /alarms",
        "POST /alarms",
        "GET /alarms/alm_01",
        "PATCH /alarms/alm_01",
        "POST /alarms/alm_01/mute",
        "POST /alarms/alm_01/test",
        "GET /alarms/alm_01/events",
        "DELETE /alarms/alm_01",
      ],
    );
    assert.deepEqual(calls[0].query, { sandbox_id: "sbx_01", status: "ok" });
    assert.deepEqual(calls[4].body, { duration_secs: 86400 });
    assert.deepEqual(calls[6].query, { limit: 25 });
    assert.equal(calls[7].responseType, "empty");
  });

  it("blocks operator tools by default for env-sourced RING0_API_KEY and --api-key unless --allow-admin-tools is explicitly enabled", async () => {
    const savedApiKey = process.env.RING0_API_KEY;
    const savedApiUrl = process.env.RING0_API_URL;
    const savedAllowAdmin = process.env.RING0_MCP_ALLOW_ADMIN_TOOLS;

    try {
      process.env.RING0_API_KEY = VALID_KEY;
      process.env.RING0_API_URL = mock.baseUrl;
      delete process.env.RING0_MCP_ALLOW_ADMIN_TOOLS;

      // 1. Env-sourced RING0_API_KEY without opt-in hides and blocks operator tools
      //    (including ring0_resolve_approval, decide_procedure_approval, and create_alarm).
      const envGuarded = new Ring0McpServer({});
      assert.equal(envGuarded.usedFallbackCredentials, false);
      assert.equal(envGuarded.allowAdminTools, false);

      const envList = (await envGuarded.handleMessage({
        jsonrpc: "2.0",
        id: "env-list",
        method: "tools/list",
        params: {},
      })) as { result: { tools: Array<{ name: string }> } };
      const envNames = new Set(envList.result.tools.map((t) => t.name));
      assert.equal(envNames.has("ring0_resolve_approval"), false);
      assert.equal(envNames.has("decide_procedure_approval"), false);
      assert.equal(envNames.has("create_alarm"), false);
      assert.equal(envNames.has("ring0_create_api_key"), false);
      // Agent-privilege tools remain available (including list_alarms / ring0_exec / ring0_set_keep_awake).
      assert.equal(envNames.has("ring0_exec"), true);
      assert.equal(envNames.has("list_alarms"), true);
      assert.equal(envNames.has("ring0_set_keep_awake"), true);

      for (const [reqId, toolName, toolArgs] of [
        [
          "env-blk-1",
          "ring0_resolve_approval",
          { sandbox_id: "sbx-1", approval_id: "appr-1", approved: true },
        ],
        [
          "env-blk-2",
          "decide_procedure_approval",
          { procedure_id: "proc_mcp001", invocation_id: "pinv_mcp001", decision: "approve" },
        ],
        [
          "env-blk-3",
          "create_alarm",
          {
            name: "Unauthorized alarm",
            target: { type: "org" },
            condition: { type: "egress_inactivity", window_secs: 3600 },
          },
        ],
      ] as const) {
        const resp = await envGuarded.handleMessage({
          jsonrpc: "2.0",
          id: reqId,
          method: "tools/call",
          params: { name: toolName, arguments: toolArgs },
        });
        const res = resp?.result as { isError: boolean; content: Array<{ text: string }> };
        assert.equal(res.isError, true, `${toolName} must be blocked on env-sourced RING0_API_KEY`);
        const body = JSON.parse(res.content[0].text) as { error: string; message: string };
        assert.equal(body.error, "operator_tool_restricted");
        assert.match(body.message, /--allow-admin-tools/);
      }

      // 2. Explicit --api-key (via options.apiKey) also blocks operator tools by default.
      const flagGuarded = new Ring0McpServer({ apiUrl: mock.baseUrl, apiKey: VALID_KEY });
      assert.equal(flagGuarded.allowAdminTools, false);
      assert.equal(
        flagGuarded.activeTools.some((t) => t.name === "create_alarm"),
        false,
      );
      const flagBlocked = await flagGuarded.handleMessage({
        jsonrpc: "2.0",
        id: "flag-blk",
        method: "tools/call",
        params: {
          name: "decide_procedure_approval",
          arguments: { procedure_id: "proc_mcp001", invocation_id: "pinv_mcp001", decision: "approve" },
        },
      });
      const flagRes = flagBlocked?.result as { isError: boolean; content: Array<{ text: string }> };
      assert.equal(flagRes.isError, true);
      assert.equal(JSON.parse(flagRes.content[0].text).error, "operator_tool_restricted");

      // 3. Stdio CLI process with RING0_API_KEY env var omits operator tools by default,
      //    and restores them when --allow-admin-tools or RING0_MCP_ALLOW_ADMIN_TOOLS=true is set.
      const cleanEnv: NodeJS.ProcessEnv = {
        ...process.env,
        RING0_API_URL: mock.baseUrl,
        RING0_API_KEY: VALID_KEY,
      };
      delete cleanEnv.RING0_MCP_ALLOW_ADMIN_TOOLS;
      const defaultProc = spawnMcpProcess(mock.baseUrl, "", {
        allowAdminTools: false,
        env: cleanEnv,
      });
      try {
        const listDefault = await defaultProc.sendRequest(1, "tools/list", {});
        const defaultNames = new Set(
          (listDefault.result.tools as Array<{ name: string }>).map((t) => t.name),
        );
        assert.equal(defaultNames.has("decide_procedure_approval"), false);
        assert.equal(defaultNames.has("create_alarm"), false);
        assert.equal(defaultNames.has("ring0_resolve_approval"), false);
      } finally {
        await defaultProc.close();
      }

      const optInProc = spawnMcpProcess(mock.baseUrl, "", {
        allowAdminTools: true,
        env: cleanEnv,
      });
      try {
        const listOptIn = await optInProc.sendRequest(1, "tools/list", {});
        const optInNames = new Set(
          (listOptIn.result.tools as Array<{ name: string }>).map((t) => t.name),
        );
        assert.equal(optInNames.has("decide_procedure_approval"), true);
        assert.equal(optInNames.has("create_alarm"), true);
        assert.equal(optInNames.has("ring0_resolve_approval"), true);
      } finally {
        await optInProc.close();
      }

      process.env.RING0_MCP_ALLOW_ADMIN_TOOLS = "true";
      const envOptIn = new Ring0McpServer({});
      assert.equal(envOptIn.allowAdminTools, true);
      assert.equal(envOptIn.activeTools.some((t) => t.name === "create_alarm"), true);
      assert.equal(envOptIn.activeTools.some((t) => t.name === "decide_procedure_approval"), true);
    } finally {
      if (savedApiKey === undefined) delete process.env.RING0_API_KEY;
      else process.env.RING0_API_KEY = savedApiKey;
      if (savedApiUrl === undefined) delete process.env.RING0_API_URL;
      else process.env.RING0_API_URL = savedApiUrl;
      if (savedAllowAdmin === undefined) delete process.env.RING0_MCP_ALLOW_ADMIN_TOOLS;
      else process.env.RING0_MCP_ALLOW_ADMIN_TOOLS = savedAllowAdmin;
    }
  });
});
