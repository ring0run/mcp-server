import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { PassThrough } from "node:stream";
import { Ring0Client } from "../src/vendor-ring0-sdk.js";
import { Ring0McpServer } from "../src/server.js";

function offlineServer(): Ring0McpServer {
  const client = new Ring0Client({
    apiUrl: "http://127.0.0.1:9",
    apiKey: "ring0_protocol_test_key",
    fetch: () => Promise.reject(new Error("network disabled in protocol tests")),
  });
  return new Ring0McpServer({ client });
}

/** Feed raw stdin text to serveStdio, close stdin, and return every parsed stdout line. */
async function runStdio(server: Ring0McpServer, input: string): Promise<unknown[]> {
  const stdin = new PassThrough();
  const stdout = new PassThrough();
  let written = "";
  stdout.setEncoding("utf8");
  stdout.on("data", (chunk: string) => {
    written += chunk;
  });
  const done = server.serveStdio(stdin, stdout);
  stdin.end(input);
  await done;
  return written
    .split("\n")
    .filter((line) => line.length > 0)
    .map((line) => JSON.parse(line) as unknown);
}

function lines(...messages: unknown[]): string {
  return messages.map((m) => `${typeof m === "string" ? m : JSON.stringify(m)}\n`).join("");
}

async function negotiatedVersion(server: Ring0McpServer, requested: unknown): Promise<unknown> {
  const resp = await server.handleMessage({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: {
      protocolVersion: requested,
      capabilities: {},
      clientInfo: { name: "protocol-test", version: "1.0.0" },
    },
  });
  assert.ok(resp);
  return (resp.result as { protocolVersion: unknown }).protocolVersion;
}

describe("MCP protocol version negotiation", () => {
  it("echoes every supported initialize-era revision a client requests", async () => {
    const server = offlineServer();
    for (const version of ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]) {
      assert.equal(await negotiatedVersion(server, version), version);
    }
  });

  it("answers an unsupported or missing version with the latest supported revision", async () => {
    const server = offlineServer();
    for (const requested of ["2026-07-28", "1900-01-01", "", undefined, 42]) {
      assert.equal(await negotiatedVersion(server, requested), "2025-11-25");
    }
  });
});

describe("JSON-RPC request envelope", () => {
  it("rejects request ids that are not a string or number", async () => {
    const out = await runStdio(
      offlineServer(),
      lines(
        { jsonrpc: "2.0", id: null, method: "ping" },
        { jsonrpc: "2.0", id: true, method: "ping" },
        { jsonrpc: "2.0", id: { nested: 1 }, method: "ping" },
      ),
    );
    const invalid = {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Invalid Request: id must be a string or number" },
    };
    assert.deepEqual(out, [invalid, invalid, invalid]);
  });

  it("answers a request whose method is in the notifications/ namespace", async () => {
    const out = await runStdio(
      offlineServer(),
      lines({ jsonrpc: "2.0", id: 41, method: "notifications/initialized" }),
    );
    assert.deepEqual(out, [
      {
        jsonrpc: "2.0",
        id: 41,
        error: { code: -32601, message: "Method not found: notifications/initialized" },
      },
    ]);
  });

  it("never executes or answers a tools/call sent as a notification", async () => {
    let apiCalls = 0;
    const client = new Ring0Client({
      apiUrl: "http://127.0.0.1:9",
      apiKey: "ring0_protocol_test_key",
      fetch: async () => {
        apiCalls += 1;
        return new Response(null, { status: 204 });
      },
    });
    const out = await runStdio(
      new Ring0McpServer({ client }),
      lines({
        jsonrpc: "2.0",
        method: "tools/call",
        params: { name: "ring0_destroy_sandbox", arguments: { sandbox_id: "sbx-1" } },
      }),
    );
    assert.deepEqual(out, []);
    assert.equal(apiCalls, 0);
  });
});

describe("tool argument validation against inputSchema", () => {
  function recordingServer(): { server: Ring0McpServer; bodies: unknown[] } {
    const bodies: unknown[] = [];
    const client = new Ring0Client({
      apiUrl: "http://127.0.0.1:9",
      apiKey: "ring0_protocol_test_key",
      fetch: async (_url, init) => {
        bodies.push(init?.body ? JSON.parse(String(init.body)) : undefined);
        return new Response(JSON.stringify({ exit_code: 0, stdout: "", stderr: "" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
    });
    return { server: new Ring0McpServer({ client }), bodies };
  }

  async function callTool(server: Ring0McpServer, name: string, args: Record<string, unknown>) {
    const resp = await server.handleMessage({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name, arguments: args },
    });
    assert.ok(resp);
    return resp.result as { isError: boolean; content: Array<{ text: string }> };
  }

  it("rejects mistyped, unknown, and out-of-enum arguments without calling the API", async () => {
    const { server, bodies } = recordingServer();
    const cases: Array<[string, Record<string, unknown>, RegExp]> = [
      ["ring0_exec", { sandbox_id: "sbx-1", cmd: "sleep 5", timeout_secs: "1" }, /timeout_secs/],
      ["ring0_exec", { sandbox_id: "sbx-1", cmd: "sleep 5", timeout_secs: 1.5 }, /integer/],
      ["ring0_exec", { sandbox_id: "sbx-1", cmd: "sleep 5", timeout: 1 }, /Unknown argument 'timeout'/],
      ["ring0_exec", { sandbox_id: "sbx-1", cmd: "env", env: { A: 1 } }, /env/],
      ["ring0_create_sandbox", { nested_kvm: "true" }, /nested_kvm/],
      ["ring0_create_sandbox", { ssh_authorized_keys: ["ssh-ed25519 AAAA", 5] }, /ssh_authorized_keys/],
      ["ring0_wake", { sandbox_id: "sbx-1", reason: "crash" }, /reason.*clean_hibernate/],
      ["ring0_hibernate", { sandbox_id: "sbx-1", upload_to_r2: true }, /Unknown argument/],
    ];
    for (const [name, args, pattern] of cases) {
      const result = await callTool(server, name, args);
      assert.equal(result.isError, true, `${name} ${JSON.stringify(args)}`);
      assert.match(result.content[0].text, pattern);
    }
    assert.deepEqual(bodies, []);
  });

  it("treats null optional arguments as absent", async () => {
    const { server, bodies } = recordingServer();
    const result = await callTool(server, "ring0_exec", {
      sandbox_id: "sbx-1",
      cmd: "pwd",
      cwd: null,
      timeout_secs: 30,
    });
    assert.equal(result.isError, false);
    assert.deepEqual(bodies, [{ cmd: "pwd", timeout_secs: 30 }]);
  });
});

describe("stdio request concurrency", () => {
  it("answers ping while a slow tool call is still in flight", { timeout: 5000 }, async () => {
    let releaseExec: () => void = () => {};
    const execGate = new Promise<void>((resolve) => {
      releaseExec = resolve;
    });
    const client = new Ring0Client({
      apiUrl: "http://127.0.0.1:9",
      apiKey: "ring0_protocol_test_key",
      fetch: async () => {
        await execGate;
        return new Response(
          JSON.stringify({ exit_code: 0, stdout: "slow\n", stderr: "", duration_ms: 1 }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      },
    });
    const server = new Ring0McpServer({ client });

    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const order: unknown[] = [];
    let partial = "";
    stdout.setEncoding("utf8");
    stdout.on("data", (chunk: string) => {
      partial += chunk;
      let idx: number;
      while ((idx = partial.indexOf("\n")) !== -1) {
        const msg = JSON.parse(partial.slice(0, idx)) as { id: unknown };
        partial = partial.slice(idx + 1);
        order.push(msg.id);
        if (msg.id === "ping-1") releaseExec();
      }
    });

    const done = server.serveStdio(stdin, stdout);
    stdin.write(
      lines(
        {
          jsonrpc: "2.0",
          id: "exec-1",
          method: "tools/call",
          params: { name: "ring0_exec", arguments: { sandbox_id: "sbx-1", cmd: "sleep 60" } },
        },
        { jsonrpc: "2.0", id: "ping-1", method: "ping" },
      ),
    );
    stdin.end();
    await done;
    assert.deepEqual(order, ["ping-1", "exec-1"]);
  });
});

describe("JSON-RPC batches (required by protocol revision 2025-03-26)", () => {
  it("answers a batch with an array holding one response per request", async () => {
    const out = await runStdio(
      offlineServer(),
      lines([
        { jsonrpc: "2.0", id: 1, method: "ping" },
        { jsonrpc: "2.0", method: "notifications/initialized" },
        { jsonrpc: "2.0", id: "two", method: "no/such/method" },
      ]),
    );
    assert.deepEqual(out, [
      [
        { jsonrpc: "2.0", id: 1, result: {} },
        {
          jsonrpc: "2.0",
          id: "two",
          error: { code: -32601, message: "Method not found: no/such/method" },
        },
      ],
    ]);
  });

  it("writes nothing for a batch of notifications and rejects an empty batch", async () => {
    const out = await runStdio(
      offlineServer(),
      lines([{ jsonrpc: "2.0", method: "notifications/initialized" }], [], {
        jsonrpc: "2.0",
        id: 9,
        method: "ping",
      }),
    );
    // Responses are correlated by id, not by arrival order.
    assert.deepEqual(new Set(out.map((msg) => JSON.stringify(msg))), new Set([
      JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } }),
      JSON.stringify({ jsonrpc: "2.0", id: 9, result: {} }),
    ]));
  });
});
