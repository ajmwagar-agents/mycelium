#!/usr/bin/env node
/**
 * Authenticated end-to-end probe for the public Mycelium MCP surface.
 *
 * It intentionally exercises tools/call, not just GET /health: initialize,
 * tools/list, provider discovery, Marbles read, VFS search, an agent roster,
 * and a binary VFS image returned as MCP image content.
 *
 * The bearer token is read from a 0600 file or MCP_HEALTH_TOKEN. It is never
 * printed and never written into the receipt. Failure detail is sanitized and
 * bounded so it can be logged by Pulse, Swiss Watch, Unibus or a watchdog.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const HOME = os.homedir();
const URL = option("--url") || process.env.MCP_HEALTH_URL || "https://mcp.fpl.dev/mcp";
const TOKEN_FILE = option("--token-file") || process.env.MCP_HEALTH_TOKEN_FILE || path.join(HOME, ".config/mycelium/mcp-health.token");
const RECEIPT = option("--receipt") || process.env.MCP_HEALTH_RECEIPT || path.join(HOME, ".local/share/mycelium/probes/mcp-health.jsonl");
const TIMEOUT_MS = Number(option("--timeout-ms") || process.env.MCP_HEALTH_TIMEOUT_MS || 20000);
const IMAGE_PATH = option("--image-path") || process.env.MCP_HEALTH_IMAGE_PATH || "artifacts/media/jupyterlab/mu-preview-1209/bars-receipt.png";
const REQUIRE_IMAGE = !process.argv.includes("--no-image");

function option(name) {
  const index = process.argv.indexOf(name);
  return index === -1 ? null : process.argv[index + 1];
}

function token() {
  if (process.env.MCP_HEALTH_TOKEN) return process.env.MCP_HEALTH_TOKEN.trim();
  try { return fs.readFileSync(TOKEN_FILE, "utf8").trim(); } catch { return ""; }
}

function sanitize(value) {
  let text = String(value ?? "");
  const bearer = token();
  if (bearer) text = text.split(bearer).join("<redacted>");
  return text.replace(/Bearer\s+[A-Za-z0-9._~+\/-]+/g, "Bearer <redacted>").slice(0, 400);
}

async function rpc(method, params, id = 1) {
  const response = await fetch(URL, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      authorization: `Bearer ${token()}`,
      "user-agent": "mycelium-mcp-health-probe/1",
    },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  const text = await response.text();
  let body;
  try { body = JSON.parse(text); } catch { body = { raw: text.slice(0, 400) }; }
  return { status: response.status, headers: response.headers, body };
}

async function tool(name, args) {
  return rpc("tools/call", { name, arguments: args }, name);
}

const steps = [];
async function step(name, fn) {
  const at = Date.now();
  try {
    const detail = await fn();
    steps.push({ name, ok: true, ms: Date.now() - at, detail });
    return detail;
  } catch (error) {
    steps.push({ name, ok: false, ms: Date.now() - at, error: { class: error?.name || "error", message: sanitize(error?.message || error) } });
    return null;
  }
}

function assert(condition, message) { if (!condition) throw new Error(message); }
function structured(response) {
  assert(response.status === 200, `HTTP ${response.status}`);
  assert(!response.body.error, `${response.body.error?.code || "rpc"} ${response.body.error?.message || "error"}`);
  return response.body.result?.structuredContent || response.body.result || {};
}

function requiredTools() {
  return ["providers_list", "agents_list", "agents_status", "directors_inspect", "tasks_list", "tasks_get", "vfs_search", "vfs_get"];
}

const started = new Date();
let initResult = null;

await step("initialize", async () => {
  const response = await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "mcp-health-probe", version: "1" } });
  assert(response.status === 200, `HTTP ${response.status}`);
  assert(!response.body.error, response.body.error?.message || "initialize failed");
  initResult = response.body.result || {};
  assert(initResult.serverInfo?.name, "initialize omitted serverInfo");
  return { server: initResult.serverInfo.name, version: initResult.serverInfo.version || null, protocol: initResult.protocolVersion || null };
});

await step("tools/list", async () => {
  const response = await rpc("tools/list", {}, 2);
  assert(response.status === 200, `HTTP ${response.status}`);
  assert(Array.isArray(response.body.result?.tools), "tools/list did not return tools");
  const names = new Set(response.body.result.tools.map((tool) => tool.name));
  const missing = requiredTools().filter((name) => !names.has(name));
  assert(!missing.length, `missing tools: ${missing.join(", ")}`);
  return { tools: names.size };
});

await step("providers_list", async () => {
  const value = structured(await tool("providers_list", {}));
  assert(Array.isArray(value.providers) && value.providers.length > 0, "no provider entries");
  return { providers: value.providers.map((provider) => provider.id).slice(0, 12), total: value.total ?? value.providers.length };
});

await step("tasks_list", async () => {
  const value = structured(await tool("tasks_list", { limit: 1 }));
  assert(Array.isArray(value.tasks), "tasks_list omitted tasks");
  assert(value.lineage?.kind === "records", "tasks_list did not name the records lineage");
  return { scope: value.scope?.kind || null, tasks: value.tasks.length, first_id: value.tasks[0]?.id || null };
});

await step("vfs_search", async () => {
  const value = structured(await tool("vfs_search", { query: "mu", limit: 3 }));
  assert(Array.isArray(value.matches), "vfs_search omitted matches");
  assert(value.matches.length > 0, "vfs_search returned no matches for mu");
  return { desktop: value.desktop || null, matches: value.matches.length, first_path: value.matches[0]?.path || null };
});

await step("agents_list", async () => {
  const value = structured(await tool("agents_list", { limit: 1 }));
  assert(Array.isArray(value.agents), "agents_list omitted agents");
  assert(value.agents.length > 0, "agents_list returned no agents");
  assert(Array.isArray(value.origins), "agents_list omitted origin status");
  assert(value.origins.some((origin) => origin.name === "theseus" && origin.available), "native theseus origin is unavailable");
  return { agents: value.agents.length, origins: value.origins.map((origin) => ({ name: origin.name, available: origin.available })) };
});

if (REQUIRE_IMAGE) {
  await step("vfs_get_image", async () => {
    const response = await tool("vfs_get", { path: IMAGE_PATH });
    assert(response.status === 200, `HTTP ${response.status}`);
    assert(!response.body.error, response.body.error?.message || "vfs_get failed");
    const value = response.body.result?.structuredContent || {};
    const content = response.body.result?.content || [];
    const image = Array.isArray(content) ? content.find((item) => item.type === "image") : null;
    assert(image, "vfs_get returned no MCP image content");
    assert(String(image.mimeType || "").startsWith("image/"), `unexpected image mime ${image.mimeType || "none"}`);
    assert(typeof image.data === "string" && Buffer.from(image.data, "base64").length > 0, "image data is empty");
    const bytes = Buffer.from(image.data, "base64");
    assert(bytes.subarray(0, 8).toString("hex") === "89504e470d0a1a0a", "image is not a PNG");
    return { path: IMAGE_PATH, mime_type: image.mimeType, bytes: bytes.length, content_id: value.content_id || null };
  });
}

const ok = steps.every((item) => item.ok);
const receipt = {
  schema: "mycelium.mcp.health.probe.v1",
  ok,
  started_at: started.toISOString(),
  finished_at: new Date().toISOString(),
  endpoint: URL,
  token_file: TOKEN_FILE,
  server: initResult?.serverInfo || null,
  steps,
  failure: ok ? null : steps.filter((item) => !item.ok).map((item) => ({ step: item.name, error: item.error })).slice(0, 4),
};

try {
  fs.mkdirSync(path.dirname(RECEIPT), { recursive: true, mode: 0o700 });
  try { if (fs.statSync(RECEIPT).size > 4 * 1024 * 1024) fs.renameSync(RECEIPT, `${RECEIPT}.1`); } catch {}
  fs.appendFileSync(RECEIPT, `${JSON.stringify(receipt)}\n`, { mode: 0o600 });
} catch (error) {
  console.error(`mcp-health-probe: receipt write failed: ${sanitize(error.message)}`);
}

console.log(JSON.stringify(receipt, null, 2));
process.exit(ok ? 0 : 1);
