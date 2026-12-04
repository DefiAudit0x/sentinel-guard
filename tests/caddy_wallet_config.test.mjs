import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import fs from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import test from "node:test";

const require = createRequire(import.meta.url);
const { createLocalUiServer } = require("../app/local_ui_server.js");
const candidatePath = new URL("../docs/Caddyfile.sentinel-wallet-config.candidate", import.meta.url);
const baselineHash = "fa31a0e26cfdc71b2d7681e3fffa49da17f6436a4c80bf9e509589b831430346";
const caddy = process.env.SENTINEL_GUARD_TEST_CADDY;

test("Caddy candidate adds exactly one protected path to the verified live-file baseline", () => {
  const candidate = fs.readFileSync(candidatePath, "utf8");
  assert.equal(candidate.split(" /api/wallet/config").length, 2);
  const original = candidate.replace(" /api/wallet/config", "");
  assert.equal(createHash("sha256").update(original).digest("hex"), baselineHash);
});

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve(server.address().port));
  });
}

async function freePort() {
  const server = http.createServer();
  const port = await listen(server);
  await new Promise((resolve) => server.close(resolve));
  return port;
}

function request(port, url, headers = {}, method = "GET") {
  return new Promise((resolve, reject) => {
    const outgoing = http.request({ host: "127.0.0.1", port, path: url, method,
      headers: { host: "defiaudit.loc.cc", ...headers } }, (incoming) => {
      let body = "";
      incoming.setEncoding("utf8");
      incoming.on("data", (chunk) => { body += chunk; });
      incoming.on("end", () => resolve({ status: incoming.statusCode, body }));
    });
    outgoing.on("error", reject);
    outgoing.end();
  });
}

test("actual Caddy protects and routes public wallet configuration through both existing proxy layers", {
  skip: caddy ? false : "Set SENTINEL_GUARD_TEST_CADDY to run isolated Caddy integration tests",
}, async (t) => {
  const servers = [];
  let child;
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-caddy-route-"));
  t.after(async () => {
    if (child && child.exitCode === null && child.signalCode === null) {
      const exited = once(child, "exit");
      child.kill("SIGTERM");
      await exited;
    }
    for (const server of servers) await new Promise((resolve) => server.close(resolve));
    fs.rmSync(directory, { recursive: true, force: true });
  });
  fs.mkdirSync(path.join(directory, "assets"));
  fs.writeFileSync(path.join(directory, "index.html"), '<script type="module" src="/assets/route-check.js"></script>');
  fs.writeFileSync(path.join(directory, "assets/route-check.js"), "// offline route fixture\n");
  const seen = [];
  let rpcCalls = 0;
  const backend = createLocalUiServer({ staticRoot: directory,
    expectedAccountId: "private-route-owner.testnet",
    fetchImpl: async () => { rpcCalls += 1; throw new Error("External RPC is forbidden in this test"); } });
  backend.prependListener("request", (incoming) => seen.push({ url: incoming.url, headers: incoming.headers }));
  servers.push(backend);
  const backendPort = await listen(backend);
  const auth = http.createServer((incoming, response) => {
    // A local authorization stub, never dashboard credentials or a real auth service.
    response.writeHead(new URL(incoming.url, "http://127.0.0.1").pathname === "/api/status"
      ? incoming.headers["x-sentinel-test-authorized"] === "true" ? 200 : 401 : 404);
    response.end();
  });
  servers.push(auth);
  const authPort = await listen(auth);
  const publicPort = await freePort();
  let innerPort = await freePort();
  while (innerPort === publicPort) innerPort = await freePort();
  const adapt = (file) => JSON.parse(execFileSync(caddy, ["adapt", "--config", file, "--adapter", "caddyfile"],
    { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }));
  const publicConfig = adapt(candidatePath.pathname);
  const innerConfig = adapt(process.env.SENTINEL_GUARD_TEST_INNER_CADDYFILE
    || "/tmp/opencode/sentinel-ui-dashboard-proxy/Caddyfile.loopback");
  const publicServer = Object.values(publicConfig.apps.http.servers).find((server) =>
    server.routes.some((route) => route.match?.some((match) => match.host?.includes("defiaudit.loc.cc"))));
  assert.ok(publicServer);
  publicServer.routes = publicServer.routes.filter((route) =>
    route.match?.some((match) => match.host?.includes("defiaudit.loc.cc")));
  const innerServer = Object.values(innerConfig.apps.http.servers)[0];
  publicServer.listen = [`127.0.0.1:${publicPort}`];
  innerServer.listen = [`127.0.0.1:${innerPort}`];
  for (const server of [publicServer, innerServer]) {
    server.automatic_https = { disable: true };
    delete server.tls_connection_policies;
  }
  const upstreams = new Map([
    ["axiom-api:8000", `127.0.0.1:${authPort}`],
    ["127.0.0.1:8000", `127.0.0.1:${authPort}`],
    ["host.docker.internal:4174", `127.0.0.1:${innerPort}`],
    ["host.docker.internal:4182", `127.0.0.1:${authPort}`],
    ["127.0.0.1:4175", `127.0.0.1:${backendPort}`],
  ]);
  const rewrite = (value) => {
    if (Array.isArray(value)) return value.map(rewrite);
    if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([key, item]) => {
      if (key === "dial") {
        assert.ok(upstreams.has(item), `Unexpected upstream: ${item}`);
        return [key, upstreams.get(item)];
      }
      return [key, rewrite(item)];
    }));
    if (value === "127.0.0.1:4175") return `127.0.0.1:${backendPort}`;
    if (value === "http://127.0.0.1:4175") return `http://127.0.0.1:${backendPort}`;
    return value;
  };
  // Retain the actual adapted routes and matchers. Replace only test listeners,
  // upstream addresses and their loopback Host/Origin values. No TLS/ACME/storage
  // app is started, so this cannot request certificates or generate keys.
  const config = { admin: { disabled: true, config: { persist: false } },
    apps: { http: { servers: rewrite({ public_test: publicServer, inner_test: innerServer }) } } };
  child = spawn(caddy, ["run", "--config", "-"], { stdio: ["pipe", "ignore", "pipe"] });
  let diagnostics = "";
  child.stderr.on("data", (chunk) => { diagnostics += chunk; });
  child.stdin.end(JSON.stringify(config));
  const approved = { "x-sentinel-test-authorized": "true" };
  const deadline = Date.now() + 5000;
  for (;;) {
    try {
      const response = await request(publicPort, "/api/wallet/config", approved);
      assert.equal(response.status, 200, response.body);
      break;
    } catch (error) {
      if (child.exitCode !== null || Date.now() >= deadline) throw new Error(`${error.message}\n${diagnostics}`);
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
  }

  await t.test("authorized config GET reaches the application and returns only the public network", async () => {
    const response = await request(publicPort, "/api/wallet/config", approved);
    assert.equal(response.status, 200);
    assert.deepEqual(JSON.parse(response.body), { network: "testnet" });
    assert.doesNotMatch(response.body, /expectedAccountId|SENTINEL_GUARD_EXPECTED_ACCOUNT_ID|private-route-owner/);
    const forwarded = seen.at(-1).headers;
    assert.equal(forwarded.host, `127.0.0.1:${backendPort}`);
    assert.equal(forwarded.origin, `http://127.0.0.1:${backendPort}`);
    assert.equal(forwarded["x-forwarded-host"], "defiaudit.loc.cc");
    assert.equal(forwarded["x-forwarded-proto"], "https");
  });
  await t.test("absent and invalid authorization cannot reach the backend", async () => {
    for (const headers of [{}, { "x-sentinel-test-authorized": "false" }]) {
      const before = seen.length;
      for (const url of ["/api/wallet/config", "/sentinel-guard/", "/assets/route-check.js", "/api/wallet/session"]) {
        assert.equal((await request(publicPort, url, headers)).status, 401);
      }
      assert.equal(seen.length, before);
    }
  });
  await t.test("direct inner access still requires authorization", async () => {
    const before = seen.length;
    assert.equal((await request(innerPort, "/api/wallet/config")).status, 401);
    assert.equal(seen.length, before);
  });
  await t.test("wrong public Host reaches no application and wrong inner Host returns 403", async () => {
    const before = seen.length;
    const unmatched = await request(publicPort, "/api/wallet/config", { ...approved, host: "invalid.invalid" });
    assert.equal(unmatched.status, 200); // Caddy's empty unmatched HTTP response, not a backend response.
    assert.equal(unmatched.body, "");
    assert.equal((await request(innerPort, "/api/wallet/config", { ...approved, host: "invalid.invalid" })).status, 403);
    assert.equal(seen.length, before);
  });
  await t.test("foreign, null, and loopback browser Origins are rejected", async () => {
    const before = seen.length;
    for (const origin of ["https://invalid.invalid", "null", `http://127.0.0.1:${publicPort}`]) {
      assert.equal((await request(publicPort, "/api/wallet/config", { ...approved, origin })).status, 403);
    }
    assert.equal(seen.length, before);
  });
  await t.test("POST without Origin is rejected at the existing inner matcher", async () => {
    const before = seen.length;
    assert.equal((await request(publicPort, "/api/wallet/config", approved, "POST")).status, 403);
    assert.equal(seen.length, before);
  });
  await t.test("authorized POST with approved Origin retains the backend GET-only method rule", async () => {
    assert.equal((await request(publicPort, "/api/wallet/config",
      { ...approved, origin: "https://defiaudit.loc.cc" }, "POST")).status, 405);
  });
  await t.test("query parameters cannot establish the server pin", async () => {
    const response = await request(publicPort, "/api/wallet/config?expectedAccountId=attacker.testnet", approved);
    assert.equal(response.status, 200);
    assert.deepEqual(JSON.parse(response.body), { network: "testnet" });
  });
  await t.test("the matcher does not admit nested or unrelated API paths", async () => {
    const before = seen.length;
    for (const url of ["/api/wallet/config/extra", "/api/wallet/unrelated"]) {
      assert.equal((await request(publicPort, url, approved)).status, 404);
    }
    assert.equal(seen.length, before);
  });
  await t.test("existing protected entry/assets and unauthenticated wallet-session denial still work", async () => {
    assert.equal((await request(publicPort, "/sentinel-guard/", approved)).status, 200);
    assert.equal((await request(publicPort, "/assets/route-check.js", approved)).status, 200);
    assert.equal((await request(publicPort, "/api/wallet/session", approved)).status, 401);
    assert.equal(rpcCalls, 0);
  });
});
