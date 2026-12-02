"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const { createWalletIdentityService: createWalletIdentityServiceImpl } = require("../app/wallet_identity.js");
const { makeProofFixture, verifySyntheticWitness } = require("./wallet_identity_fixture.js");

function createWalletIdentityService(options = {}) {
  return createWalletIdentityServiceImpl({ ...options, verifySignature: verifySyntheticWitness });
}

async function fixture() {
  let now = 1000;
  let chain = "testnet";
  let permission = "FullAccess";
  const calls = [];
  const service = createWalletIdentityService({ expectedAccountId: "another-verified.testnet", clock: () => now, fetchImpl: async (url, options) => {
    assert.equal(url, "https://rpc.testnet.near.org");
    const request = JSON.parse(options.body); calls.push(request);
    const result = request.method === "status" ? { chain_id: chain } : { permission, nonce: 0 };
    return { ok: true, json: async () => ({ jsonrpc: "2.0", id: request.id, result }) };
  } });
  const request = { headers: { host: "127.0.0.1:4173", origin: "http://127.0.0.1:4173" } };
  const challenge = await service.challenge(request, "another-verified.testnet");
  request.headers.cookie = challenge.cookie.split(";")[0];
  const signer = makeProofFixture("another-verified.testnet");
  return { service, request, challenge: challenge.body, signer, calls,
    setTime(value) { now = value; }, setChain(value) { chain = value; }, setPermission(value) { permission = value; } };
}

test("offline fixture proof binds the expected Testnet account to a current FullAccess record", async () => {
  const f = await fixture();
  const auth = await f.service.authenticate(f.request, f.signer.proof(f.challenge));
  assert.deepEqual(auth.body, f.signer.identity);
  assert.match(auth.cookie, /HttpOnly; SameSite=Strict; Path=\/api\//);
  assert.equal(f.calls[1].params.account_id, f.signer.identity.accountId);
  assert.equal(f.calls[1].params.public_key, f.signer.identity.publicKey);
  const request = { headers: { ...f.request.headers, cookie: auth.cookie.split(";")[0] } };
  assert.deepEqual(await f.service.identity(request), f.signer.identity);
  const changedOrigin = { headers: { ...request.headers,
    "x-forwarded-host": "defiaudit.loc.cc", "x-forwarded-proto": "https" } };
  await assert.rejects(f.service.identity(changedOrigin), /verified Testnet wallet session/);
  f.setPermission({ FunctionCall: {} });
  await assert.rejects(f.service.identity(request), /full-access/);
});

test("challenge issuance requires the trusted expected account and exposes it only through configuration", async () => {
  const f = await fixture();
  assert.deepEqual(await f.service.configuration(f.request), { expectedAccountId: "another-verified.testnet" });
  await assert.rejects(f.service.challenge(f.request, "wrong-account.testnet"), /trusted expected account/);
  const missing = createWalletIdentityService({ fetchImpl: async () => ({
    ok: true, json: async () => ({ jsonrpc: "2.0", id: "x", result: { chain_id: "testnet" } }),
  }) });
  await assert.rejects(missing.challenge(f.request, "another-verified.testnet"), /trusted expected Testnet account/);
  const malformed = createWalletIdentityService({ expectedAccountId: "Bad.TESTNET" });
  await assert.rejects(malformed.challenge(f.request, "another-verified.testnet"), /trusted expected Testnet account/);
});

for (const change of ["signature", "malformedSignature", "publicKey", "missing", "extraField", "cookie", "host", "expired", "mainnet", "limitedKey", "missingKey"]) {
  test(`wallet authentication fails closed for ${change}`, async () => {
    const f = await fixture(); const proof = f.signer.proof(f.challenge);
    if (change === "signature") proof.signature = Buffer.alloc(64).toString("base64");
    if (change === "malformedSignature") proof.signature = "%%%not-base64%%%";
    if (change === "publicKey") proof.publicKey = `ed25519:${"1".repeat(31)}2`;
    if (change === "missing") delete proof.accountId;
    if (change === "extraField") proof.untrustedAudience = "https://attacker.invalid";
    if (change === "cookie") delete f.request.headers.cookie;
    if (change === "host") f.request.headers.host = "127.0.0.1:9999";
    if (change === "expired") f.setTime(f.challenge.expiresAt);
    if (change === "mainnet") f.setChain("mainnet");
    if (change === "limitedKey") f.setPermission({ FunctionCall: {} });
    if (change === "missingKey") f.setPermission(undefined);
    await assert.rejects(f.service.authenticate(f.request, proof));
  });
}

test("wallet challenges cannot be replayed and sessions expire or fail on another host", async () => {
  const f = await fixture(); const proof = f.signer.proof(f.challenge);
  const auth = await f.service.authenticate(f.request, proof);
  await assert.rejects(f.service.authenticate(f.request, proof));
  const request = { headers: { host: "127.0.0.1:9999", cookie: auth.cookie.split(";")[0] } };
  await assert.rejects(f.service.identity(request));
  request.headers.host = f.request.headers.host;
  f.setTime(601_000);
  await assert.rejects(f.service.identity(request));
});

test("failed or malformed proofs consume the challenge before a valid proof can be retried", async () => {
  for (const change of ["signature", "extraField"]) {
    const f = await fixture();
    const valid = f.signer.proof(f.challenge);
    const invalid = change === "signature"
      ? { ...valid, signature: Buffer.alloc(64).toString("base64") }
      : { ...valid, untrustedAudience: "https://attacker.invalid" };
    await assert.rejects(f.service.authenticate(f.request, invalid));
    await assert.rejects(f.service.authenticate(f.request, valid), /missing, changed, expired, or consumed/);
    assert.equal(f.calls.length, 0);
  }
});

test("one challenge cannot be accepted twice when authentication requests race", async () => {
  let releaseRpc;
  let statusStarted;
  const rpcStarted = new Promise((resolve) => { statusStarted = resolve; });
  const blockedRpc = new Promise((resolve) => { releaseRpc = resolve; });
  let firstStatus = true;
  const fetchImpl = async (_url, options) => {
    const request = JSON.parse(options.body);
    if (request.method === "status" && firstStatus) {
      firstStatus = false;
      statusStarted();
      await blockedRpc;
    }
    const result = request.method === "status" ? { chain_id: "testnet" } : { permission: "FullAccess", nonce: 0 };
    return { ok: true, json: async () => ({ jsonrpc: "2.0", id: request.id, result }) };
  };
  const service = createWalletIdentityService({ expectedAccountId: "another-verified.testnet", fetchImpl });
  const request = { headers: { host: "127.0.0.1:4173", origin: "http://127.0.0.1:4173" } };
  const issued = await service.challenge(request, "another-verified.testnet");
  request.headers.cookie = issued.cookie.split(";")[0];
  const signer = makeProofFixture("another-verified.testnet");
  const proof = signer.proof(issued.body);
  const first = service.authenticate(request, proof);
  await rpcStarted;
  const second = service.authenticate(request, proof);
  await assert.rejects(second, /missing, changed, expired, or consumed/);
  releaseRpc();
  const results = await Promise.allSettled([first]);
  assert.equal(results.filter(({ status }) => status === "fulfilled").length, 1);
});

test("proof account is bound even if one public key appears on multiple accounts", async () => {
  const f = await fixture();
  const proof = f.signer.proof(f.challenge);
  await assert.rejects(f.service.authenticate(f.request,
    { ...proof, accountId: "other-account.testnet" }), /differs from the server-issued challenge/);

  const secondRequest = { headers: { ...f.request.headers } };
  await assert.rejects(f.service.challenge(secondRequest, "other-account.testnet"), /trusted expected account/);
});

test("NEP-413 server message includes the canonical recipient and application audience", async () => {
  const f = await fixture();
  assert.equal(f.challenge.recipient, "127.0.0.1:4173");
  assert.equal(f.challenge.audience, "http://127.0.0.1:4173");
  assert.ok(f.challenge.message.includes('"audience":"http://127.0.0.1:4173"'));
  assert.ok(f.challenge.message.includes('"recipient":"127.0.0.1:4173"'));
  const auth = await f.service.authenticate(f.request, f.signer.proof(f.challenge));
  assert.deepEqual(auth.body, f.signer.identity);
  assert.match(auth.cookie, /HttpOnly; SameSite=Strict/);
});

function tamperedMessage(challenge) {
  const context = {
    accountId: challenge.accountId,
    audience: challenge.audience,
    chainId: challenge.chainId,
    challengeId: challenge.id,
    expiresAt: challenge.expiresAt,
    network: challenge.network,
    nonce: challenge.nonce,
    purpose: challenge.purpose,
    recipient: challenge.recipient,
  };
  const keys = Object.keys(context).sort();
  return `Sentinel Guard NEP-413 wallet proof\n${JSON.stringify(context, keys)}`;
}

for (const field of ["audience", "recipient", "purpose", "accountId", "network", "chainId", "nonce", "challengeId", "expiresAt"]) {
  test(`fixture-proof context alteration of ${field} cannot authenticate`, async () => {
    const f = await fixture();
    const altered = { ...f.challenge };
    if (field === "expiresAt") altered[field] += 1;
    else if (field === "nonce") altered[field] = Buffer.alloc(32, 9).toString("base64");
    else if (field === "challengeId") altered.id = `${altered.id.slice(0, -1)}${altered.id.endsWith("0") ? "1" : "0"}`;
    else altered[field] = `${altered[field]}-altered`;
    altered.message = tamperedMessage(altered);
    await assert.rejects(f.service.authenticate(f.request, f.signer.proof(altered)));
  });
}

test("RPC errors, missing keys, and malformed RPC responses fail closed during authentication", async () => {
  for (const mode of ["throw", "http-error", "rpc-error", "missing-result", "wrong-envelope", "limited-key"]) {
    const request = { headers: { host: "127.0.0.1:4173", origin: "http://127.0.0.1:4173" } };
    let count = 0;
    const service = createWalletIdentityService({ expectedAccountId: "another-verified.testnet", fetchImpl: async (_url, options) => {
      const call = JSON.parse(options.body); count += 1;
      if (mode === "throw" && count === 1) throw new Error("unavailable");
      if (mode === "http-error" && count === 1) return { ok: false, status: 503 };
      if (call.method === "status") return { ok: true, json: async () => ({ jsonrpc: "2.0", id: call.id, result: { chain_id: "testnet" } }) };
      if (mode === "rpc-error") return { ok: true, json: async () => ({ jsonrpc: "2.0", id: call.id, error: { message: "unavailable" } }) };
      if (mode === "missing-result") return { ok: true, json: async () => ({ jsonrpc: "2.0", id: call.id }) };
      if (mode === "wrong-envelope") return { ok: true, json: async () => ({ jsonrpc: "1.0", id: "wrong", result: { permission: "FullAccess" } }) };
      const permission = mode === "limited-key" ? { FunctionCall: {} } : "FullAccess";
      return { ok: true, json: async () => ({ jsonrpc: "2.0", id: call.id, result: { permission } }) };
    } });
    const signer = makeProofFixture("another-verified.testnet");
    const issued = await service.challenge(request, signer.identity.accountId);
    request.headers.cookie = issued.cookie.split(";")[0];
    await assert.rejects(service.authenticate(request, signer.proof(issued.body)));
  }
});
