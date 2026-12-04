"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { Readable } = require("node:stream");
const test = require("node:test");
const { authenticate, makeProofFixture, verifySyntheticWitness } = require("./wallet_identity_fixture.js");
const STAGE_A_ACCOUNT = "sg-stage-a-20261129-aa8dd2db.testnet";
const STAGE_A_POLICY_PATH = path.resolve(__dirname, "../policy-proposals/stage-a-20261129.json");
const {
  FIXED_RECIPIENT,
  assertPrivatePolicyPath,
  createLocalUiServer,
  readJsonBody,
  validateLocalRequest,
} = require("../app/local_ui_server.js");
const {
  CODE_HASH_BASELINES_ENV_VAR,
  EMPTY_CODE_HASH,
  preflightTestnetNativeTransfer,
  TESTNET_RPC_URL,
} = require("../examples/near_testnet_preflight.js");
const {
  evaluatePolicyIntent,
  runPythonAdapter,
  runPythonPolicyAdapter,
} = require("../examples/guarded_agent_bridge.js");

const projectPolicyDirectory = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-ui-policy-"));
const testPolicyPath = path.join(projectPolicyDirectory, "policy.json");
fs.writeFileSync(testPolicyPath, JSON.stringify({
  version: 1,
  default: "deny",
  allowed_recipients: [FIXED_RECIPIENT],
  max_amount_yocto: "100000000000000000000000",
}), { mode: 0o600 });

test.after(() => fs.rmSync(projectPolicyDirectory, { recursive: true, force: true }));

function rpcFetchStub() {
  const calls = [];
  const fetchImpl = async (url, options) => {
    assert.equal(url, "https://rpc.testnet.near.org");
    assert.equal(options.method, "POST");
    const request = JSON.parse(options.body);
    calls.push(request);
    const result = request.method === "status"
      ? { chain_id: "testnet" }
      : request.params.request_type === "view_access_key" ? { permission: "FullAccess", nonce: 0 } : {
        amount: "900000000000000000000000",
        locked: "0",
        storage_usage: 180,
        code_hash: "11111111111111111111111111111111",
      };
    return {
      ok: true,
      status: 200,
      async json() { return { jsonrpc: "2.0", id: request.id, result }; },
    };
  };
  return { calls, fetchImpl };
}

async function withRecipientBaseline(accountId, callback) {
  const previous = process.env[CODE_HASH_BASELINES_ENV_VAR];
  process.env[CODE_HASH_BASELINES_ENV_VAR] = JSON.stringify([{
    network: "testnet",
    account_id: accountId,
    code_hash: EMPTY_CODE_HASH,
  }]);
  try {
    return await callback();
  } finally {
    if (previous === undefined) delete process.env[CODE_HASH_BASELINES_ENV_VAR];
    else process.env[CODE_HASH_BASELINES_ENV_VAR] = previous;
  }
}

async function withServer(options, callback) {
  const server = createLocalUiServer({ expectedAccountId: "defiaudit0x.testnet",
    verifySignature: verifySyntheticWitness, ...options });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const address = server.address();
  const base = `http://127.0.0.1:${address.port}`;
  try { await callback(base); }
  finally { await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve())); }
}

test("NEP-413 challenge recipient and signed audience bind the authenticated proxy application origin", async () => {
  const { fetchImpl } = rpcFetchStub();
  await withServer({ fetchImpl, expectedAccountId: "proxy-wallet.testnet" }, async (base) => {
    const accountId = "proxy-wallet.testnet";
    const signer = makeProofFixture(accountId);
    const auth = await authenticate(base, signer, {
      "x-forwarded-host": "defiaudit.loc.cc",
      "x-forwarded-proto": "https",
    });
    assert.deepEqual(auth.identity, signer.identity);
    assert.match(auth.challengeSetCookie, /; Secure/);
    assert.match(auth.sessionSetCookie, /; Secure/);
    assert.equal(auth.challenge.audience, "https://defiaudit.loc.cc");
    assert.equal(auth.challenge.recipient, "defiaudit.loc.cc");
    assert.match(auth.challenge.message, /https:\/\/defiaudit\.loc\.cc/);
    assert.match(auth.challenge.message, /defiaudit\.loc\.cc/);

    const headers = {
      "x-forwarded-host": "defiaudit.loc.cc",
      "x-forwarded-proto": "https",
      cookie: auth.cookie,
    };
    const session = await fetch(`${base}/api/wallet/session`, { headers });
    assert.equal(session.status, 200);
    assert.deepEqual(await session.json(), signer.identity);

  });
});

test("omitted generic preflight recipient is resolved only by the server and explicit substitutions still fail", () => {
  const request = validRequest();
  delete request.recipient;
  assert.equal(validateLocalRequest(request).recipient, FIXED_RECIPIENT);
  for (const recipient of ["attacker.testnet", null, ""]) {
    assert.throws(() => validateLocalRequest({ ...request, recipient }), /configured testnet recipient/);
  }
  assert.throws(() => validateLocalRequest({ ...request, expectedAccountId: "attacker.testnet" }), /only accountId/);
});

test("public configuration returns only network while the server enforces its private account pin", async () => {
  const { calls, fetchImpl } = rpcFetchStub();
  await withServer({ fetchImpl, expectedAccountId: "owner-pinned.testnet" }, async (base) => {
    const config = await fetch(`${base}/api/wallet/config`);
    assert.equal(config.status, 200);
    const publicConfig = await config.text();
    assert.deepEqual(JSON.parse(publicConfig), { network: "testnet" });
    assert.doesNotMatch(publicConfig, /expectedAccountId|SENTINEL_GUARD_EXPECTED_ACCOUNT_ID|owner-pinned/);
    const wrong = await fetch(`${base}/api/wallet/challenge`, {
      method: "POST", headers: { "content-type": "application/json", origin: base },
      body: JSON.stringify({ accountId: "other.testnet" }),
    });
    assert.equal(wrong.status, 403);
    const right = await fetch(`${base}/api/wallet/challenge`, {
      method: "POST", headers: { "content-type": "application/json", origin: base },
      body: JSON.stringify({ accountId: "owner-pinned.testnet" }),
    });
    assert.equal(right.status, 200);
    const challenge = await right.json();
    assert.equal(challenge.accountId, "owner-pinned.testnet");
    assert.equal(Object.hasOwn(challenge, "expectedAccountId"), false);
    assert.doesNotMatch(challenge.message, /expectedAccountId|SENTINEL_GUARD_EXPECTED_ACCOUNT_ID/);
    assert.equal(calls.length, 0);
  });
});

test("missing or malformed expected-account configuration fails closed at the server boundary", async () => {
  for (const expectedAccountId of [undefined, null, "", "Bad.TESTNET", "valid.testnet\n", 123]) {
    await withServer({ expectedAccountId }, async (base) => {
      const config = await fetch(`${base}/api/wallet/config`);
      assert.equal(config.status, 503);
      assert.doesNotMatch(await config.text(), /expectedAccountId|SENTINEL_GUARD_EXPECTED_ACCOUNT_ID|Bad\.TESTNET|valid\.testnet/);
      const challenge = await fetch(`${base}/api/wallet/challenge`, {
        method: "POST", headers: { "content-type": "application/json", origin: base },
        body: JSON.stringify({ accountId: "defiaudit0x.testnet" }),
      });
      assert.equal(challenge.status, 403);
    });
  }
});

test("different private server pins produce the same public configuration", async () => {
  for (const expectedAccountId of ["private-first.testnet", "private-second.testnet"]) {
    await withServer({ expectedAccountId }, async (base) => {
      const response = await fetch(`${base}/api/wallet/config`);
      assert.equal(response.status, 200);
      assert.deepEqual(await response.json(), { network: "testnet" });
    });
  }
});

test("client query, headers, and request fields cannot override the private server pin", async () => {
  const { calls, fetchImpl } = rpcFetchStub();
  await withServer({ fetchImpl, expectedAccountId: "private-owner.testnet" }, async (base) => {
    const query = "?expectedAccountId=attacker.testnet&SENTINEL_GUARD_EXPECTED_ACCOUNT_ID=attacker.testnet";
    const headers = { origin: base, "content-type": "application/json",
      "x-expected-account-id": "attacker.testnet" };
    const config = await fetch(`${base}/api/wallet/config${query}`, { headers });
    assert.deepEqual(await config.json(), { network: "testnet" });
    const wrong = await fetch(`${base}/api/wallet/challenge${query}`, {
      method: "POST", headers, body: JSON.stringify({ accountId: "attacker.testnet" }),
    });
    assert.equal(wrong.status, 403);
    for (const override of ["expectedAccountId", "SENTINEL_GUARD_EXPECTED_ACCOUNT_ID"]) {
      const extra = await fetch(`${base}/api/wallet/challenge`, {
        method: "POST", headers,
        body: JSON.stringify({ accountId: "private-owner.testnet", [override]: "attacker.testnet" }),
      });
      assert.equal(extra.status, 400);
    }
    const configPost = await fetch(`${base}/api/wallet/config`, {
      method: "POST", headers, body: JSON.stringify({ expectedAccountId: "attacker.testnet" }),
    });
    assert.equal(configPost.status, 405);
    const issued = await fetch(`${base}/api/wallet/challenge${query}`, {
      method: "POST", headers, body: JSON.stringify({ accountId: "private-owner.testnet" }),
    });
    assert.equal(issued.status, 200);
    const challenge = await issued.json();
    const cookie = issued.headers.get("set-cookie").split(";")[0];
    const proof = makeProofFixture("private-owner.testnet").proof(challenge);
    const injectedProof = await fetch(`${base}/api/wallet/verify`, {
      method: "POST", headers: { ...headers, cookie },
      body: JSON.stringify({ ...proof, expectedAccountId: "attacker.testnet" }),
    });
    assert.equal(injectedProof.status, 401);
    const replay = await fetch(`${base}/api/wallet/verify`, {
      method: "POST", headers: { ...headers, cookie }, body: JSON.stringify(proof),
    });
    assert.equal(replay.status, 401);
    assert.equal(calls.length, 0);
  });
});

test("public configuration preserves Host, Origin, and forwarded-origin rejection", async () => {
  await withServer({}, async (base) => {
    for (const [headers, status] of [
      [{ host: "invalid.invalid" }, 403],
      [{ origin: "https://invalid.invalid" }, 403],
      [{ "x-forwarded-host": "invalid.invalid", "x-forwarded-proto": "https" }, 503],
    ]) {
      // Use raw HTTP: Node fetch normalizes Host instead of sending this negative case.
      const response = await new Promise((resolve, reject) => {
        http.get(`${base}/api/wallet/config`, { headers }, (incoming) => {
          let body = "";
          incoming.setEncoding("utf8");
          incoming.on("data", (chunk) => { body += chunk; });
          incoming.on("end", () => resolve({ status: incoming.statusCode, body }));
        }).on("error", reject);
      });
      assert.equal(response.status, status);
      assert.doesNotMatch(response.body, /expectedAccountId|SENTINEL_GUARD_EXPECTED_ACCOUNT_ID|defiaudit0x/);
    }
  });
});

test("wallet challenges reject unapproved forwarded origins", async () => {
  await withServer({}, async (base) => {
    const response = await fetch(`${base}/api/wallet/challenge`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: base,
        "x-forwarded-host": "attacker.example", "x-forwarded-proto": "https" },
      body: JSON.stringify({ accountId: "proxy-wallet.testnet" }),
    });
    assert.equal(response.status, 403);
  });
});

test("wallet proof POSTs require Origin while same-origin session GETs allow browsers to omit it", async () => {
  const { fetchImpl } = rpcFetchStub();
  await withServer({ fetchImpl, expectedAccountId: "browser-wallet.testnet" }, async (base) => {
    const missingOrigin = await fetch(`${base}/api/wallet/challenge`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ accountId: "browser-wallet.testnet" }),
    });
    assert.equal(missingOrigin.status, 403);

    const auth = await authenticate(base, makeProofFixture("browser-wallet.testnet"));
    const session = await fetch(`${base}/api/wallet/session`, { headers: { cookie: auth.cookie } });
    assert.equal(session.status, 200);
    assert.deepEqual(await session.json(), auth.identity);
  });
});

async function postIntent(base, body, headers = {}) {
  return fetch(`${base}/api/preflight`, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
  });
}

function validRequest(updates = {}) {
  return {
    accountId: "defiaudit0x.testnet",
    recipient: FIXED_RECIPIENT,
    amountYocto: "50000000000000000000000",
    context: { previous_interactions: 3, account_age_days: 365 },
    ...updates,
  };
}

test("server rejects other recipients, amounts above 0.1 NEAR, and invalid context before any preflight or RPC call", async () => {
  let preflightCalls = 0;
  let rpcCalls = 0;
  const noCall = async () => { preflightCalls += 1; throw new Error("must not run"); };
  const fetchImpl = async () => { rpcCalls += 1; throw new Error("must not run"); };
  await withServer({ preflight: noCall, fetchImpl }, async (base) => {
    const wrongRecipient = await postIntent(base, validRequest({ recipient: "mallory.testnet" }));
    assert.equal(wrongRecipient.status, 403);
    assert.match((await wrongRecipient.json()).error, /recipient/);
    const overLimit = await postIntent(base, validRequest({ amountYocto: "100000000000000000000001" }));
    assert.equal(overLimit.status, 403);
    const invalidContext = await postIntent(base, validRequest({ context: { known_malicious: false } }));
    assert.equal(invalidContext.status, 400);
    assert.equal(preflightCalls, 0);
    assert.equal(rpcCalls, 0);
  });
});

test("server preflight uses only a synthetic read-only account connector and mocked testnet RPC", async () => {
  const { calls: rpcCalls, fetchImpl } = rpcFetchStub();
  let capturedConnector;
  const preflight = (options) => {
    capturedConnector = options.connector;
    return preflightTestnetNativeTransfer(options);
  };
  const adapterRunner = (serialized) => runPythonAdapter(serialized, undefined, testPolicyPath);
  const policyAdapterRunner = (serialized) => runPythonPolicyAdapter(serialized, undefined, testPolicyPath);
  await withRecipientBaseline(FIXED_RECIPIENT, () => withServer({ preflight, adapterRunner, policyAdapterRunner, fetchImpl }, async (base) => {
    const response = await postIntent(base, validRequest(), { origin: base });
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("cache-control"), "no-store");
    const result = await response.json();
    assert.equal(result.mode, "TESTNET_PREFLIGHT_READ_ONLY");
    assert.equal(result.status, "PREPARED_NOT_SUBMITTED");
    assert.equal(result.guard.decision, "ALLOW");
    assert.equal(result.account.accountId, "defiaudit0x.testnet");
    assert.equal(result.recipientCodeCheck.status, "MATCHED");
    assert.equal(result.submitted, false);
    assert.deepEqual(rpcCalls.map(({ method }) => method), ["status", "query", "status", "query"]);
    assert.deepEqual(Object.keys(capturedConnector).sort(), ["network", "wallet"]);
    assert.equal(capturedConnector.network, "testnet");
    const wallet = await capturedConnector.wallet();
    assert.deepEqual(Object.keys(wallet), ["getAccounts"]);
    assert.deepEqual(await wallet.getAccounts(), [{ accountId: "defiaudit0x.testnet" }]);
    assert.equal(typeof wallet.signAndSendTransaction, "undefined");
    assert.equal(typeof wallet.signAndSendTransactions, "undefined");
    assert.equal(typeof wallet.signTransaction, "undefined");
  }));
});

test("an explicit host code-integrity requirement still stops without a baseline before RPC", async () => {
  const previousBaseline = process.env[CODE_HASH_BASELINES_ENV_VAR];
  delete process.env[CODE_HASH_BASELINES_ENV_VAR];
  let walletCalls = 0;
  let riskCalls = 0;
  let rpcCalls = 0;
  const preflight = (options) => {
    const originalWallet = options.connector.wallet;
    options.connector.wallet = async () => {
      walletCalls += 1;
      return originalWallet();
    };
    return preflightTestnetNativeTransfer({ ...options, requireCodeIntegrity: true });
  };
  const adapterRunner = (serialized) => {
    riskCalls += 1;
    return runPythonAdapter(serialized, undefined, testPolicyPath);
  };
  const policyAdapterRunner = (serialized) => runPythonPolicyAdapter(serialized, undefined, testPolicyPath);

  try {
    await withServer({
      preflight,
      adapterRunner,
      policyAdapterRunner,
      async fetchImpl() {
        rpcCalls += 1;
        throw new Error("RPC must not be called when the operator baseline is missing");
      },
    }, async (base) => {
      const response = await postIntent(base, validRequest());
      assert.equal(response.status, 200);
      const result = await response.json();
      assert.equal(result.status, "NEEDS_REVIEW");
      assert.equal(result.guard, null);
      assert.equal(result.guard?.decision, undefined);
      assert.equal(result.preliminaryPolicy.allowed, true);
      assert.deepEqual(result.recipientCodeCheck, {
        status: "UNKNOWN",
        reason: "No valid operator code-hash baseline is configured for this testnet recipient",
      });
      assert.equal(result.submitted, false);
      assert.equal(walletCalls, 0);
      assert.equal(rpcCalls, 0);
      assert.equal(riskCalls, 0);
    });
  } finally {
    if (previousBaseline === undefined) delete process.env[CODE_HASH_BASELINES_ENV_VAR];
    else process.env[CODE_HASH_BASELINES_ENV_VAR] = previousBaseline;
  }
});

test("blank context stays UNKNOWN without history points after the read-only checks", async () => {
  const { calls: rpcCalls, fetchImpl } = rpcFetchStub();
  const adapterRunner = (serialized) => runPythonAdapter(serialized, undefined, testPolicyPath);
  const policyAdapterRunner = (serialized) => runPythonPolicyAdapter(serialized, undefined, testPolicyPath);
  const riskRequests = [];
  const policyRequests = [];
  const captureRisk = (serialized) => {
    riskRequests.push(JSON.parse(serialized));
    return adapterRunner(serialized);
  };
  const capturePolicy = (serialized) => {
    policyRequests.push(JSON.parse(serialized));
    return policyAdapterRunner(serialized);
  };
  await withRecipientBaseline(FIXED_RECIPIENT, () => withServer({
    adapterRunner: captureRisk,
    policyAdapterRunner: capturePolicy,
    fetchImpl,
  }, async (base) => {
    const response = await postIntent(base, validRequest({ context: {} }));
    assert.equal(response.status, 200);
    const result = await response.json();
    assert.equal(result.status, "PREPARED_NOT_SUBMITTED");
    assert.equal(result.guard.decision, "ALLOW");
    assert.equal(result.guard.risk.risk_score, 0);
    assert.deepEqual(result.guard.risk.context.account_age_days, { status: "UNKNOWN", value: null });
    assert.deepEqual(result.guard.risk.context.previous_interactions, { status: "UNKNOWN", value: null });
    assert.equal(result.account.accountId, FIXED_RECIPIENT);
    assert.equal(Object.hasOwn(policyRequests[0].intent.transaction, "account_age_days"), false);
    assert.equal(Object.hasOwn(policyRequests[0].intent.transaction, "previous_interactions"), false);
    assert.equal(Object.hasOwn(riskRequests[0].intent.transaction, "account_age_days"), false);
    assert.equal(Object.hasOwn(riskRequests[0].intent.transaction, "previous_interactions"), false);
    assert.equal(result.submitted, false);
    assert.deepEqual(rpcCalls.map(({ method }) => method), ["status", "query", "status", "query"]);
  }));
});

function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
}

function freezeRecursively(value) {
  if (value && typeof value === "object") {
    Object.freeze(value);
    for (const child of Object.values(value)) freezeRecursively(child);
  }
  return value;
}

async function realPreflightReview(requireCodeIntegrity = false) {
  const { createSelfTransferReview, TESTNET_SELF_TRANSFER_AMOUNT_YOCTO } = await import("../ui/self_transfer.mjs");
  const { fetchImpl } = rpcFetchStub();
  let evaluatedIntent;
  let result;
  let verifiedIdentity;
  const priorBaseline = process.env[CODE_HASH_BASELINES_ENV_VAR];
  if (!requireCodeIntegrity) delete process.env[CODE_HASH_BASELINES_ENV_VAR];
  try {
    await withServer({
      preflight: (options) => preflightTestnetNativeTransfer({ ...options, requireCodeIntegrity }),
      adapterRunner: (serialized) => {
        evaluatedIntent = JSON.parse(serialized).intent;
        return runPythonAdapter(serialized, undefined, testPolicyPath);
      },
      policyAdapterRunner: (serialized) => runPythonPolicyAdapter(serialized, undefined, testPolicyPath),
      fetchImpl,
    }, async (base) => {
      const auth = await authenticate(base);
      verifiedIdentity = auth.identity;
      const response = await fetch(`${base}/api/self-transfer/preflight`, {
        method: "POST", headers: { "content-type": "application/json", origin: base, cookie: auth.cookie },
        body: JSON.stringify({ ...validRequest({ context: {}, amountYocto: TESTNET_SELF_TRANSFER_AMOUNT_YOCTO }), network: "testnet" }),
      });
      result = await response.json();
    });
  } finally {
    if (priorBaseline === undefined) delete process.env[CODE_HASH_BASELINES_ENV_VAR];
    else process.env[CODE_HASH_BASELINES_ENV_VAR] = priorBaseline;
  }
  assert.equal(result.status, "PREPARED_NOT_SUBMITTED");
  const options = { result, verifiedIdentity, context: {}, senderAccountId: FIXED_RECIPIENT, now: 1_800_000_000_000,
    clock: () => 1_800_000_000_000, monotonicClock: () => 0 };
  const review = await createSelfTransferReview(options);
  return { result, review, options, evaluatedIntent };
}

test("real Python guard, HTTP response, browser review and final verification bind the same canonical intent", async () => {
  const { verifySelfTransferOutcome } = await import("../ui/transaction_verification.mjs");
  const { assertSelfTransferSigningBoundary } = await import("../ui/self_transfer.mjs");
  for (const strict of [false, true]) {
    await withRecipientBaseline(FIXED_RECIPIENT, async () => {
      const { result, review, evaluatedIntent } = await realPreflightReview(strict);
      assert.deepEqual(result.intent, evaluatedIntent);
      assert.equal(result.guard.intent_hash, createHash("sha256").update(canonicalJson(result.intent)).digest("hex"));
      assert.equal(review.intentHash, result.guard.intent_hash);
      assert.deepEqual(review.guardedIntent, result.intent);
      assert.equal(result.recipientCodeCheck.status, strict ? "MATCHED" : "NOT_APPLICABLE");
      let signingCalls = 0;
      await assertSelfTransferSigningBoundary({
        connector: { network: "testnet" },
        wallet: { getAccounts: async () => [{ accountId: FIXED_RECIPIENT }],
          getVerifiedIdentity: async () => review.verifiedIdentity,
          signAndSendTransaction() { signingCalls += 1; throw new Error("must never sign"); } },
        selectedAccountId: FIXED_RECIPIENT, review,
        clock: () => 1_800_000_000_001, monotonicClock: () => 1,
      });
      assert.equal(signingCalls, 0);
      const hash = "1".repeat(32);
      const execution = {
        final_execution_status: "FINAL", status: { SuccessValue: "" },
        transaction: { hash, signer_id: FIXED_RECIPIENT, receiver_id: FIXED_RECIPIENT,
          actions: [{ Transfer: { deposit: review.guardedIntent.transaction.amount_yocto } }] },
        transaction_outcome: { id: hash },
      };
      const verification = await verifySelfTransferOutcome({
        review, walletResult: [execution],
        fetchImpl: async (_url, init) => ({ ok: true, json: async () => ({
          jsonrpc: "2.0", id: JSON.parse(init.body).id, result: execution,
        }) }),
      });
      assert.equal(verification.state, "VERIFIED");
    });
  }
});

test("modified parameters, context, and derived security signals fail browser review with the original guard hash", async () => {
  const { createSelfTransferReview } = await import("../ui/self_transfer.mjs");
  const { options } = await realPreflightReview();
  for (const alter of [
    (intent) => { intent.transaction.amount_yocto = "1"; },
    (intent) => { intent.transaction.recipient = "other.testnet"; },
    (intent) => { intent.action = "function_call"; },
    (intent) => { intent.resource = "other.testnet"; },
    (intent) => { intent.transaction.account_age_days = 100; },
    (intent) => { intent.transaction.recipient_code_changed = false; },
    (intent) => { intent.transaction.recipient_code_check.codeHash = "1".repeat(31) + "2"; },
    (intent) => { const check = intent.transaction.recipient_code_check; check.status = "MATCHED"; check.baselineHash = check.codeHash; },
  ]) {
    const changed = structuredClone(options.result);
    alter(changed.intent);
    changed.recipientCodeCheck = changed.intent.transaction.recipient_code_check;
    await assert.rejects(createSelfTransferReview({ ...options, result: changed }));
  }
});

test("review rejects contradictory or adverse code checks even with a recomputed intent hash", async () => {
  const { createSelfTransferReview } = await import("../ui/self_transfer.mjs");
  const { options } = await realPreflightReview();
  for (const change of [
    { status: "CHANGED", baselineHash: "1".repeat(31) + "2" },
    { status: "MATCHED", baselineHash: "1".repeat(31) + "2" },
    { status: "NOT_APPLICABLE", baselineHash: EMPTY_CODE_HASH },
  ]) {
    const altered = structuredClone(options.result);
    Object.assign(altered.intent.transaction.recipient_code_check, change);
    altered.recipientCodeCheck = altered.intent.transaction.recipient_code_check;
    altered.guard.intent_hash = createHash("sha256").update(canonicalJson(altered.intent)).digest("hex");
    await assert.rejects(createSelfTransferReview({ ...options, result: altered }), /code check does not permit/);
  }
});

test("a rehashed derived signal cannot escape the original review binding at signing or outcome verification", async () => {
  const { assertSelfTransferSigningBoundary } = await import("../ui/self_transfer.mjs");
  const { verifySelfTransferOutcome } = await import("../ui/transaction_verification.mjs");
  const { review } = await realPreflightReview();
  const changed = structuredClone(review);
  changed.guardedIntent.transaction.recipient_code_check.codeHash = "1".repeat(31) + "2";
  changed.intentHash = createHash("sha256").update(canonicalJson(changed.guardedIntent)).digest("hex");
  freezeRecursively(changed);
  let touched = 0;
  await assert.rejects(assertSelfTransferSigningBoundary({
    connector: { network: "testnet" }, wallet: {
      getVerifiedIdentity: async () => review.verifiedIdentity,
      async getAccounts() { touched += 1; return [{ accountId: FIXED_RECIPIENT }]; },
      signAndSendTransaction() { touched += 1; throw new Error("must never sign"); },
    },
    selectedAccountId: FIXED_RECIPIENT, review: changed,
    clock: () => 1_800_000_000_001, monotonicClock: () => 1,
  }), /binding changed/);
  const verified = await verifySelfTransferOutcome({
    review: changed, walletResult: [], fetchImpl: async () => { touched += 1; throw new Error("must not fetch"); },
  });
  assert.equal(verified.state, "NEEDS_REVIEW");
  assert.equal(touched, 0);
});

test("rejects cross-origin requests and never serves files outside the UI asset allow-list", async () => {
  const allowedConnectOrigins = [new URL(TESTNET_RPC_URL).origin, "https://test.rpc.fastnear.com"];
  const allowedImageSources = ["'self'", "data:"];
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-ui-static-"));
  const staticRoot = path.join(temp, "public");
  const privatePolicy = path.join(temp, "private-policy.json");
  try {
    fs.mkdirSync(path.join(staticRoot, "assets"), { recursive: true });
    fs.writeFileSync(path.join(staticRoot, "index.html"), '<!doctype html><script type="module" crossorigin src="/assets/main.mjs"></script>');
    fs.writeFileSync(path.join(staticRoot, "assets", "main.mjs"), "local script");
    fs.writeFileSync(privatePolicy, "private policy");
    fs.symlinkSync(privatePolicy, path.join(staticRoot, "assets", "policy-link.json"));
    await withServer({ staticRoot }, async (base) => {
      const page = await fetch(`${base}/`);
      assert.equal(page.status, 200);
      assert.equal(page.headers.get("x-frame-options"), "DENY");
      const markup = await page.text();
      const nonce = markup.match(/<script type="module"[^>]*\bnonce="([^"]+)"/)?.[1];
      assert.match(nonce || "", /^[A-Za-z0-9+/=]+$/);
      const csp = page.headers.get("content-security-policy");
      assert.equal(csp, [
        "default-src 'self'",
        `script-src 'self' 'nonce-${nonce}'`,
        "style-src 'self' 'unsafe-inline'",
        `connect-src 'self' ${allowedConnectOrigins.join(" ")}`,
        `img-src ${allowedImageSources.join(" ")}`,
        "frame-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "frame-ancestors 'none'",
      ].join("; "));
      assert.doesNotMatch(csp, /\*/);
      assert.doesNotMatch(csp, /raw\.githubusercontent\.com/);
      assert.doesNotMatch(csp.split("; ").find((directive) => directive.startsWith("script-src ")), /unsafe-inline/);
      assert.match(markup, /<script type="module" crossorigin src="\/assets\/main\.mjs" nonce="[A-Za-z0-9+/=]+">/);
      const secondPage = await fetch(`${base}/`);
      const secondNonce = (await secondPage.text()).match(/nonce="([^"]+)"/)?.[1];
      assert.ok(secondNonce);
      assert.notEqual(secondNonce, nonce, "HTML responses must receive distinct nonces");
      assert.deepEqual(
        csp.split("; ").find((directive) => directive.startsWith("connect-src ")).split(" ").slice(1),
        ["'self'", ...allowedConnectOrigins],
      );
      assert.deepEqual(
        csp.split("; ").find((directive) => directive.startsWith("img-src ")).split(" ").slice(1),
        allowedImageSources,
      );
      assert.doesNotMatch(csp, /hot-dao\/near-selector|azbang\/hot-connector/);
      const privatePath = await fetch(`${base}/policy.json`);
      assert.equal(privatePath.status, 404);
      const encodedTraversal = await fetch(`${base}/assets/%2e%2e/policy.json`);
      assert.equal(encodedTraversal.status, 404);
      const policySymlink = await fetch(`${base}/assets/policy-link.json`);
      assert.equal(policySymlink.status, 404);
      const crossOrigin = await fetch(`${base}/api/preflight`, {
        method: "POST",
        headers: { "content-type": "application/json", origin: "http://evil.example" },
        body: JSON.stringify(validRequest()),
      });
      assert.equal(crossOrigin.status, 403);
    });
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
});

test("policy path must be absolute and outside the generated static UI directory", () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-ui-public-"));
  const staticRoot = path.join(temp, "public");
  const policyInsideStatic = path.join(staticRoot, "assets", "policy.json");
  const privatePolicy = path.join(temp, "private-policy.json");
  fs.mkdirSync(path.dirname(policyInsideStatic), { recursive: true });
  fs.writeFileSync(policyInsideStatic, "{}", { mode: 0o600 });
  fs.writeFileSync(privatePolicy, "{}", { mode: 0o600 });
  try {
    assert.throws(() => assertPrivatePolicyPath(undefined, staticRoot), /absolute local policy path/);
    assert.throws(() => assertPrivatePolicyPath(policyInsideStatic, staticRoot), /must not be inside/);
    assert.doesNotThrow(() => assertPrivatePolicyPath(privatePolicy, staticRoot));
    assert.throws(
      () => assertPrivatePolicyPath(path.join(temp, "missing-policy.json"), staticRoot),
      /resolve to existing real paths/,
    );
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
});

test("an external policy symlink into static assets prevents serving policy content", () => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-ui-policy-link-"));
  const staticRoot = path.join(temp, "public");
  const policyAsset = path.join(staticRoot, "assets", "private-policy.json");
  const externalPolicyLink = path.join(temp, "configured-policy.json");
  const policyContents = '{"version":1,"default":"deny","allowed_recipients":[]}';
  fs.mkdirSync(path.dirname(policyAsset), { recursive: true });
  fs.writeFileSync(policyAsset, policyContents, { mode: 0o600 });
  fs.symlinkSync(policyAsset, externalPolicyLink);
  try {
    assert.equal(fs.realpathSync(externalPolicyLink), fs.realpathSync(policyAsset));
    assert.throws(
      () => assertPrivatePolicyPath(externalPolicyLink, staticRoot),
      /must not be inside/,
    );
    assert.throws(
      () => createLocalUiServer({ staticRoot, policyPath: externalPolicyLink }),
      /must not be inside/,
    );
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
});

test("readJsonBody rejects oversized bodies and non-JSON content types directly", async () => {
  const oversizedRequest = Readable.from([Buffer.alloc(8193, 0x20)]);
  oversizedRequest.headers = { "content-type": "application/json" };
  await assert.rejects(readJsonBody(oversizedRequest), (error) => error.status === 413);

  const nonJsonRequest = Readable.from([Buffer.from("{}")]);
  nonJsonRequest.headers = { "content-type": "text/plain" };
  await assert.rejects(readJsonBody(nonJsonRequest), (error) => error.status === 415);
});

test("request schema is exact and requires canonical positive values within the cap", () => {
  assert.throws(() => validateLocalRequest(validRequest({ extra: true })), /only accountId/);
  assert.throws(() => validateLocalRequest(validRequest({ amountYocto: "01" })), /canonical/);
  assert.throws(() => validateLocalRequest(validRequest({ amountYocto: "0" })), /greater than zero/);
  assert.doesNotThrow(() => validateLocalRequest(validRequest({ amountYocto: "100000000000000000000000" })));
});

test("account IDs require an exact full-string match and reject trailing LF and CR", () => {
  const valid = validateLocalRequest(validRequest({ accountId: "alice.testnet" }));
  assert.equal(valid.accountId, "alice.testnet");
  for (const suffix of ["\n", "\r"]) {
    assert.throws(
      () => validateLocalRequest(validRequest({ accountId: `alice.testnet${suffix}` })),
      /valid connected NEAR account/,
    );
  }
});

test("authenticated dynamic and legacy Testnet accounts bind policy, canonical intent, review, and final outcome", async () => {
  const { createSelfTransferReview, assertSelfTransferSigningBoundary } = await import("../ui/self_transfer.mjs");
  const { verifySelfTransferOutcome } = await import("../ui/transaction_verification.mjs");
  for (const accountId of ["dynamic-wallet.testnet", FIXED_RECIPIENT]) {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-dynamic-policy-"));
    const policyPath = path.join(directory, "policy.json");
    fs.writeFileSync(policyPath, JSON.stringify({ version: 1, default: "deny",
      allowed_recipients: [accountId], max_amount_yocto: "1000000000000000000000" }), { mode: 0o600 });
    const prior = process.env[CODE_HASH_BASELINES_ENV_VAR];
    delete process.env[CODE_HASH_BASELINES_ENV_VAR];
    try {
      const { fetchImpl } = rpcFetchStub();
      await withServer({ fetchImpl, expectedAccountId: accountId,
        adapterRunner: (serialized) => runPythonAdapter(serialized, undefined, policyPath),
        policyAdapterRunner: (serialized) => runPythonPolicyAdapter(serialized, undefined, policyPath),
      }, async (base) => {
        const auth = await authenticate(base, makeProofFixture(accountId));
        const body = { network: "testnet", accountId, recipient: accountId,
          amountYocto: "1000000000000000000000", context: {} };
        const post = (value, cookie = auth.cookie) => fetch(`${base}/api/self-transfer/preflight`, {
          method: "POST", headers: { "content-type": "application/json", origin: base, cookie }, body: JSON.stringify(value),
        });
        const response = await post(body);
        assert.equal(response.status, 200);
        const result = await response.json();
        assert.equal(result.status, "PREPARED_NOT_SUBMITTED");
        assert.deepEqual(result.intent.transaction.wallet_identity, auth.identity);
        assert.equal(result.intent.resource, accountId);
        assert.equal(result.account.accountId, accountId);
        const review = await createSelfTransferReview({ result, senderAccountId: accountId,
          verifiedIdentity: auth.identity });
        assert.equal(review.signingParams.signerId, accountId);
        assert.equal(review.signingParams.receiverId, accountId);
        assert.deepEqual(review.verifiedIdentity, auth.identity);
        await assertSelfTransferSigningBoundary({ connector: { network: "testnet" },
          wallet: { getAccounts: async () => [{ accountId }], getVerifiedIdentity: async () => auth.identity,
            signAndSendTransaction() { throw new Error("must not sign"); } },
          selectedAccountId: accountId, review });
        const hash = "1".repeat(32);
        const execution = { final_execution_status: "FINAL", status: { SuccessValue: "" },
          transaction: { hash, signer_id: accountId, receiver_id: accountId,
            actions: [{ Transfer: { deposit: body.amountYocto } }] }, transaction_outcome: { id: hash } };
        const outcome = await verifySelfTransferOutcome({ review, walletResult: [execution],
          fetchImpl: async (_url, init) => {
            const request = JSON.parse(init.body);
            assert.equal(request.params.sender_account_id, accountId);
            return { ok: true, json: async () => ({ jsonrpc: "2.0", id: request.id, result: execution }) };
          } });
        assert.equal(outcome.state, "VERIFIED");
        const invalid = [
          { ...body, recipient: "different.testnet" }, { ...body, accountId: "different.testnet" },
          { ...body, amountYocto: "1000000000000000000001" }, { ...body, amountYocto: "1" },
          { ...body, network: "mainnet" }, { ...body, action: "function_call" },
          { ...body, asset: "FT" }, { ...body, asset: "NFT" },
          { ...body, actions: [{ type: "FunctionCall" }] }, { ...body, transactions: [body, body] },
          { ...body, context: { wallet_identity: auth.identity } },
          Object.fromEntries(Object.entries(body).filter(([key]) => key !== "accountId")),
        ];
        for (const value of invalid) assert.ok((await post(value)).status >= 400);
        assert.equal((await post(body, "")).status, 401);
        for (const identity of [undefined, { ...auth.identity, accountId: "different.testnet" },
          { ...auth.identity, network: "mainnet" }]) {
          await assert.rejects(createSelfTransferReview({ result, senderAccountId: accountId, verifiedIdentity: identity }));
        }
        await assert.rejects(assertSelfTransferSigningBoundary({ connector: { network: "testnet" },
          wallet: { getAccounts: async () => [{ accountId }],
            getVerifiedIdentity: async () => ({ ...auth.identity, publicKey: `ed25519:${"1".repeat(31)}2` }),
            signAndSendTransaction() { throw new Error("must not sign"); } },
          selectedAccountId: accountId, review }), /identity changed/);
      });
    } finally {
      if (prior === undefined) delete process.env[CODE_HASH_BASELINES_ENV_VAR];
      else process.env[CODE_HASH_BASELINES_ENV_VAR] = prior;
      fs.rmSync(directory, { recursive: true, force: true });
    }
  }
});

test("dynamic authenticated identity does not bypass the existing recipient policy", async () => {
  const { fetchImpl } = rpcFetchStub();
  await withServer({ fetchImpl, expectedAccountId: "not-allowed.testnet",
    adapterRunner: (serialized) => runPythonAdapter(serialized, undefined, testPolicyPath),
    policyAdapterRunner: (serialized) => runPythonPolicyAdapter(serialized, undefined, testPolicyPath),
  }, async (base) => {
    const accountId = "not-allowed.testnet";
    const auth = await authenticate(base, makeProofFixture(accountId));
    const response = await fetch(`${base}/api/self-transfer/preflight`, {
      method: "POST", headers: { "content-type": "application/json", origin: base, cookie: auth.cookie },
      body: JSON.stringify({ network: "testnet", accountId, recipient: accountId,
        amountYocto: "1000000000000000000000", context: {} }),
    });
    const result = await response.json();
    assert.equal(result.status, "BLOCKED");
    assert.equal(result.policy.reason, "recipient_not_allowed");
    assert.equal(result.guard, null);
    assert.equal(result.submitted, false);
  });
});

test("inactive Stage A proposal is exact-recipient policy data and the route rejects every non-exact transfer", async () => {
  const proposal = JSON.parse(fs.readFileSync(STAGE_A_POLICY_PATH, "utf8"));
  assert.deepEqual(proposal, { version: 1, default: "deny", allowed_recipients: [STAGE_A_ACCOUNT],
    max_amount_yocto: "1000000000000000000000" });
  const policyOnly = (recipient, amount) => evaluatePolicyIntent({ request_id: "stage-a-policy-fixture",
    intent: { action: "transfer", resource: recipient,
      transaction: { recipient, amount_yocto: amount } } }, {
    adapterRunner: (serialized) => runPythonPolicyAdapter(serialized, undefined, STAGE_A_POLICY_PATH),
  }).response;
  assert.equal(policyOnly(STAGE_A_ACCOUNT, "1000000000000000000000").allowed, true);
  assert.equal(policyOnly("other-stage-a.testnet", "1000000000000000000000").allowed, false);
  assert.equal(policyOnly(STAGE_A_ACCOUNT, "1000000000000000000001").allowed, false);

  const { fetchImpl } = rpcFetchStub();
  await withServer({ fetchImpl, expectedAccountId: STAGE_A_ACCOUNT,
    adapterRunner: (serialized) => runPythonAdapter(serialized, undefined, STAGE_A_POLICY_PATH),
    policyAdapterRunner: (serialized) => runPythonPolicyAdapter(serialized, undefined, STAGE_A_POLICY_PATH),
  }, async (base) => {
    const auth = await authenticate(base, makeProofFixture(STAGE_A_ACCOUNT));
    const validBody = { network: "testnet", accountId: STAGE_A_ACCOUNT, recipient: STAGE_A_ACCOUNT,
      amountYocto: "1000000000000000000000", context: {} };
    const send = (body) => fetch(`${base}/api/self-transfer/preflight`, {
      method: "POST", headers: { "content-type": "application/json", origin: base, cookie: auth.cookie },
      body: JSON.stringify(body),
    });
    const valid = await send(validBody);
    assert.equal(valid.status, 200);
    const validResult = await valid.json();
    assert.equal(validResult.status, "PREPARED_NOT_SUBMITTED");
    assert.equal(validResult.submitted, false);

    const rejected = [
      { ...validBody, accountId: "other-stage-a.testnet" },
      { ...validBody, recipient: "other-stage-a.testnet" },
      { ...validBody, amountYocto: "999999999999999999999" },
      { ...validBody, amountYocto: "1000000000000000000001" },
      { ...validBody, network: "mainnet" },
      { ...validBody, action: "function_call" },
      { ...validBody, asset: "FT" },
      { ...validBody, asset: "NFT" },
      { ...validBody, actions: [{ type: "FunctionCall" }] },
      { ...validBody, transactions: [{ ...validBody }, { ...validBody }] },
    ];
    for (const body of rejected) assert.ok((await send(body)).status >= 400, JSON.stringify(body));
  });
});
