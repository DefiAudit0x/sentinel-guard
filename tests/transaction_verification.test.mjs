import assert from "node:assert/strict";
import test from "node:test";
import { createHash } from "node:crypto";
import {
  extractWalletTransactionHash,
  TESTNET_RPC_URL,
  verifySelfTransferOutcome as verifyOutcome,
} from "../ui/transaction_verification.mjs";
import {
  createSelfTransferReview,
  summarizeRiskContext,
  TESTNET_SELF_TRANSFER_ACCOUNT,
  TESTNET_SELF_TRANSFER_AMOUNT_YOCTO,
} from "../ui/self_transfer.mjs";

const transactionHash = "1".repeat(32);
const verifiedIdentity = { network: "testnet", accountId: TESTNET_SELF_TRANSFER_ACCOUNT,
  publicKey: `ed25519:${"1".repeat(32)}` };

function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
}

const intent = {
  action: "transfer", resource: TESTNET_SELF_TRANSFER_ACCOUNT,
  transaction: {
    wallet_identity: verifiedIdentity,
    recipient: TESTNET_SELF_TRANSFER_ACCOUNT, amount_yocto: TESTNET_SELF_TRANSFER_AMOUNT_YOCTO,
    recipient_code_check: {
      status: "NOT_APPLICABLE", network: "testnet", accountId: TESTNET_SELF_TRANSFER_ACCOUNT,
      codeHash: "1".repeat(32), baselineHash: null,
    },
  },
};
const review = await createSelfTransferReview({
  verifiedIdentity,
  senderAccountId: TESTNET_SELF_TRANSFER_ACCOUNT,
  now: 1_700_000_000_000,
  clock: () => 1_700_000_000_000,
  monotonicClock: () => 0,
  result: {
    mode: "TESTNET_PREFLIGHT_READ_ONLY", status: "PREPARED_NOT_SUBMITTED", submitted: false,
    intent, recipientCodeCheck: intent.transaction.recipient_code_check,
    account: { network: "testnet", accountId: TESTNET_SELF_TRANSFER_ACCOUNT, balanceYocto: "2000000000000000000000000" },
    guard: {
      status: "COMPLETED", decision: "ALLOW", request_id: "00000000-0000-4000-8000-000000000001",
      intent_hash: createHash("sha256").update(canonicalJson(intent)).digest("hex"),
      risk: { context: summarizeRiskContext({}) },
    },
  },
});

function verifySelfTransferOutcome(options) {
  return verifyOutcome({ review, ...options });
}

function walletOutcome(hash = transactionHash) {
  return [{
    final_execution_status: "EXECUTED_OPTIMISTIC",
    transaction: {
      hash,
      signer_id: TESTNET_SELF_TRANSFER_ACCOUNT,
      receiver_id: TESTNET_SELF_TRANSFER_ACCOUNT,
      actions: [{ Transfer: { deposit: TESTNET_SELF_TRANSFER_AMOUNT_YOCTO } }],
    },
    transaction_outcome: { id: hash },
  }];
}

function rpcExecution(overrides = {}) {
  return {
    final_execution_status: "FINAL",
    transaction: {
      hash: transactionHash,
      signer_id: TESTNET_SELF_TRANSFER_ACCOUNT,
      receiver_id: TESTNET_SELF_TRANSFER_ACCOUNT,
      actions: [{ Transfer: { deposit: TESTNET_SELF_TRANSFER_AMOUNT_YOCTO } }],
    },
    transaction_outcome: {
      id: transactionHash,
      outcome: { status: { SuccessReceiptId: "receipt-id" } },
    },
    status: { SuccessValue: "" },
    ...overrides,
  };
}

function rpcFetch(result, requests = []) {
  return async (url, options) => {
    assert.equal(url, TESTNET_RPC_URL);
    assert.equal(options.method, "POST");
    const request = JSON.parse(options.body);
    requests.push({ request, signal: options.signal });
    return {
      ok: true,
      status: 200,
      async json() {
        return {
          jsonrpc: "2.0",
          id: "sentinel-guard-transaction-verification",
          result,
        };
      },
    };
  };
}

test("extracts the transaction hash from Meteor's FinalExecutionOutcome[] response", () => {
  assert.equal(extractWalletTransactionHash(walletOutcome()), transactionHash);
  assert.equal(extractWalletTransactionHash([]), null);
  assert.equal(extractWalletTransactionHash([{}]), null);
  assert.equal(extractWalletTransactionHash(walletOutcome("not-a-base58-hash")), null);
  assert.equal(extractWalletTransactionHash([{
    ...walletOutcome()[0],
    transaction_outcome: { id: "2".repeat(32) },
  }]), null);
});

test("independently verifies exact signer, receiver, native transfer, amount, and FINAL success", async () => {
  const requests = [];
  const verified = await verifySelfTransferOutcome({
    walletResult: walletOutcome(),
    fetchImpl: rpcFetch(rpcExecution(), requests),
  });

  assert.equal(verified.state, "VERIFIED");
  assert.equal(verified.transactionHash, transactionHash);
  assert.match(verified.message, /VERIFIED/);
  assert.equal(requests.length, 1);
  assert.deepEqual(requests[0].request, {
    jsonrpc: "2.0",
    id: "sentinel-guard-transaction-verification",
    method: "tx",
    params: {
      tx_hash: transactionHash,
      sender_account_id: TESTNET_SELF_TRANSFER_ACCOUNT,
      wait_until: "FINAL",
    },
  });
});

test("missing or malformed wallet hash returns UNKNOWN without making an RPC request", async () => {
  let rpcCalls = 0;
  const verified = await verifySelfTransferOutcome({
    walletResult: [{ transaction: { hash: transactionHash } }],
    fetchImpl: async () => { rpcCalls += 1; throw new Error("RPC must not run"); },
  });
  assert.equal(verified.state, "UNKNOWN");
  assert.equal(verified.transactionHash, null);
  assert.equal(rpcCalls, 0);
});

test("RPC timeout aborts the one verification request and returns UNKNOWN", async () => {
  let timeoutCallback;
  let requestSignal;
  let markRequestStarted;
  const requestStarted = new Promise((resolve) => { markRequestStarted = resolve; });
  const verification = verifySelfTransferOutcome({
    walletResult: walletOutcome(),
    timeoutMs: 50,
    setTimeoutImpl(callback) { timeoutCallback = callback; return 1; },
    clearTimeoutImpl() {},
    fetchImpl: async (_url, options) => {
      requestSignal = options.signal;
      markRequestStarted();
      return new Promise((_resolve, reject) => {
        requestSignal.addEventListener("abort", () => reject(new Error("aborted")), { once: true });
      });
    },
  });
  await requestStarted;
  assert.equal(typeof timeoutCallback, "function");
  timeoutCallback();
  const verified = await verification;
  assert.equal(verified.state, "UNKNOWN");
  assert.equal(requestSignal.aborted, true);
  assert.match(verified.message, /UNKNOWN/);
});

test("transaction-not-found RPC responses remain UNKNOWN and are not retried", async () => {
  for (const message of ["Transaction not found", "Unknown transaction"]) {
    let calls = 0;
    const verified = await verifySelfTransferOutcome({
      walletResult: walletOutcome(),
      fetchImpl: async () => {
        calls += 1;
        return { ok: true, status: 200, async json() {
          return { jsonrpc: "2.0", id: "sentinel-guard-transaction-verification",
            error: { code: -32000, message } };
        } };
      },
    });
    assert.equal(verified.state, "UNKNOWN");
    assert.equal(verified.transactionHash, transactionHash);
    assert.equal(calls, 1);
  }
});

test("a transaction not yet finalized remains UNKNOWN after one finalized-RPC request", async () => {
  let calls = 0;
  const verified = await verifySelfTransferOutcome({
    walletResult: walletOutcome(),
    fetchImpl: async (...args) => { calls += 1; return rpcFetch(rpcExecution({
      final_execution_status: "EXECUTED_OPTIMISTIC",
    }))(...args); },
  });
  assert.equal(verified.state, "UNKNOWN");
  assert.equal(calls, 1);
});

test("outcome verification keeps the original intent binding after the signing deadline", async () => {
  assert.ok(review.expiresAt < Date.now());
  const verified = await verifySelfTransferOutcome({ walletResult: walletOutcome(), fetchImpl: rpcFetch(rpcExecution()) });
  assert.equal(verified.state, "VERIFIED");
});

test("missing or mutable original review prevents final verification without issuing RPC", async () => {
  for (const invalidReview of [null, { ...review }]) {
    let calls = 0;
    const verified = await verifySelfTransferOutcome({
      review: invalidReview, walletResult: walletOutcome(),
      fetchImpl: async () => { calls += 1; throw new Error("must not request RPC"); },
    });
    assert.equal(verified.state, "NEEDS_REVIEW");
    assert.equal(calls, 0);
  }
});

test("malformed final status or incomplete finality returns UNKNOWN", async () => {
  for (const execution of [
    rpcExecution({ status: { SuccessValue: 3 } }),
    rpcExecution({ status: { SuccessValue: "unexpected-nonempty-result" } }),
    rpcExecution({ final_execution_status: "EXECUTED_OPTIMISTIC" }),
  ]) {
    const verified = await verifySelfTransferOutcome({
      walletResult: walletOutcome(),
      fetchImpl: rpcFetch(execution),
    });
    assert.equal(verified.state, "UNKNOWN");
  }
});

test("malformed RPC envelope returns UNKNOWN with the captured transaction reference", async () => {
  const verified = await verifySelfTransferOutcome({
    walletResult: walletOutcome(),
    fetchImpl: async () => ({
      ok: true,
      async json() {
        return { jsonrpc: "1.0", id: "wrong", result: rpcExecution() };
      },
    }),
  });
  assert.equal(verified.state, "UNKNOWN");
  assert.equal(verified.transactionHash, transactionHash);
});

test("HTTP, JSON-RPC, and transport failures return UNKNOWN without retrying", async () => {
  const failures = [
    async () => ({ ok: false, status: 503 }),
    async () => ({
      ok: true,
      async json() {
        return {
          jsonrpc: "2.0",
          id: "sentinel-guard-transaction-verification",
          error: { code: -32000, message: "unavailable" },
        };
      },
    }),
    async () => { throw new Error("network unavailable"); },
  ];
  for (const fetchImpl of failures) {
    let calls = 0;
    const verified = await verifySelfTransferOutcome({
      walletResult: walletOutcome(),
      fetchImpl: async (...args) => {
        calls += 1;
        return fetchImpl(...args);
      },
    });
    assert.equal(verified.state, "UNKNOWN");
    assert.equal(verified.transactionHash, transactionHash);
    assert.equal(calls, 1);
  }
});

for (const [label, change] of [
  ["wrong signer", { transaction: { ...rpcExecution().transaction, signer_id: "other.testnet" } }],
  ["wrong receiver", { transaction: { ...rpcExecution().transaction, receiver_id: "other.testnet" } }],
  ["wrong amount", { transaction: { ...rpcExecution().transaction, actions: [{ Transfer: { deposit: "1" } }] } }],
  ["incorrect action", { transaction: { ...rpcExecution().transaction, actions: [{ FunctionCall: {} }] } }],
  ["extra action data", { transaction: { ...rpcExecution().transaction, actions: [{ Transfer: {
    deposit: TESTNET_SELF_TRANSFER_AMOUNT_YOCTO, memo: "unexpected",
  } }] } }],
  ["conflicting transaction outcome ID", { transaction_outcome: { id: "2".repeat(32) } }],
]) {
  test(`${label} in finalized RPC result returns NEEDS REVIEW`, async () => {
    const verified = await verifySelfTransferOutcome({
      walletResult: walletOutcome(),
      fetchImpl: rpcFetch(rpcExecution(change)),
    });
    assert.equal(verified.state, "NEEDS_REVIEW");
    assert.equal(verified.transactionHash, transactionHash);
  });
}

test("a finalized matching transaction failure is shown as FAILED, never VERIFIED", async () => {
  let calls = 0;
  const verified = await verifySelfTransferOutcome({
    walletResult: walletOutcome(),
    fetchImpl: async (...args) => {
      calls += 1;
      return rpcFetch(rpcExecution({ status: { Failure: { error_type: "MockFailure", error_message: "mock" } } }))(...args);
    },
  });
  assert.equal(verified.state, "FAILED");
  assert.equal(calls, 1);
});
