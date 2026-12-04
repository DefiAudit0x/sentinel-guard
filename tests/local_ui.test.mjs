import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { runInNewContext } from "node:vm";
import test from "node:test";
import { MeteorConnect as ActualMeteorConnect, serializeMessageNep413 } from "@meteorwallet/sdk";
import { amountToYocto, mountUI } from "../ui/controller.mjs";
import {
  createMeteorConnectAdapter,
  mountLocalUI,
} from "../ui/main.mjs";
import { normalizeMeteorMessageResult } from "../ui/wallet_proof.mjs";
import {
  summarizeRiskContext,
  TESTNET_SELF_TRANSFER_ACCOUNT,
  TESTNET_SELF_TRANSFER_AMOUNT_YOCTO,
  walletOwnershipMessage,
} from "../ui/self_transfer.mjs";

const require = createRequire(import.meta.url);
const { createLocalUiServer } = require("../app/local_ui_server.js");
const { makeProofFixture, verifySyntheticWitness } = require("./wallet_identity_fixture.js");
const TESTNET_RECIPIENT = "defiaudit0x.testnet";

let guardRequestCounter = 1;
const fixtureIdentity = (accountId = TESTNET_SELF_TRANSFER_ACCOUNT) => ({
  network: "testnet", accountId, publicKey: `ed25519:${"1".repeat(32)}`,
});
const sessionIdentityFetch = async (url) => ({ ok: true, json: async () =>
  url.endsWith("/config") ? { network: "testnet" } : fixtureIdentity() });

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((resolvePromise, rejectPromise) => {
    resolve = resolvePromise;
    reject = rejectPromise;
  });
  return { promise, resolve, reject };
}

function meteorActionError(endTags, message) {
  const error = new Error(message);
  error.name = "MeteorActionError";
  error._reason = { message, endTags };
  return error;
}

function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
}

async function hashIntent(intent) {
  const bytes = new TextEncoder().encode(canonicalJson(intent));
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function makeSelfTransferResult({
  identity = fixtureIdentity(),
  context = { previous_interactions: 3, account_age_days: 365 },
  intent: suppliedIntent,
  guard: suppliedGuard = {},
  account: suppliedAccount = {},
  ...topLevel
} = {}) {
  const intent = suppliedIntent || {
    action: "transfer",
    resource: identity.accountId,
    transaction: {
      recipient: identity.accountId,
      wallet_identity: identity,
      amount_yocto: TESTNET_SELF_TRANSFER_AMOUNT_YOCTO,
      recipient_code_check: {
        status: "NOT_APPLICABLE", network: "testnet", accountId: identity.accountId,
        codeHash: "1".repeat(32), baselineHash: null,
      },
      ...context,
    },
  };
  const requestId = suppliedGuard.request_id
    || `00000000-0000-4000-8000-${String(guardRequestCounter++).padStart(12, "0")}`;
  return {
    mode: "TESTNET_PREFLIGHT_READ_ONLY",
    status: "PREPARED_NOT_SUBMITTED",
    submitted: false,
    intent,
    recipientCodeCheck: intent.transaction.recipient_code_check,
    guard: {
      request_id: requestId,
      intent_hash: await hashIntent(intent),
      status: "COMPLETED",
      decision: "ALLOW",
      risk: { context: summarizeRiskContext(context) },
      ...suppliedGuard,
    },
    account: {
      network: "testnet",
      accountId: identity.accountId,
      balanceYocto: "5000000000000000000000",
      ...suppliedAccount,
    },
    ...topLevel,
  };
}

async function makeSelfTransferApp({
  result,
  walletAccounts = [
    { accountId: TESTNET_SELF_TRANSFER_ACCOUNT },
    { accountId: "secondary.testnet" },
  ],
  getAccountsImpl,
  network = "testnet",
  now = 1_800_000_000_000,
  monotonicNow = 0,
  monotonicClockImpl,
  jsonError,
  walletError,
  walletResult = { transaction: "mock-only" },
  fetchImpl: customFetchImpl,
} = {}) {
  const initialWallNow = now;
  const initialMonotonicNow = monotonicNow;
  const calls = {
    createConnector: 0,
    connect: 0,
    getAccounts: 0,
    connectorWallet: 0,
    signAndSendTransaction: 0,
    signAndSendTransactions: 0,
    signTransaction: 0,
    requests: [],
  };
  const document = makeDocument();
  const windowObject = new FakeWindow();
  const timers = [];
  const setTimeoutImpl = (callback, delay) => {
    const timer = { callback, delay, cleared: false, fired: false };
    timers.push(timer);
    return timer;
  };
  const clearTimeoutImpl = (timer) => { timer.cleared = true; };
  document.elements.get("#previous-interactions").value = "3";
  document.elements.get("#account-age-days").value = "365";
  const wallet = makeConnectedWallet(calls, getAccountsImpl || (async () => walletAccounts));
  wallet.getVerifiedIdentity = async () => result?.intent?.transaction?.wallet_identity || fixtureIdentity();
  wallet.signAndSendTransaction = async (params, options) => {
    calls.signAndSendTransaction += 1;
    calls.signingParams = params;
    calls.signingOptions = options;
    options.onWalletPromptStarted?.();
    if (walletError) throw walletError;
    return walletResult;
  };
  const connector = makeConnector(calls, wallet);
  connector.network = network;
  mountUI({
    createConnector() { calls.createConnector += 1; return connector; },
    document,
    connectionEnabled: true,
    clock: () => now,
    monotonicClock: monotonicClockImpl || (() => monotonicNow),
    setTimeoutImpl,
    clearTimeoutImpl,
    windowObject,
    async fetchImpl(url, options) {
      calls.requests.push({ url, options });
      if (customFetchImpl) return customFetchImpl(url, options);
      return {
        ok: true,
        async json() {
          if (jsonError) throw jsonError;
          return result;
        },
      };
    },
  });
  await document.elements.get("#connect-wallet").emit("click");
  return {
    calls,
    document,
    windowObject,
    wallet,
    connector,
    setNow(value) {
      now = value;
      monotonicNow = initialMonotonicNow + (value - initialWallNow);
    },
    setWallNow(value) { now = value; },
    setMonotonicNow(value) { monotonicNow = value; },
    fireTimer(delay) {
      const timer = timers.find((item) => item.delay === delay && !item.cleared && !item.fired);
      assert.ok(timer, `no active timer with delay ${delay}`);
      timer.fired = true;
      timer.callback();
    },
  };
}

class FakeElement {
  constructor() {
    this.listeners = new Map();
    this.children = [];
    this.disabled = false;
    this.hidden = false;
    this.value = "";
    this.textContent = "";
  }
  get firstChild() { return this.children[0] || null; }
  addEventListener(type, listener) {
    const current = this.listeners.get(type) || [];
    current.push(listener);
    this.listeners.set(type, current);
  }
  async emit(type, event = {}) {
    for (const listener of this.listeners.get(type) || []) await listener(event);
  }
  appendChild(child) {
    this.children.push(child);
    if (this.children.length === 1 && this.value === "") this.value = child.value;
    return child;
  }
  removeChild(child) {
    this.children = this.children.filter((item) => item !== child);
    if (this.value === child.value) this.value = this.children[0]?.value || "";
    return child;
  }
}

function makeDocument() {
  const ids = [
    "#connect-wallet", "#verify-wallet", "#account-select", "#wallet-status", "#preflight-form",
    "#amount", "#previous-interactions", "#account-age-days", "#run-preflight",
    "#result-card", "#result-status", "#result-details", "#prepare-self-transfer",
    "#self-transfer-status", "#transfer-review", "#review-status", "#review-details",
    "#transaction-reference",
    "#sign-self-transfer", "#cancel-self-transfer",
  ];
  const elements = new Map(ids.map((id) => [id, new FakeElement()]));
  const listeners = new Map();
  elements.get("#amount").value = "0.05";
  const appScript = { nonce: "test-csp-nonce", getAttribute(name) { return name === "nonce" ? this.nonce : null; } };
  return {
    elements,
    listeners,
    hidden: false,
    visibilityState: "visible",
    addEventListener(type, listener) {
      const current = listeners.get(type) || [];
      current.push(listener);
      listeners.set(type, current);
    },
    async emit(type, event = {}) {
      for (const listener of listeners.get(type) || []) await listener(event);
    },
    querySelector(selector) {
      if (selector === 'script[type="module"][nonce]' || selector === "script[nonce]") return appScript;
      return elements.get(selector) || null;
    },
    createElement() { return new FakeElement(); },
  };
}

class FakeWindow {
  constructor(origin = "http://127.0.0.1:4173") {
    this.location = { origin };
    this.listeners = new Map();
  }
  addEventListener(type, listener) {
    const current = this.listeners.get(type) || [];
    current.push(listener);
    this.listeners.set(type, current);
  }
  async emit(type, event = {}) {
    for (const listener of this.listeners.get(type) || []) await listener(event);
  }
}

function makeConnectedWallet(calls, getAccounts = async () => [
  { accountId: "defiaudit0x.testnet" }, { accountId: "secondary.testnet" },
]) {
  return {
    async getAccounts(options) {
      calls.getAccounts += 1;
      calls.getAccountsOptions = options;
      return getAccounts();
    },
    async signAndSendTransaction(params) {
      calls.signAndSendTransaction += 1;
      calls.signingParams = params;
      throw new Error("must not run");
    },
    async signAndSendTransactions() { calls.signAndSendTransactions += 1; throw new Error("must not run"); },
    async signTransaction() { calls.signTransaction += 1; throw new Error("must not run"); },
  };
}

function makeConnector(calls, wallet) {
  const handlers = new Map();
  return {
    network: "testnet",
    async connect() { calls.connect += 1; return wallet; },
    async wallet() { calls.connectorWallet += 1; throw new Error("wallet() must not be called by the UI"); },
    on(event, callback) { handlers.set(event, callback); },
    handlers,
  };
}

test("converts decimal NEAR exactly and enforces positive amount and 0.1 NEAR cap", () => {
  assert.equal(amountToYocto("0.05"), "50000000000000000000000");
  assert.equal(amountToYocto("0.1"), "100000000000000000000000");
  assert.throws(() => amountToYocto("0"), /greater than zero/);
  assert.throws(() => amountToYocto("0.100000000000000000000001"), /0.1 NEAR cap/);
  assert.throws(() => amountToYocto("1e-3"), /plain decimal/);
  assert.throws(() => amountToYocto("0.0000000000000000000000001"), /plain decimal/);
});

test("discloses Meteor SDK sign-in scope, separate transfer review, and RPC data use", () => {
  const markup = readFileSync(new URL("../ui/index.html", import.meta.url), "utf8");
  const riskIndex = markup.indexOf('id="meteor-sdk-disclosure"');
  const connectIndex = markup.indexOf('id="connect-wallet"');
  const rpcIndex = markup.indexOf('id="rpc-disclosure"');
  const preflightIndex = markup.indexOf('id="run-preflight"');
  assert.ok(riskIndex >= 0 && riskIndex < connectIndex, "SDK scope must precede Connect");
  assert.ok(rpcIndex >= 0 && rpcIndex < preflightIndex, "RPC disclosure must precede preflight");
  const riskDisclosure = markup.slice(riskIndex, connectIndex);
  assert.match(riskDisclosure, /@meteorwallet\/sdk/i);
  assert.match(riskDisclosure, /Connect does not request a function-call key, message signature, or transaction/i);
  assert.match(riskDisclosure, /Verify button requests an off-chain NEP-413 ownership proof, not a transaction/i);
  assert.match(riskDisclosure, /fixed self-transfer requires that proof, local ALLOW, an exact review, and a second click/i);
  assert.match(riskDisclosure, /live transfer has not been tested/i);
  assert.match(markup, /Testnet account record saved by Meteor SDK/i);
  assert.match(markup, /not a live wallet account list/i);
  assert.match(markup, /not proof of current wallet ownership/i);
  assert.match(markup, /two-minute deadline from review creation.*remains active after you click Sign and ends only when the wallet prompt starts.*If it expires before then, the wallet prompt will not open/i);
  assert.match(markup, /this page cannot cancel it/i);
  const rpcDisclosure = markup.slice(rpcIndex, preflightIndex);
  assert.match(rpcDisclosure, /policy-only check runs before any RPC/i);
  assert.match(rpcDisclosure, /If policy allows the request and the other preflight checks pass,.*selected sender and recipient public account IDs to <code>https:\/\/rpc\.testnet\.near\.org<\/code> for read-only account lookups/i);
  assert.match(rpcDisclosure, /Final risk evaluation runs after those account reads and may return WARN or BLOCK/i);
  assert.doesNotMatch(rpcDisclosure, /WARN or BLOCK stops before that RPC read/i);
});

test("UI does not connect on mount and runs only read-only preflight after an explicit click", async () => {
  const calls = {
    createConnector: 0,
    connect: 0,
    getAccounts: 0,
    connectorWallet: 0,
    signAndSendTransaction: 0,
    signAndSendTransactions: 0,
    signTransaction: 0,
  };
  const document = makeDocument();
  const connector = makeConnector(calls, makeConnectedWallet(calls));
  const requests = [];
  const result = {
    mode: "TESTNET_PREFLIGHT_READ_ONLY",
    status: "PREPARED_NOT_SUBMITTED",
    submitted: false,
    guard: { decision: "ALLOW" },
    account: { network: "testnet", accountId: "defiaudit0x.testnet", balanceYocto: "900000000000000000000000" },
    intent: { transaction: { recipient: TESTNET_RECIPIENT, amount_yocto: "50000000000000000000000" } },
  };
  mountUI({
    createConnector() { calls.createConnector += 1; return connector; },
    document,
    connectionEnabled: true,
    async fetchImpl(url, options) {
      requests.push({ url, options });
      return { ok: true, async json() { return result; } };
    },
  });

  assert.equal(calls.createConnector, 0);
  assert.equal(calls.connect, 0);
  assert.equal(calls.getAccounts, 0);
  assert.equal(calls.connectorWallet, 0);
  assert.equal(document.elements.get("#run-preflight").disabled, true);

  await document.elements.get("#connect-wallet").emit("click");
  assert.equal(calls.createConnector, 1);
  assert.equal(calls.connect, 1);
  assert.equal(calls.getAccounts, 1);
  assert.equal(document.elements.get("#account-select").disabled, false);
  assert.equal(document.elements.get("#account-select").children.length, 2);
  assert.equal(document.elements.get("#account-select").value, "defiaudit0x.testnet");
  assert.equal(document.elements.get("#run-preflight").disabled, false);

  document.elements.get("#previous-interactions").value = "3";
  document.elements.get("#account-age-days").value = "365";
  await document.elements.get("#preflight-form").emit("submit", { preventDefault() {} });
  assert.equal(requests.length, 1);
  assert.equal(requests[0].url, "/api/preflight");
  assert.equal(requests[0].options.method, "POST");
  assert.deepEqual(JSON.parse(requests[0].options.body), {
    accountId: "defiaudit0x.testnet",
    amountYocto: "50000000000000000000000",
    context: { previous_interactions: 3, account_age_days: 365 },
  });
  assert.match(document.elements.get("#result-status").textContent, /PREPARED_NOT_SUBMITTED/);
  assert.equal(calls.connectorWallet, 0);
  assert.equal(calls.signAndSendTransaction, 0);
  assert.equal(calls.signAndSendTransactions, 0);
  assert.equal(calls.signTransaction, 0);
});

test("entry point lazy loads Meteor SDK and requests ordinary sign-in only after an explicit click", async () => {
  const calls = { moduleLoad: 0, construct: 0, initialize: 0, actions: [], prompts: [], getAccount: 0 };
  const storage = { async getItem() { return null; }, async setItem() {}, async removeItem() {} };
  const signedInAccount = {
    identifier: { blockchain: "near", network: "testnet", accountId: "sample.testnet" },
  };
  class StubMeteorConnect {
    constructor() { calls.construct += 1; }
    async initialize(options) {
      calls.initialize += 1;
      calls.initializeOptions = options;
    }
    async createAction(request) {
      calls.actions.push(request);
      return {
        async promptForExecution() {
          calls.prompts.push(request.id);
          if (request.id !== "near::sign_in") throw new Error("Unexpected action in sign-in test");
          calls.storedAccount = signedInAccount;
          return signedInAccount;
        },
      };
    }
    async getAccount(identifier) {
      calls.getAccount += 1;
      const account = calls.storedAccount;
      return account?.identifier.blockchain === identifier.blockchain
        && account.identifier.network === identifier.network
        && account.identifier.accountId === identifier.accountId
        ? account
        : undefined;
    }
  }
  const document = makeDocument();
  const windowObject = new FakeWindow();
  mountLocalUI({
    document,
    windowObject,
    async loadMeteorSdk() {
      calls.moduleLoad += 1;
      return { MeteorConnect: StubMeteorConnect, webpage_local_storage: storage };
    },
  });

  assert.equal(document.elements.get("#connect-wallet").disabled, false);
  assert.equal(calls.moduleLoad, 0);
  assert.equal(calls.construct, 0);
  assert.equal(calls.initialize, 0);
  assert.equal(calls.actions.length, 0);
  assert.equal(calls.getAccount, 0);
  await document.elements.get("#connect-wallet").emit("click");

  assert.equal(calls.moduleLoad, 1);
  assert.equal(calls.construct, 1);
  assert.equal(calls.initialize, 1);
  assert.equal(calls.initializeOptions.storage, storage);
  assert.equal(calls.initializeOptions.mobileBridge.enabled, false);
  assert.equal(calls.initializeOptions.mobileBridge.autoOpenPairedWallet, false);
  assert.deepEqual(calls.initializeOptions.mobileBridge.partnerMetadata, {
    name: "Sentinel Guard Local Testnet Demo",
    description: "NEAR Testnet account sign-in and fixed-transfer review",
    originUrl: "http://127.0.0.1:4173",
  });
  assert.deepEqual(calls.initializeOptions.mobileBridge.transferAccounts, { enabled: false });
  assert.deepEqual(calls.initializeOptions.mobileBridge.newKeyTransfer, { enabled: false });
  assert.deepEqual(calls.actions, [{
    id: "near::sign_in",
    input: { target: { blockchain: "near", network: "testnet" } },
  }]);
  assert.equal(Object.hasOwn(calls.actions[0].input, "addFunctionCallKey"), false);
  assert.deepEqual(calls.prompts, ["near::sign_in"]);
  assert.equal(calls.actions.some(({ id }) => id === "near::sign_transactions"), false);
  assert.equal(calls.getAccount, 2);
  assert.equal(document.elements.get("#account-select").children.length, 1);
  assert.equal(document.elements.get("#account-select").value, "sample.testnet");
  assert.equal(document.elements.get("#run-preflight").disabled, false);
});

test("mocked fixed transfer uses the Testnet account record saved by Meteor SDK only after ALLOW and review", async () => {
  const calls = { actions: [], prompts: [], getAccount: 0 };
  const signedInAccount = {
    identifier: {
      blockchain: "near",
      network: "testnet",
      accountId: TESTNET_SELF_TRANSFER_ACCOUNT,
    },
  };
  class StubMeteorConnect {
    async initialize() {}
    async createAction(request) {
      calls.actions.push(request);
      return {
        async promptForExecution() {
          calls.prompts.push(request.id);
          if (request.id === "near::sign_in") {
            calls.storedAccount = signedInAccount;
            return signedInAccount;
          }
          return [{ mockOnly: true }];
        },
      };
    }
    async getAccount(identifier) {
      calls.getAccount += 1;
      const account = calls.storedAccount;
      return account?.identifier.blockchain === identifier.blockchain
        && account.identifier.network === identifier.network
        && account.identifier.accountId === identifier.accountId
        ? account
        : undefined;
    }
  }
  const adapter = createMeteorConnectAdapter({
    MeteorConnect: StubMeteorConnect,
    webpage_local_storage: {},
    windowObject: new FakeWindow(),
    fetchImpl: sessionIdentityFetch,
  });
  const document = makeDocument();
  document.elements.get("#previous-interactions").value = "3";
  document.elements.get("#account-age-days").value = "365";
  const result = await makeSelfTransferResult();
  mountUI({
    createConnector: () => adapter,
    document,
    connectionEnabled: true,
    async fetchImpl() { return { ok: true, async json() { return result; } }; },
  });

  assert.equal(calls.actions.length, 0, "mount must not initialize or connect to Meteor");
  await document.elements.get("#connect-wallet").emit("click");
  assert.deepEqual(calls.prompts, ["near::sign_in"]);
  assert.equal(calls.actions.some(({ id }) => id === "near::sign_transactions"), false);

  await document.elements.get("#prepare-self-transfer").emit("click");
  assert.equal(document.elements.get("#transfer-review").hidden, false,
    document.elements.get("#self-transfer-status").textContent);
  assert.deepEqual(calls.prompts, ["near::sign_in"], "ALLOW and review must not open a transaction prompt");
  assert.equal(calls.actions.some(({ id }) => id === "near::sign_transactions"), false);

  await document.elements.get("#sign-self-transfer").emit("click");
  assert.deepEqual(calls.prompts, ["near::sign_in", "near::sign_transactions"]);
  const transactionRequest = calls.actions.find(({ id }) => id === "near::sign_transactions");
  assert.ok(transactionRequest);
  assert.deepEqual(transactionRequest.input.target, {
    blockchain: "near",
    network: "testnet",
    accountId: TESTNET_SELF_TRANSFER_ACCOUNT,
  });
  assert.equal(transactionRequest.input.useFunctionCallKey, false);
  assert.equal(transactionRequest.input.transactions.length, 1);
  const [transaction] = transactionRequest.input.transactions;
  assert.equal(transaction.receiverId, TESTNET_SELF_TRANSFER_ACCOUNT);
  assert.equal(transaction.actions.length, 1);
  assert.equal(transaction.actions[0].enum, "transfer");
  assert.equal(transaction.actions[0].transfer.deposit, BigInt(TESTNET_SELF_TRANSFER_AMOUNT_YOCTO));
  assert.equal(document.elements.get("#prepare-self-transfer").disabled, true, "a completed wallet prompt keeps this page session locked");
});

test("Meteor adapter does not open the wallet prompt when SDK action creation outlives the review", async () => {
  const calls = { actions: [], prompts: [] };
  const actionStarted = deferred();
  const releaseAction = deferred();
  let promptStarted = 0;
  const signedInAccount = {
    identifier: {
      blockchain: "near",
      network: "testnet",
      accountId: TESTNET_SELF_TRANSFER_ACCOUNT,
    },
  };
  let now = 1_800_000_000_000;
  let monotonicNow = 5;
  class DelayedMeteorConnect {
    async initialize() {}
    async createAction(request) {
      calls.actions.push(request);
      if (request.id === "near::sign_transactions") {
        actionStarted.resolve();
        await releaseAction.promise;
      }
      return {
        async promptForExecution() {
          calls.prompts.push(request.id);
          if (request.id === "near::sign_in") return signedInAccount;
          return [{ mockOnly: true }];
        },
      };
    }
    async getAccount(identifier) {
      return identifier.accountId === signedInAccount.identifier.accountId
        ? signedInAccount
        : undefined;
    }
  }
  const adapter = createMeteorConnectAdapter({
    MeteorConnect: DelayedMeteorConnect,
    webpage_local_storage: {},
    windowObject: new FakeWindow(),
    clock: () => now,
    monotonicClock: () => monotonicNow,
    fetchImpl: sessionIdentityFetch,
  });
  const wallet = await adapter.connect();
  const createdAt = now;
  const expiresAt = now + 120_000;
  const monotonicCreatedAt = monotonicNow;
  const monotonicExpiresAt = monotonicCreatedAt + 120_000;
  const signing = wallet.signAndSendTransaction({
    network: "testnet",
    signerId: TESTNET_SELF_TRANSFER_ACCOUNT,
    receiverId: TESTNET_SELF_TRANSFER_ACCOUNT,
    actions: [{ type: "Transfer", params: { deposit: TESTNET_SELF_TRANSFER_AMOUNT_YOCTO } }],
  }, {
    createdAt,
    expiresAt,
    monotonicCreatedAt,
    monotonicExpiresAt,
    onWalletPromptStarted() { promptStarted += 1; },
  });

  await actionStarted.promise;
  now = expiresAt;
  monotonicNow = monotonicCreatedAt + 1;
  releaseAction.resolve();
  await assert.rejects(signing, /Transfer review expired before the wallet prompt could open/);
  assert.equal(calls.actions.filter(({ id }) => id === "near::sign_transactions").length, 1);
  assert.deepEqual(calls.prompts, ["near::sign_in"]);
  assert.equal(promptStarted, 0, "an error before promptForExecution must not signal a wallet prompt");
});

test("Meteor adapter blocks a late wallet prompt when wall time moves backward during SDK action creation", async () => {
  const calls = { actions: [], prompts: [] };
  const actionStarted = deferred();
  const releaseAction = deferred();
  const signedInAccount = {
    identifier: {
      blockchain: "near",
      network: "testnet",
      accountId: TESTNET_SELF_TRANSFER_ACCOUNT,
    },
  };
  let wallNow = 1_800_000_000_000;
  let monotonicNow = 42.25;
  class DelayedMeteorConnect {
    async initialize() {}
    async createAction(request) {
      calls.actions.push(request);
      if (request.id === "near::sign_transactions") {
        actionStarted.resolve();
        await releaseAction.promise;
      }
      return {
        async promptForExecution() {
          calls.prompts.push(request.id);
          if (request.id === "near::sign_in") return signedInAccount;
          return [{ mockOnly: true }];
        },
      };
    }
    async getAccount(identifier) {
      return identifier.accountId === signedInAccount.identifier.accountId
        ? signedInAccount
        : undefined;
    }
  }
  const adapter = createMeteorConnectAdapter({
    MeteorConnect: DelayedMeteorConnect,
    webpage_local_storage: {},
    windowObject: new FakeWindow(),
    clock: () => wallNow,
    monotonicClock: () => monotonicNow,
    fetchImpl: sessionIdentityFetch,
  });
  const wallet = await adapter.connect();
  const createdAt = wallNow;
  const monotonicCreatedAt = monotonicNow;
  const monotonicExpiresAt = monotonicCreatedAt + 120_000;
  const signing = wallet.signAndSendTransaction({
    network: "testnet",
    signerId: TESTNET_SELF_TRANSFER_ACCOUNT,
    receiverId: TESTNET_SELF_TRANSFER_ACCOUNT,
    actions: [{ type: "Transfer", params: { deposit: TESTNET_SELF_TRANSFER_AMOUNT_YOCTO } }],
  }, {
    createdAt,
    expiresAt: createdAt + 120_000,
    monotonicCreatedAt,
    monotonicExpiresAt,
  });

  await actionStarted.promise;
  wallNow -= 60_000;
  monotonicNow = monotonicCreatedAt + 1;
  assert.ok(wallNow < 1_800_000_000_000, "the mocked system clock moved backward");
  releaseAction.resolve();
  await assert.rejects(signing, /Transfer review expired before the wallet prompt could open/);
  assert.equal(calls.actions.filter(({ id }) => id === "near::sign_transactions").length, 1);
  assert.deepEqual(calls.prompts, ["near::sign_in"]);
});

test("Meteor SDK adapter rejects a non-Testnet sign-in result", async () => {
  class MainnetMeteorConnect {
    async initialize() {}
    async createAction() {
      return { async promptForExecution() {
        return { identifier: { blockchain: "near", network: "mainnet", accountId: "sample.near" } };
      } };
    }
  }
  const adapter = createMeteorConnectAdapter({
    MeteorConnect: MainnetMeteorConnect,
    webpage_local_storage: {},
    windowObject: new FakeWindow(),
  });
  await assert.rejects(adapter.connect(), /NEAR Testnet account/);
});

test("Meteor adapter accepts only configured proxy or valid loopback application origins", () => {
  class MeteorStub {}
  const createAt = (origin) => createMeteorConnectAdapter({ MeteorConnect: MeteorStub,
    webpage_local_storage: {}, windowObject: new FakeWindow(origin) });
  assert.doesNotThrow(() => createAt("http://127.0.0.1:4173"));
  assert.doesNotThrow(() => createAt("https://defiaudit.loc.cc"));
  for (const origin of ["http://localhost:4173", "http://127.0.0.1:99999", "https://attacker.invalid"]) {
    assert.throws(() => createAt(origin), /not an approved Sentinel Guard application origin/);
  }
});

test("Meteor ownership authentication is a separate explicit NEP-413 action and supports a dynamic Testnet account", async () => {
  const identity = fixtureIdentity("new-connected.testnet");
  const account = { identifier: { blockchain: "near", network: "testnet", accountId: identity.accountId } };
  const actions = [];
  const requests = [];
  const challenge = { id: "a".repeat(64), accountId: identity.accountId,
    audience: "http://127.0.0.1:4173", recipient: "127.0.0.1:4173", network: "testnet", chainId: "testnet",
    purpose: "wallet-ownership-verification", nonce: btoa("x".repeat(32)), expiresAt: Date.now() + 120_000 };
  challenge.message = walletOwnershipMessage(challenge);
  class MeteorStub {
    async initialize() {}
    async getAccount() { return account; }
    async createAction(request) {
      actions.push(request);
      return { promptForExecution: async () => request.id === "near::sign_in" ? account
        : { accountId: identity.accountId, publicKey: identity.publicKey,
          signature: Buffer.alloc(64, 7).toString("base64") } };
    }
  }
  const adapter = createMeteorConnectAdapter({ MeteorConnect: MeteorStub, webpage_local_storage: {},
    windowObject: new FakeWindow(), fetchImpl: async (url, options) => {
      requests.push({ url, options });
      return { ok: true, json: async () => url.endsWith("config")
        ? { network: "testnet" } : url.endsWith("challenge") ? challenge : identity };
    } });
  const wallet = await adapter.connect();
  assert.deepEqual(actions.map((action) => action.id), ["near::sign_in"]);
  assert.equal(requests.length, 0);
  assert.deepEqual(await wallet.authenticate(), identity);
  assert.deepEqual(actions.map((action) => action.id), ["near::sign_in", "near::sign_message"]);
  assert.deepEqual(actions[1].input.target, account.identifier);
  assert.equal(actions[1].input.messageParams.nonce.length, 32);
  assert.equal(actions[1].input.messageParams.recipient, challenge.recipient);
  assert.equal(actions[1].input.messageParams.message, challenge.message);
  const proof = JSON.parse(requests[2].options.body);
  assert.equal(proof.accountId, identity.accountId);
  assert.equal(proof.challengeId, challenge.id);
  const challengeRequest = JSON.parse(requests[1].options.body);
  assert.deepEqual(challengeRequest, { accountId: identity.accountId });
  assert.deepEqual(await wallet.getVerifiedIdentity(), identity);
  const deadline = { createdAt: Date.now(), expiresAt: Date.now() + 120_000,
    monotonicCreatedAt: 0, monotonicExpiresAt: 120_000 };
  const params = { network: "testnet", signerId: identity.accountId, receiverId: identity.accountId,
    actions: [{ type: "Transfer", params: { deposit: TESTNET_SELF_TRANSFER_AMOUNT_YOCTO } }] };
  for (const changed of [
    { ...params, network: "mainnet" }, { ...params, receiverId: "different.testnet" },
    { ...params, actions: [{ type: "FunctionCall", params: {} }] },
    { ...params, actions: [{ type: "Transfer", params: { deposit: "1" } }] },
    { ...params, actions: [...params.actions, ...params.actions] },
    { ...params, asset: "FT" }, { ...params, asset: "NFT" },
  ]) await assert.rejects(wallet.signAndSendTransaction(changed, deadline));
  assert.equal(actions.some((action) => action.id === "near::sign_transactions"), false);
});

function makePinnedAuthenticationAdapter({
  expectedAccountId,
  accountReads,
  challengeAccountId = expectedAccountId,
  configResponse = { network: "testnet" },
  configOk = true,
  challengeOk = true,
  proofAccountId = expectedAccountId,
  beforeSignAction = () => {},
  clock = () => Date.now(),
  challengeExpiresAt = Date.now() + 120_000,
}) {
  const actions = [];
  const prompts = [];
  const requests = [];
  const challenge = { id: "d".repeat(64), accountId: challengeAccountId,
    audience: "http://127.0.0.1:4173", recipient: "127.0.0.1:4173", network: "testnet", chainId: "testnet",
    purpose: "wallet-ownership-verification", nonce: btoa("y".repeat(32)), expiresAt: challengeExpiresAt };
  challenge.message = walletOwnershipMessage(challenge);
  const expected = { identifier: { blockchain: "near", network: "testnet", accountId: expectedAccountId } };
  const reads = [...accountReads];
  let storedAccount = expected;
  class MeteorStub {
    async initialize() {}
    async getAccount() {
      storedAccount = reads.length > 0 ? reads.shift() : storedAccount;
      return storedAccount;
    }
    async createAction(action) {
      actions.push(action);
      if (action.id === "near::sign_message") beforeSignAction();
      return { promptForExecution: async () => {
        prompts.push(action.id);
        if (action.id === "near::sign_in") return expected;
        return { accountId: proofAccountId, publicKey: fixtureIdentity(expectedAccountId).publicKey,
          signature: Buffer.alloc(64, 7).toString("base64") };
      } };
    }
  }
  const adapter = createMeteorConnectAdapter({ MeteorConnect: MeteorStub, webpage_local_storage: {},
    windowObject: new FakeWindow(challenge.audience), clock, fetchImpl: async (url, options) => {
      requests.push({ url, options });
      return { ok: url.endsWith("/config") ? configOk : url.endsWith("/challenge") ? challengeOk : true,
        json: async () => url.endsWith("/config")
        ? configResponse : url.endsWith("/challenge") ? challenge : fixtureIdentity(expectedAccountId) };
    } });
  return { adapter, actions, prompts, requests };
}

test("a changed connected account is rejected before challenge issuance without a browser pin", async () => {
  const expected = "owner-pinned.testnet";
  const right = { identifier: { blockchain: "near", network: "testnet", accountId: expected } };
  const wrong = { identifier: { blockchain: "near", network: "testnet", accountId: "wrong.testnet" } };
  const f = makePinnedAuthenticationAdapter({ expectedAccountId: expected, accountReads: [right, wrong] });
  const wallet = await f.adapter.connect();
  await assert.rejects(wallet.authenticate(), /connected wallet account changed/);
  assert.deepEqual(f.requests.map(({ url }) => url), ["/api/wallet/config"]);
  assert.deepEqual(f.prompts, ["near::sign_in"]);
  assert.equal(f.prompts.filter((id) => id === "near::sign_message").length, 0);
});

test("missing, malformed, mainnet, or account-disclosing public configuration stops before signing", async () => {
  const accountId = "owner-pinned.testnet";
  const connected = { identifier: { blockchain: "near", network: "testnet", accountId } };
  for (const configResponse of [null, {}, { network: "mainnet" }, { network: "testnet", extra: true },
    { expectedAccountId: accountId }, { network: "testnet", expectedAccountId: accountId }]) {
    const f = makePinnedAuthenticationAdapter({ expectedAccountId: accountId,
      accountReads: [connected, connected], configResponse });
    const wallet = await f.adapter.connect();
    await assert.rejects(wallet.authenticate(), /not configured for Testnet/);
    assert.deepEqual(f.requests.map(({ url }) => url), ["/api/wallet/config"]);
    assert.deepEqual(f.prompts, ["near::sign_in"]);
    assert.equal(f.actions.some(({ id }) => id === "near::sign_message"), false);
  }
});

test("challenge binding rejects an account change after issuance with zero signing calls", async () => {
  const expected = "owner-pinned.testnet";
  const right = { identifier: { blockchain: "near", network: "testnet", accountId: expected } };
  const wrong = { identifier: { blockchain: "near", network: "testnet", accountId: "changed.testnet" } };
  const f = makePinnedAuthenticationAdapter({ expectedAccountId: expected, accountReads: [right, right, wrong] });
  const wallet = await f.adapter.connect();
  await assert.rejects(wallet.authenticate(), /connected wallet account changed/);
  assert.deepEqual(f.requests.map(({ url }) => url), ["/api/wallet/config", "/api/wallet/challenge"]);
  assert.deepEqual(f.prompts, ["near::sign_in"]);
  assert.equal(f.actions.some(({ id }) => id === "near::sign_message"), false);
});

test("challenge binding re-reads immediately before signing and prevents a prompt after an account change", async () => {
  const expected = "owner-pinned.testnet";
  const right = { identifier: { blockchain: "near", network: "testnet", accountId: expected } };
  const wrong = { identifier: { blockchain: "near", network: "testnet", accountId: "changed.testnet" } };
  const f = makePinnedAuthenticationAdapter({ expectedAccountId: expected, accountReads: [right, right, right, wrong] });
  const wallet = await f.adapter.connect();
  await assert.rejects(wallet.authenticate(), /connected wallet account changed/);
  assert.deepEqual(f.requests.map(({ url }) => url), ["/api/wallet/config", "/api/wallet/challenge"]);
  assert.deepEqual(f.actions.map(({ id }) => id), ["near::sign_in", "near::sign_message"]);
  assert.deepEqual(f.prompts, ["near::sign_in"]);
  assert.equal(f.prompts.includes("near::sign_message"), false);
});

test("stale and account-mismatched challenges are rejected before NEP-413 action creation", async () => {
  const expected = "owner-pinned.testnet";
  const right = { identifier: { blockchain: "near", network: "testnet", accountId: expected } };
  for (const options of [
    { challengeExpiresAt: 1 },
    { challengeAccountId: "different.testnet" },
  ]) {
    const f = makePinnedAuthenticationAdapter({ expectedAccountId: expected,
      accountReads: [right, right, right], ...options });
    const wallet = await f.adapter.connect();
    await assert.rejects(wallet.authenticate(), /Invalid Testnet wallet ownership challenge/);
    assert.deepEqual(f.requests.map(({ url }) => url), ["/api/wallet/config", "/api/wallet/challenge"]);
    assert.deepEqual(f.prompts, ["near::sign_in"]);
    assert.equal(f.actions.some(({ id }) => id === "near::sign_message"), false);
  }
});

test("server configuration failures stop before challenge issuance or a signature action", async () => {
  const accountId = "connected.testnet";
  const connected = { identifier: { blockchain: "near", network: "testnet", accountId } };
  const f = makePinnedAuthenticationAdapter({ expectedAccountId: accountId,
    accountReads: [connected], configOk: false });
  const wallet = await f.adapter.connect();
  await assert.rejects(wallet.authenticate(), /Server wallet ownership verification failed/);
  assert.deepEqual(f.requests.map(({ url }) => url), ["/api/wallet/config"]);
  assert.deepEqual(f.prompts, ["near::sign_in"]);
});

test("server refusal of a connected account stops before any NEP-413 action without disclosing its pin", async () => {
  const accountId = "wrong-connected.testnet";
  const connected = { identifier: { blockchain: "near", network: "testnet", accountId } };
  const f = makePinnedAuthenticationAdapter({ expectedAccountId: accountId,
    accountReads: [connected], challengeOk: false });
  const wallet = await f.adapter.connect();
  await assert.rejects(wallet.authenticate(), /Server wallet ownership verification failed/);
  assert.deepEqual(JSON.parse(f.requests[1].options.body), { accountId });
  assert.deepEqual(f.actions.map(({ id }) => id), ["near::sign_in"]);
  assert.deepEqual(f.prompts, ["near::sign_in"]);
});

test("a challenge expiring during action creation cannot open the signature prompt", async () => {
  const accountId = "connected.testnet";
  const connected = { identifier: { blockchain: "near", network: "testnet", accountId } };
  let now = 1000;
  const f = makePinnedAuthenticationAdapter({ expectedAccountId: accountId,
    accountReads: [connected], challengeExpiresAt: 2000, clock: () => now,
    beforeSignAction() { now = 2000; } });
  const wallet = await f.adapter.connect();
  await assert.rejects(wallet.authenticate(), /challenge expired before signing/);
  assert.deepEqual(f.prompts, ["near::sign_in"]);
});

test("a different proof account or a changed stored account cannot reach backend verification", async () => {
  const accountId = "connected.testnet";
  const connected = { identifier: { blockchain: "near", network: "testnet", accountId } };
  const changed = { identifier: { ...connected.identifier, accountId: "changed.testnet" } };
  for (const options of [
    { proofAccountId: "changed.testnet", accountReads: [connected] },
    { accountReads: [connected, connected, connected, connected, changed] },
  ]) {
    const f = makePinnedAuthenticationAdapter({ expectedAccountId: accountId, ...options });
    const wallet = await f.adapter.connect();
    await assert.rejects(wallet.authenticate(), /Wallet account changed during ownership verification/);
    assert.deepEqual(f.requests.map(({ url }) => url), ["/api/wallet/config", "/api/wallet/challenge"]);
  }
});

test("frontend source has no dependency on the trusted expected-account configuration", () => {
  const source = readFileSync(new URL("../ui/main.mjs", import.meta.url), "utf8");
  assert.doesNotMatch(source, /expectedAccountId|SENTINEL_GUARD_EXPECTED_ACCOUNT_ID/);
  for (const file of ["../ui/main.mjs", "../ui/controller.mjs", "../ui/index.html"]) {
    assert.doesNotMatch(readFileSync(new URL(file, import.meta.url), "utf8"), /defiaudit0x\.testnet/);
  }
});

async function sdkMessageResult() {
  const identity = fixtureIdentity("sdk-shape.testnet");
  const signature = Buffer.from(Array.from({ length: 64 }, (_, index) => index + 128));
  const actualSdk = new ActualMeteorConnect();
  // Exercise the installed SDK's real result conversion with an offline transport.
  // These literal bytes are not a signature; no key, wallet, or signing is involved.
  actualSdk.clients.v1.getSdkForNetworkAndTarget = () => ({ wallet: {
    async signMessage() {
      return { success: true, payload: { accountId: identity.accountId,
        publicKey: identity.publicKey, signature: signature.toString("base64") } };
    },
  } });
  const result = await actualSdk.clients.v1.makeRequest({ id: "near::sign_message",
    expandedInput: { account: { identifier: { blockchain: "near", network: "testnet",
      accountId: identity.accountId } }, messageParams: {} },
  }, { executionTarget: "v1_web" });
  return { identity, signature, result };
}

async function offlineMessageAdapter(result) {
  const identity = fixtureIdentity("sdk-shape.testnet");
  const account = { identifier: { blockchain: "near", network: "testnet", accountId: identity.accountId } };
  const requests = [];
  const actions = [];
  const challenge = { id: "b".repeat(64), accountId: identity.accountId,
    audience: "https://defiaudit.loc.cc", recipient: "defiaudit.loc.cc", network: "testnet", chainId: "testnet",
    purpose: "wallet-ownership-verification", nonce: Buffer.alloc(32, 11).toString("base64"),
    expiresAt: Date.now() + 120_000 };
  challenge.message = walletOwnershipMessage(challenge);
  class OfflineMeteor {
    async initialize() {}
    async getAccount() { return account; }
    async createAction(request) {
      actions.push(request);
      return { promptForExecution: async () => request.id === "near::sign_in" ? account : result };
    }
  }
  const adapter = createMeteorConnectAdapter({ MeteorConnect: OfflineMeteor,
    webpage_local_storage: {}, windowObject: new FakeWindow(challenge.audience),
    fetchImpl: async (url, options) => {
      requests.push({ url, options });
       return { ok: true, json: async () => url.endsWith("/config")
          ? { network: "testnet" } : url.endsWith("/challenge") ? challenge : identity };
    } });
  return { wallet: await adapter.connect(), identity, requests, actions, challenge };
}

test("normalizes actual Meteor PublicKey and Buffer output into the exact backend JSON request", async () => {
  const { identity, signature, result } = await sdkMessageResult();
  assert.equal(typeof result.publicKey, "object");
  assert.equal(result.publicKey.toString(), identity.publicKey);
  assert.ok(Buffer.isBuffer(result.signature));
  const f = await offlineMessageAdapter(result);
  assert.deepEqual(await f.wallet.authenticate(), identity);
  assert.deepEqual(f.requests.map(({ url }) => url), ["/api/wallet/config", "/api/wallet/challenge", "/api/wallet/verify"]);
  assert.equal(f.requests[2].options.body, JSON.stringify({ challengeId: f.challenge.id,
    accountId: identity.accountId, publicKey: identity.publicKey, signature: signature.toString("base64") }));
  const json = JSON.parse(f.requests[2].options.body);
  for (const value of Object.values(json)) assert.equal(typeof value, "string");
  assert.match(json.publicKey, /^ed25519:/);
  assert.equal(Buffer.from(json.signature, "base64").length, 64);
  assert.deepEqual(f.actions.map(({ id }) => id), ["near::sign_in", "near::sign_message"]);
  const params = f.actions[1].input.messageParams;
  assert.equal(params.message, f.challenge.message);
  assert.equal(params.recipient, f.challenge.recipient);
  assert.deepEqual(params.nonce, new Uint8Array(Buffer.from(f.challenge.nonce, "base64")));
  assert.equal(f.requests[2].options.credentials, "same-origin");
});

test("normalizes Uint8Array and Buffer subviews without changing bytes or reading outside the view", async () => {
  const { result, signature } = await sdkMessageResult();
  const backing = Buffer.alloc(80, 255);
  signature.copy(backing, 8);
  for (const bytes of [backing.subarray(8, 72), new Uint8Array(backing.buffer, backing.byteOffset + 8, 64)]) {
    const before = Uint8Array.from(bytes);
    const normalized = normalizeMeteorMessageResult({ ...result, signature: bytes });
    assert.equal(normalized.signature, signature.toString("base64"));
    assert.deepEqual(Uint8Array.from(bytes), before);
  }
  assert.deepEqual(normalizeMeteorMessageResult({ publicKey: result.publicKey.toString(),
    signature: signature.toString("base64") }), {
    publicKey: result.publicKey.toString(), signature: signature.toString("base64"),
  });
});

test("normalization runs with browser APIs and no Buffer or process global", () => {
  const source = readFileSync(new URL("../ui/wallet_proof.mjs", import.meta.url), "utf8")
    .replace("export function normalizeMeteorMessageResult", "function normalizeMeteorMessageResult");
  const json = runInNewContext(`${source}\nJSON.stringify({
    bufferType: typeof Buffer, processType: typeof process,
    normalized: normalizeMeteorMessageResult({
      publicKey: { toString: () => "ed25519:${"1".repeat(32)}" },
      signature: Uint8Array.from({ length: 64 }, (_, index) => index + 128)
    })
  })`, { atob, btoa });
  assert.deepEqual(JSON.parse(json), { bufferType: "undefined", processType: "undefined",
    normalized: { publicKey: fixtureIdentity().publicKey,
      signature: Buffer.from(Array.from({ length: 64 }, (_, index) => index + 128)).toString("base64") } });
});

test("malformed or unsupported Meteor results fail before a backend verification request", async () => {
  const { result, signature } = await sdkMessageResult();
  const invalidPublicKeys = [undefined, null, 123, false, {}, { toString: () => 123 },
    { toString() { throw new Error("unsupported key"); } }, "[object Object]",
    `secp256k1:${"1".repeat(32)}`, `ed25519:${"1".repeat(31)}`, `ed25519:${"1".repeat(33)}`,
    `ed25519:${"z".repeat(44)}`, `ed25519:${"0".repeat(32)}`, `${result.publicKey}\n`];
  const invalidSignatures = [undefined, null, {}, JSON.parse(JSON.stringify(signature)),
    Array.from(signature), new Int8Array(64), new Uint8ClampedArray(64), new ArrayBuffer(64),
    new DataView(new ArrayBuffer(64)), new Uint8Array(63), new Uint8Array(65),
    "mock-proof-only", signature.toString("base64").replace(/=+$/, ""),
    `${signature.toString("base64")}\n`, `${"A".repeat(85)}B==`];
  for (const [field, values] of [["publicKey", invalidPublicKeys], ["signature", invalidSignatures]]) {
    for (const value of values) {
      const f = await offlineMessageAdapter({ ...result, [field]: value });
      await assert.rejects(f.wallet.authenticate(), /Meteor returned an unsupported/);
      assert.deepEqual(f.requests.map(({ url }) => url), ["/api/wallet/config", "/api/wallet/challenge"]);
    }
  }
  for (const value of [null, undefined, "not-a-result", 42]) {
    assert.throws(() => normalizeMeteorMessageResult(value), /unsupported message-signing result/);
  }
});

test("SDK NEP-413 serialization remains compatible with the independent backend digest recipe", () => {
  const challenge = { id: "c".repeat(64), accountId: "sdk-shape.testnet", audience: "https://defiaudit.loc.cc",
    recipient: "defiaudit.loc.cc", network: "testnet", chainId: "testnet",
    purpose: "wallet-ownership-verification", nonce: Buffer.alloc(32, 12).toString("base64"),
    expiresAt: 1_800_000_120_000 };
  const message = walletOwnershipMessage(challenge);
  const nonce = new Uint8Array(Buffer.from(challenge.nonce, "base64"));
  const text = (value) => {
    const bytes = Buffer.from(value, "utf8");
    const length = Buffer.alloc(4); length.writeUInt32LE(bytes.length);
    return Buffer.concat([length, bytes]);
  };
  const tag = Buffer.alloc(4); tag.writeUInt32LE(2147484061);
  const expected = createHash("sha256").update(Buffer.concat([
    tag, text(message), Buffer.from(nonce), text(challenge.recipient), Buffer.from([0]),
  ])).digest();
  assert.deepEqual(Buffer.from(serializeMessageNep413({ message, nonce, recipient: challenge.recipient })), expected);
});

test("Meteor action receives the exact server-issued NEP-413 message and recipient via an offline proof fixture", async (t) => {
  const accountId = "browser-bound.testnet";
  const signer = makeProofFixture(accountId);
  const rpcFetch = async (_url, options) => {
    const request = JSON.parse(options.body);
    const result = request.method === "status" ? { chain_id: "testnet" } : { permission: "FullAccess", nonce: 0 };
    return { ok: true, json: async () => ({ jsonrpc: "2.0", id: request.id, result }) };
  };
  const server = createLocalUiServer({ fetchImpl: rpcFetch, expectedAccountId: accountId,
    verifySignature: verifySyntheticWitness });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  t.after(() => new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve())));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const account = { identifier: { blockchain: "near", network: "testnet", accountId } };
  let issuedChallenge;
  let meteorMessageParams;
  let browserCookie;
  class SigningMeteorStub {
    async initialize() {}
    async getAccount() { return account; }
    async createAction(action) {
      if (action.id === "near::sign_message") meteorMessageParams = action.input.messageParams;
      return { promptForExecution: async () => action.id === "near::sign_in" ? account
        : signer.proof({ ...issuedChallenge, message: meteorMessageParams.message,
          recipient: meteorMessageParams.recipient,
          nonce: Buffer.from(meteorMessageParams.nonce).toString("base64") }) };
    }
  }
  const adapter = createMeteorConnectAdapter({ MeteorConnect: SigningMeteorStub, webpage_local_storage: {},
    windowObject: new FakeWindow(origin), fetchImpl: async (url, options) => {
      const headers = { ...options.headers, ...(options.method === "POST" ? { origin } : {}),
        ...(browserCookie ? { cookie: browserCookie } : {}) };
      const response = await fetch(new URL(url, origin), { ...options, headers });
      const setCookie = response.headers.get("set-cookie");
      if (setCookie) browserCookie = setCookie.split(";")[0];
      if (url.endsWith("/challenge")) issuedChallenge = await response.clone().json();
      return response;
    } });
  const wallet = await adapter.connect();
  assert.deepEqual(await wallet.authenticate(), signer.identity);
  assert.equal(meteorMessageParams.message, issuedChallenge.message);
  assert.equal(meteorMessageParams.recipient, issuedChallenge.recipient);
  assert.equal(issuedChallenge.recipient, new URL(origin).host);
  assert.equal(issuedChallenge.audience, origin);
  assert.deepEqual([...meteorMessageParams.nonce], [...Buffer.from(issuedChallenge.nonce, "base64")]);
  assert.deepEqual(await wallet.getVerifiedIdentity(), signer.identity);
});

test("leaves unknown risk context out instead of inventing history", async () => {
  const calls = { createConnector: 0, connect: 0, getAccounts: 0, connectorWallet: 0, signAndSendTransaction: 0, signAndSendTransactions: 0, signTransaction: 0 };
  const document = makeDocument();
  const connector = makeConnector(calls, makeConnectedWallet(calls));
  let body;
  mountUI({
    createConnector() { calls.createConnector += 1; return connector; },
    document,
    connectionEnabled: true,
    async fetchImpl(_url, options) {
      body = JSON.parse(options.body);
      return { ok: true, async json() {
        return { status: "NEEDS_REVIEW", submitted: false, guard: { decision: "WARN" }, account: null, intent: { transaction: { recipient: TESTNET_RECIPIENT, amount_yocto: body.amountYocto } } };
      } };
    },
  });
  await document.elements.get("#connect-wallet").emit("click");
  await document.elements.get("#preflight-form").emit("submit", { preventDefault() {} });
  assert.deepEqual(body.context, {});
  assert.match(document.elements.get("#result-status").textContent, /NEEDS_REVIEW/);
  const displayed = JSON.parse(document.elements.get("#result-details").textContent);
  assert.equal(displayed.accountRead, false);
  assert.match(displayed.network, /lookup not performed/);
  assert.deepEqual(displayed.riskContext.account_age_days, { status: "UNKNOWN", value: null });
  assert.deepEqual(displayed.riskContext.previous_interactions, { status: "UNKNOWN", value: null });
  assert.equal(calls.signAndSendTransaction + calls.signAndSendTransactions + calls.signTransaction, 0);
});

test("shows the missing-baseline reason as UNKNOWN without a final ALLOW", async () => {
  const calls = { createConnector: 0, connect: 0, getAccounts: 0, connectorWallet: 0, signAndSendTransaction: 0, signAndSendTransactions: 0, signTransaction: 0 };
  const document = makeDocument();
  const connector = makeConnector(calls, makeConnectedWallet(calls));
  const reason = "No valid operator code-hash baseline is configured for this testnet recipient";
  mountUI({
    createConnector() { calls.createConnector += 1; return connector; },
    document,
    connectionEnabled: true,
    async fetchImpl() {
      return {
        ok: true,
        async json() {
          return {
            mode: "TESTNET_PREFLIGHT_READ_ONLY",
            status: "NEEDS_REVIEW",
            submitted: false,
            guard: null,
            preliminaryPolicy: { status: "POLICY_EVALUATED", allowed: true },
            account: null,
            intent: { transaction: { recipient: TESTNET_RECIPIENT, amount_yocto: "50000000000000000000000" } },
            recipientCodeCheck: { status: "UNKNOWN", reason },
          };
        },
      };
    },
  });

  await document.elements.get("#connect-wallet").emit("click");
  await document.elements.get("#preflight-form").emit("submit", { preventDefault() {} });

  assert.match(document.elements.get("#result-status").textContent, /NEEDS_REVIEW · guard UNKNOWN/);
  const displayed = JSON.parse(document.elements.get("#result-details").textContent);
  assert.deepEqual(displayed.recipientCodeCheck, { status: "UNKNOWN", reason });
  assert.equal(displayed.accountRead, false);
  assert.equal(calls.signAndSendTransaction + calls.signAndSendTransactions + calls.signTransaction, 0);
});


test("fixed self-transfer requires a separate click and sends the same frozen exact payload once", async () => {
  const result = await makeSelfTransferResult();
  const app = await makeSelfTransferApp({ result });
  await app.document.elements.get("#prepare-self-transfer").emit("click");

  assert.equal(app.calls.requests.length, 1);
  const requestBody = JSON.parse(app.calls.requests[0].options.body);
  assert.deepEqual(requestBody, {
    network: "testnet",
    accountId: TESTNET_SELF_TRANSFER_ACCOUNT,
    recipient: TESTNET_SELF_TRANSFER_ACCOUNT,
    amountYocto: TESTNET_SELF_TRANSFER_AMOUNT_YOCTO,
    context: { previous_interactions: 3, account_age_days: 365 },
  });
  assert.equal(app.calls.getAccountsOptions.network, "testnet");
  assert.equal(app.calls.signAndSendTransaction, 0, "ALLOW must never call the wallet automatically");
  assert.equal(app.document.elements.get("#transfer-review").hidden, false);
  const displayed = JSON.parse(app.document.elements.get("#review-details").textContent);
  assert.equal(displayed.network, "testnet");
  assert.equal(displayed.sender, TESTNET_SELF_TRANSFER_ACCOUNT);
  assert.equal(displayed.receiver, TESTNET_SELF_TRANSFER_ACCOUNT);
  assert.equal(displayed.action, "Transfer (native NEAR transfer)");
  assert.equal(displayed.amountNear, "0.001");
  assert.equal(displayed.amountYocto, TESTNET_SELF_TRANSFER_AMOUNT_YOCTO);

  await app.document.elements.get("#sign-self-transfer").emit("click");
  assert.equal(app.calls.signAndSendTransaction, 1);
  assert.deepEqual(app.calls.signingParams, {
    network: "testnet",
    signerId: TESTNET_SELF_TRANSFER_ACCOUNT,
    receiverId: TESTNET_SELF_TRANSFER_ACCOUNT,
    actions: [{ type: "Transfer", params: { deposit: TESTNET_SELF_TRANSFER_AMOUNT_YOCTO } }],
  });
  assert.equal(Object.isFrozen(app.calls.signingParams), true);
  assert.equal(Object.isFrozen(app.calls.signingParams.actions[0].params), true);
  assert.equal(app.calls.signingOptions.expiresAt, Date.parse(displayed.expiresAt));
  assert.equal(app.calls.signingOptions.monotonicExpiresAt,
    app.calls.signingOptions.monotonicCreatedAt + 120_000);
  assert.deepEqual(app.calls.getAccountsOptions, { network: "testnet" });
  await app.document.elements.get("#sign-self-transfer").emit("click");
  assert.equal(app.calls.signAndSendTransaction, 1, "one guard request can reach the mock signer at most once");
});

test("controller binds a different verified connected account to its own immutable self-transfer", async () => {
  const identity = fixtureIdentity("fresh-connected.testnet");
  const app = await makeSelfTransferApp({ result: await makeSelfTransferResult({ identity }),
    walletAccounts: [{ accountId: identity.accountId }] });
  await app.document.elements.get("#prepare-self-transfer").emit("click");
  assert.equal(app.calls.requests[0].url, "/api/self-transfer/preflight");
  const body = JSON.parse(app.calls.requests[0].options.body);
  assert.equal(body.accountId, identity.accountId);
  assert.equal(body.recipient, identity.accountId);
  assert.equal(body.amountYocto, TESTNET_SELF_TRANSFER_AMOUNT_YOCTO);
  const details = JSON.parse(app.document.elements.get("#review-details").textContent);
  assert.equal(details.sender, identity.accountId);
  assert.equal(details.receiver, identity.accountId);
  assert.equal(app.calls.signAndSendTransaction, 0);
  await app.document.elements.get("#cancel-self-transfer").emit("click");
});

test("an unverified connection cannot obtain a review or invoke a wallet action", async () => {
  const app = await makeSelfTransferApp({ result: await makeSelfTransferResult() });
  app.wallet.getVerifiedIdentity = async () => { throw new Error("No verified session"); };
  await app.document.elements.get("#prepare-self-transfer").emit("click");
  assert.equal(app.calls.requests.length, 0);
  assert.equal(app.document.elements.get("#transfer-review").hidden, true);
  assert.equal(app.calls.signAndSendTransaction, 0);
});

for (const field of ["account_age_days", "previous_interactions"]) {
  for (const [value, status] of [[undefined, "UNKNOWN"], [0, "PROVIDED_ZERO"], [100, "PROVIDED_NONZERO"]]) {
    test(`review displays ${field} as ${status} without asserting independent verification`, async () => {
      const context = value === undefined ? {} : { [field]: value };
      const app = await makeSelfTransferApp({ result: await makeSelfTransferResult({ context }) });
      app.document.elements.get("#account-age-days").value = context.account_age_days?.toString() ?? "";
      app.document.elements.get("#previous-interactions").value = context.previous_interactions?.toString() ?? "";
      await app.document.elements.get("#prepare-self-transfer").emit("click");
      assert.equal(app.document.elements.get("#transfer-review").hidden, false);
      const shown = JSON.parse(app.document.elements.get("#review-details").textContent);
      assert.deepEqual(shown.riskContext[field], { status, value: value ?? null });
      assert.match(shown.contextNote, /not independently verified/);
      assert.equal(shown.recipientCodeCheck.status, "NOT_APPLICABLE");
      assert.equal(app.calls.signAndSendTransaction, 0);
      await app.document.elements.get("#cancel-self-transfer").emit("click");
    });
  }
}

test("hiding and resuming the page invalidates the visible review and does not restore it", async () => {
  const app = await makeSelfTransferApp({ result: await makeSelfTransferResult() });
  await app.document.elements.get("#prepare-self-transfer").emit("click");
  assert.equal(app.document.elements.get("#transfer-review").hidden, false);

  app.document.hidden = true;
  app.document.visibilityState = "hidden";
  await app.document.emit("visibilitychange");
  assert.equal(app.document.elements.get("#transfer-review").hidden, true);

  app.document.hidden = false;
  app.document.visibilityState = "visible";
  await app.document.emit("visibilitychange");
  await app.windowObject.emit("blur");
  await app.windowObject.emit("focus");
  await app.document.elements.get("#prepare-self-transfer").emit("click");
  await app.document.emit("freeze");
  await app.document.emit("resume");
  assert.equal(app.document.elements.get("#transfer-review").hidden, true);
  await app.document.elements.get("#sign-self-transfer").emit("click");
  assert.equal(app.calls.signAndSendTransaction, 0);
});

test("a pending ALLOW cannot recreate a review after lifecycle invalidation", async () => {
  const result = await makeSelfTransferResult();
  const response = deferred();
  const requestStarted = deferred();
  const app = await makeSelfTransferApp({
    result,
    fetchImpl() {
      requestStarted.resolve();
      return response.promise;
    },
  });
  const preparing = app.document.elements.get("#prepare-self-transfer").emit("click");
  await requestStarted.promise;
  app.document.hidden = true;
  app.document.visibilityState = "hidden";
  await app.document.emit("visibilitychange");
  app.document.hidden = false;
  app.document.visibilityState = "visible";
  await app.document.emit("visibilitychange");
  response.resolve({ ok: true, async json() { return result; } });
  await preparing;

  assert.equal(app.document.elements.get("#transfer-review").hidden, true);
  assert.match(app.document.elements.get("#self-transfer-status").textContent, /changed while preflight was pending/i);
  await app.document.elements.get("#sign-self-transfer").emit("click");
  assert.equal(app.calls.signAndSendTransaction, 0);
});

test("BFCache pagehide/pageshow invalidates a fixed-transfer review", async () => {
  const app = await makeSelfTransferApp({ result: await makeSelfTransferResult() });
  await app.document.elements.get("#prepare-self-transfer").emit("click");
  await app.windowObject.emit("pagehide", { persisted: true });
  assert.equal(app.document.elements.get("#transfer-review").hidden, true);
  await app.windowObject.emit("pageshow", { persisted: true });
  await app.document.elements.get("#sign-self-transfer").emit("click");
  assert.equal(app.calls.signAndSendTransaction, 0);
});

test("wall-clock rollback invalidates a review even while the monotonic deadline remains active", async () => {
  const app = await makeSelfTransferApp({ result: await makeSelfTransferResult() });
  await app.document.elements.get("#prepare-self-transfer").emit("click");
  app.setWallNow(1_799_999_999_999);
  await app.document.elements.get("#sign-self-transfer").emit("click");

  assert.equal(app.calls.signAndSendTransaction, 0);
  assert.equal(app.document.elements.get("#transfer-review").hidden, true);
  assert.match(app.document.elements.get("#self-transfer-status").textContent, /wall clock moved backward/i);
});

test("a partial wall-clock rollback after an earlier check cannot extend the review", async () => {
  const accountReadStarted = deferred();
  const releaseAccountRead = deferred();
  let delayNextAccountRead = false;
  const initialWallNow = 1_800_000_000_000;
  const app = await makeSelfTransferApp({
    result: await makeSelfTransferResult(),
    now: initialWallNow,
    getAccountsImpl: async () => {
      if (delayNextAccountRead) {
        delayNextAccountRead = false;
        accountReadStarted.resolve();
        await releaseAccountRead.promise;
      }
      return [{ accountId: TESTNET_SELF_TRANSFER_ACCOUNT }];
    },
  });
  await app.document.elements.get("#prepare-self-transfer").emit("click");
  delayNextAccountRead = true;
  app.setWallNow(initialWallNow + 30_000);
  const signing = app.document.elements.get("#sign-self-transfer").emit("click");
  await accountReadStarted.promise;
  app.setWallNow(initialWallNow + 10_000);
  releaseAccountRead.resolve();
  await signing;

  assert.equal(app.calls.signAndSendTransaction, 0);
  assert.equal(app.document.elements.get("#transfer-review").hidden, true);
  assert.match(app.document.elements.get("#self-transfer-status").textContent, /wall clock moved backward/i);
});

test("ALLOW cannot create a review when risk inputs change during the pending preflight", async () => {
  const result = await makeSelfTransferResult();
  const response = deferred();
  const requestStarted = deferred();
  const app = await makeSelfTransferApp({
    result,
    fetchImpl() {
      requestStarted.resolve();
      return response.promise;
    },
  });
  const preparing = app.document.elements.get("#prepare-self-transfer").emit("click");
  await requestStarted.promise;
  const previousInteractions = app.document.elements.get("#previous-interactions");
  previousInteractions.value = "4";
  await previousInteractions.emit("input");
  response.resolve({ ok: true, async json() { return result; } });
  await preparing;

  assert.deepEqual(JSON.parse(app.calls.requests[0].options.body).context, {
    previous_interactions: 3,
    account_age_days: 365,
  });
  assert.equal(app.document.elements.get("#transfer-review").hidden, true);
  assert.match(app.document.elements.get("#self-transfer-status").textContent, /changed while preflight was pending/i);
  await app.document.elements.get("#sign-self-transfer").emit("click");
  assert.equal(app.calls.signAndSendTransaction, 0);
});

test("a stalled read-only preflight times out, aborts the fetch, and releases the UI", async () => {
  const request = deferred();
  const requestStarted = deferred();
  let requestSignal;
  const app = await makeSelfTransferApp({
    result: await makeSelfTransferResult(),
    fetchImpl(_url, options) {
      requestSignal = options.signal;
      requestStarted.resolve();
      return request.promise;
    },
  });
  const preparing = app.document.elements.get("#prepare-self-transfer").emit("click");
  await requestStarted.promise;
  assert.equal(app.document.elements.get("#prepare-self-transfer").disabled, true);

  app.fireTimer(15_000);
  await preparing;

  assert.equal(requestSignal.aborted, true);
  assert.equal(app.document.elements.get("#transfer-review").hidden, true);
  assert.match(app.document.elements.get("#self-transfer-status").textContent, /read-only preflight timed out/i);
  assert.equal(app.document.elements.get("#prepare-self-transfer").disabled, false);
  assert.equal(app.calls.signAndSendTransaction, 0);
});

test("review expiry while awaiting the saved account record blocks before calling the wallet", async () => {
  const accountReadStarted = deferred();
  const releaseAccountRead = deferred();
  let delayNextAccountRead = false;
  const app = await makeSelfTransferApp({
    result: await makeSelfTransferResult(),
    getAccountsImpl: async () => {
      if (delayNextAccountRead) {
        delayNextAccountRead = false;
        accountReadStarted.resolve();
        await releaseAccountRead.promise;
      }
      return [{ accountId: TESTNET_SELF_TRANSFER_ACCOUNT }];
    },
  });
  await app.document.elements.get("#prepare-self-transfer").emit("click");
  const expiresAt = Date.parse(JSON.parse(app.document.elements.get("#review-details").textContent).expiresAt);
  delayNextAccountRead = true;
  const signing = app.document.elements.get("#sign-self-transfer").emit("click");
  await accountReadStarted.promise;
  app.setNow(expiresAt);
  releaseAccountRead.resolve();
  await signing;

  assert.equal(app.calls.signAndSendTransaction, 0);
  assert.equal(app.document.elements.get("#transfer-review").hidden, true);
  assert.match(app.document.elements.get("#self-transfer-status").textContent, /review expired/i);
});

test("an untouched fixed-transfer review closes automatically at its deadline", async () => {
  const app = await makeSelfTransferApp({ result: await makeSelfTransferResult() });
  await app.document.elements.get("#prepare-self-transfer").emit("click");
  const expiresAt = Date.parse(JSON.parse(app.document.elements.get("#review-details").textContent).expiresAt);
  assert.equal(app.document.elements.get("#transfer-review").hidden, false);
  assert.equal(app.document.elements.get("#sign-self-transfer").disabled, false);

  app.setNow(expiresAt);
  app.fireTimer(120_000);

  assert.equal(app.document.elements.get("#transfer-review").hidden, true);
  assert.equal(app.document.elements.get("#sign-self-transfer").disabled, true);
  assert.match(app.document.elements.get("#review-status").textContent, /no wallet prompt was opened/i);
  await app.document.elements.get("#sign-self-transfer").emit("click");
  assert.equal(app.calls.signAndSendTransaction, 0);
});

test("fixed self-transfer review fails closed when a monotonic clock is unavailable", async () => {
  const app = await makeSelfTransferApp({
    result: await makeSelfTransferResult(),
    monotonicClockImpl: () => undefined,
  });
  await app.document.elements.get("#prepare-self-transfer").emit("click");
  assert.equal(app.document.elements.get("#transfer-review").hidden, true);
  assert.match(app.document.elements.get("#self-transfer-status").textContent, /monotonic review clock is unavailable/i);
  await app.document.elements.get("#sign-self-transfer").emit("click");
  assert.equal(app.calls.signAndSendTransaction, 0);
});

test("wallet resolution is not success until independent Testnet RPC verifies the exact finalized transfer", async () => {
  const transactionHash = "1".repeat(32);
  const result = await makeSelfTransferResult();
  const walletResult = [{
    final_execution_status: "EXECUTED_OPTIMISTIC",
    transaction: {
      hash: transactionHash,
      signer_id: TESTNET_SELF_TRANSFER_ACCOUNT,
      receiver_id: TESTNET_SELF_TRANSFER_ACCOUNT,
      actions: [{ Transfer: { deposit: TESTNET_SELF_TRANSFER_AMOUNT_YOCTO } }],
    },
    transaction_outcome: { id: transactionHash },
  }];
  const rpcCalls = [];
  const app = await makeSelfTransferApp({
    result,
    walletResult,
    fetchImpl: async (url, options) => {
      if (url === "/api/self-transfer/preflight") return { ok: true, async json() { return result; } };
      rpcCalls.push({ url, request: JSON.parse(options.body) });
      return {
        ok: true,
        async json() {
          return {
            jsonrpc: "2.0",
            id: "sentinel-guard-transaction-verification",
            result: {
              final_execution_status: "FINAL",
              transaction: {
                hash: transactionHash,
                signer_id: TESTNET_SELF_TRANSFER_ACCOUNT,
                receiver_id: TESTNET_SELF_TRANSFER_ACCOUNT,
                actions: [{ Transfer: { deposit: TESTNET_SELF_TRANSFER_AMOUNT_YOCTO } }],
              },
              transaction_outcome: { id: transactionHash },
              status: { SuccessValue: "" },
            },
          };
        },
      };
    },
  });
  await app.document.elements.get("#prepare-self-transfer").emit("click");
  assert.doesNotMatch(app.document.elements.get("#review-status").textContent, /VERIFIED/);

  await app.document.elements.get("#sign-self-transfer").emit("click");

  assert.equal(rpcCalls.length, 1);
  assert.equal(rpcCalls[0].url, "https://rpc.testnet.near.org");
  assert.deepEqual(rpcCalls[0].request.params, {
    tx_hash: transactionHash,
    sender_account_id: TESTNET_SELF_TRANSFER_ACCOUNT,
    wait_until: "FINAL",
  });
  assert.match(app.document.elements.get("#review-status").textContent, /^VERIFIED/);
  assert.equal(app.document.elements.get("#transaction-reference").hidden, false);
  assert.equal(app.document.elements.get("#transaction-reference").href,
    `https://explorer.testnet.near.org/transactions/${transactionHash}`);
  assert.equal(app.document.elements.get("#prepare-self-transfer").disabled, true);
});

test("wallet resolution without a usable transaction hash remains UNKNOWN and locked", async () => {
  const app = await makeSelfTransferApp({
    result: await makeSelfTransferResult(),
    walletResult: [{ transaction: { hash: "bad" } }],
  });
  await app.document.elements.get("#prepare-self-transfer").emit("click");
  await app.document.elements.get("#sign-self-transfer").emit("click");
  assert.match(app.document.elements.get("#review-status").textContent, /^UNKNOWN/);
  assert.equal(app.document.elements.get("#transaction-reference").hidden, true);
  assert.equal(app.calls.requests.length, 1, "missing hash must not trigger an RPC request");
  assert.equal(app.document.elements.get("#prepare-self-transfer").disabled, true);
});

test("fixed self-transfer WARN and BLOCK decisions never show signing approval or call the wallet", async () => {
  for (const decision of ["WARN", "BLOCK"]) {
    const result = await makeSelfTransferResult({ guard: { decision } });
    const app = await makeSelfTransferApp({ result });
    await app.document.elements.get("#prepare-self-transfer").emit("click");
    assert.equal(app.document.elements.get("#transfer-review").hidden, true, decision);
    assert.match(app.document.elements.get("#self-transfer-status").textContent, new RegExp(`guard ${decision}`));
    await app.document.elements.get("#sign-self-transfer").emit("click");
    assert.equal(app.calls.signAndSendTransaction, 0, decision);
  }
});

test("fixed self-transfer fails closed for mismatched account, network, receiver, action, amount, balance, status, or hash", async () => {
  const goodContext = { previous_interactions: 3, account_age_days: 365 };
  const wrongIntents = [
    ["action", { action: "function_call", resource: TESTNET_SELF_TRANSFER_ACCOUNT, transaction: {
      recipient: TESTNET_SELF_TRANSFER_ACCOUNT, amount_yocto: TESTNET_SELF_TRANSFER_AMOUNT_YOCTO, ...goodContext,
    } }],
    ["receiver", { action: "transfer", resource: "attacker.testnet", transaction: {
      recipient: "attacker.testnet", amount_yocto: TESTNET_SELF_TRANSFER_AMOUNT_YOCTO, ...goodContext,
    } }],
    ["amount", { action: "transfer", resource: TESTNET_SELF_TRANSFER_ACCOUNT, transaction: {
      recipient: TESTNET_SELF_TRANSFER_ACCOUNT, amount_yocto: "1000000000000000000001", ...goodContext,
    } }],
  ];
  const cases = [
    ["wrong account snapshot", { account: { accountId: "other.testnet" } }],
    ["wrong network snapshot", { account: { network: "mainnet" } }],
    ["insufficient balance", { account: { balanceYocto: "0" } }],
    ["bad request ID", { guard: { request_id: "not-a-uuid" } }],
    ["bad guard hash", { guard: { intent_hash: "0".repeat(64) } }],
    ["not prepared", { status: "NEEDS_REVIEW" }],
    ["already submitted", { submitted: true }],
    ...wrongIntents.map(([label, intent]) => [label, { intent }]),
  ];
  for (const [label, resultOptions] of cases) {
    const result = await makeSelfTransferResult({ context: goodContext, ...resultOptions });
    const app = await makeSelfTransferApp({ result });
    await app.document.elements.get("#prepare-self-transfer").emit("click");
    assert.equal(app.document.elements.get("#transfer-review").hidden, true, label);
    await app.document.elements.get("#sign-self-transfer").emit("click");
    assert.equal(app.calls.signAndSendTransaction, 0, label);
  }
});

test("the controller rejects a server account absent from its adapter's Testnet account record", async () => {
  const result = await makeSelfTransferResult();
  const app = await makeSelfTransferApp({
    result,
    walletAccounts: [{ accountId: "secondary.testnet" }],
  });
  await app.document.elements.get("#prepare-self-transfer").emit("click");
  assert.equal(app.calls.requests.length, 0);
  assert.equal(app.document.elements.get("#transfer-review").hidden, true);
  assert.equal(app.calls.signAndSendTransaction, 0);
});

test("network or connected-account changes at the signing boundary prevent the mock signer", async () => {
  for (const change of ["network", "account"]) {
    const result = await makeSelfTransferResult();
    const app = await makeSelfTransferApp({ result });
    await app.document.elements.get("#prepare-self-transfer").emit("click");
    if (change === "network") app.connector.network = "mainnet";
    else app.wallet.getAccounts = async () => [{ accountId: "secondary.testnet" }];
    await app.document.elements.get("#sign-self-transfer").emit("click");
    assert.equal(app.calls.signAndSendTransaction, 0, change);
    assert.equal(app.document.elements.get("#transfer-review").hidden, true, change);
  }
});

test("mutating a reviewed input invalidates the review and cannot reach the mock signer", async () => {
  const result = await makeSelfTransferResult();
  const app = await makeSelfTransferApp({ result });
  await app.document.elements.get("#prepare-self-transfer").emit("click");
  assert.equal(app.document.elements.get("#transfer-review").hidden, false);
  app.document.elements.get("#previous-interactions").value = "4";
  await app.document.elements.get("#previous-interactions").emit("input");
  assert.equal(app.document.elements.get("#transfer-review").hidden, true);
  await app.document.elements.get("#sign-self-transfer").emit("click");
  assert.equal(app.calls.signAndSendTransaction, 0);
});

test("cancelled review and an expired review never call the mock signer", async () => {
  const cancelled = await makeSelfTransferApp({ result: await makeSelfTransferResult() });
  await cancelled.document.elements.get("#prepare-self-transfer").emit("click");
  await cancelled.document.elements.get("#cancel-self-transfer").emit("click");
  await cancelled.document.elements.get("#sign-self-transfer").emit("click");
  assert.equal(cancelled.calls.signAndSendTransaction, 0);
  assert.match(cancelled.document.elements.get("#review-status").textContent, /cancelled/i);

  const expired = await makeSelfTransferApp({ result: await makeSelfTransferResult() });
  await expired.document.elements.get("#prepare-self-transfer").emit("click");
  expired.setNow(1_800_000_121_000);
  await expired.document.elements.get("#sign-self-transfer").emit("click");
  assert.equal(expired.calls.signAndSendTransaction, 0);
  assert.equal(expired.document.elements.get("#transfer-review").hidden, true);
});

test("malformed preflight response cannot expose or invoke the mock signer", async () => {
  const app = await makeSelfTransferApp({ result: null, jsonError: new SyntaxError("invalid JSON") });
  await app.document.elements.get("#prepare-self-transfer").emit("click");
  assert.equal(app.document.elements.get("#transfer-review").hidden, true);
  await app.document.elements.get("#sign-self-transfer").emit("click");
  assert.equal(app.calls.signAndSendTransaction, 0);
});

test("page blur during a pending wallet prompt is not shown as cancellation and locks another attempt", async () => {
  const app = await makeSelfTransferApp({ result: await makeSelfTransferResult() });
  const prompt = deferred();
  const requestStarted = deferred();
  await app.document.elements.get("#prepare-self-transfer").emit("click");
  app.wallet.signAndSendTransaction = async (params, options) => {
    app.calls.signAndSendTransaction += 1;
    app.calls.signingParams = params;
    app.calls.signingOptions = options;
    requestStarted.resolve();
    return prompt.promise;
  };

  const signing = app.document.elements.get("#sign-self-transfer").emit("click");
  await requestStarted.promise;
  app.calls.signingOptions.onWalletPromptStarted?.();
  await app.windowObject.emit("blur");

  const pendingStatus = app.document.elements.get("#review-status").textContent;
  assert.match(pendingStatus, /cannot cancel/i);
  assert.match(pendingStatus, /may still be pending/i);
  assert.doesNotMatch(pendingStatus, /review cancelled/i);
  assert.equal(app.document.elements.get("#cancel-self-transfer").disabled, true);
  assert.equal(app.document.elements.get("#prepare-self-transfer").disabled, true);
  await app.document.elements.get("#cancel-self-transfer").emit("click");
  assert.equal(app.calls.signAndSendTransaction, 1);

  prompt.resolve({ transaction: "mock-only" });
  await signing;
  await app.document.elements.get("#prepare-self-transfer").emit("click");
  assert.equal(app.document.elements.get("#prepare-self-transfer").disabled, true);
  assert.equal(app.calls.signAndSendTransaction, 1);
  assert.match(app.document.elements.get("#review-status").textContent, /locked for this page session/i);
});

test("an explicit Meteor USER_CANCELLED rejection is REJECTED and remains locked", async () => {
  const app = await makeSelfTransferApp({
    result: await makeSelfTransferResult(),
    walletError: meteorActionError(["USER_CANCELLED"], "User cancelled the action"),
  });
  await app.document.elements.get("#prepare-self-transfer").emit("click");
  await app.document.elements.get("#sign-self-transfer").emit("click");
  await app.document.elements.get("#sign-self-transfer").emit("click");
  assert.equal(app.calls.signAndSendTransaction, 1);
  assert.match(app.document.elements.get("#review-status").textContent, /^REJECTED/);
  assert.equal(app.document.elements.get("#prepare-self-transfer").disabled, true);
});

test("an unclassified wallet error remains UNKNOWN and is not retried", async () => {
  const app = await makeSelfTransferApp({
    result: await makeSelfTransferResult(),
    walletError: Object.assign(new Error("Wallet prompt timed out before returning a transaction outcome"), {
      name: "TimeoutError",
    }),
  });
  await app.document.elements.get("#prepare-self-transfer").emit("click");
  await app.document.elements.get("#sign-self-transfer").emit("click");
  await app.document.elements.get("#sign-self-transfer").emit("click");
  assert.equal(app.calls.signAndSendTransaction, 1);
  assert.match(app.document.elements.get("#review-status").textContent, /^UNKNOWN/);
  assert.equal(app.document.elements.get("#prepare-self-transfer").disabled, true);
});

test("closing the wallet without a USER_CANCELLED signal remains UNKNOWN", async () => {
  const app = await makeSelfTransferApp({
    result: await makeSelfTransferResult(),
    walletError: meteorActionError(["INCOMPLETE_ACTION", "WINDOW_CLOSED"], "User closed the window"),
  });
  await app.document.elements.get("#prepare-self-transfer").emit("click");
  await app.document.elements.get("#sign-self-transfer").emit("click");
  assert.match(app.document.elements.get("#review-status").textContent, /^UNKNOWN/);
  assert.equal(app.document.elements.get("#prepare-self-transfer").disabled, true);
});

test("a pre-prompt adapter failure is not classified as an unknown wallet outcome", async () => {
  const app = await makeSelfTransferApp({
    fetchImpl: async () => ({ ok: true, async json() { return makeSelfTransferResult(); } }),
  });
  await app.document.elements.get("#prepare-self-transfer").emit("click");
  app.wallet.signAndSendTransaction = async (params, options) => {
    app.calls.signAndSendTransaction += 1;
    app.calls.signingParams = params;
    app.calls.signingOptions = options;
    throw new Error("Meteor action creation failed");
  };

  await app.document.elements.get("#sign-self-transfer").emit("click");

  const status = app.document.elements.get("#self-transfer-status").textContent;
  assert.match(status, /wallet prompt was not opened/i);
  assert.match(status, /no wallet action was requested/i);
  assert.match(status, /Meteor action creation failed/i);
  assert.doesNotMatch(status, /outcome may be unknown/i);
  assert.equal(app.document.elements.get("#transfer-review").hidden, true);
  assert.equal(app.document.elements.get("#prepare-self-transfer").disabled, false);
  await app.document.elements.get("#prepare-self-transfer").emit("click");
  assert.equal(app.document.elements.get("#transfer-review").hidden, false, "a fresh review remains available after a pre-prompt failure");
  assert.equal(app.calls.signAndSendTransaction, 1);
});


test("silent mutation of reviewed form fields is caught again at the signing boundary", async () => {
  const app = await makeSelfTransferApp({ result: await makeSelfTransferResult() });
  await app.document.elements.get("#prepare-self-transfer").emit("click");
  app.document.elements.get("#account-age-days").value = "366";
  await app.document.elements.get("#sign-self-transfer").emit("click");
  assert.equal(app.calls.signAndSendTransaction, 0);
  assert.equal(app.document.elements.get("#transfer-review").hidden, true);
  assert.match(app.document.elements.get("#self-transfer-status").textContent, /reviewed input changed/i);
});
