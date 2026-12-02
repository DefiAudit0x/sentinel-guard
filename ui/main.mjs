import { actionCreators } from "@near-js/transactions";
import { mountUI } from "./controller.mjs";
import { normalizeMeteorMessageResult } from "./wallet_proof.mjs";
import {
  assertVerifiedIdentity,
  walletOwnershipMessage,
  TESTNET_SELF_TRANSFER_AMOUNT_YOCTO,
  SELF_TRANSFER_REVIEW_TTL_MS,
} from "./self_transfer.mjs";

export const METEOR_TESTNET_TARGET = Object.freeze({ blockchain: "near", network: "testnet" });
const AUTHENTICATED_PROXY_ORIGIN = "https://defiaudit.loc.cc";
const VALID_NEAR_ACCOUNT_ID = /^(?=.{2,64}(?![\s\S]))[a-z0-9]+(?:[._-][a-z0-9]+)*(?![\s\S])/;

function isLocalDevelopmentOrigin(origin) {
  try {
    const parsed = new URL(origin);
    const port = Number(parsed.port);
    return parsed.origin === origin && parsed.protocol === "http:" && parsed.hostname === "127.0.0.1"
      && port >= 1 && port <= 65535;
  } catch {
    return false;
  }
}

function isAccountForTarget(account, accountId) {
  const identifier = account?.identifier;
  return identifier?.blockchain === METEOR_TESTNET_TARGET.blockchain
    && identifier.network === METEOR_TESTNET_TARGET.network
    && typeof identifier.accountId === "string"
    && identifier.accountId.length > 0
    && (accountId === undefined || identifier.accountId === accountId);
}

function exactKeys(value, keys) {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    && Object.keys(value).length === keys.length
    && keys.every((key) => Object.hasOwn(value, key));
}

function assertFixedTransferParams(params) {
  if (!exactKeys(params, ["network", "signerId", "receiverId", "actions"])
    || params.network !== "testnet"
    || typeof params.signerId !== "string"
    || params.receiverId !== params.signerId
    || !Array.isArray(params.actions) || params.actions.length !== 1) {
    throw new Error("Only the fixed reviewed Testnet self-transfer can be requested.");
  }
  const [action] = params.actions;
  if (!exactKeys(action, ["type", "params"]) || action.type !== "Transfer"
    || !exactKeys(action.params, ["deposit"])
    || action.params.deposit !== TESTNET_SELF_TRANSFER_AMOUNT_YOCTO) {
    throw new Error("The requested action differs from the fixed reviewed Testnet transfer.");
  }
}

export function createMeteorConnectAdapter({
  MeteorConnect,
  webpage_local_storage: storage,
  windowObject = globalThis.window,
  transferActionCreators = actionCreators,
  clock = () => Date.now(),
  monotonicClock = () => globalThis.performance?.now?.(),
  fetchImpl = globalThis.fetch,
}) {
  if (typeof MeteorConnect !== "function") {
    throw new TypeError("The Meteor SDK did not provide MeteorConnect.");
  }
  if (!storage || typeof storage !== "object") {
    throw new TypeError("The Meteor SDK browser storage adapter is unavailable.");
  }
  if (typeof clock !== "function") throw new TypeError("A wall review clock is required.");
  if (typeof monotonicClock !== "function") throw new TypeError("A monotonic review clock is required.");
  const originUrl = windowObject?.location?.origin;
  if (typeof originUrl !== "string"
    || (originUrl !== AUTHENTICATED_PROXY_ORIGIN && !isLocalDevelopmentOrigin(originUrl))) {
    throw new TypeError("The browser origin is not an approved Sentinel Guard application origin.");
  }

  const meteorConnect = new MeteorConnect();
  let initializePromise = null;
  let signedInIdentifier = null;
  let verifiedIdentity = null;
  const requestIdentity = async (url, body) => {
    const response = await fetchImpl(url, {
      method: body === undefined ? "GET" : "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      signal: AbortSignal.timeout(15_000),
    });
    const value = await response.json();
    if (!response.ok) throw new Error("Server wallet ownership verification failed.");
    return value;
  };

  const initialize = () => {
    if (!initializePromise) {
      initializePromise = meteorConnect.initialize({
        storage,
        mobileBridge: {
          enabled: false,
          autoOpenPairedWallet: false,
          partnerMetadata: {
            name: "Sentinel Guard Local Testnet Demo",
            description: "NEAR Testnet account sign-in and fixed-transfer review",
            originUrl,
          },
          transferAccounts: { enabled: false },
          newKeyTransfer: { enabled: false },
        },
      }).catch((error) => {
        initializePromise = null;
        throw error;
      });
    }
    return initializePromise;
  };

  const getStoredSignedInAccount = async () => {
    if (!signedInIdentifier) return null;
    const account = await meteorConnect.getAccount(signedInIdentifier);
    return isAccountForTarget(account, signedInIdentifier.accountId) ? account : null;
  };

  const getTrustedExpectedAccountId = async () => {
    const config = await requestIdentity("/api/wallet/config");
    if (!exactKeys(config, ["expectedAccountId"])
      || typeof config.expectedAccountId !== "string"
      || !VALID_NEAR_ACCOUNT_ID.test(config.expectedAccountId)) {
      throw new Error("Sentinel Guard did not provide a valid trusted expected Testnet account.");
    }
    return config.expectedAccountId;
  };

  const readExpectedConnectedAccount = async (expectedAccountId, challengeAccountId = expectedAccountId) => {
    const account = await getStoredSignedInAccount();
    if (!account || account.identifier.accountId !== expectedAccountId
      || account.identifier.accountId !== challengeAccountId) {
      throw new Error("The connected wallet account does not match the trusted expected account.");
    }
    return account;
  };

  const wallClockHighWaterByDeadline = new WeakMap();
  const assertReviewDeadline = (deadline = {}) => {
    if (!deadline || typeof deadline !== "object") {
      throw new Error("Transfer review expired before the wallet prompt could open.");
    }
    const { createdAt, expiresAt, monotonicCreatedAt, monotonicExpiresAt, isLifecycleActive } = deadline;
    const wallNow = clock();
    const monotonicNow = monotonicClock();
    const wallClockHighWater = wallClockHighWaterByDeadline.get(deadline)
      ?? deadline.wallClockHighWater ?? createdAt;
    if (!Number.isSafeInteger(createdAt) || createdAt < 0
      || !Number.isSafeInteger(expiresAt) || expiresAt - createdAt !== SELF_TRANSFER_REVIEW_TTL_MS
      || !Number.isSafeInteger(wallClockHighWater) || !Number.isSafeInteger(wallNow)
      || wallNow < wallClockHighWater || wallNow < createdAt || wallNow >= expiresAt
      || !Number.isFinite(monotonicCreatedAt) || monotonicCreatedAt < 0
      || !Number.isFinite(monotonicExpiresAt) || monotonicExpiresAt <= monotonicCreatedAt
      || monotonicExpiresAt !== monotonicCreatedAt + SELF_TRANSFER_REVIEW_TTL_MS
      || !Number.isFinite(monotonicNow) || monotonicNow < monotonicCreatedAt || monotonicNow >= monotonicExpiresAt) {
      throw new Error("Transfer review expired before the wallet prompt could open.");
    }
    wallClockHighWaterByDeadline.set(deadline, wallNow);
    if (typeof isLifecycleActive === "function" && !isLifecycleActive()) {
      throw new Error("The page lifecycle changed before the wallet prompt could open.");
    }
  };

  const wallet = {
    async authenticate() {
      verifiedIdentity = null;
      const expectedAccountId = await getTrustedExpectedAccountId();
      const account = await readExpectedConnectedAccount(expectedAccountId);
      const challenge = await requestIdentity("/api/wallet/challenge", { accountId: account.identifier.accountId });
      if (!exactKeys(challenge, ["id", "accountId", "recipient", "audience", "network", "chainId",
        "purpose", "nonce", "expiresAt", "message"])
        || challenge.accountId !== expectedAccountId || challenge.network !== "testnet"
        || challenge.chainId !== "testnet" || challenge.purpose !== "wallet-ownership-verification"
        || challenge.audience !== originUrl || challenge.recipient !== new URL(originUrl).host
        || typeof challenge.nonce !== "string" || !/^[A-Za-z0-9+/]{43}=$/.test(challenge.nonce)
        || typeof challenge.id !== "string" || !/^[0-9a-f]{64}$/.test(challenge.id)
        || challenge.message !== walletOwnershipMessage(challenge)
        || !Number.isSafeInteger(challenge.expiresAt) || clock() >= challenge.expiresAt) {
        throw new Error("Invalid Testnet wallet ownership challenge.");
      }
      await readExpectedConnectedAccount(expectedAccountId, challenge.accountId);
      const action = await meteorConnect.createAction({
        id: "near::sign_message",
        input: { target: account.identifier, messageParams: {
          message: challenge.message, recipient: challenge.recipient,
          nonce: Uint8Array.from(atob(challenge.nonce), (character) => character.charCodeAt(0)),
        } },
      });
      await readExpectedConnectedAccount(expectedAccountId, challenge.accountId);
      const proof = await action.promptForExecution();
      if (proof?.accountId !== expectedAccountId || !await getStoredSignedInAccount()) {
        throw new Error("Wallet account changed during ownership verification.");
      }
      const { publicKey, signature } = normalizeMeteorMessageResult(proof);
      const identity = await requestIdentity("/api/wallet/verify", {
        challengeId: challenge.id, accountId: proof.accountId, publicKey, signature,
      });
      assertVerifiedIdentity(identity, signedInIdentifier.accountId);
      verifiedIdentity = Object.freeze({ ...identity });
      return verifiedIdentity;
    },
    async getVerifiedIdentity() {
      if (!await getStoredSignedInAccount()) {
        throw new Error("Verify the connected Testnet wallet ownership first.");
      }
      const identity = await requestIdentity("/api/wallet/session");
      assertVerifiedIdentity(identity, signedInIdentifier.accountId);
      if (verifiedIdentity && identity.publicKey !== verifiedIdentity.publicKey) throw new Error("Verified wallet key changed.");
      verifiedIdentity ??= Object.freeze({ ...identity });
      return verifiedIdentity;
    },
    async getAccounts({ network } = {}) {
      if (network !== METEOR_TESTNET_TARGET.network || !signedInIdentifier) return [];
      const account = await getStoredSignedInAccount();
      return account ? [{ accountId: account.identifier.accountId }] : [];
    },

    async signAndSendTransaction(params, reviewDeadline = {}) {
      assertFixedTransferParams(params);
      assertReviewDeadline(reviewDeadline);
      if (!signedInIdentifier || params.signerId !== signedInIdentifier.accountId) {
        throw new Error("The selected account differs from the signed-in Testnet account.");
      }
      const account = await getStoredSignedInAccount();
      assertReviewDeadline(reviewDeadline);
      if (!account || !isAccountForTarget(account, params.signerId)) {
        throw new Error("The signed-in NEAR Testnet account is no longer available in Meteor SDK storage.");
      }
      await wallet.getVerifiedIdentity();
      assertReviewDeadline(reviewDeadline);
      assertFixedTransferParams(params);
      if (params.signerId !== signedInIdentifier.accountId) throw new Error("The signed-in wallet account changed.");
      const action = await meteorConnect.createAction({
        id: "near::sign_transactions",
        input: {
          target: {
            blockchain: account.identifier.blockchain,
            network: account.identifier.network,
            accountId: account.identifier.accountId,
          },
          transactions: [{
            receiverId: params.receiverId,
            actions: [transferActionCreators.transfer(BigInt(params.actions[0].params.deposit))],
          }],
          useFunctionCallKey: false,
        },
      });
      assertReviewDeadline(reviewDeadline);
      await wallet.getVerifiedIdentity();
      assertReviewDeadline(reviewDeadline);
      const promptForExecution = action?.promptForExecution;
      if (typeof promptForExecution !== "function") {
        throw new Error("Meteor SDK transaction action does not expose a wallet prompt.");
      }
      reviewDeadline.onWalletPromptStarted?.();
      return promptForExecution.call(action);
    },
  };

  return {
    network: METEOR_TESTNET_TARGET.network,

    async connect() {
      verifiedIdentity = null;
      signedInIdentifier = null;
      await initialize();
      const signInAction = await meteorConnect.createAction({
        id: "near::sign_in",
        input: { target: METEOR_TESTNET_TARGET },
      });
      const account = await signInAction.promptForExecution();
      if (!isAccountForTarget(account)) {
        throw new Error("Meteor did not return a NEAR Testnet account for ordinary sign-in.");
      }
      signedInIdentifier = Object.freeze({
        blockchain: account.identifier.blockchain,
        network: account.identifier.network,
        accountId: account.identifier.accountId,
      });
      if (!await getStoredSignedInAccount()) {
        signedInIdentifier = null;
        throw new Error("Meteor SDK did not retain the signed-in Testnet account.");
      }
      return wallet;
    },
  };
}

export function mountLocalUI({
  document,
  loadMeteorSdk = () => import("@meteorwallet/sdk"),
  windowObject = globalThis.window,
}) {
  return mountUI({
    document,
    connectionEnabled: true,
    windowObject,
    createConnector: async () => createMeteorConnectAdapter({
      ...(await loadMeteorSdk()),
      windowObject,
    }),
  });
}

if (typeof document !== "undefined") mountLocalUI({ document });
