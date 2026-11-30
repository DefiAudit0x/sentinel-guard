// Historical fixture/read-only compatibility only; never an authorization identity.
import { canonicalJson, walletOwnershipMessage } from "../shared/wallet_protocol.mjs";

export { walletOwnershipMessage };

export const TESTNET_SELF_TRANSFER_ACCOUNT = "defiaudit0x.testnet";
export const TESTNET_SELF_TRANSFER_AMOUNT_YOCTO = "1000000000000000000000";
export const TESTNET_SELF_TRANSFER_AMOUNT_NEAR = "0.001";
export const SELF_TRANSFER_REVIEW_TTL_MS = 120_000;

const NETWORK = "testnet";
const ACCOUNT_ID_PATTERN = /^[a-z0-9]+(?:[._-][a-z0-9]+)*(?![\s\S])/;
const DECIMAL_PATTERN = /^(?:0|[1-9][0-9]{0,79})$/;
const REQUEST_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HASH_PATTERN = /^[0-9a-f]{64}$/;
const CONTEXT_FIELDS = new Set(["previous_interactions", "account_age_days"]);
const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function isPlainObject(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function exactKeys(value, keys) {
  return isPlainObject(value)
    && Object.keys(value).length === keys.length
    && keys.every((key) => Object.hasOwn(value, key));
}

export function assertVerifiedIdentity(identity, accountId) {
  if (!exactKeys(identity, ["network", "accountId", "publicKey"])
    || identity.network !== NETWORK || typeof identity.accountId !== "string"
    || identity.accountId.length < 2 || identity.accountId.length > 64
    || !ACCOUNT_ID_PATTERN.test(identity.accountId) || identity.accountId !== accountId
    || typeof identity.publicKey !== "string"
    || !/^ed25519:[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(identity.publicKey)) {
    throw new Error("A consistent verified Testnet wallet identity is required.");
  }
}

async function sha256Hex(value, cryptoObject = globalThis.crypto) {
  if (!cryptoObject?.subtle || typeof TextEncoder !== "function") {
    throw new Error("Secure browser hashing is unavailable; transfer review is blocked.");
  }
  const digest = await cryptoObject.subtle.digest("SHA-256", new TextEncoder().encode(canonicalJson(value)));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function clonePlainJson(value, label) {
  if (!isPlainObject(value)) throw new TypeError(`${label} must be a JSON object.`);
  let encoded;
  try {
    encoded = JSON.stringify(value);
    if (typeof encoded !== "string") throw new TypeError("not serializable");
    const copy = JSON.parse(encoded);
    if (!isPlainObject(copy)) throw new TypeError("not an object");
    return copy;
  } catch (error) {
    throw new TypeError(`${label} must contain plain JSON values: ${error.message}`);
  }
}

function freezeRecursively(value) {
  if (value && typeof value === "object" && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const child of Object.values(value)) freezeRecursively(child);
  }
  return value;
}

function validateContext(context) {
  if (!isPlainObject(context)) throw new TypeError("Risk context must be a plain object.");
  const copy = {};
  for (const [key, value] of Object.entries(context)) {
    if (!CONTEXT_FIELDS.has(key) || !Number.isSafeInteger(value) || value < 0) {
      throw new TypeError("Risk context contains an unsupported or invalid value.");
    }
    copy[key] = value;
  }
  return copy;
}

export function summarizeRiskContext(context) {
  const values = validateContext(context);
  return Object.fromEntries([...CONTEXT_FIELDS].map((field) => [field,
    Object.hasOwn(values, field)
      ? { status: values[field] === 0 ? "PROVIDED_ZERO" : "PROVIDED_NONZERO", value: values[field] }
      : { status: "UNKNOWN", value: null },
  ]));
}

function isCodeHash(value) {
  if (typeof value !== "string" || value.length < 1 || value.length > 44) return false;
  let decoded = 0n;
  for (const character of value) {
    const digit = BASE58.indexOf(character);
    if (digit < 0) return false;
    decoded = decoded * 58n + BigInt(digit);
  }
  const leadingZeroes = value.match(/^1*/)[0].length;
  const hex = decoded === 0n ? "" : decoded.toString(16);
  return leadingZeroes + Math.ceil(hex.length / 2) === 32;
}

function validateCodeCheck(check, accountId) {
  if (!exactKeys(check, ["status", "network", "accountId", "codeHash", "baselineHash"])
    || check.network !== NETWORK || check.accountId !== accountId
    || !isCodeHash(check.codeHash)) {
    throw new Error("Guarded recipient code check is invalid.");
  }
  if (check.status === "NOT_APPLICABLE" && check.baselineHash === null) return;
  if (check.status === "MATCHED" && isCodeHash(check.baselineHash)
    && check.codeHash === check.baselineHash) return;
  throw new Error("Guarded recipient code check does not permit this review.");
}

function validateGuardedIntent(intent, context, identity) {
  assertVerifiedIdentity(identity, identity?.accountId);
  if (!exactKeys(intent, ["action", "resource", "transaction"])
    || intent.action !== "transfer"
    || intent.resource !== identity.accountId
    || !isPlainObject(intent.transaction)) {
    throw new Error("Guarded result does not describe the exact testnet self-transfer.");
  }
  const transaction = intent.transaction;
  const expectedKeys = ["recipient", "amount_yocto", "recipient_code_check", "wallet_identity", ...Object.keys(context)];
  if (Object.keys(transaction).length !== expectedKeys.length
    || !expectedKeys.every((key) => Object.hasOwn(transaction, key))) {
    throw new Error("Guarded transaction fields differ from the submitted intent.");
  }
  if (transaction.recipient !== identity.accountId
    || transaction.amount_yocto !== TESTNET_SELF_TRANSFER_AMOUNT_YOCTO) {
    throw new Error("Guarded receiver or amount does not match the fixed transfer.");
  }
  if (canonicalJson(transaction.wallet_identity) !== canonicalJson(identity)) {
    throw new Error("Guarded wallet identity differs from the verified connection.");
  }
  for (const [key, value] of Object.entries(context)) {
    if (transaction[key] !== value) throw new Error("Guarded risk context differs from the reviewed request.");
  }
  validateCodeCheck(transaction.recipient_code_check, identity.accountId);
}

function bindingMaterial(requestId, intentHash, expiresAt, monotonicCreatedAt, monotonicExpiresAt, signingParams) {
  const [action] = signingParams.actions;
  return {
    requestId,
    intentHash,
    expiresAt,
    monotonicCreatedAt,
    monotonicExpiresAt,
    network: signingParams.network,
    senderAccountId: signingParams.signerId,
    receiverId: signingParams.receiverId,
    action: action.type,
    amountYocto: action.params.deposit,
  };
}

function validateSigningParams(signingParams, intent) {
  if (!exactKeys(signingParams, ["network", "signerId", "receiverId", "actions"])
    || signingParams.network !== NETWORK
    || signingParams.signerId !== intent.transaction.wallet_identity?.accountId
    || signingParams.receiverId !== signingParams.signerId
    || !Array.isArray(signingParams.actions)
    || signingParams.actions.length !== 1) {
    throw new Error("Signing payload does not match the fixed Testnet self-transfer.");
  }
  const [action] = signingParams.actions;
  if (!exactKeys(action, ["type", "params"])
    || action.type !== "Transfer"
    || !exactKeys(action.params, ["deposit"])
    || action.params.deposit !== TESTNET_SELF_TRANSFER_AMOUNT_YOCTO
    || intent.action !== "transfer"
    || intent.resource !== signingParams.receiverId
    || intent.transaction.recipient !== signingParams.receiverId
    || intent.transaction.amount_yocto !== action.params.deposit) {
    throw new Error("Signing action or amount differs from the exact guarded intent.");
  }
}

export async function createSelfTransferReview({
  result,
  senderAccountId,
  verifiedIdentity,
  context = {},
  now = Date.now(),
  clock = () => Date.now(),
  monotonicClock = () => globalThis.performance?.now?.(),
  cryptoObject = globalThis.crypto,
}) {
  if (!Number.isSafeInteger(now) || now < 0) throw new TypeError("Review clock value is invalid.");
  if (typeof clock !== "function") throw new TypeError("A wall review clock is required.");
  if (typeof monotonicClock !== "function") throw new TypeError("A monotonic review clock is required.");
  const monotonicCreatedAt = monotonicClock();
  if (!Number.isFinite(monotonicCreatedAt) || monotonicCreatedAt < 0) {
    throw new TypeError("A monotonic review clock is unavailable; transfer review is blocked.");
  }
  const monotonicExpiresAt = monotonicCreatedAt + SELF_TRANSFER_REVIEW_TTL_MS;
  if (!Number.isFinite(monotonicExpiresAt) || monotonicExpiresAt <= monotonicCreatedAt) {
    throw new TypeError("The monotonic review deadline is invalid; transfer review is blocked.");
  }
  assertVerifiedIdentity(verifiedIdentity, senderAccountId);
  const identity = freezeRecursively(clonePlainJson(verifiedIdentity, "Verified wallet identity"));
  const contextSnapshot = validateContext(context);
  if (!isPlainObject(result)
    || result.mode !== "TESTNET_PREFLIGHT_READ_ONLY"
    || result.status !== "PREPARED_NOT_SUBMITTED"
    || result.submitted !== false
    || !isPlainObject(result.guard)
    || result.guard.status !== "COMPLETED"
    || result.guard.decision !== "ALLOW") {
    throw new Error("A completed local ALLOW and read-only Testnet result are required.");
  }
  if (!isPlainObject(result.account)
    || result.account.network !== NETWORK
    || result.account.accountId !== senderAccountId
    || typeof result.account.balanceYocto !== "string"
    || !DECIMAL_PATTERN.test(result.account.balanceYocto)) {
    throw new Error("The read-only Testnet account snapshot does not match the connected account.");
  }
  if (BigInt(result.account.balanceYocto) < BigInt(TESTNET_SELF_TRANSFER_AMOUNT_YOCTO)) {
    throw new Error("The latest read-only balance is below 0.001 NEAR; the transfer is blocked.");
  }

  const guardedIntent = freezeRecursively(clonePlainJson(result.intent, "Guarded intent"));
  validateGuardedIntent(guardedIntent, contextSnapshot, identity);
  if (canonicalJson(result.recipientCodeCheck) !== canonicalJson(guardedIntent.transaction.recipient_code_check)) {
    throw new Error("Displayed recipient code check differs from the guarded intent.");
  }
  if (canonicalJson(result.guard.risk?.context) !== canonicalJson(summarizeRiskContext(contextSnapshot))) {
    throw new Error("Reported risk context differs from the guarded intent.");
  }
  const { request_id: requestId, intent_hash: intentHash } = result.guard;
  if (typeof requestId !== "string" || !REQUEST_ID_PATTERN.test(requestId)
    || typeof intentHash !== "string" || !HASH_PATTERN.test(intentHash)) {
    throw new Error("Guard response has an invalid request ID or intent hash.");
  }
  if (await sha256Hex(guardedIntent, cryptoObject) !== intentHash) {
    throw new Error("Guard intent hash does not match the exact returned intent.");
  }

  const signingParams = freezeRecursively({
    network: NETWORK,
    signerId: senderAccountId,
    receiverId: guardedIntent.transaction.recipient,
    actions: [{
      type: "Transfer",
      params: { deposit: guardedIntent.transaction.amount_yocto },
    }],
  });
  validateSigningParams(signingParams, guardedIntent);
  const expiresAt = now + SELF_TRANSFER_REVIEW_TTL_MS;
  if (!Number.isSafeInteger(expiresAt) || expiresAt <= now) {
    throw new TypeError("The wall-clock review deadline is invalid; transfer review is blocked.");
  }
  const bindingHash = await sha256Hex(
    bindingMaterial(requestId, intentHash, expiresAt, monotonicCreatedAt, monotonicExpiresAt, signingParams),
    cryptoObject,
  );
  const wallNow = clock();
  const monotonicNow = monotonicClock();
  if (!Number.isSafeInteger(wallNow) || wallNow < now || wallNow >= expiresAt
    || !Number.isFinite(monotonicNow) || monotonicNow < monotonicCreatedAt
    || monotonicNow >= monotonicExpiresAt) {
    throw new Error("Transfer review expired while it was being prepared; run a fresh preflight.");
  }
  return freezeRecursively({
    requestId,
    intentHash,
    guardedIntent,
    verifiedIdentity: identity,
    context: freezeRecursively(contextSnapshot),
    signingParams,
    balanceYocto: result.account.balanceYocto,
    createdAt: now,
    expiresAt,
    monotonicCreatedAt,
    monotonicExpiresAt,
    bindingHash,
  });
}

// Review integrity remains meaningful after the two-minute signing window.
// Outcome verification reuses it without reopening a signing authorization.
export async function assertSelfTransferReviewIntegrity(review, cryptoObject = globalThis.crypto) {
  if (!review || !Object.isFrozen(review) || !Object.isFrozen(review.guardedIntent)
    || !Object.isFrozen(review.guardedIntent?.transaction)
    || !Object.isFrozen(review.guardedIntent?.transaction?.recipient_code_check)
    || !Object.isFrozen(review.context)
    || !Object.isFrozen(review.verifiedIdentity)
    || !Object.isFrozen(review.signingParams) || !Object.isFrozen(review.signingParams.actions)
    || !Object.isFrozen(review.signingParams.actions[0])
    || !Object.isFrozen(review.signingParams.actions[0]?.params)) {
    throw new Error("Transfer review is missing or its payload is not immutable.");
  }
  if (typeof review.requestId !== "string" || !REQUEST_ID_PATTERN.test(review.requestId)
    || typeof review.intentHash !== "string" || !HASH_PATTERN.test(review.intentHash)
    || typeof review.bindingHash !== "string" || !HASH_PATTERN.test(review.bindingHash)) {
    throw new Error("Transfer review identity is malformed.");
  }
  const context = validateContext(review.context);
  validateGuardedIntent(review.guardedIntent, context, review.verifiedIdentity);
  if (await sha256Hex(review.guardedIntent, cryptoObject) !== review.intentHash) {
    throw new Error("Guarded intent changed after review.");
  }
  validateSigningParams(review.signingParams, review.guardedIntent);
  const expectedBindingHash = await sha256Hex(
    bindingMaterial(review.requestId, review.intentHash, review.expiresAt,
      review.monotonicCreatedAt, review.monotonicExpiresAt, review.signingParams),
    cryptoObject,
  );
  if (expectedBindingHash !== review.bindingHash) {
    throw new Error("Transfer review binding changed after the local guard decision.");
  }
}

export async function assertSelfTransferSigningBoundary({
  connector,
  wallet,
  selectedAccountId,
  review,
  wallClockState,
  clock = () => Date.now(),
  monotonicClock = () => globalThis.performance?.now?.(),
  cryptoObject = globalThis.crypto,
}) {
  if (connector?.network !== NETWORK) throw new Error("The connected wallet is not on NEAR Testnet.");
  if (!wallet || typeof wallet.getAccounts !== "function"
    || typeof wallet.getVerifiedIdentity !== "function"
    || typeof wallet.signAndSendTransaction !== "function") {
    throw new Error("The connected wallet cannot provide the required Testnet transfer API.");
  }
  if (typeof clock !== "function") throw new TypeError("Wall review clock is unavailable.");
  if (typeof monotonicClock !== "function") throw new TypeError("Monotonic review clock is unavailable.");
  if (!review || !Object.isFrozen(review) || !Object.isFrozen(review.signingParams)
    || !Object.isFrozen(review.signingParams.actions)
    || !Object.isFrozen(review.signingParams.actions[0])
    || !Object.isFrozen(review.signingParams.actions[0]?.params)) {
    throw new Error("Transfer review is missing or its payload is not immutable.");
  }
  if (!Number.isSafeInteger(review.createdAt) || review.createdAt < 0
    || !Number.isSafeInteger(review.expiresAt)
    || review.expiresAt - review.createdAt !== SELF_TRANSFER_REVIEW_TTL_MS
    || !Number.isFinite(review.monotonicCreatedAt) || review.monotonicCreatedAt < 0
      || !Number.isFinite(review.monotonicExpiresAt)
      || review.monotonicExpiresAt <= review.monotonicCreatedAt
    || review.monotonicExpiresAt !== review.monotonicCreatedAt + SELF_TRANSFER_REVIEW_TTL_MS) {
    throw new Error("Transfer review expired; run a fresh preflight before continuing.");
  }
  const assertMonotonicReviewActive = () => {
    const monotonicNow = monotonicClock();
    if (!Number.isFinite(monotonicNow) || monotonicNow < review.monotonicCreatedAt
      || monotonicNow >= review.monotonicExpiresAt) {
      throw new Error("Transfer review expired; run a fresh preflight before continuing.");
    }
  };
  const observedWallClock = wallClockState && typeof wallClockState === "object"
    ? wallClockState
    : { lastObserved: review.createdAt };
  const assertWallReviewActive = () => {
    const wallNow = clock();
    if (!Number.isSafeInteger(observedWallClock.lastObserved)
      || !Number.isSafeInteger(wallNow) || wallNow < observedWallClock.lastObserved
      || wallNow < review.createdAt || wallNow >= review.expiresAt) {
      throw new Error("Transfer review expired or the wall clock moved backward; run a fresh preflight before continuing.");
    }
    observedWallClock.lastObserved = wallNow;
  };
  assertMonotonicReviewActive();
  assertWallReviewActive();
  await assertSelfTransferReviewIntegrity(review, cryptoObject);
  if (selectedAccountId !== review.signingParams.signerId) {
    throw new Error("Selected account changed after review.");
  }
  assertWallReviewActive();
  const savedTestnetAccounts = await wallet.getAccounts({ network: NETWORK });
  if (!Array.isArray(savedTestnetAccounts)
    || !savedTestnetAccounts.some((account) => account && account.accountId === review.signingParams.signerId)) {
    throw new Error("The exact Testnet sender is no longer in Meteor SDK's saved account record; this is not a live ownership check.");
  }
  const identity = await wallet.getVerifiedIdentity();
  assertVerifiedIdentity(identity, review.signingParams.signerId);
  if (canonicalJson(identity) !== canonicalJson(review.verifiedIdentity)) {
    throw new Error("Verified wallet identity changed after review.");
  }
  assertMonotonicReviewActive();
  assertWallReviewActive();
}
