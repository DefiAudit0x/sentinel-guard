import {
  assertSelfTransferReviewIntegrity,
} from "./self_transfer.mjs";

export const TESTNET_RPC_URL = "https://rpc.testnet.near.org";
export const TRANSACTION_VERIFICATION_TIMEOUT_MS = 15_000;

const RPC_REQUEST_ID = "sentinel-guard-transaction-verification";
const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function isPlainObject(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function isTransactionHash(value) {
  if (typeof value !== "string" || value.length < 1 || value.length > 44) return false;
  let decoded = 0n;
  for (const character of value) {
    const digit = BASE58_ALPHABET.indexOf(character);
    if (digit < 0) return false;
    decoded = decoded * 58n + BigInt(digit);
  }
  const leadingZeroBytes = value.match(/^1*/)[0].length;
  const decodedHex = decoded === 0n ? "" : decoded.toString(16);
  const decodedBytes = Math.ceil(decodedHex.length / 2);
  return leadingZeroBytes + decodedBytes === 32;
}

export function extractWalletTransactionHash(walletResult) {
  if (!Array.isArray(walletResult) || walletResult.length !== 1) return null;
  const [outcome] = walletResult;
  if (!isPlainObject(outcome)
    || !isPlainObject(outcome.transaction)
    || !isPlainObject(outcome.transaction_outcome)) {
    return null;
  }
  const transactionHash = outcome.transaction.hash;
  const outcomeHash = outcome.transaction_outcome.id;
  if (!isTransactionHash(transactionHash)
    || !isTransactionHash(outcomeHash)
    || transactionHash !== outcomeHash) {
    return null;
  }
  return transactionHash;
}

function result(state, transactionHash, message) {
  return Object.freeze({ state, transactionHash, message });
}

function isSuccessfulFinalStatus(status) {
  return isPlainObject(status)
    && Object.keys(status).length === 1
    && Object.hasOwn(status, "SuccessValue")
    && status.SuccessValue === "";
}

function isFailedFinalStatus(status) {
  return isPlainObject(status)
    && Object.keys(status).length === 1
    && Object.hasOwn(status, "Failure")
    && isPlainObject(status.Failure)
    && Object.keys(status.Failure).length === 2
    && typeof status.Failure.error_message === "string"
    && typeof status.Failure.error_type === "string";
}

function matchesReviewedTransfer(transaction, transactionHash, review) {
  const expected = review.signingParams;
  if (!isPlainObject(transaction)
    || transaction.hash !== transactionHash
    || transaction.signer_id !== expected.signerId
    || transaction.receiver_id !== expected.receiverId
    || !Array.isArray(transaction.actions)
    || transaction.actions.length !== 1) {
    return false;
  }
  const [action] = transaction.actions;
  return isPlainObject(action)
    && Object.keys(action).length === 1
    && Object.hasOwn(action, "Transfer")
    && isPlainObject(action.Transfer)
    && Object.keys(action.Transfer).length === 1
    && action.Transfer.deposit === expected.actions[0].params.deposit;
}

async function requestFinalTransaction({
  transactionHash,
  senderAccountId,
  fetchImpl,
  timeoutMs,
  setTimeoutImpl,
  clearTimeoutImpl,
}) {
  if (typeof fetchImpl !== "function") throw new Error("Testnet RPC fetch is unavailable.");
  const controller = new AbortController();
  let timeoutId;
  const timeout = new Promise((_, reject) => {
    timeoutId = setTimeoutImpl(() => {
      controller.abort();
      reject(new Error("Testnet transaction verification timed out."));
    }, timeoutMs);
  });
  const request = Promise.resolve().then(async () => {
    const response = await fetchImpl(TESTNET_RPC_URL, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: RPC_REQUEST_ID,
        method: "tx",
        params: {
          tx_hash: transactionHash,
          sender_account_id: senderAccountId,
          wait_until: "FINAL",
        },
      }),
      signal: controller.signal,
    });
    if (!response || response.ok !== true) {
      throw new Error(`Testnet transaction RPC request failed${response ? ` (${response.status})` : ""}.`);
    }
    const payload = await response.json();
    if (!isPlainObject(payload)
      || payload.jsonrpc !== "2.0"
      || payload.id !== RPC_REQUEST_ID
      || Object.hasOwn(payload, "error")
      || !Object.hasOwn(payload, "result")
      || !isPlainObject(payload.result)) {
      throw new Error("Testnet transaction RPC returned a malformed response.");
    }
    return payload.result;
  });
  try {
    return await Promise.race([request, timeout]);
  } finally {
    if (timeoutId !== undefined) clearTimeoutImpl(timeoutId);
  }
}

export async function verifySelfTransferOutcome({
  walletResult,
  review,
  cryptoObject = globalThis.crypto,
  fetchImpl = globalThis.fetch,
  timeoutMs = TRANSACTION_VERIFICATION_TIMEOUT_MS,
  setTimeoutImpl = globalThis.setTimeout,
  clearTimeoutImpl = globalThis.clearTimeout,
}) {
  const transactionHash = extractWalletTransactionHash(walletResult);
  try {
    await assertSelfTransferReviewIntegrity(review, cryptoObject);
  } catch {
    return result("NEEDS_REVIEW", transactionHash, "NEEDS_REVIEW · The original immutable guard/review binding is unavailable or inconsistent; no transaction verification request was made.");
  }
  if (!transactionHash) {
    return result("UNKNOWN", null, "UNKNOWN · The wallet did not return one valid, matching transaction hash; verify the wallet and Testnet before taking further action.");
  }
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0
    || typeof setTimeoutImpl !== "function" || typeof clearTimeoutImpl !== "function") {
    return result("UNKNOWN", transactionHash, `UNKNOWN · The transaction hash is ${transactionHash}, but verification could not be started safely.`);
  }

  let execution;
  try {
    execution = await requestFinalTransaction({
      transactionHash,
      senderAccountId: review.signingParams.signerId,
      fetchImpl,
      timeoutMs,
      setTimeoutImpl,
      clearTimeoutImpl,
    });
  } catch (error) {
    const reason = error instanceof Error ? error.message : "RPC verification failed.";
    return result("UNKNOWN", transactionHash, `UNKNOWN · The transaction hash is ${transactionHash}, but independent final verification failed: ${reason} Verify the wallet and Testnet before taking further action.`);
  }

  if (execution.final_execution_status !== "FINAL") {
    return result("UNKNOWN", transactionHash, `UNKNOWN · NEAR Testnet RPC did not confirm FINAL execution for ${transactionHash}.`);
  }
  if (!matchesReviewedTransfer(execution.transaction, transactionHash, review)
    || !isPlainObject(execution.transaction_outcome)
    || execution.transaction_outcome.id !== transactionHash) {
    return result("NEEDS_REVIEW", transactionHash, `NEEDS_REVIEW · The finalized transaction ${transactionHash} differs from the reviewed signer, receiver, action, amount, or transaction hash.`);
  }
  if (isFailedFinalStatus(execution.status)) {
    return result("FAILED", transactionHash, `FAILED · NEAR Testnet RPC confirms finalized execution failed for ${transactionHash}.`);
  }
  if (!isSuccessfulFinalStatus(execution.status)) {
    return result("UNKNOWN", transactionHash, `UNKNOWN · NEAR Testnet RPC returned an unrecognized final execution status for ${transactionHash}.`);
  }
  return result("VERIFIED", transactionHash, `VERIFIED · NEAR Testnet RPC confirms ${transactionHash} is finalized with the exact reviewed self-transfer and successful execution.`);
}
