"use strict";

// NEP-413 ownership authentication only. No private keys or transaction APIs.
const { createHash, createPublicKey, randomBytes, verify } = require("node:crypto");
const { callTestnetRpc } = require("../examples/near_testnet_preflight.js");
const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const ACCOUNT_ID = /^[a-z0-9]+(?:[._-][a-z0-9]+)*(?![\s\S])/;
const CHALLENGE_TTL = 120_000;
const SESSION_TTL = 600_000;
const NETWORK = "testnet";
const CHAIN_ID = "testnet";
const PURPOSE = "wallet-ownership-verification";
const AUTHENTICATED_PROXY_ORIGIN = "https://defiaudit.loc.cc";
const walletProtocolPromise = import("../shared/wallet_protocol.mjs");

function exactKeys(value, keys) {
  return value && Object.getPrototypeOf(value) === Object.prototype
    && Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}

function decodePublicKey(publicKey) {
  if (typeof publicKey !== "string" || !/^ed25519:[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(publicKey)) {
    throw new Error("An Ed25519 wallet public key is required.");
  }
  const encoded = publicKey.slice(8);
  let value = 0n;
  for (const character of encoded) value = value * 58n + BigInt(ALPHABET.indexOf(character));
  const hex = value === 0n ? "" : value.toString(16);
  const bytes = Buffer.concat([Buffer.alloc(encoded.match(/^1*/)[0].length),
    Buffer.from(hex.length % 2 ? `0${hex}` : hex, "hex")]);
  if (bytes.length !== 32) throw new Error("Invalid Ed25519 public key length.");
  return bytes;
}

function borshString(value) {
  const text = Buffer.from(value, "utf8");
  const length = Buffer.alloc(4);
  length.writeUInt32LE(text.length);
  return Buffer.concat([length, text]);
}

function applicationOrigin(request) {
  const host = request.headers.host || "";
  const match = /^127\.0\.0\.1:([0-9]{1,5})$/.exec(host);
  const port = match ? Number(match[1]) : 0;
  if (!match || port < 1 || port > 65535) throw new Error("Wallet verification requires a loopback application host.");
  const localOrigin = `http://${host}`;
  const origin = request.headers.origin;
  // Browsers normally omit Origin on a same-origin GET of the read-only session.
  // Challenge and proof POSTs must still supply the exact application origin.
  const originMayBeOmitted = request.method === "GET" && origin === undefined;
  const forwardedHost = request.headers["x-forwarded-host"];
  const forwardedProto = request.headers["x-forwarded-proto"];
  if (forwardedHost === undefined && forwardedProto === undefined) {
    if (origin !== localOrigin && !originMayBeOmitted) {
      throw new Error("Wallet verification origin is not an approved local origin.");
    }
    return localOrigin;
  }
  // The authenticated Caddy proxy overwrites X-Forwarded-Host/Proto and rewrites
  // Host/Origin to loopback only after forward_auth and fixed host/origin checks.
  if (forwardedHost !== "defiaudit.loc.cc" || forwardedProto !== "https"
    || (origin !== localOrigin && !originMayBeOmitted)) {
    throw new Error("Wallet verification proxy origin is not approved.");
  }
  return AUTHENTICATED_PROXY_ORIGIN;
}

// NEP-413: Borsh(u32(2^31+413)) || Borsh(message) || nonce[32] ||
// Borsh(recipient) || Borsh(Option::None callbackUrl), then SHA-256.
function challengeDigest(message, nonce, recipient) {
  const tag = Buffer.alloc(4);
  tag.writeUInt32LE(2 ** 31 + 413);
  return createHash("sha256").update(Buffer.concat([tag, borshString(message),
    Buffer.from(nonce, "base64"), borshString(recipient), Buffer.from([0])])).digest();
}

function cookie(request, name) {
  const matches = (request.headers.cookie || "").split(";").map((item) => item.trim())
    .filter((item) => item.startsWith(`${name}=`));
  return matches.length === 1 ? matches[0].slice(name.length + 1) : null;
}

function cookieHeader(name, value, seconds, secure = false) {
  return `${name}=${value}; HttpOnly; SameSite=Strict; Path=/api/; Max-Age=${seconds}${secure ? "; Secure" : ""}`;
}

function validateExpectedAccountId(value) {
  if (typeof value !== "string" || value.length < 2 || value.length > 64 || !ACCOUNT_ID.test(value)) {
    throw new Error("A valid trusted expected Testnet account must be configured.");
  }
  return value;
}

function verifyEd25519Signature(digest, key, signatureBytes) {
  return verify(null, digest, key, signatureBytes);
}

function createWalletIdentityService({
  fetchImpl = globalThis.fetch,
  clock = () => Date.now(),
  expectedAccountId = process.env.SENTINEL_GUARD_EXPECTED_ACCOUNT_ID,
  verifySignature = verifyEd25519Signature,
} = {}) {
  const challenges = new Map();
  const sessions = new Map();
  const configuredExpectedAccountId = () => validateExpectedAccountId(expectedAccountId);
  const prune = () => {
    for (const map of [challenges, sessions]) {
      for (const [key, value] of map) if (clock() >= value.expiresAt) map.delete(key);
    }
  };
  const checkAccessKey = async (identity) => {
    const status = await callTestnetRpc("status", {}, fetchImpl);
    if (status?.chain_id !== "testnet") throw new Error("Wallet verification requires NEAR Testnet.");
    const key = await callTestnetRpc("query", {
      request_type: "view_access_key", finality: "final", account_id: identity.accountId,
      public_key: identity.publicKey,
    }, fetchImpl);
    if (key?.permission !== "FullAccess") throw new Error("A current Testnet full-access wallet key is required.");
  };
  return {
    async configuration(request) {
      // Validate readiness without disclosing the server's trusted account pin.
      applicationOrigin(request);
      configuredExpectedAccountId();
      return { network: NETWORK };
    },
    async challenge(request, accountId) {
      prune();
      if (challenges.size >= 1000) throw new Error("Too many pending wallet challenges.");
      if (typeof accountId !== "string" || accountId.length < 2 || accountId.length > 64
        || !ACCOUNT_ID.test(accountId)) throw new Error("A valid Testnet wallet account is required.");
      const trustedExpectedAccountId = configuredExpectedAccountId();
      if (accountId !== trustedExpectedAccountId) {
        throw new Error("The connected wallet account does not match the trusted expected account.");
      }
      const audience = applicationOrigin(request);
      const id = randomBytes(32).toString("hex");
      const challengeData = {
        id,
        accountId,
        expectedAccountId: trustedExpectedAccountId,
        recipient: new URL(audience).host,
        audience,
        network: NETWORK,
        chainId: CHAIN_ID,
        purpose: PURPOSE,
        nonce: randomBytes(32).toString("base64"),
        expiresAt: clock() + CHALLENGE_TTL,
      };
      const { walletOwnershipMessage } = await walletProtocolPromise;
      const challenge = Object.freeze({ ...challengeData, host: request.headers.host,
        message: walletOwnershipMessage(challengeData) });
      challenges.set(id, challenge);
      const { host: _host, expectedAccountId: _expectedAccountId, ...body } = challenge;
      return { body, cookie: cookieHeader("sg_wallet_challenge", id, CHALLENGE_TTL / 1000,
        new URL(audience).protocol === "https:") };
    },
    async authenticate(request, proof) {
      prune();
      const id = cookie(request, "sg_wallet_challenge");
      const challenge = challenges.get(id);
      challenges.delete(id); // consume before verification, including malformed or concurrent attempts
      if (!exactKeys(proof, ["challengeId", "accountId", "publicKey", "signature"])) {
        throw new Error("A complete wallet ownership proof is required.");
      }
      let audience;
      try { audience = applicationOrigin(request); } catch { throw new Error("Wallet challenge origin changed."); }
      const { walletOwnershipMessage } = await walletProtocolPromise;
      if (!challenge || challenge.id !== proof.challengeId || challenge.host !== request.headers.host
        || challenge.audience !== audience || challenge.recipient !== new URL(audience).host
        || challenge.network !== NETWORK || challenge.chainId !== CHAIN_ID
        || challenge.purpose !== PURPOSE || challenge.expectedAccountId !== configuredExpectedAccountId()
        || challenge.accountId !== challenge.expectedAccountId
        || challenge.message !== walletOwnershipMessage(challenge)
        || clock() >= challenge.expiresAt) throw new Error("Wallet challenge is missing, changed, expired, or consumed.");
      if (typeof proof.accountId !== "string" || proof.accountId.length < 2 || proof.accountId.length > 64
        || !ACCOUNT_ID.test(proof.accountId) || proof.accountId !== challenge.accountId) {
        throw new Error("Wallet proof account differs from the server-issued challenge.");
      }
      const publicBytes = decodePublicKey(proof.publicKey);
      if (typeof proof.signature !== "string" || !/^[A-Za-z0-9+/]{86}==$/.test(proof.signature)) {
        throw new Error("Invalid wallet ownership signature.");
      }
      const key = createPublicKey({ format: "der", type: "spki",
        key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), publicBytes]) });
      const signatureBytes = Buffer.from(proof.signature, "base64");
      if (signatureBytes.length !== 64 || signatureBytes.toString("base64") !== proof.signature
        || !verifySignature(challengeDigest(challenge.message, challenge.nonce, challenge.recipient), key, signatureBytes)) {
        throw new Error("Wallet ownership signature did not verify.");
      }
      const identity = Object.freeze({ network: NETWORK, accountId: challenge.accountId, publicKey: proof.publicKey });
      await checkAccessKey(identity);
      if (clock() >= challenge.expiresAt) throw new Error("Wallet challenge expired during verification.");
      if (sessions.size >= 1000) throw new Error("Too many active wallet sessions.");
      const previous = cookie(request, "sg_wallet_session");
      sessions.delete(previous);
      const sessionId = randomBytes(32).toString("hex");
      sessions.set(sessionId, { identity, expiresAt: clock() + SESSION_TTL,
        host: request.headers.host, audience: challenge.audience });
      return { body: identity, cookie: cookieHeader("sg_wallet_session", sessionId, SESSION_TTL / 1000,
        new URL(challenge.audience).protocol === "https:") };
    },
    async identity(request) {
      prune();
      const sessionId = cookie(request, "sg_wallet_session");
      const session = sessions.get(sessionId);
      let audience;
      try { audience = applicationOrigin(request); } catch { throw new Error("A verified Testnet wallet session is required."); }
      if (!session || session.host !== request.headers.host || session.audience !== audience) {
        throw new Error("A verified Testnet wallet session is required.");
      }
      await checkAccessKey(session.identity);
      if (clock() >= session.expiresAt || sessions.get(sessionId) !== session) {
        throw new Error("Wallet session expired or changed during verification.");
      }
      return session.identity;
    },
  };
}

module.exports = { createWalletIdentityService, verifyEd25519Signature };
