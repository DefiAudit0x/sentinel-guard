"use strict";

const { createHash, generateKeyPairSync, sign } = require("node:crypto");

function base58(bytes) {
  const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  let value = BigInt(`0x${bytes.toString("hex")}`);
  let encoded = "";
  while (value) { encoded = alphabet[Number(value % 58n)] + encoded; value /= 58n; }
  const first = bytes.findIndex((byte) => byte !== 0);
  return "1".repeat(first < 0 ? bytes.length : first) + encoded;
}

function makeProofSigner(accountId = "defiaudit0x.testnet") {
  // Ephemeral test-only keys stay in memory and are never written or logged.
  const keys = generateKeyPairSync("ed25519");
  const publicKey = `ed25519:${base58(keys.publicKey.export({ format: "der", type: "spki" }).subarray(-32))}`;
  return {
    identity: { network: "testnet", accountId, publicKey },
    proof(challenge, responseAccountId = accountId) {
      // Independent NEP-413 encoding; do not reuse the production digest helper.
      const text = (value) => {
        const encoded = Buffer.from(value);
        const length = Buffer.alloc(4); length.writeUInt32LE(encoded.length);
        return Buffer.concat([length, encoded]);
      };
      const tag = Buffer.alloc(4); tag.writeUInt32LE(2147484061);
      const digest = createHash("sha256").update(Buffer.concat([
        tag, text(challenge.message), Buffer.from(challenge.nonce, "base64"), text(challenge.recipient), Buffer.from([0]),
      ])).digest();
      return { challengeId: challenge.id, accountId: responseAccountId, publicKey,
        signature: sign(null, digest, keys.privateKey).toString("base64") };
    },
  };
}

async function authenticate(base, signer = makeProofSigner(), forwardedHeaders = {}) {
  const requestHeaders = { "content-type": "application/json", origin: base, ...forwardedHeaders };
  const challengeResponse = await fetch(`${base}/api/wallet/challenge`, {
    method: "POST", headers: requestHeaders,
    body: JSON.stringify({ accountId: signer.identity.accountId }),
  });
  const challenge = await challengeResponse.json();
  const challengeSetCookie = challengeResponse.headers.get("set-cookie");
  const response = await fetch(`${base}/api/wallet/verify`, {
    method: "POST", headers: { ...requestHeaders,
      cookie: challengeSetCookie.split(";")[0] },
    body: JSON.stringify(signer.proof(challenge)),
  });
  if (response.status !== 200) throw new Error("Test ownership authentication failed.");
  const sessionSetCookie = response.headers.get("set-cookie");
  return {
    identity: await response.json(),
    cookie: sessionSetCookie.split(";")[0],
    challengeSetCookie,
    sessionSetCookie,
    challenge,
  };
}

module.exports = { authenticate, makeProofSigner };
