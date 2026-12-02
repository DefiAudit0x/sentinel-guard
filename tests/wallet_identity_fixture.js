"use strict";

const { createHash } = require("node:crypto");

// Stable public fixture only. Tests inject a deterministic verifier into the
// identity service; no private key is created and no signature is produced.
const FIXTURE_PUBLIC_KEY = `ed25519:${"1".repeat(32)}`;

function borshString(value) {
  const encoded = Buffer.from(value);
  const length = Buffer.alloc(4);
  length.writeUInt32LE(encoded.length);
  return Buffer.concat([length, encoded]);
}

function fixtureDigest(challenge) {
  const tag = Buffer.alloc(4);
  tag.writeUInt32LE(2147484061);
  return createHash("sha256").update(Buffer.concat([
    tag,
    borshString(challenge.message),
    Buffer.from(challenge.nonce, "base64"),
    borshString(challenge.recipient),
    Buffer.from([0]),
  ])).digest();
}

function syntheticWitness(digest) {
  const domain = Buffer.from("sentinel-guard-offline-proof-fixture");
  return Buffer.concat([
    createHash("sha256").update(Buffer.concat([domain, digest])).digest(),
    createHash("sha256").update(Buffer.concat([digest, domain])).digest(),
  ]);
}

function verifySyntheticWitness(digest, key, signatureBytes) {
  const rawPublicKey = key.export({ format: "der", type: "spki" }).subarray(-32);
  return rawPublicKey.equals(Buffer.alloc(32))
    && syntheticWitness(digest).equals(signatureBytes);
}

function makeProofFixture(accountId = "defiaudit0x.testnet") {
  return {
    identity: { network: "testnet", accountId, publicKey: FIXTURE_PUBLIC_KEY },
    proof(challenge, responseAccountId = accountId) {
      return {
        challengeId: challenge.id,
        accountId: responseAccountId,
        publicKey: FIXTURE_PUBLIC_KEY,
        signature: syntheticWitness(fixtureDigest(challenge)).toString("base64"),
      };
    },
  };
}

async function authenticate(base, proofFixture = makeProofFixture(), forwardedHeaders = {}) {
  const requestHeaders = { "content-type": "application/json", origin: base, ...forwardedHeaders };
  const challengeResponse = await fetch(`${base}/api/wallet/challenge`, {
    method: "POST", headers: requestHeaders,
    body: JSON.stringify({ accountId: proofFixture.identity.accountId }),
  });
  const challenge = await challengeResponse.json();
  if (!challengeResponse.ok) throw new Error("Test ownership challenge failed.");
  const challengeSetCookie = challengeResponse.headers.get("set-cookie");
  const response = await fetch(`${base}/api/wallet/verify`, {
    method: "POST", headers: { ...requestHeaders,
      cookie: challengeSetCookie.split(";")[0] },
    body: JSON.stringify(proofFixture.proof(challenge)),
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

module.exports = { authenticate, makeProofFixture, verifySyntheticWitness };
