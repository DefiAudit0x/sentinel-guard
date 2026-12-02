const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function canonicalPublicKey(value) {
  let publicKey;
  try {
    publicKey = typeof value === "string" ? value
      : value !== null && typeof value === "object" ? value.toString() : undefined;
  } catch {
    throw new TypeError("Meteor returned an unsupported Ed25519 public key.");
  }
  const match = typeof publicKey === "string"
    && /^ed25519:([1-9A-HJ-NP-Za-km-z]{32,44})(?![\s\S])/.exec(publicKey);
  if (!match) throw new TypeError("Meteor returned an unsupported Ed25519 public key.");

  // A valid alphabet/length alone can still encode 31 or 33 bytes.
  const encoded = match[1];
  let decoded = 0n;
  for (const character of encoded) decoded = decoded * 58n + BigInt(BASE58.indexOf(character));
  const leadingZeroes = encoded.match(/^1*/)[0].length;
  const byteLength = leadingZeroes + (decoded === 0n ? 0 : Math.ceil(decoded.toString(16).length / 2));
  if (byteLength !== 32) throw new TypeError("Meteor returned an unsupported Ed25519 public key.");
  return publicKey;
}

function signatureBase64(value) {
  if (typeof value === "string") {
    // Retain canonical wire-format support without accepting corrupt padding bits.
    if (/^[A-Za-z0-9+/]{86}==(?![\s\S])/.test(value)) {
      const decoded = atob(value);
      if (decoded.length === 64 && btoa(decoded) === value) return value;
    }
  } else if (value instanceof Uint8Array && value.length === 64) {
    // The SDK's Buffer is a Uint8Array; no Node Buffer global is needed here.
    const bytes = new Uint8Array(value);
    if (bytes.length === 64) return btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""));
  }
  throw new TypeError("Meteor returned an unsupported 64-byte signature.");
}

export function normalizeMeteorMessageResult(result) {
  if (result === null || typeof result !== "object") {
    throw new TypeError("Meteor returned an unsupported message-signing result.");
  }
  return {
    publicKey: canonicalPublicKey(result.publicKey),
    signature: signatureBase64(result.signature),
  };
}
