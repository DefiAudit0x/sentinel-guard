function isPlainObject(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

export function canonicalJson(value) {
  if (value === null || typeof value === "string" || typeof value === "boolean") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("Canonical JSON cannot contain a non-finite number.");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (isPlainObject(value)) {
    const keys = Object.keys(value).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
  }
  throw new TypeError("Challenge must contain canonical JSON values.");
}

export function walletOwnershipMessage(challenge) {
  const context = {
    accountId: challenge.accountId,
    audience: challenge.audience,
    chainId: challenge.chainId,
    challengeId: challenge.id,
    expiresAt: challenge.expiresAt,
    network: challenge.network,
    nonce: challenge.nonce,
    purpose: challenge.purpose,
    recipient: challenge.recipient,
  };
  return `Sentinel Guard NEP-413 wallet proof\n${canonicalJson(context)}`;
}
