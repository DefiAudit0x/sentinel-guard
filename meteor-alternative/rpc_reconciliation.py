"""Read-only NEAR RPC reconciliation adapter (offline-testable).

Design input: rpc-reconciliation-astra-2026-12-19.md (gpt-6-astra via
JarvisAI, abstract question only). Rules implemented, fail-closed:

- Transport is injected: endpoint = (name, callable(request_dict) ->
  response_dict). No network code lives here; production wiring supplies
  an HTTPS JSON-RPC transport per endpoint.
- CONFIRMED only when every endpoint reports the matching transaction at
  final_execution_status FINAL with SuccessValue and a Transfer action
  binding signer/recipient/amount/nonce/access key to the intent.
- NOT_EXECUTED via finalized on-chain Failure of the matching tx, OR via
  the strict negative rule: tx unknown on >=2 endpoints AND finalized
  height > reference_block_height + transaction_validity_period on every
  endpoint AND access-key nonce still at expected_nonce-1 (unconsumed)
  on every endpoint AND chain_id matches AND no endpoint syncing.
  A bare not-found NEVER yields NOT_EXECUTED.
- Everything else (non-final, pending, malformed, transport error,
  disagreement, nonce advanced, missing hash/reference height) stays
  UNKNOWN with reasons recorded.

intent["expected_nonce"] is the signed transaction nonce; the on-chain
pre-transaction access-key nonce is expected_nonce - 1.

Evidence dicts are compatible with meteor_alternative.AttemptLedger
._evidence_binds / reconcile().
"""

from __future__ import annotations

import hashlib
import json


def _req(rid, method, params):
    return {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}


def tx_request(tx_hash, sender):
    return _req("reconcile-tx", "tx", {
        "tx_hash": tx_hash, "sender_account_id": sender,
        "wait_until": "NONE"})


def access_key_request(account, public_key):
    return _req("reconcile-key", "query", {
        "request_type": "view_access_key", "finality": "final",
        "account_id": account, "public_key": public_key})


def status_request():
    return _req("reconcile-status", "status", None)


def final_block_request():
    return _req("reconcile-block", "block", {"finality": "final"})


def _is_unknown_tx_error(resp) -> bool:
    err = resp.get("error") if isinstance(resp, dict) else None
    if not isinstance(err, dict):
        return False
    cause = err.get("cause")
    if isinstance(cause, dict) and cause.get("name") == "UNKNOWN_TRANSACTION":
        return True
    return "UNKNOWN_TRANSACTION" in json.dumps(err)


def _result(resp):
    if not isinstance(resp, dict) or "error" in resp:
        return None
    r = resp.get("result")
    return r if isinstance(r, dict) else None


def _tx_binding_ok(intent, tx_hash, tx) -> bool:
    if not isinstance(tx, dict):
        return False
    if tx.get("hash") != tx_hash:
        return False
    if tx.get("signer_id") != intent["account"]:
        return False
    if tx.get("receiver_id") != intent["recipient"]:
        return False
    if tx.get("public_key") != intent["access_key"]:
        return False
    if tx.get("nonce") != intent["expected_nonce"]:
        return False
    actions = tx.get("actions")
    if not isinstance(actions, list) or len(actions) != 1:
        return False
    transfer = actions[0].get("Transfer") if isinstance(actions[0], dict) else None
    if not isinstance(transfer, dict):
        return False
    return str(transfer.get("deposit")) == str(intent["amount_yocto"])


def _observe_endpoint(name, transport, intent, tx_hash):
    """Collect one endpoint's observations; never raises."""
    obs = {"endpoint": name, "errors": []}
    def call(req):
        resp = transport(req)
        obs.setdefault("response_hashes", []).append(
            hashlib.sha256(json.dumps(resp, sort_keys=True,
                                      default=str).encode()).hexdigest())
        return resp
    try:
        st = _result(call(status_request()))
        if st is None:
            obs["errors"].append("status malformed/error")
        else:
            sync = st.get("sync_info") or {}
            obs["chain_id"] = st.get("chain_id")
            obs["genesis_hash"] = st.get("genesis_hash")
            obs["syncing"] = sync.get("syncing")
            obs["latest_block_height"] = sync.get("latest_block_height")
        blk = None
        try:
            blk = _result(call(final_block_request()))
        except Exception:
            blk = None  # fall through to account-query fallback
        header = (blk or {}).get("header") or {}
        if isinstance(header.get("height"), int):
            obs["finalized_height"] = header["height"]
            obs["finalized_hash"] = header.get("hash")
            obs["finalized_height_source"] = "block finality=final"
        else:
            # Fallback: view_account at finality=final reports the
            # finalized block height it was read at (small response;
            # live urllib truncated ~12.8KB block responses 2026-12-19).
            acct = _result(call(_req("reconcile-acct", "query", {
                "request_type": "view_account", "finality": "final",
                "account_id": intent["account"]})))
            if isinstance((acct or {}).get("block_height"), int):
                obs["finalized_height"] = acct["block_height"]
                obs["finalized_hash"] = acct.get("block_hash")
                obs["finalized_height_source"] = \
                    "view_account finality=final block_height"
            else:
                obs["errors"].append("final block malformed and "
                                     "account fallback failed")
        tx_resp = call(tx_request(tx_hash, intent["account"]))
        if _is_unknown_tx_error(tx_resp):
            obs["tx"] = "unknown"
        else:
            txr = _result(tx_resp)
            if txr is None:
                obs["errors"].append("tx malformed/error")
                obs["tx"] = "error"
            else:
                obs["tx"] = "found"
                obs["final_execution_status"] = txr.get(
                    "final_execution_status")
                status = txr.get("status")
                if isinstance(status, dict) and "SuccessValue" in status:
                    obs["tx_outcome"] = "success"
                elif isinstance(status, dict) and "Failure" in status:
                    obs["tx_outcome"] = "failure"
                else:
                    obs["tx_outcome"] = "non_final_or_unknown"
                obs["tx_binding_ok"] = _tx_binding_ok(
                    intent, tx_hash, txr.get("transaction"))
        key = _result(call(access_key_request(
            intent["account"], intent["access_key"])))
        if key is None or not isinstance(key.get("nonce"), int):
            obs["errors"].append("access key malformed/absent")
        else:
            obs["access_key_nonce"] = key["nonce"]
            obs["access_key_block_height"] = key.get("block_height")
    except Exception as exc:  # transport failure: no conclusion
        obs["errors"].append(f"transport error: {type(exc).__name__}")
    return obs


def _evidence(intent, tx_hash, status, checked_height, observations, basis):
    return {
        "tx_hash": tx_hash,
        "account": intent["account"],
        "recipient": intent["recipient"],
        "amount_yocto": intent["amount_yocto"],
        "nonce": intent["expected_nonce"],
        "access_key": intent["access_key"],
        "status": status,
        "checked_block_height": checked_height,
        "basis": basis,
        "observations": observations,
    }


def reconcile_via_rpc(intent, tx_hash, reference_block_height,
                      validity_period, endpoints,
                      expected_chain_id="testnet"):
    """Return {decision, evidence, reasons, observations}.

    decision in CONFIRMED / NOT_EXECUTED / UNKNOWN. evidence is set only
    for the first two and is ledger-compatible. Fail-closed throughout.
    """
    reasons = []
    if not tx_hash or not isinstance(tx_hash, str):
        return {"decision": "UNKNOWN", "evidence": None,
                "reasons": ["no tx hash: attempt cannot be tied to a "
                            "specific transaction"], "observations": []}
    if not endpoints:
        return {"decision": "UNKNOWN", "evidence": None,
                "reasons": ["no RPC endpoints configured"],
                "observations": []}
    observations = [_observe_endpoint(name, t, intent, tx_hash)
                    for name, t in endpoints]

    def unknown(why):
        reasons.append(why)
        return {"decision": "UNKNOWN", "evidence": None,
                "reasons": reasons, "observations": observations}

    for obs in observations:
        if obs["errors"]:
            return unknown(f"{obs['endpoint']}: {obs['errors']}")
        if obs.get("chain_id") != expected_chain_id:
            return unknown(f"{obs['endpoint']}: chain_id "
                           f"{obs.get('chain_id')!r} != {expected_chain_id!r}")
        if obs.get("syncing") is not False:
            return unknown(f"{obs['endpoint']}: syncing or unknown")
    genesis = {o.get("genesis_hash") for o in observations
               if o.get("genesis_hash")}
    if len(genesis) > 1:
        return unknown("endpoints disagree on genesis hash")
    min_final = min(o["finalized_height"] for o in observations)

    # Positive / finalized-failure path: unanimous, FINAL, bound.
    if all(o["tx"] == "found" for o in observations):
        if not all(o["tx_binding_ok"] for o in observations):
            return unknown("tx found but fields do not bind to intent")
        if not all(o["final_execution_status"] == "FINAL"
                   for o in observations):
            return unknown("tx not FINAL on every endpoint "
                           "(non-final/pending stays UNKNOWN)")
        outcomes = {o["tx_outcome"] for o in observations}
        if outcomes == {"success"}:
            return {"decision": "CONFIRMED",
                    "evidence": _evidence(intent, tx_hash, "CONFIRMED",
                                          min_final, observations,
                                          "finalized success, unanimous"),
                    "reasons": reasons, "observations": observations}
        if outcomes == {"failure"}:
            return {"decision": "NOT_EXECUTED",
                    "evidence": _evidence(intent, tx_hash, "NOT_EXECUTED",
                                          min_final, observations,
                                          "finalized on-chain failure, "
                                          "unanimous"),
                    "reasons": reasons, "observations": observations}
        return unknown(f"endpoints disagree on tx outcome: {outcomes}")
    if any(o["tx"] == "found" for o in observations):
        return unknown("endpoints disagree: tx found on some, "
                       "unknown on others")

    # Strict negative rule. Bare not-found is never enough.
    if len(endpoints) < 2:
        return unknown("not-found on a single endpoint never proves "
                       "NOT_EXECUTED")
    if not isinstance(reference_block_height, int) \
            or not isinstance(validity_period, int) or validity_period <= 0:
        return unknown("reference block height / validity period unknown: "
                       "expiry cannot be established")
    expiry = reference_block_height + validity_period
    if not all(o["finalized_height"] > expiry for o in observations):
        return unknown(f"finalized height has not passed expiry "
                       f"boundary {expiry} on every endpoint")
    pre_nonce = intent["expected_nonce"] - 1
    if not all(o.get("access_key_nonce") == pre_nonce
               for o in observations):
        return unknown("access-key nonce is not the unconsumed "
                       f"pre-transaction nonce {pre_nonce} on every "
                       "endpoint (advanced/absent/changed stays UNKNOWN)")
    return {"decision": "NOT_EXECUTED",
            "evidence": _evidence(intent, tx_hash, "NOT_EXECUTED",
                                  min_final, observations,
                                  "strict negative rule: unknown on >=2 "
                                  "endpoints past finalized expiry with "
                                  "unconsumed nonce"),
            "reasons": reasons, "observations": observations}
