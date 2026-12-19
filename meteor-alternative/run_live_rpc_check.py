"""Live read-only NEAR testnet RPC wiring check (2026-12-19).

Owner-approved, strictly read-only public RPC. No wallet, signing,
transfer, key operation, or ledger attempt. Writes
live-rpc-check-2026-12-19.json beside this file (public keys truncated).
"""
import datetime
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_transport import LiveRpcTransport, TransportError
from rpc_reconciliation import reconcile_via_rpc

ACCOUNT = "defiaudit0x.testnet"
ENDPOINTS = [
    ("near-org", "https://rpc.testnet.near.org"),
    ("fastnear", "https://test.rpc.fastnear.com"),
]
FAKE_TX_HASH = "1" * 32  # base58 for 32 zero bytes; does not exist


def req(rid, method, params):
    return {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}


def result(resp):
    if not isinstance(resp, dict) or "error" in resp:
        return None
    return resp.get("result")


def truncate_key(pk):
    return pk[:18] + "…" + pk[-4:] if isinstance(pk, str) and len(pk) > 24 else pk


def check_endpoint(name, url):
    t = LiveRpcTransport(url)
    out = {"name": name, "url": url, "errors": []}
    try:
        st = result(t(req("s", "status", None)))
        if not isinstance(st, dict):
            out["errors"].append("status malformed/error")
        else:
            sync = st.get("sync_info") or {}
            out.update(chain_id=st.get("chain_id"),
                       genesis_hash=st.get("genesis_hash"),
                       syncing=sync.get("syncing"),
                       latest_block_height=sync.get("latest_block_height"),
                       version=(st.get("version") or {}).get("version")
                       if isinstance(st.get("version"), dict) else None)
        try:
            blk = result(t(req("b", "block", {"finality": "final"})))
            header = (blk or {}).get("header") or {}
            out["block_final_height"] = header.get("height")
        except TransportError as exc:
            # Live 2026-12-19: urllib truncated ~12.8KB block responses
            # in this environment (curl got them whole); fail-closed,
            # finalized height taken from view_account below instead.
            out["block_error"] = str(exc)
        acct = result(t(req("a", "query", {
            "request_type": "view_account", "finality": "final",
            "account_id": ACCOUNT})))
        out["account_exists"] = isinstance(acct, dict) and "amount" in acct
        if out["account_exists"]:
            out["account_block_height"] = acct.get("block_height")
            out["finalized_height"] = acct.get("block_height")
            out["finalized_height_source"] = \
                "view_account finality=final block_height"
            out["finalized_hash"] = acct.get("block_hash")
            out["account_storage_usage"] = acct.get("storage_usage")
        keys = result(t(req("k", "query", {
            "request_type": "view_access_key_list", "finality": "final",
            "account_id": ACCOUNT})))
        key_list = (keys or {}).get("keys") if isinstance(keys, dict) else None
        out["access_keys"] = []
        if isinstance(key_list, list):
            for k in key_list:
                ak = k.get("access_key") or {}
                perm = ak.get("permission")
                out["access_keys"].append({
                    "public_key_truncated": truncate_key(k.get("public_key")),
                    "nonce": ak.get("nonce"),
                    "permission_type": "FullAccess" if perm == "FullAccess"
                    else "FunctionCall" if isinstance(perm, dict)
                    else str(perm)[:40],
                })
            out["_first_key_full"] = (key_list[0].get("public_key")
                                      if key_list else None)
            out["_first_key_nonce"] = ((key_list[0].get("access_key") or {})
                                       .get("nonce") if key_list else None)
        try:
            gen = result(t(req("g", "genesis_config", None)))
        except TransportError as exc:
            gen = None
            out["genesis_error"] = str(exc)
        if isinstance(gen, dict):
            out["genesis_chain_id"] = gen.get("chain_id")
            out["transaction_validity_period"] = gen.get(
                "transaction_validity_period")
    except TransportError as exc:
        out["errors"].append(str(exc))
    return out, t


def main():
    evidence = {
        "checked_at_utc": datetime.datetime.now(
            datetime.timezone.utc).isoformat(),
        "account": ACCOUNT,
        "scope": "read-only public testnet RPC; no wallet/signing/"
                 "transfer/ledger attempt",
        "endpoints": [],
    }
    transports = []
    for name, url in ENDPOINTS:
        out, t = check_endpoint(name, url)
        transports.append((name, t))
        evidence["endpoints"].append(out)

    eps = evidence["endpoints"]
    evidence["agreement"] = {
        "chain_id_both_testnet": all(e.get("chain_id") == "testnet"
                                     for e in eps),
        "genesis_hash_match": len({e.get("genesis_hash") for e in eps
                                   if e.get("genesis_hash")}) == 1,
        "account_exists_both": all(e.get("account_exists") for e in eps),
        "finalized_heights": [e.get("finalized_height") for e in eps],
        "height_delta": (abs(eps[0]["finalized_height"]
                             - eps[1]["finalized_height"])
                         if all(isinstance(e.get("finalized_height"), int)
                                for e in eps) else None),
        "access_key_count": [len(e.get("access_keys") or []) for e in eps],
    }

    # Synthetic UNKNOWN through the adapter with live transports.
    first = eps[0]
    ref_height = first.get("finalized_height")
    validity = next((e.get("transaction_validity_period") for e in eps
                     if isinstance(e.get("transaction_validity_period"), int)),
                    None)
    intent = {
        "account": ACCOUNT,
        "recipient": ACCOUNT,
        "amount_yocto": 1,
        "expected_nonce": (first.get("_first_key_nonce") or 0) + 1,
        "access_key": first.get("_first_key_full"),
        "purpose": "synthetic-live-check",
    }
    rec = reconcile_via_rpc(intent, FAKE_TX_HASH, ref_height,
                            validity if isinstance(validity, int) else 100,
                            transports)
    evidence["synthetic_unknown"] = {
        "fake_tx_hash": FAKE_TX_HASH,
        "reference_block_height": ref_height,
        "validity_period_used": validity if isinstance(validity, int) else 100,
        "decision": rec["decision"],
        "reasons": rec["reasons"],
        "observations": [
            {k: v for k, v in o.items() if k != "response_hashes"}
            for o in rec["observations"]],
    }
    for e in eps:  # strip full public key before saving
        e.pop("_first_key_full", None)
        e.pop("_first_key_nonce", None)

    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "live-rpc-check-2026-12-19.json")
    with open(path, "w") as f:
        json.dump(evidence, f, indent=2, ensure_ascii=False)
        f.write("\n")
    print(json.dumps({k: evidence[k] for k in
                      ("checked_at_utc", "agreement", "synthetic_unknown")},
                     indent=2, ensure_ascii=False))
    for e in eps:
        print(e["name"], e.get("chain_id"), "syncing", e.get("syncing"),
              "final", e.get("finalized_height"),
              "exists", e.get("account_exists"),
              "keys", len(e.get("access_keys") or []),
              "errors", e["errors"])


if __name__ == "__main__":
    main()
