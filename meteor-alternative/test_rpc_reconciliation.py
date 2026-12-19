"""Mocked-transport tests for rpc_reconciliation. No network."""
import os
import tempfile
import unittest

from meteor_alternative import AttemptLedger, DispatchTimeout
from rpc_reconciliation import reconcile_via_rpc

INTENT = {"account": "defiaudit0x.testnet", "recipient": "bob.testnet",
          "amount_yocto": 1000, "expected_nonce": 7,
          "access_key": "ed25519:KEY", "purpose": "test"}
TX = "abc123hash"
REF_HEIGHT, VALIDITY = 1000, 100  # expiry boundary 1100


def make_transport(tx="unknown", outcome="success", final="FINAL",
                   finalized=2000, key_nonce=6, receiver="bob.testnet",
                   deposit="1000", malformed=False, boom=False,
                   syncing=False, chain_id="testnet"):
    def transport(req):
        if boom:
            raise ConnectionError("down")
        if malformed:
            return {"jsonrpc": "2.0", "id": req["id"], "result": "garbage"}
        m = req["method"]
        if m == "status":
            return {"result": {"chain_id": chain_id,
                               "genesis_hash": "genesis1",
                               "sync_info": {"syncing": syncing,
                                             "latest_block_height": finalized}}}
        if m == "block":
            return {"result": {"header": {"height": finalized,
                                          "hash": "blockhash"}}}
        if m == "query":
            return {"result": {"nonce": key_nonce, "permission": "FullAccess",
                               "block_height": finalized,
                               "block_hash": "blockhash"}}
        if m == "tx":
            if tx == "unknown":
                return {"error": {"name": "HANDLER_ERROR",
                                  "cause": {"name": "UNKNOWN_TRANSACTION"}}}
            status = ({"SuccessValue": ""} if outcome == "success"
                      else {"Failure": {"error_message": "boom"}})
            return {"result": {
                "final_execution_status": final, "status": status,
                "transaction": {"hash": TX, "signer_id": INTENT["account"],
                                "receiver_id": receiver,
                                "public_key": INTENT["access_key"],
                                "nonce": 7,
                                "actions": [{"Transfer":
                                             {"deposit": deposit}}]}}}
        raise AssertionError(m)
    return transport


def two(**kw):
    return [("ep1", make_transport(**kw)), ("ep2", make_transport(**kw))]


def run(endpoints, tx_hash=TX, ref=REF_HEIGHT, validity=VALIDITY):
    return reconcile_via_rpc(INTENT, tx_hash, ref, validity, endpoints)


class RpcReconciliationTests(unittest.TestCase):
    def test_confirmed_final_matching(self):
        r = run(two(tx="found"))
        self.assertEqual(r["decision"], "CONFIRMED")
        self.assertEqual(r["evidence"]["status"], "CONFIRMED")

    def test_finalized_failure_is_not_executed(self):
        r = run(two(tx="found", outcome="failure"))
        self.assertEqual(r["decision"], "NOT_EXECUTED")
        self.assertIsInstance(r["evidence"]["checked_block_height"], int)

    def test_not_found_early_stays_unknown(self):
        r = run(two(finalized=1050))  # before expiry 1100
        self.assertEqual(r["decision"], "UNKNOWN")
        self.assertIsNone(r["evidence"])

    def test_not_found_past_expiry_nonce_unconsumed_not_executed(self):
        r = run(two(finalized=2000, key_nonce=6))
        self.assertEqual(r["decision"], "NOT_EXECUTED")

    def test_not_found_single_endpoint_stays_unknown(self):
        r = run([("only", make_transport(finalized=2000, key_nonce=6))])
        self.assertEqual(r["decision"], "UNKNOWN")

    def test_block_failure_falls_back_to_account_finalized_height(self):
        def wrap(base):
            def transport(req):
                if req["method"] == "block":
                    raise ConnectionError("truncated block response")
                return base(req)
            return transport
        eps = [("ep1", wrap(make_transport(finalized=1050))),
               ("ep2", wrap(make_transport(finalized=1050)))]
        r = run(eps)  # not found, before expiry: UNKNOWN via fallback
        self.assertEqual(r["decision"], "UNKNOWN")
        for obs in r["observations"]:
            self.assertEqual(obs["finalized_height"], 1050)
            self.assertIn("view_account", obs["finalized_height_source"])

    def test_nonce_advanced_not_found_stays_unknown(self):
        r = run(two(finalized=2000, key_nonce=7))
        self.assertEqual(r["decision"], "UNKNOWN")

    def test_mismatched_recipient_or_amount_stays_unknown(self):
        self.assertEqual(run(two(tx="found", receiver="eve.testnet"))
                         ["decision"], "UNKNOWN")
        self.assertEqual(run(two(tx="found", deposit="999"))
                         ["decision"], "UNKNOWN")

    def test_malformed_stays_unknown(self):
        self.assertEqual(run(two(malformed=True))["decision"], "UNKNOWN")

    def test_transport_error_stays_unknown(self):
        self.assertEqual(run(two(boom=True))["decision"], "UNKNOWN")

    def test_non_final_stays_unknown(self):
        for final in ("EXECUTED", "INCLUDED", "NONE"):
            self.assertEqual(run(two(tx="found", final=final))["decision"],
                             "UNKNOWN", final)

    def test_endpoint_disagreement_stays_unknown(self):
        eps = [("ep1", make_transport(tx="found")),
               ("ep2", make_transport(tx="unknown"))]
        self.assertEqual(run(eps)["decision"], "UNKNOWN")

    def test_missing_hash_or_reference_stays_unknown(self):
        self.assertEqual(run(two(), tx_hash=None)["decision"], "UNKNOWN")
        self.assertEqual(run(two(), ref=None)["decision"], "UNKNOWN")

    def test_syncing_or_wrong_chain_stays_unknown(self):
        self.assertEqual(run(two(syncing=True))["decision"], "UNKNOWN")
        self.assertEqual(run(two(chain_id="mainnet"))["decision"],
                         "UNKNOWN")

    def test_evidence_resolves_ledger_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            led = AttemptLedger(os.path.join(d, "l.db"))
            iid = led.create_intent("bob.testnet", 1000, 7, "ed25519:KEY",
                                    "test")
            aid = led.reserve_attempt(iid)
            def sender(intent):
                raise DispatchTimeout("lost")
            self.assertEqual(led.dispatch(aid, sender), "UNKNOWN")
            # record tx hash as if learned from wallet, then reconcile
            led.conn.execute("UPDATE attempts SET tx_hash=? WHERE "
                             "attempt_id=?", (TX, aid))
            r = run(two(finalized=2000, key_nonce=6))
            self.assertEqual(led.reconcile(aid, r["evidence"]),
                             "NOT_EXECUTED")
            led.close()


if __name__ == "__main__":
    unittest.main()
