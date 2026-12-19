"""Mocked-transport tests for service.py. No network, no signing."""
import os
import tempfile
import threading
import unittest

from service import (DuplicateIntentError, HashConflict, IdempotencyConflict,
                     OperatorGateError, PaymentService, PreflightError,
                     RpcDisagreement, ValidationError, yocto_to_near_str)

ACCOUNT = "defiaudit0x.testnet"
KEY = "ed25519:EFkbjL7zshABCDEFGHJKLMNPQRSTUVWXYZ7qJ3"
TX = "HCQQGenTPKt6YUSHgoeDx6KfEBFs5Meha6L28hWmih3X"
AMOUNT = 10 ** 20  # 0.0001 NEAR


class MockRpc:
    def __init__(self, nonce=41, finalized=1000, balance=2 * 10 ** 24,
                 tx="unknown", outcome="success", chain_id="testnet",
                 syncing=False, validity=100, recipient=ACCOUNT,
                 deposit=str(AMOUNT), tx_nonce=42):
        self.nonce, self.finalized, self.balance = nonce, finalized, balance
        self.tx, self.outcome, self.chain_id = tx, outcome, chain_id
        self.syncing, self.validity = syncing, validity
        self.recipient, self.deposit, self.tx_nonce = recipient, deposit, tx_nonce
        self.methods = []

    def __call__(self, req):
        m = req["method"]
        self.methods.append(m)
        assert m in ("status", "block", "query", "tx", "genesis_config"), m
        if m == "status":
            return {"result": {"chain_id": self.chain_id,
                               "genesis_hash": "genesis1",
                               "sync_info": {"syncing": self.syncing,
                                             "latest_block_height":
                                                 self.finalized}}}
        if m == "genesis_config":
            return {"result": {"transaction_validity_period": self.validity}}
        if m == "block":
            return {"result": {"header": {"height": self.finalized,
                                          "hash": "bh"}}}
        if m == "tx":
            if self.tx == "unknown":
                return {"error": {"cause": {"name": "UNKNOWN_TRANSACTION"}}}
            status = ({"SuccessValue": ""} if self.outcome == "success"
                      else {"Failure": {"error_message": "x"}})
            return {"result": {
                "final_execution_status": "FINAL", "status": status,
                "transaction": {"hash": TX, "signer_id": ACCOUNT,
                                "receiver_id": self.recipient,
                                "public_key": KEY, "nonce": self.tx_nonce,
                                "actions": [{"Transfer":
                                             {"deposit": self.deposit}}]}}}
        # query
        rt = req["params"]["request_type"]
        if rt == "view_account":
            return {"result": {"amount": str(self.balance), "locked": "0",
                               "block_height": self.finalized,
                               "block_hash": "bh"}}
        if rt == "view_access_key_list":
            return {"result": {"keys": [{
                "public_key": KEY,
                "access_key": {"nonce": self.nonce,
                               "permission": "FullAccess"}}],
                "block_height": self.finalized}}
        if rt == "view_access_key":
            return {"result": {"nonce": self.nonce,
                               "permission": "FullAccess",
                               "block_height": self.finalized}}
        raise AssertionError(rt)


def two(**kw):
    return [("ep1", MockRpc(**kw)), ("ep2", MockRpc(**kw))]


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.svc = PaymentService(os.path.join(self.dir.name, "s.db"))

    def tearDown(self):
        self.svc.close()
        self.dir.cleanup()

    def intent(self, **kw):
        return self.svc.create_intent(ACCOUNT, ACCOUNT, AMOUNT,
                                      kw.get("purpose", "trial"))

    def test_full_happy_loop_to_confirmed(self):
        sid = self.intent()
        prompt = self.svc.preflight_and_reserve(sid, two())
        self.assertEqual(prompt["network"], "testnet")
        self.assertEqual(prompt["amount_near"], "0.0001")
        self.assertEqual(prompt["expected_nonce"], 42)
        self.assertEqual(len(prompt["actions"]), 1)
        aid = prompt["attempt_id"]
        self.assertEqual(self.svc.status(aid)["state"], "PENDING")
        r = self.svc.submit_tx_hash(aid, TX)
        self.assertFalse(r["hash_verified"])
        # endpoints now see final tx, nonce consumed
        out = self.svc.reconcile(aid, two(tx="found", nonce=42,
                                           finalized=1010))
        self.assertEqual(out["state"], "CONFIRMED")
        st = self.svc.status(aid)
        self.assertEqual(st["state"], "CONFIRMED")
        self.assertEqual(st["tx_hash"], TX)
        self.assertEqual(st["next_actions"], [])

    def test_preflight_disagreement_creates_no_reservation(self):
        sid = self.intent()
        eps = [("ep1", MockRpc(nonce=41)), ("ep2", MockRpc(nonce=43))]
        with self.assertRaises(RpcDisagreement):
            self.svc.preflight_and_reserve(sid, eps)
        row = self.svc._get_service_intent(sid)
        self.assertIsNone(row["attempt_id"])
        # intent still usable with agreeing endpoints
        prompt = self.svc.preflight_and_reserve(sid, two())
        self.assertIn("attempt_id", prompt)

    def test_preflight_wrong_chain_and_single_endpoint_abort(self):
        sid = self.intent()
        with self.assertRaises(PreflightError):
            self.svc.preflight_and_reserve(sid, two(chain_id="mainnet"))
        with self.assertRaises(PreflightError):
            self.svc.preflight_and_reserve(sid, [("only", MockRpc())])
        self.assertIsNone(self.svc._get_service_intent(sid)["attempt_id"])

    def test_duplicate_intent_and_idempotency_key(self):
        sid = self.intent()
        with self.assertRaises(DuplicateIntentError):
            self.intent()
        a = self.svc.create_intent(ACCOUNT, ACCOUNT, AMOUNT, "other",
                                   idempotency_key="k1")
        b = self.svc.create_intent(ACCOUNT, ACCOUNT, AMOUNT, "other",
                                   idempotency_key="k1")
        self.assertEqual(a, b)
        with self.assertRaises(IdempotencyConflict):
            self.svc.create_intent(ACCOUNT, ACCOUNT, AMOUNT + 1, "other",
                                   idempotency_key="k1")

    def test_repeated_preflight_returns_existing_attempt(self):
        sid = self.intent()
        p1 = self.svc.preflight_and_reserve(sid, two())
        p2 = self.svc.preflight_and_reserve(sid, two(nonce=99))
        self.assertEqual(p1["attempt_id"], p2["attempt_id"])
        self.assertEqual(p1, p2)

    def test_submit_hash_idempotent_and_conflict(self):
        sid = self.intent()
        aid = self.svc.preflight_and_reserve(sid, two())["attempt_id"]
        self.svc.submit_tx_hash(aid, TX)
        self.assertEqual(self.svc.submit_tx_hash(aid, TX)["tx_hash"], TX)
        with self.assertRaises(HashConflict):
            self.svc.submit_tx_hash(
                aid, "1111111111111111111111111111111111111111111")
        self.assertEqual(self.svc.status(aid)["tx_hash"], TX)

    def test_reconcile_unknown_stays_unknown_no_retry(self):
        sid = self.intent()
        aid = self.svc.preflight_and_reserve(sid, two())["attempt_id"]
        self.svc.submit_tx_hash(aid, TX)
        # not found, before expiry (ref 1000 + validity 100)
        out = self.svc.reconcile(aid, two(finalized=1050))
        self.assertEqual(out["state"], "UNKNOWN")
        out2 = self.svc.reconcile(aid, two(finalized=1060))
        self.assertEqual(out2["state"], "UNKNOWN")
        st = self.svc.status(aid)
        self.assertIn("do_not_pay_again", st["next_actions"])
        # repeated preflight must not reserve a second attempt
        p = self.svc.preflight_and_reserve(sid, two())
        self.assertEqual(p["attempt_id"], aid)

    def test_not_executed_operator_gate_and_fresh_attempt(self):
        sid = self.intent()
        aid = self.svc.preflight_and_reserve(sid, two())["attempt_id"]
        self.svc.submit_tx_hash(aid, TX)
        # strict negative: unknown past expiry, nonce unconsumed (41)
        out = self.svc.reconcile(aid, two(finalized=2000, nonce=41))
        self.assertEqual(out["state"], "NOT_EXECUTED")
        # fresh attempt without operator decision: denied
        with self.assertRaises(OperatorGateError):
            self.svc.preflight_and_reserve(sid, two())
        self.svc.operator_decision(aid, "owner", "evidence reviewed")
        p2 = self.svc.preflight_and_reserve(sid, two())
        self.assertNotEqual(p2["attempt_id"], aid)
        self.assertEqual(self.svc.status(p2["attempt_id"])["state"],
                         "PENDING")

    def test_operator_decision_rejected_before_not_executed(self):
        sid = self.intent()
        aid = self.svc.preflight_and_reserve(sid, two())["attempt_id"]
        with self.assertRaises(OperatorGateError):
            self.svc.operator_decision(aid, "owner", "too early")

    def test_validation_rejections(self):
        bad = [
            ("defiaudit0x.near", ACCOUNT, AMOUNT, "x"),      # mainnet
            ("other.testnet", ACCOUNT, AMOUNT, "x"),          # not Direction D
            (ACCOUNT, "bob.near", AMOUNT, "x"),               # bad recipient
            (ACCOUNT, "BOB.testnet", AMOUNT, "x"),
            (ACCOUNT, ACCOUNT, 0, "x"),                       # zero
            (ACCOUNT, ACCOUNT, -5, "x"),
            (ACCOUNT, ACCOUNT, 11 * 10 ** 24, "x"),           # huge
            (ACCOUNT, ACCOUNT, AMOUNT, ""),                   # purpose
            (ACCOUNT, ACCOUNT, AMOUNT, "x" * 201),
            (ACCOUNT, ACCOUNT, True, "x"),
        ]
        for args in bad:
            with self.assertRaises(ValidationError, msg=str(args)):
                self.svc.create_intent(*args)

    def test_status_view_has_no_secrets_or_endpoints(self):
        sid = self.intent()
        aid = self.svc.preflight_and_reserve(sid, two())["attempt_id"]
        st = self.svc.status(aid)
        blob = str(st)
        self.assertNotIn(KEY, blob)
        self.assertNotIn("rpc", blob.lower())
        self.assertEqual(st["amount_near"], "0.0001")

    def test_concurrent_reserve_one_attempt(self):
        sid = self.intent()
        results, errors = [], []
        def worker():
            try:
                results.append(
                    self.svc.preflight_and_reserve(sid, two())["attempt_id"])
            except Exception as exc:  # noqa
                errors.append(exc)
        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(set(results)), 1)
        self.assertEqual(len(results) + len(errors), 8)

    def test_yocto_formatting(self):
        self.assertEqual(yocto_to_near_str(10 ** 24), "1")
        self.assertEqual(yocto_to_near_str(15 * 10 ** 23), "1.5")
        self.assertEqual(yocto_to_near_str(1), "0.000000000000000000000001")


if __name__ == "__main__":
    unittest.main()
