"""Tests for meteor_alternative. Sender and evidence are mocked; no network."""

import os
import tempfile
import threading
import unittest

from meteor_alternative import (
    ACCOUNT, AttemptLedger, DispatchTimeout, DuplicateAttempt,
    DuplicateIntent, LedgerError, LostResponse, OperatorDecisionRequired,
    ReplayDenied,
)

TX = "9xMockTxHash1111111111111111111111111111111"
KEY = "ed25519:MockAccessKey111111111111111111111111"


def receipt(intent, **over):
    r = {
        "tx_hash": TX,
        "account": intent["account"],
        "recipient": intent["recipient"],
        "amount_yocto": intent["amount_yocto"],
        "nonce": intent["expected_nonce"],
        "access_key": intent["access_key"],
        "status": "CONFIRMED",
    }
    r.update(over)
    return r


class LedgerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "ledger.db")
        self.ledger = AttemptLedger(self.db)
        self.intent_id = self.ledger.create_intent(
            recipient="bob.testnet", amount_yocto=1000, expected_nonce=7,
            access_key=KEY, purpose="stage-a-style self test")

    def tearDown(self):
        self.ledger.close()
        self.tmp.cleanup()

    def reopen(self):
        self.ledger.close()
        self.ledger = AttemptLedger(self.db)
        return self.ledger

    def unknown_attempt(self):
        aid = self.ledger.reserve_attempt(self.intent_id)

        def sender(intent):
            raise LostResponse("connection dropped")

        self.assertEqual(self.ledger.dispatch(aid, sender), "UNKNOWN")
        return aid

    # 1 happy path
    def test_happy_path_confirm(self):
        aid = self.ledger.reserve_attempt(self.intent_id)
        state = self.ledger.dispatch(aid, lambda i: receipt(i))
        self.assertEqual(state, "CONFIRMED")
        att = self.ledger.get_attempt(aid)
        self.assertEqual(att["tx_hash"], TX)
        self.assertIn(TX, att["evidence_json"])

    # 2 lost response -> UNKNOWN, no retry possible
    def test_lost_response_unknown_no_retry(self):
        aid = self.unknown_attempt()
        self.assertEqual(self.ledger.get_attempt(aid)["state"], "UNKNOWN")
        with self.assertRaises(DuplicateAttempt):
            self.ledger.reserve_attempt(self.intent_id)
        with self.assertRaises(LedgerError):
            self.ledger.dispatch(aid, lambda i: receipt(i))

    def test_timeout_unknown(self):
        aid = self.ledger.reserve_attempt(self.intent_id)

        def sender(intent):
            raise DispatchTimeout("30s")

        self.assertEqual(self.ledger.dispatch(aid, sender), "UNKNOWN")

    # 3 crash before dispatch
    def test_crash_before_dispatch_held(self):
        aid = self.ledger.reserve_attempt(self.intent_id)
        ledger = self.reopen()  # simulated crash + restart
        held = ledger.recover()
        self.assertEqual(held, [(aid, "HELD")])
        self.assertEqual(ledger.get_attempt(aid)["state"], "HELD")
        with self.assertRaises(DuplicateAttempt):
            ledger.reserve_attempt(self.intent_id)

    # 4 crash after dispatch (PENDING at crash)
    def test_crash_after_dispatch_unknown(self):
        aid = self.ledger.reserve_attempt(self.intent_id)
        # Simulate: PENDING committed, process died during sender call.
        self.ledger._set_state(aid, "PENDING", detail="dispatching")
        ledger = self.reopen()
        held = ledger.recover()
        self.assertEqual(held, [(aid, "UNKNOWN")])
        with self.assertRaises(DuplicateAttempt):
            ledger.reserve_attempt(self.intent_id)

    # 5 duplicate intent denied (idempotency key)
    def test_duplicate_intent_denied(self):
        with self.assertRaises(DuplicateIntent):
            self.ledger.create_intent(
                recipient="bob.testnet", amount_yocto=1000, expected_nonce=7,
                access_key=KEY, purpose="stage-a-style self test")

    def test_wrong_account_rejected(self):
        with self.assertRaises(LedgerError):
            self.ledger.create_intent(
                recipient="bob.testnet", amount_yocto=5, expected_nonce=1,
                access_key=KEY, purpose="x", account="someone.testnet")
        self.assertEqual(ACCOUNT, "defiaudit0x.testnet")

    # 6 replay after confirm denied
    def test_replay_after_confirm_denied(self):
        aid = self.ledger.reserve_attempt(self.intent_id)
        self.ledger.dispatch(aid, lambda i: receipt(i))
        with self.assertRaises(ReplayDenied):
            self.ledger.reserve_attempt(self.intent_id)
        with self.assertRaises(ReplayDenied):
            self.ledger.dispatch(aid, lambda i: receipt(i))

    # 7 reconciliation resolves UNKNOWN with matching evidence
    def test_reconcile_matching_evidence_confirms(self):
        aid = self.unknown_attempt()
        intent = self.ledger.get_intent(self.intent_id)
        state = self.ledger.reconcile(aid, receipt(intent))
        self.assertEqual(state, "CONFIRMED")
        self.assertEqual(self.ledger.get_attempt(aid)["tx_hash"], TX)

    # 8 mismatched / malformed evidence stays UNKNOWN (fail-closed)
    def test_mismatched_evidence_stays_unknown(self):
        aid = self.unknown_attempt()
        intent = self.ledger.get_intent(self.intent_id)
        for bad in (receipt(intent, amount_yocto=999),
                    receipt(intent, recipient="eve.testnet"),
                    receipt(intent, nonce=8),
                    receipt(intent, access_key="ed25519:Other"),
                    receipt(intent, account="eve.testnet"),
                    {"status": "CONFIRMED"},          # malformed
                    "not-a-dict", None, {}):
            self.assertEqual(self.ledger.reconcile(aid, bad), "UNKNOWN")
            self.assertEqual(self.ledger.get_attempt(aid)["state"], "UNKNOWN")

    def test_bad_receipt_on_dispatch_unknown(self):
        aid = self.ledger.reserve_attempt(self.intent_id)
        state = self.ledger.dispatch(
            aid, lambda i: receipt(i, amount_yocto=1))
        self.assertEqual(state, "UNKNOWN")

    # 9 NOT_EXECUTED requires operator decision, fresh attempt ID
    def test_not_executed_requires_operator_decision(self):
        aid = self.unknown_attempt()
        intent = self.ledger.get_intent(self.intent_id)
        ev = receipt(intent, status="NOT_EXECUTED", checked_block_height=12345)
        self.assertEqual(self.ledger.reconcile(aid, ev), "NOT_EXECUTED")
        with self.assertRaises(OperatorDecisionRequired):
            self.ledger.reserve_attempt(self.intent_id)
        self.ledger.record_operator_decision(
            self.intent_id, operator="owner",
            reason="RPC shows nonce unconsumed at height 12345")
        new_aid = self.ledger.reserve_attempt(self.intent_id)
        self.assertNotEqual(new_aid, aid)
        # Decision is consumed once; a second new attempt is not authorised.
        self.ledger.dispatch(new_aid, lambda i: receipt(i))
        with self.assertRaises(ReplayDenied):
            self.ledger.reserve_attempt(self.intent_id)

    def test_not_executed_evidence_needs_height(self):
        aid = self.unknown_attempt()
        intent = self.ledger.get_intent(self.intent_id)
        ev = receipt(intent, status="NOT_EXECUTED")  # no checked height
        self.assertEqual(self.ledger.reconcile(aid, ev), "UNKNOWN")

    # 10 concurrent attempts: exactly one winner
    def test_concurrent_attempts_one_winner(self):
        results, errors = [], []

        def worker():
            ledger = AttemptLedger(self.db)
            try:
                results.append(ledger.reserve_attempt(self.intent_id))
            except Exception as exc:  # noqa: BLE001 - counted below
                errors.append(type(exc).__name__)
            finally:
                ledger.close()

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(results), 1)
        self.assertEqual(len(errors), 7)
        self.assertEqual(len(self.ledger.attempts_for(self.intent_id)), 1)

    def test_large_yocto_amount_and_pending_external(self):
        # 0.0001 NEAR = 10^20 yocto, beyond SQLite int64.
        iid = self.ledger.create_intent(
            recipient="defiaudit0x.testnet", amount_yocto=10**20,
            expected_nonce=8, access_key="ed25519:TESTKEY",
            purpose="large-amount")
        self.assertEqual(self.ledger.get_intent(iid)["amount_yocto"], 10**20)
        aid = self.ledger.reserve_attempt(iid)
        self.assertEqual(self.ledger.mark_pending_external(aid), "PENDING")
        ledger = self.reopen()
        self.assertEqual(ledger.get_attempt(aid)["state"], "PENDING")
        self.assertEqual(ledger.get_intent(iid)["amount_yocto"], 10**20)

    def test_attach_tx_hash_idempotent_and_bound(self):
        aid = self.ledger.reserve_attempt(self.intent_id)
        with self.assertRaises(Exception):
            self.ledger.attach_tx_hash(aid, "HASH1")  # RESERVED: too early
        self.ledger.mark_pending_external(aid)
        self.assertEqual(self.ledger.attach_tx_hash(aid, "HASH1"), "PENDING")
        self.assertEqual(self.ledger.attach_tx_hash(aid, "HASH1"), "PENDING")
        with self.assertRaises(Exception):
            self.ledger.attach_tx_hash(aid, "HASH2")
        ledger = self.reopen()
        self.assertEqual(ledger.get_attempt(aid)["tx_hash"], "HASH1")
        self.assertEqual(ledger.get_attempt(aid)["state"], "PENDING")

    def test_recovery_is_idempotent_and_never_retries(self):
        aid = self.unknown_attempt()
        ledger = self.reopen()
        self.assertEqual(ledger.recover(), [(aid, "UNKNOWN")])
        self.assertEqual(ledger.recover(), [(aid, "UNKNOWN")])
        self.assertEqual(len(ledger.attempts_for(self.intent_id)), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
