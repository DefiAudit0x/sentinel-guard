"""Mocked-authority tests for b03_anchor.py. No network, no B2, no secrets."""
import copy
import os
import tempfile
import unittest

from b03_anchor import (AnchorClient, AnchorHold, anchor_current_snapshot,
                        canonical_snapshot, checkpoint_key,
                        guarded_preflight_and_reserve, make_checkpoint)
from service import PaymentService
from test_service import ACCOUNT, AMOUNT, two

NOW = 1_800_000_000
RETENTION = 365 * 86400


class MockAuthority:
    """Versioned object-lock store model: PUT always creates a version."""

    def __init__(self, down=False, retention_mode="COMPLIANCE",
                 retain_until=NOW + RETENTION):
        self.objects = {}  # key -> [{version_id, body, is_delete_marker}]
        self.down = down
        self.retention_mode = retention_mode
        self.retain_until = retain_until
        self.puts = 0
        self._n = 0

    def _check(self):
        if self.down:
            raise ConnectionError("authority down")

    def put(self, key, body):
        self._check()
        self.puts += 1
        self._n += 1
        vid = f"v{self._n}"
        self.objects.setdefault(key, []).append(
            {"version_id": vid, "body": bytes(body),
             "is_delete_marker": False})
        return {"version_id": vid, "retention_mode": self.retention_mode,
                "retain_until": self.retain_until}

    def get(self, key, version_id):
        self._check()
        for v in self.objects.get(key, []):
            if v["version_id"] == version_id and not v["is_delete_marker"]:
                return {"body": v["body"],
                        "retention_mode": self.retention_mode,
                        "retain_until": self.retain_until}
        raise KeyError(version_id)

    def list_versions(self, key):
        self._check()
        return [{"version_id": v["version_id"],
                 "is_delete_marker": v["is_delete_marker"]}
                for v in self.objects.get(key, [])]

    def list_prefix(self, prefix):
        self._check()
        return [{"key": k, "version_id": v["version_id"],
                 "is_delete_marker": v["is_delete_marker"]}
                for k in sorted(self.objects) if k.startswith(prefix)
                for v in self.objects[k]]


def three(**per):
    return {name: MockAuthority(**per.get(name, {}))
            for name in ("checkpoint", "witness", "audit")}


class AnchorTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.svc = PaymentService(os.path.join(self.dir.name, "s.db"))
        self.sid = self.svc.create_intent(ACCOUNT, ACCOUNT, AMOUNT, "trial")
        self.clock = lambda: NOW

    def tearDown(self):
        self.svc.close()
        self.dir.cleanup()

    def client(self, transports):
        return AnchorClient(transports, clock=self.clock)

    def reserve(self):
        return self.svc.preflight_and_reserve(self.sid, two())

    def test_snapshot_determinism_and_sensitivity(self):
        self.reserve()
        a = canonical_snapshot(self.svc.conn)
        b = canonical_snapshot(self.svc.conn)
        self.assertEqual(a, b)
        self.assertEqual(a["counts"]["attempts"], 1)
        self.svc.conn.execute(
            "UPDATE attempts SET detail='x'")
        self.assertNotEqual(canonical_snapshot(self.svc.conn)["digest"],
                            a["digest"])

    def test_happy_anchor_3_of_3_and_idempotent_republish(self):
        self.reserve()
        transports = three()
        cp, pins = anchor_current_snapshot(
            self.svc.conn, self.client(transports), "ledger-1",
            clock=self.clock)
        self.assertEqual(cp["seq"], 1)
        self.assertEqual(set(pins), {"checkpoint", "witness", "audit"})
        for auth in transports.values():
            self.assertEqual(auth.puts, 1)
        # republish identical checkpoint: adopted, no second PUT/version
        pins2 = self.client(transports).publish(cp)
        self.assertEqual(pins, pins2)
        for auth in transports.values():
            self.assertEqual(auth.puts, 1)
            self.assertEqual(
                len(auth.list_versions(checkpoint_key(1))), 1)
        # anchoring unchanged snapshot again: same checkpoint, no new seq
        cp2, _ = anchor_current_snapshot(
            self.svc.conn, self.client(transports), "ledger-1",
            clock=self.clock)
        self.assertEqual(cp2["seq"], 1)

    def test_one_authority_down_partial_fail_closed(self):
        self.reserve()
        transports = three(audit={"down": True})
        with self.assertRaises(AnchorHold) as ctx:
            anchor_current_snapshot(self.svc.conn,
                                    self.client(transports), "ledger-1",
                                    clock=self.clock)
        self.assertEqual(ctx.exception.code, "ANCHOR_PARTIAL")
        # retry identical pending checkpoint after recovery: succeeds,
        # no duplicate versions on the two that already published
        transports["audit"].down = False
        cp, pins = anchor_current_snapshot(
            self.svc.conn, self.client(transports), "ledger-1",
            clock=self.clock)
        self.assertEqual(cp["seq"], 1)
        for auth in transports.values():
            self.assertEqual(len(auth.list_versions(checkpoint_key(1))), 1)

    def test_duplicate_version_and_delete_marker_hold(self):
        self.reserve()
        transports = three()
        cp, _ = anchor_current_snapshot(self.svc.conn,
                                        self.client(transports), "l",
                                        clock=self.clock)
        # rogue second version appears on witness
        transports["witness"].put(checkpoint_key(1), b"rogue")
        with self.assertRaises(AnchorHold) as ctx:
            self.client(transports).publish(cp)
        self.assertEqual(ctx.exception.code, "ANCHOR_PARTIAL")
        self.assertIn("ANCHOR_DUPLICATE_VERSION", str(ctx.exception))
        # delete marker model on audit
        transports2 = three()
        self.client(transports2).publish(cp)
        transports2["audit"].objects[checkpoint_key(1)].append(
            {"version_id": "vm", "body": b"", "is_delete_marker": True})
        with self.assertRaises(AnchorHold) as ctx:
            self.client(transports2).publish(cp)
        self.assertIn("ANCHOR_DELETE_MARKER", str(ctx.exception))

    def test_retention_mismatch_hold(self):
        self.reserve()
        for kw in ({"retention_mode": "GOVERNANCE"},
                   {"retain_until": NOW + 86400}):
            transports = three(witness=kw)
            with self.assertRaises(AnchorHold) as ctx:
                anchor_current_snapshot(self.svc.conn,
                                        self.client(transports), "l",
                                        clock=self.clock)
            self.assertIn("ANCHOR_RETENTION_MISMATCH", str(ctx.exception))
            # reset pending state for the next variant
            self.svc.conn.execute("DELETE FROM anchor_state")

    def test_conflicting_digest_same_seq_hold(self):
        self.reserve()
        transports = three()
        cp, _ = anchor_current_snapshot(self.svc.conn,
                                        self.client(transports), "l",
                                        clock=self.clock)
        snap = canonical_snapshot(self.svc.conn)
        snap2 = copy.deepcopy(snap)
        snap2["digest"] = "f" * 64
        fork = make_checkpoint(snap2, 1, "0" * 64, "l", NOW)
        self.assertNotEqual(fork["digest"], cp["digest"])
        with self.assertRaises(AnchorHold) as ctx:
            self.client(transports).publish(fork)
        self.assertIn("ANCHOR_DIGEST_MISMATCH", str(ctx.exception))

    def _anchored(self):
        self.reserve()
        transports = three()
        cp, _ = anchor_current_snapshot(self.svc.conn,
                                        self.client(transports), "l",
                                        clock=self.clock)
        return transports, cp

    def test_restore_clean_passes(self):
        transports, cp = self._anchored()
        head = self.client(transports).verify_restore(
            canonical_snapshot(self.svc.conn), local_seq=1, now=NOW)
        self.assertEqual(head["digest"], cp["digest"])

    def test_restore_rollback_detected(self):
        transports, _ = self._anchored()
        with self.assertRaises(AnchorHold) as ctx:
            self.client(transports).verify_restore(
                canonical_snapshot(self.svc.conn), local_seq=0, now=NOW)
        self.assertEqual(ctx.exception.code, "LOCAL_BEHIND_HEAD")

    def test_restore_tamper_detected(self):
        transports, _ = self._anchored()
        self.svc.conn.execute("UPDATE attempts SET state='CONFIRMED'")
        with self.assertRaises(AnchorHold) as ctx:
            self.client(transports).verify_restore(
                canonical_snapshot(self.svc.conn), local_seq=1, now=NOW)
        self.assertEqual(ctx.exception.code, "ANCHOR_DIGEST_MISMATCH")

    def test_restore_ahead_and_stale_and_missing(self):
        transports, _ = self._anchored()
        snap = canonical_snapshot(self.svc.conn)
        with self.assertRaises(AnchorHold) as ctx:
            self.client(transports).verify_restore(snap, 2, now=NOW)
        self.assertEqual(ctx.exception.code, "LOCAL_AHEAD_OF_HEAD")
        with self.assertRaises(AnchorHold) as ctx:
            self.client(transports).verify_restore(
                snap, 1, now=NOW + 10 * 86400, max_anchor_age=86400)
        self.assertEqual(ctx.exception.code, "ANCHOR_STALE")
        transports["audit"].down = True
        with self.assertRaises(AnchorHold) as ctx:
            self.client(transports).verify_restore(snap, 1, now=NOW)
        self.assertEqual(ctx.exception.code, "AUTHORITY_UNAVAILABLE")

    def test_restore_fork_detected(self):
        transports, cp = self._anchored()
        # replace witness copy with a different valid checkpoint at seq 1
        snap = canonical_snapshot(self.svc.conn)
        snap2 = copy.deepcopy(snap)
        snap2["digest"] = "e" * 64
        fork = make_checkpoint(snap2, 1, "0" * 64, "l", NOW)
        from b03_anchor import _canonical
        transports["witness"].objects[checkpoint_key(1)] = [
            {"version_id": "vfork", "body": _canonical(fork),
             "is_delete_marker": False}]
        with self.assertRaises(AnchorHold) as ctx:
            self.client(transports).verify_restore(snap, 1, now=NOW)
        self.assertEqual(ctx.exception.code, "ANCHOR_FORK")

    def test_guard_withholds_prompt_on_anchor_failure(self):
        transports = three(witness={"down": True})
        with self.assertRaises(AnchorHold):
            guarded_preflight_and_reserve(
                self.svc, self.sid, two(), self.client(transports),
                clock=self.clock)
        # attempt exists and is held PENDING; no prompt was released
        attempts = self.svc.ledger.conn.execute(
            "SELECT state FROM attempts").fetchall()
        self.assertEqual([a[0] for a in attempts], ["PENDING"])
        # authority recovers: same attempt, prompt released with anchor,
        # still exactly one attempt (no second reservation/payment retry)
        transports["witness"].down = False
        prompt = guarded_preflight_and_reserve(
            self.svc, self.sid, two(), self.client(transports),
            clock=self.clock)
        self.assertEqual(prompt["anchor"]["seq"], 1)
        self.assertEqual(set(prompt["anchor"]["pins"]),
                         {"checkpoint", "witness", "audit"})
        attempts = self.svc.ledger.conn.execute(
            "SELECT state FROM attempts").fetchall()
        self.assertEqual(len(attempts), 1)

    def test_guard_releases_prompt_on_success(self):
        transports = three()
        prompt = guarded_preflight_and_reserve(
            self.svc, self.sid, two(), self.client(transports),
            clock=self.clock)
        self.assertEqual(prompt["amount_near"], "0.0001")
        self.assertEqual(prompt["anchor"]["seq"], 1)
        # snapshot anchored includes the PENDING attempt
        head = self.client(transports).verify_restore(
            canonical_snapshot(self.svc.conn), local_seq=1, now=NOW)
        self.assertEqual(head["counts"]["attempts"], 1)


if __name__ == "__main__":
    unittest.main()
