"""Meteor-alternative attempt discipline prototype for Sentinel Guard.

Direction D: existing owner-controlled Testnet account, no dependence on
Meteor new-key generation or any Meteor at-most-once guarantee.

Core rule: any ambiguous outcome is UNKNOWN and UNKNOWN is never
automatically retried. Only bound, independently verified evidence
(mocked here) resolves UNKNOWN; NOT_EXECUTED still needs a recorded
operator decision before a fresh attempt.

Stdlib only. No network, wallet, signing, or secrets.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
import uuid

ACCOUNT = "defiaudit0x.testnet"

ACTIVE_STATES = ("RESERVED", "PENDING", "UNKNOWN", "HELD", "CONFIRMED")


class LedgerError(Exception):
    pass


class DuplicateIntent(LedgerError):
    pass


class DuplicateAttempt(LedgerError):
    pass


class ReplayDenied(LedgerError):
    pass


class OperatorDecisionRequired(LedgerError):
    pass


class DispatchTimeout(Exception):
    """Sender timed out; outcome ambiguous."""


class LostResponse(Exception):
    """Response lost after possible submission; outcome ambiguous."""


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def intent_id_for(account, recipient, amount_yocto, expected_nonce,
                  access_key, purpose) -> str:
    """Idempotency key = hash of the canonical intent."""
    payload = {
        "account": account,
        "recipient": recipient,
        "amount_yocto": amount_yocto,
        "expected_nonce": expected_nonce,
        "access_key": access_key,
        "purpose": purpose,
    }
    return hashlib.sha256(_canonical(payload)).hexdigest()


_SCHEMA = """
CREATE TABLE IF NOT EXISTS intents (
    intent_id TEXT PRIMARY KEY,
    account TEXT NOT NULL,
    recipient TEXT NOT NULL,
    amount_yocto TEXT NOT NULL CHECK (amount_yocto GLOB '[0-9]*'
        AND amount_yocto NOT GLOB '0*'),
    expected_nonce INTEGER NOT NULL CHECK (expected_nonce >= 0),
    access_key TEXT NOT NULL,
    purpose TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS attempts (
    attempt_id TEXT PRIMARY KEY,
    intent_id TEXT NOT NULL REFERENCES intents(intent_id),
    state TEXT NOT NULL CHECK (state IN
        ('RESERVED','PENDING','UNKNOWN','HELD','CONFIRMED','NOT_EXECUTED')),
    tx_hash TEXT,
    evidence_json TEXT,
    detail TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS one_active_attempt_per_intent
    ON attempts(intent_id)
    WHERE state IN ('RESERVED','PENDING','UNKNOWN','HELD','CONFIRMED');
CREATE TABLE IF NOT EXISTS operator_decisions (
    decision_id TEXT PRIMARY KEY,
    intent_id TEXT NOT NULL REFERENCES intents(intent_id),
    operator TEXT NOT NULL,
    reason TEXT NOT NULL,
    approve_new_attempt INTEGER NOT NULL CHECK (approve_new_attempt IN (0,1)),
    consumed INTEGER NOT NULL DEFAULT 0 CHECK (consumed IN (0,1)),
    created_at REAL NOT NULL
);
"""


class AttemptLedger:
    def __init__(self, db_path: str):
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path, timeout=10.0,
                                    isolation_level=None,
                                    check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=FULL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.executescript(_SCHEMA)

    def close(self):
        self.conn.close()

    # -- intents ---------------------------------------------------------
    def create_intent(self, recipient, amount_yocto, expected_nonce,
                      access_key, purpose, account=ACCOUNT) -> str:
        if account != ACCOUNT:
            raise LedgerError(f"account must be {ACCOUNT} (Direction D)")
        if not isinstance(amount_yocto, int) or amount_yocto <= 0:
            raise LedgerError("amount_yocto must be a positive int")
        if not isinstance(expected_nonce, int) or expected_nonce < 0:
            raise LedgerError("expected_nonce must be a non-negative int")
        if not recipient or not access_key or not purpose:
            raise LedgerError("recipient, access_key, purpose required")
        iid = intent_id_for(account, recipient, amount_yocto,
                            expected_nonce, access_key, purpose)
        try:
            # amount stored as TEXT: yocto amounts exceed SQLite int64
            # (0.0001 NEAR = 10^20 yocto > 2^63-1).
            self.conn.execute(
                "INSERT INTO intents VALUES (?,?,?,?,?,?,?,?)",
                (iid, account, recipient, str(amount_yocto), expected_nonce,
                 access_key, purpose, time.time()))
        except sqlite3.IntegrityError:
            raise DuplicateIntent(iid) from None
        return iid

    def get_intent(self, intent_id):
        row = self.conn.execute(
            "SELECT * FROM intents WHERE intent_id=?", (intent_id,)).fetchone()
        if row is None:
            raise LedgerError(f"unknown intent {intent_id}")
        out = dict(row)
        out["amount_yocto"] = int(out["amount_yocto"])
        return out

    def get_attempt(self, attempt_id):
        row = self.conn.execute(
            "SELECT * FROM attempts WHERE attempt_id=?",
            (attempt_id,)).fetchone()
        if row is None:
            raise LedgerError(f"unknown attempt {attempt_id}")
        return dict(row)

    def attempts_for(self, intent_id):
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM attempts WHERE intent_id=? ORDER BY created_at",
            (intent_id,))]

    # -- reservation (write-before-dispatch) -----------------------------
    def reserve_attempt(self, intent_id) -> str:
        self.get_intent(intent_id)
        now = time.time()
        attempt_id = uuid.uuid4().hex
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            prior = self.conn.execute(
                "SELECT state FROM attempts WHERE intent_id=? "
                "ORDER BY created_at DESC LIMIT 1", (intent_id,)).fetchone()
            if prior is not None:
                state = prior["state"]
                if state == "CONFIRMED":
                    raise ReplayDenied("intent already CONFIRMED")
                if state in ACTIVE_STATES:
                    raise DuplicateAttempt(f"active attempt in {state}")
                if state == "NOT_EXECUTED":
                    dec = self.conn.execute(
                        "SELECT decision_id FROM operator_decisions "
                        "WHERE intent_id=? AND approve_new_attempt=1 "
                        "AND consumed=0 ORDER BY created_at LIMIT 1",
                        (intent_id,)).fetchone()
                    if dec is None:
                        raise OperatorDecisionRequired(
                            "NOT_EXECUTED requires recorded operator "
                            "decision before a new attempt")
                    self.conn.execute(
                        "UPDATE operator_decisions SET consumed=1 "
                        "WHERE decision_id=?", (dec["decision_id"],))
            self.conn.execute(
                "INSERT INTO attempts VALUES (?,?,?,?,?,?,?,?)",
                (attempt_id, intent_id, "RESERVED", None, None, None,
                 now, now))
            self.conn.execute("COMMIT")
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise
        return attempt_id

    def record_operator_decision(self, intent_id, operator, reason,
                                 approve_new_attempt=True) -> str:
        self.get_intent(intent_id)
        if not operator or not reason:
            raise LedgerError("operator and reason required")
        did = uuid.uuid4().hex
        self.conn.execute(
            "INSERT INTO operator_decisions VALUES (?,?,?,?,?,0,?)",
            (did, intent_id, operator, reason,
             1 if approve_new_attempt else 0, time.time()))
        return did

    def mark_pending_external(self, attempt_id) -> str:
        """RESERVED -> PENDING for owner signing in his own wallet.

        Durably committed before any wallet prompt. Invokes no sender,
        signs nothing, broadcasts nothing. From here the attempt is
        treated as possibly-submitted: ambiguity -> UNKNOWN, no retry.
        """
        attempt = self.get_attempt(attempt_id)
        if attempt["state"] != "RESERVED":
            raise LedgerError(
                f"mark_pending_external requires RESERVED, "
                f"got {attempt['state']}")
        self._set_state(
            attempt_id, "PENDING",
            detail="awaiting owner wallet signing (external, one attempt)")
        return "PENDING"

    def attach_tx_hash(self, attempt_id, tx_hash) -> str:
        """Record owner-reported tx hash on a PENDING/UNKNOWN attempt.

        Idempotent for the same hash; a different hash is refused.
        Records only — proves nothing until bound RPC evidence reconciles.
        """
        if not isinstance(tx_hash, str) or not tx_hash.strip():
            raise LedgerError("tx_hash must be a non-empty string")
        tx_hash = tx_hash.strip()
        attempt = self.get_attempt(attempt_id)
        if attempt["state"] not in ("PENDING", "UNKNOWN", "HELD"):
            raise LedgerError(
                f"attach_tx_hash requires PENDING/UNKNOWN/HELD, "
                f"got {attempt['state']}")
        if attempt.get("tx_hash"):
            if attempt["tx_hash"] != tx_hash:
                raise LedgerError("attempt already bound to a different "
                                  "tx hash")
            return attempt["state"]
        self._set_state(attempt_id, attempt["state"], tx_hash=tx_hash,
                        detail="owner-reported tx hash recorded; "
                               "awaiting RPC reconciliation")
        return attempt["state"]

    def mark_unknown(self, attempt_id, detail="ambiguous outcome"):
        """PENDING/HELD -> UNKNOWN. Never retries anything."""
        attempt = self.get_attempt(attempt_id)
        if attempt["state"] == "UNKNOWN":
            return "UNKNOWN"
        if attempt["state"] not in ("PENDING", "HELD"):
            raise LedgerError(
                f"mark_unknown requires PENDING/HELD, got {attempt['state']}")
        self._set_state(attempt_id, "UNKNOWN", detail=detail)
        return "UNKNOWN"

    # -- dispatch ---------------------------------------------------------
    def _set_state(self, attempt_id, state, tx_hash=None, detail=None,
                   evidence=None):
        self.conn.execute(
            "UPDATE attempts SET state=?, "
            "tx_hash=COALESCE(?, tx_hash), detail=?, "
            "evidence_json=COALESCE(?, evidence_json), updated_at=? "
            "WHERE attempt_id=?",
            (state, tx_hash, detail,
             json.dumps(evidence, sort_keys=True) if evidence else None,
             time.time(), attempt_id))

    def dispatch(self, attempt_id, sender) -> str:
        """Dispatch via injected sender callable (mocked; no network here).

        sender(intent_dict) -> receipt dict with tx_hash/account/recipient/
        amount_yocto/nonce/access_key/status, or raises DispatchTimeout /
        LostResponse. Returns final state. Ambiguity -> UNKNOWN, held.
        """
        attempt = self.get_attempt(attempt_id)
        if attempt["state"] == "CONFIRMED":
            raise ReplayDenied("attempt already CONFIRMED")
        if attempt["state"] != "RESERVED":
            raise LedgerError(
                f"dispatch requires RESERVED, got {attempt['state']}")
        intent = self.get_intent(attempt["intent_id"])
        # Durable PENDING before the sender can cause any effect.
        self._set_state(attempt_id, "PENDING", detail="dispatching")
        try:
            receipt = sender(intent)
        except (DispatchTimeout, LostResponse) as exc:
            self._set_state(attempt_id, "UNKNOWN",
                            detail=f"{type(exc).__name__}: {exc}")
            return "UNKNOWN"
        except Exception as exc:  # any other sender failure is ambiguous
            self._set_state(attempt_id, "UNKNOWN",
                            detail=f"sender error: {type(exc).__name__}")
            return "UNKNOWN"
        if not self._evidence_binds(intent, attempt, receipt,
                                    require_status="CONFIRMED"):
            tx = receipt.get("tx_hash") if isinstance(receipt, dict) else None
            self._set_state(attempt_id, "UNKNOWN",
                            tx_hash=tx if isinstance(tx, str) else None,
                            detail="receipt failed evidence binding")
            return "UNKNOWN"
        self._set_state(attempt_id, "CONFIRMED",
                        tx_hash=receipt["tx_hash"], detail="receipt bound",
                        evidence=receipt)
        return "CONFIRMED"

    # -- crash recovery ---------------------------------------------------
    def recover(self):
        """Hold anything ambiguous after restart. Never retries."""
        held = []
        rows = self.conn.execute(
            "SELECT attempt_id, state FROM attempts WHERE state IN "
            "('RESERVED','PENDING','UNKNOWN')").fetchall()
        for row in rows:
            new = "HELD" if row["state"] == "RESERVED" else "UNKNOWN"
            self._set_state(row["attempt_id"], new,
                            detail=f"recovery hold from {row['state']}")
            held.append((row["attempt_id"], new))
        return held

    # -- reconciliation ---------------------------------------------------
    def _evidence_binds(self, intent, attempt, evidence,
                        require_status=None) -> bool:
        if not isinstance(evidence, dict):
            return False
        required = {"tx_hash", "account", "recipient", "amount_yocto",
                    "nonce", "access_key", "status"}
        if not required.issubset(evidence):
            return False
        if require_status and evidence["status"] != require_status:
            return False
        if evidence["status"] not in ("CONFIRMED", "NOT_EXECUTED"):
            return False
        if not isinstance(evidence["tx_hash"], str) or not evidence["tx_hash"]:
            return False
        if attempt.get("tx_hash") and evidence["tx_hash"] != attempt["tx_hash"]:
            return False
        if evidence["account"] != intent["account"]:
            return False
        if evidence["recipient"] != intent["recipient"]:
            return False
        if evidence["amount_yocto"] != intent["amount_yocto"]:
            return False
        if evidence["nonce"] != intent["expected_nonce"]:
            return False
        if evidence["access_key"] != intent["access_key"]:
            return False
        if evidence["status"] == "NOT_EXECUTED":
            height = evidence.get("checked_block_height")
            if not isinstance(height, int) or height < 0:
                return False
        return True

    def reconcile(self, attempt_id, evidence) -> str:
        """Resolve UNKNOWN/HELD only with fully bound evidence.

        Malformed or mismatched evidence: fail closed, stay UNKNOWN/HELD.
        """
        attempt = self.get_attempt(attempt_id)
        if attempt["state"] not in ("UNKNOWN", "HELD", "PENDING"):
            raise LedgerError(
                f"reconcile requires UNKNOWN/HELD/PENDING, "
                f"got {attempt['state']}")
        intent = self.get_intent(attempt["intent_id"])
        if not self._evidence_binds(intent, attempt, evidence):
            return attempt["state"]  # unchanged, fail-closed
        new_state = evidence["status"]  # CONFIRMED or NOT_EXECUTED
        self._set_state(attempt_id, new_state, tx_hash=evidence["tx_hash"],
                        detail="reconciled with bound evidence",
                        evidence=evidence)
        return new_state
