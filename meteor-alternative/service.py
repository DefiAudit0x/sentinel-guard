"""Framework-free service layer: Sentinel Guard Meteor alternative.

Wraps AttemptLedger + rpc_reconciliation adapter. Payload-only wallet
prompt: this service never signs, broadcasts, or holds keys/secrets.
Core rule: UNKNOWN is never automatically retried, anywhere.

Design input: integration-astra-2026-12-19.md (gpt-6-astra via
JarvisAI, abstract question only). Adopted: persisted wallet prompt
(repeated preflight returns existing attempt/payload), caller
idempotency key semantics, typed errors with stable codes, hash as
unverified claim until bound evidence, operator decision single-use,
status exposes no credentials/endpoints/raw errors.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import time
import uuid

from meteor_alternative import (ACCOUNT, AttemptLedger, DuplicateAttempt,
                                DuplicateIntent, LedgerError,
                                OperatorDecisionRequired, ReplayDenied,
                                intent_id_for)
from rpc_reconciliation import reconcile_via_rpc

YOCTO_PER_NEAR = 10 ** 24
MAX_AMOUNT_YOCTO = 10 * YOCTO_PER_NEAR
GAS_HEADROOM_YOCTO = YOCTO_PER_NEAR // 100  # 0.01 NEAR
_ACCOUNT_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}\.testnet$")
_HASH_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,64}$")


class ServiceError(Exception):
    code = "SERVICE_ERROR"
    def __init__(self, message, attempt_id=None):
        super().__init__(message)
        self.attempt_id = attempt_id


class ValidationError(ServiceError):
    code = "INVALID_REQUEST"


class IdempotencyConflict(ServiceError):
    code = "IDEMPOTENCY_CONFLICT"


class DuplicateIntentError(ServiceError):
    code = "DUPLICATE_INTENT"


class PreflightError(ServiceError):
    code = "PREFLIGHT_FAILED"


class RpcDisagreement(PreflightError):
    code = "RPC_DISAGREEMENT"


class WrongChain(PreflightError):
    code = "WRONG_CHAIN"


class InsufficientFunds(PreflightError):
    code = "INSUFFICIENT_FUNDS"


class KeyIneligible(PreflightError):
    code = "KEY_INELIGIBLE"


class NotFoundError(ServiceError):
    code = "NOT_FOUND"


class StateError(ServiceError):
    code = "INVALID_STATE"


class HashConflict(ServiceError):
    code = "HASH_CONFLICT"


class OperatorGateError(ServiceError):
    code = "OPERATOR_DECISION_REQUIRED"


def yocto_to_near_str(yocto: int) -> str:
    whole, frac = divmod(yocto, YOCTO_PER_NEAR)
    if frac == 0:
        return str(whole)
    return f"{whole}.{frac:024d}".rstrip("0")


_SCHEMA = """
CREATE TABLE IF NOT EXISTS service_intents (
    service_intent_id TEXT PRIMARY KEY,
    idempotency_key TEXT UNIQUE,
    fields_hash TEXT NOT NULL UNIQUE,
    account TEXT NOT NULL, recipient TEXT NOT NULL,
    amount_yocto TEXT NOT NULL, purpose TEXT NOT NULL,
    ledger_intent_id TEXT, attempt_id TEXT,
    reference_height INTEGER, validity_period INTEGER,
    wallet_prompt_json TEXT,
    created_at REAL NOT NULL, updated_at REAL NOT NULL
);
"""


def _req(rid, method, params):
    return {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}


def _result(resp):
    if not isinstance(resp, dict) or "error" in resp:
        return None
    r = resp.get("result")
    return r if isinstance(r, dict) else None


class PaymentService:
    def __init__(self, db_path: str):
        self.ledger = AttemptLedger(db_path)
        self.conn = sqlite3.connect(db_path, timeout=10.0,
                                    isolation_level=None,
                                    check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=FULL")
        self.conn.executescript(_SCHEMA)
        self._lock = threading.Lock()

    def close(self):
        self.conn.close()
        self.ledger.close()

    # -- intent -----------------------------------------------------------
    def create_intent(self, account, recipient, amount_yocto, purpose,
                      idempotency_key=None) -> str:
        if not isinstance(account, str) or not _ACCOUNT_RE.match(account):
            raise ValidationError(
                "account must be a lowercase .testnet account id "
                "(mainnet rejected)")
        if account != ACCOUNT:
            raise ValidationError(
                f"account must be {ACCOUNT} (Direction D existing account)")
        if not isinstance(recipient, str) or not _ACCOUNT_RE.match(recipient):
            raise ValidationError(
                "recipient must be a lowercase .testnet account id")
        if isinstance(amount_yocto, bool) \
                or not isinstance(amount_yocto, int):
            raise ValidationError("amount_yocto must be an int")
        if amount_yocto <= 0:
            raise ValidationError("amount_yocto must be positive")
        if amount_yocto > MAX_AMOUNT_YOCTO:
            raise ValidationError(
                f"amount_yocto exceeds cap of {MAX_AMOUNT_YOCTO} (10 NEAR)")
        if not isinstance(purpose, str) or not purpose.strip() \
                or len(purpose) > 200:
            raise ValidationError("purpose required, max 200 chars")
        if idempotency_key is not None and (
                not isinstance(idempotency_key, str)
                or not idempotency_key.strip()
                or len(idempotency_key) > 128):
            raise ValidationError("idempotency_key invalid")
        fields = {"account": account, "recipient": recipient,
                  "amount_yocto": amount_yocto, "purpose": purpose}
        fields_hash = hashlib.sha256(json.dumps(
            fields, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        with self._lock:
            if idempotency_key:
                row = self.conn.execute(
                    "SELECT * FROM service_intents WHERE idempotency_key=?",
                    (idempotency_key,)).fetchone()
                if row is not None:
                    if row["fields_hash"] != fields_hash:
                        raise IdempotencyConflict(
                            "idempotency_key reused with different fields")
                    return row["service_intent_id"]
            row = self.conn.execute(
                "SELECT service_intent_id FROM service_intents "
                "WHERE fields_hash=?", (fields_hash,)).fetchone()
            if row is not None:
                raise DuplicateIntentError(
                    "identical intent already exists: "
                    + row["service_intent_id"])
            sid = uuid.uuid4().hex
            now = time.time()
            try:
                self.conn.execute(
                    "INSERT INTO service_intents VALUES "
                    "(?,?,?,?,?,?,?,NULL,NULL,NULL,NULL,NULL,?,?)",
                    (sid, idempotency_key, fields_hash, account, recipient,
                     str(amount_yocto), purpose, now, now))
            except sqlite3.IntegrityError:
                raise DuplicateIntentError("duplicate intent") from None
            return sid

    def _get_service_intent(self, service_intent_id):
        row = self.conn.execute(
            "SELECT * FROM service_intents WHERE service_intent_id=?",
            (service_intent_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"unknown intent {service_intent_id}")
        out = dict(row)
        out["amount_yocto"] = int(out["amount_yocto"])
        return out

    def _service_intent_for_attempt(self, attempt_id):
        row = self.conn.execute(
            "SELECT * FROM service_intents WHERE attempt_id=?",
            (attempt_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"unknown attempt {attempt_id}",
                                attempt_id=attempt_id)
        out = dict(row)
        out["amount_yocto"] = int(out["amount_yocto"])
        return out

    # -- preflight + reserve ----------------------------------------------
    def _observe_preflight(self, name, transport, account):
        obs = {"endpoint": name, "errors": []}
        try:
            st = _result(transport(_req("svc-status", "status", None)))
            if st is None:
                obs["errors"].append("status malformed/error")
            else:
                obs["chain_id"] = st.get("chain_id")
                obs["genesis_hash"] = st.get("genesis_hash")
                obs["syncing"] = (st.get("sync_info") or {}).get("syncing")
            acct = _result(transport(_req("svc-acct", "query", {
                "request_type": "view_account", "finality": "final",
                "account_id": account})))
            if acct is None or not isinstance(acct.get("amount"), str) \
                    or not isinstance(acct.get("block_height"), int):
                obs["errors"].append("account malformed/absent")
            else:
                obs["balance_yocto"] = int(acct["amount"])
                obs["finalized_height"] = acct["block_height"]
            keys = _result(transport(_req("svc-keys", "query", {
                "request_type": "view_access_key_list", "finality": "final",
                "account_id": account})))
            key_list = (keys or {}).get("keys")
            if not isinstance(key_list, list):
                obs["errors"].append("access key list malformed")
            else:
                obs["keys"] = key_list
            gen = _result(transport(_req("svc-genesis", "genesis_config",
                                         None)))
            validity = (gen or {}).get("transaction_validity_period")
            if not isinstance(validity, int) or validity <= 0:
                obs["errors"].append("genesis validity period unavailable")
            else:
                obs["validity_period"] = validity
        except Exception as exc:
            obs["errors"].append(f"transport error: {type(exc).__name__}")
        return obs

    def preflight_and_reserve(self, service_intent_id, transports):
        """Read-only preflight on >=2 endpoints, then durable reserve.

        Returns wallet_prompt payload (never signs). Repeated call while
        an attempt is unresolved returns the existing attempt/payload;
        it never reserves a second nonce or reopens signing silently.
        Any disagreement aborts BEFORE reservation.
        """
        if not transports or len(transports) < 2:
            raise PreflightError("at least two RPC endpoints required")
        with self._lock:
            si = self._get_service_intent(service_intent_id)
            if si["attempt_id"]:
                attempt = self.ledger.get_attempt(si["attempt_id"])
                if attempt["state"] in ("PENDING", "UNKNOWN", "HELD",
                                        "RESERVED"):
                    return json.loads(si["wallet_prompt_json"])
                if attempt["state"] == "CONFIRMED":
                    raise StateError("intent already CONFIRMED; replay "
                                     "denied", attempt_id=si["attempt_id"])
                # NOT_EXECUTED: fall through; ledger enforces operator gate
            observations = [self._observe_preflight(n, t, si["account"])
                            for n, t in transports]
            for obs in observations:
                if obs["errors"]:
                    raise PreflightError(
                        f"{obs['endpoint']}: {obs['errors']}")
                if obs.get("chain_id") != "testnet":
                    raise WrongChain(
                        f"{obs['endpoint']}: chain_id "
                        f"{obs.get('chain_id')!r} != 'testnet'")
                if obs.get("syncing") is not False:
                    raise PreflightError(
                        f"{obs['endpoint']}: syncing or unknown")
            if len({o.get("genesis_hash") for o in observations}) != 1:
                raise RpcDisagreement("endpoints disagree on genesis hash")
            if len({o["validity_period"] for o in observations}) != 1:
                raise RpcDisagreement(
                    "endpoints disagree on validity period")
            # Exactly one FullAccess key, identical on every endpoint:
            # never select an arbitrary key.
            key_sigs = []
            for obs in observations:
                full = [k for k in obs["keys"]
                        if isinstance(k, dict)
                        and k.get("access_key", {}).get("permission")
                        == "FullAccess"]
                if len(obs["keys"]) != 1 or len(full) != 1:
                    raise KeyIneligible(
                        f"{obs['endpoint']}: expected exactly one "
                        "FullAccess key")
                k = full[0]
                nonce = k.get("access_key", {}).get("nonce")
                if not isinstance(k.get("public_key"), str) \
                        or not isinstance(nonce, int):
                    raise KeyIneligible(
                        f"{obs['endpoint']}: key/nonce malformed")
                key_sigs.append((k["public_key"], nonce))
            if len(set(key_sigs)) != 1:
                raise RpcDisagreement(
                    "endpoints disagree on access key or nonce")
            access_key, on_chain_nonce = key_sigs[0]
            needed = si["amount_yocto"] + GAS_HEADROOM_YOCTO
            if any(o["balance_yocto"] < needed for o in observations):
                raise InsufficientFunds(
                    "balance does not cover amount + gas headroom on "
                    "every endpoint")
            expected_nonce = on_chain_nonce + 1
            reference_height = min(o["finalized_height"]
                                   for o in observations)
            validity = observations[0]["validity_period"]
            # Ledger intent binds nonce/key; reuse if identical (fresh
            # attempt after NOT_EXECUTED with same nonce).
            try:
                ledger_iid = self.ledger.create_intent(
                    si["recipient"], si["amount_yocto"], expected_nonce,
                    access_key, si["purpose"], account=si["account"])
            except DuplicateIntent:
                ledger_iid = intent_id_for(
                    si["account"], si["recipient"], si["amount_yocto"],
                    expected_nonce, access_key, si["purpose"])
            try:
                attempt_id = self.ledger.reserve_attempt(ledger_iid)
            except OperatorDecisionRequired as exc:
                raise OperatorGateError(str(exc)) from None
            except (DuplicateAttempt, ReplayDenied) as exc:
                raise StateError(str(exc)) from None
            self.ledger.mark_pending_external(attempt_id)
            prompt = {
                "schema_version": 1,
                "network": "testnet",
                "service_intent_id": service_intent_id,
                "attempt_id": attempt_id,
                "from": si["account"],
                "to": si["recipient"],
                "amount_near": yocto_to_near_str(si["amount_yocto"]),
                "amount_yocto": str(si["amount_yocto"]),
                "actions": [{"type": "Transfer",
                             "deposit_yocto": str(si["amount_yocto"])}],
                "expected_nonce": expected_nonce,
                "access_key_truncated": access_key[:18] + "…"
                + access_key[-4:],
                "reference_block_height": reference_height,
                "validity_period": validity,
                "expiry_block_height": reference_height + validity,
                "purpose_offchain": si["purpose"],
                "instructions": "Sign once in your own wallet. One "
                                "attempt only; whatever happens, do not "
                                "send again.",
                "abort_conditions": [
                    "network is not testnet",
                    "from/to account differs",
                    "amount differs",
                    "any action besides the single Transfer",
                    "you already signed this attempt",
                ],
            }
            self.conn.execute(
                "UPDATE service_intents SET ledger_intent_id=?, "
                "attempt_id=?, reference_height=?, validity_period=?, "
                "wallet_prompt_json=?, updated_at=? "
                "WHERE service_intent_id=?",
                (ledger_iid, attempt_id, reference_height, validity,
                 json.dumps(prompt, sort_keys=True), time.time(),
                 service_intent_id))
            return prompt

    # -- hash submission ----------------------------------------------------
    def submit_tx_hash(self, attempt_id, tx_hash) -> dict:
        """Record owner-reported hash: an unverified claim until bound
        evidence reconciles. Same hash idempotent; different refused."""
        if not isinstance(tx_hash, str) or not _HASH_RE.match(
                tx_hash.strip()):
            raise ValidationError("tx_hash malformed", attempt_id=attempt_id)
        tx_hash = tx_hash.strip()
        with self._lock:
            self._service_intent_for_attempt(attempt_id)
            attempt = self.ledger.get_attempt(attempt_id)
            if attempt.get("tx_hash") and attempt["tx_hash"] != tx_hash:
                raise HashConflict(
                    "attempt already bound to a different tx hash; "
                    "original preserved", attempt_id=attempt_id)
            try:
                state = self.ledger.attach_tx_hash(attempt_id, tx_hash)
            except LedgerError as exc:
                if attempt.get("tx_hash") == tx_hash:
                    state = attempt["state"]
                else:
                    raise StateError(str(exc),
                                     attempt_id=attempt_id) from None
            return {"attempt_id": attempt_id, "state": state,
                    "tx_hash": tx_hash, "hash_verified": False}

    # -- reconciliation -----------------------------------------------------
    def reconcile(self, attempt_id, transports) -> dict:
        """Read-only reconciliation. Never retries the payment."""
        if not transports:
            raise PreflightError("no RPC endpoints configured",
                                 attempt_id=attempt_id)
        with self._lock:
            si = self._service_intent_for_attempt(attempt_id)
            attempt = self.ledger.get_attempt(attempt_id)
            if attempt["state"] in ("CONFIRMED", "NOT_EXECUTED"):
                return {"attempt_id": attempt_id, "state": attempt["state"],
                        "decision": attempt["state"],
                        "reasons": ["terminal; no further action"]}
            intent = self.ledger.get_intent(si["ledger_intent_id"])
            result = reconcile_via_rpc(
                intent, attempt.get("tx_hash"), si["reference_height"],
                si["validity_period"], transports)
            if result["decision"] in ("CONFIRMED", "NOT_EXECUTED") \
                    and result["evidence"]:
                state = self.ledger.reconcile(attempt_id, result["evidence"])
            else:
                state = self.ledger.mark_unknown(
                    attempt_id,
                    detail="reconciliation inconclusive: "
                    + "; ".join(result["reasons"])[:300])
            return {"attempt_id": attempt_id, "state": state,
                    "decision": result["decision"],
                    "reasons": result["reasons"]}

    # -- operator decision --------------------------------------------------
    def operator_decision(self, attempt_id, operator, reason,
                          approve_new_attempt=True) -> dict:
        """Record single-use successor authorization. Only after a
        verified NOT_EXECUTED predecessor; never replaces evidence."""
        if not isinstance(operator, str) or not operator.strip() \
                or not isinstance(reason, str) or not reason.strip() \
                or len(reason) > 500:
            raise ValidationError("operator and reason required (max 500)",
                                  attempt_id=attempt_id)
        with self._lock:
            si = self._service_intent_for_attempt(attempt_id)
            attempt = self.ledger.get_attempt(attempt_id)
            if attempt["state"] != "NOT_EXECUTED":
                raise OperatorGateError(
                    "operator decision requires NOT_EXECUTED predecessor, "
                    f"got {attempt['state']}", attempt_id=attempt_id)
            did = self.ledger.record_operator_decision(
                si["ledger_intent_id"], operator.strip(), reason.strip(),
                approve_new_attempt=bool(approve_new_attempt))
            return {"decision_id": did, "attempt_id": attempt_id,
                    "approve_new_attempt": bool(approve_new_attempt)}

    # -- status ---------------------------------------------------------------
    def status(self, attempt_id) -> dict:
        """Safe public view: no credentials, endpoints, or raw errors."""
        si = self._service_intent_for_attempt(attempt_id)
        attempt = self.ledger.get_attempt(attempt_id)
        state = attempt["state"]
        next_actions = {
            "PENDING": ["sign_once_in_wallet_or_submit_tx_hash"],
            "UNKNOWN": ["reconcile_read_only", "do_not_pay_again"],
            "HELD": ["reconcile_read_only", "do_not_pay_again"],
            "RESERVED": ["awaiting_wallet_prompt"],
            "CONFIRMED": [],
            "NOT_EXECUTED": ["operator_decision_required_for_fresh_attempt"],
        }.get(state, [])
        return {
            "attempt_id": attempt_id,
            "service_intent_id": si["service_intent_id"],
            "state": state,
            "network": "testnet",
            "from": si["account"], "to": si["recipient"],
            "amount_near": yocto_to_near_str(si["amount_yocto"]),
            "amount_yocto": str(si["amount_yocto"]),
            "purpose": si["purpose"],
            "tx_hash": attempt.get("tx_hash"),
            "created_at": attempt["created_at"],
            "updated_at": attempt["updated_at"],
            "next_actions": next_actions,
        }
