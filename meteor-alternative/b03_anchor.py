"""B03 anchor binding for the Meteor-alternative attempt ledger.

Anchors canonical ledger snapshots to three external append-only
authorities (checkpoint / witness / audit), modeled on B2 Object Lock
compliance buckets with exact-version pinning. Transports are injected;
this module makes NO live B2 calls and holds no credentials. Production
wiring (server-side least-privilege keys) is a separate, deferred step.

Rules (design input: b03-binding-astra-2026-12-19.md):
- Write-before-authorize: a wallet prompt is released only after the
  PENDING reservation checkpoint is published to ALL three authorities,
  read back by exact version, and retention-validated. Any failure is
  fail-closed HOLD: no prompt, payment never auto-retried.
- Republishing the same seq+digest is idempotent (adopt the existing
  exact version). A different digest at the same seq is a fork: HOLD.
  A second version or a delete marker for a checkpoint key is an
  anomaly: HOLD. Never fall back to "latest".
- Restore verification compares the local ledger against the common
  anchored head of all three authorities. Behind / ahead / tampered /
  forked / missing / stale all HOLD with typed reason codes.
- Anchoring proves checkpoint bytes were published and retained with
  sequence linkage. It does NOT prove a payment executed, did not
  execute, or executed at most once, nor authority independence, nor
  that the writer omitted no records before snapshotting.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time

AUTHORITIES = ("checkpoint", "witness", "audit")
GENESIS_PREV = "0" * 64
MAX_ROWS = 10_000
MAX_FIELD = 4_096
SNAPSHOT_DOMAIN = b"sentinel-b03-snapshot-v1\0"
CHECKPOINT_DOMAIN = b"sentinel-b03-checkpoint-v1\0"


class AnchorHold(Exception):
    """Fail-closed hold. `code` is a stable machine-readable reason."""

    def __init__(self, code, message="", authority=None, seq=None):
        super().__init__(message or code)
        self.code = code
        self.authority = authority
        self.seq = seq


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode()


def _digest(domain: bytes, obj) -> str:
    return hashlib.sha256(domain + _canonical(obj)).hexdigest()


def _bounded(value):
    if isinstance(value, str) and len(value) > MAX_FIELD:
        raise AnchorHold("SNAPSHOT_TOO_LARGE", "field exceeds bound")
    if isinstance(value, float):  # timestamps -> integer microseconds
        return int(round(value * 1_000_000))
    return value


def _rows(conn, table, order):
    try:
        cur = conn.execute(f"SELECT * FROM {table} ORDER BY {order}")
    except sqlite3.Error:
        return []
    cols = [d[0] for d in cur.description]
    out = []
    for row in cur.fetchall():
        if len(out) >= MAX_ROWS:
            raise AnchorHold("SNAPSHOT_TOO_LARGE", f"{table} exceeds bound")
        out.append({c: _bounded(v) for c, v in zip(cols, row)})
    return out


def canonical_snapshot(conn) -> dict:
    """Deterministic snapshot of intents/attempts/decisions (+ service
    intents when present). Anchor bookkeeping tables are excluded to
    avoid circularity."""
    snap = {
        "schema": "sentinel-b03-snapshot-v1",
        "intents": _rows(conn, "intents", "intent_id"),
        "attempts": _rows(conn, "attempts", "attempt_id"),
        "operator_decisions": _rows(conn, "operator_decisions",
                                     "decision_id"),
        "service_intents": _rows(conn, "service_intents",
                                  "service_intent_id"),
    }
    snap["counts"] = {k: len(snap[k]) for k in
                      ("intents", "attempts", "operator_decisions",
                       "service_intents")}
    snap["digest"] = _digest(SNAPSHOT_DOMAIN,
                             {k: v for k, v in snap.items()})
    return snap


def make_checkpoint(snapshot, seq, prev_digest, ledger_id, created_at):
    if not isinstance(seq, int) or seq < 1:
        raise AnchorHold("LOCAL_CHAIN_INVALID", "seq must be >= 1")
    if seq == 1 and prev_digest != GENESIS_PREV:
        raise AnchorHold("LOCAL_CHAIN_INVALID", "genesis prev must be zero")
    cp = {
        "schema": "sentinel-b03-checkpoint-v1",
        "ledger_id": ledger_id,
        "seq": seq,
        "prev_digest": prev_digest,
        "snapshot_digest": snapshot["digest"],
        "counts": snapshot["counts"],
        "created_at": int(created_at),
    }
    cp["digest"] = _digest(CHECKPOINT_DOMAIN, cp)
    return cp


def checkpoint_key(seq) -> str:
    return f"checkpoint/{seq:020d}.json"


def _validate_checkpoint(cp):
    if not isinstance(cp, dict):
        raise AnchorHold("ANCHOR_DIGEST_MISMATCH", "checkpoint not object")
    body = {k: v for k, v in cp.items() if k != "digest"}
    if cp.get("schema") != "sentinel-b03-checkpoint-v1" \
            or cp.get("digest") != _digest(CHECKPOINT_DOMAIN, body):
        raise AnchorHold("ANCHOR_DIGEST_MISMATCH",
                         "checkpoint digest invalid", seq=cp.get("seq"))
    return cp


class AnchorClient:
    """Publishes/verifies checkpoints on 3 injected authority transports.

    Transport interface (mocked here; live B2 wiring deferred):
      put(key, body_bytes) -> {"version_id", "retention_mode",
                               "retain_until"}   (epoch seconds)
      get(key, version_id) -> {"body": bytes, "retention_mode",
                               "retain_until"}
      list_versions(key) -> [{"version_id", "is_delete_marker"}]
      list_prefix(prefix) -> [{"key", "version_id", "is_delete_marker"}]
    """

    def __init__(self, transports, retention_days=365, clock=time.time):
        if set(transports) != set(AUTHORITIES):
            raise AnchorHold("AUTHORITY_UNAVAILABLE",
                             "exactly checkpoint/witness/audit required")
        self.transports = transports
        self.retention_seconds = retention_days * 86400
        self.clock = clock

    # -- per-authority primitives -------------------------------------
    def _inventory(self, name, key):
        try:
            versions = self.transports[name].list_versions(key)
        except Exception as exc:
            raise AnchorHold("AUTHORITY_UNAVAILABLE", str(exc),
                             authority=name) from None
        if not isinstance(versions, list):
            raise AnchorHold("AUTHORITY_UNAVAILABLE",
                             "malformed inventory", authority=name)
        markers = [v for v in versions if v.get("is_delete_marker")]
        if markers:
            raise AnchorHold("ANCHOR_DELETE_MARKER",
                             "delete marker on checkpoint key",
                             authority=name)
        if len(versions) > 1:
            raise AnchorHold("ANCHOR_DUPLICATE_VERSION",
                             "more than one version for checkpoint key",
                             authority=name)
        return versions

    def _read_exact(self, name, key, version_id, checkpoint):
        try:
            got = self.transports[name].get(key, version_id)
        except Exception as exc:
            raise AnchorHold("ANCHOR_VERSION_MISSING", str(exc),
                             authority=name, seq=checkpoint["seq"]) from None
        body = got.get("body") if isinstance(got, dict) else None
        if isinstance(body, str):
            body = body.encode()
        if body != _canonical(checkpoint):
            raise AnchorHold("ANCHOR_DIGEST_MISMATCH",
                             "exact-version readback bytes differ",
                             authority=name, seq=checkpoint["seq"])
        if got.get("retention_mode") != "COMPLIANCE" or not isinstance(
                got.get("retain_until"), (int, float)) or \
                got["retain_until"] < checkpoint["created_at"] \
                + self.retention_seconds - 3600:
            raise AnchorHold("ANCHOR_RETENTION_MISMATCH",
                             "retention mode/until does not match policy",
                             authority=name, seq=checkpoint["seq"])
        return {"version_id": version_id,
                "retention_mode": got["retention_mode"],
                "retain_until": got["retain_until"]}

    def _publish_one(self, name, checkpoint):
        key = checkpoint_key(checkpoint["seq"])
        existing = self._inventory(name, key)
        if existing:  # idempotent republish or fork, never a second PUT
            pin = self._read_exact(name, key,
                                   existing[0]["version_id"], checkpoint)
            return pin
        try:
            put = self.transports[name].put(key, _canonical(checkpoint))
        except Exception as exc:
            raise AnchorHold("ANCHOR_TIMEOUT", str(exc), authority=name,
                             seq=checkpoint["seq"]) from None
        version_id = put.get("version_id") if isinstance(put, dict) else None
        if not version_id:
            raise AnchorHold("ANCHOR_VERSION_MISSING",
                             "put returned no version id", authority=name,
                             seq=checkpoint["seq"])
        versions = self._inventory(name, key)  # duplicate/marker check
        if len(versions) != 1 or versions[0]["version_id"] != version_id:
            raise AnchorHold("ANCHOR_DUPLICATE_VERSION",
                             "inventory after put is not the pinned version",
                             authority=name, seq=checkpoint["seq"])
        return self._read_exact(name, key, version_id, checkpoint)

    # -- public API -----------------------------------------------------
    def publish(self, checkpoint):
        """Publish to all 3 authorities. Returns pins; raises AnchorHold
        (ANCHOR_PARTIAL wrapping the first failure code in message) if
        any authority fails. Same seq+digest republish is idempotent."""
        _validate_checkpoint(checkpoint)
        pins, failures = {}, []
        for name in AUTHORITIES:
            try:
                pins[name] = self._publish_one(name, checkpoint)
            except AnchorHold as exc:
                failures.append(exc)
        if failures:
            first = failures[0]
            code = first.code if len(pins) == 0 else "ANCHOR_PARTIAL"
            raise AnchorHold(
                code,
                f"{len(pins)}/3 authorities anchored; first failure "
                f"{first.code} on {first.authority}: {first}",
                authority=first.authority, seq=checkpoint["seq"])
        return pins

    def _authority_chain(self, name):
        try:
            listing = self.transports[name].list_prefix("checkpoint/")
        except Exception as exc:
            raise AnchorHold("AUTHORITY_UNAVAILABLE", str(exc),
                             authority=name) from None
        by_key = {}
        for entry in listing or []:
            if entry.get("is_delete_marker"):
                raise AnchorHold("ANCHOR_DELETE_MARKER",
                                 "delete marker in checkpoint prefix",
                                 authority=name)
            by_key.setdefault(entry["key"], []).append(entry)
        chain = []
        for key in sorted(by_key):
            versions = by_key[key]
            if len(versions) > 1:
                raise AnchorHold("ANCHOR_DUPLICATE_VERSION",
                                 f"duplicate versions for {key}",
                                 authority=name)
            try:
                got = self.transports[name].get(
                    key, versions[0]["version_id"])
                cp = _validate_checkpoint(
                    json.loads(got["body"].decode()
                               if isinstance(got["body"], bytes)
                               else got["body"]))
            except AnchorHold:
                raise
            except Exception as exc:
                raise AnchorHold("ANCHOR_VERSION_MISSING", str(exc),
                                 authority=name) from None
            if key != checkpoint_key(cp["seq"]):
                raise AnchorHold("ANCHOR_DIGEST_MISMATCH",
                                 "key/seq mismatch", authority=name)
            self._read_exact(name, key, versions[0]["version_id"], cp)
            chain.append(cp)
        for i, cp in enumerate(chain):
            expected_seq = i + 1
            expected_prev = GENESIS_PREV if i == 0 else chain[i - 1]["digest"]
            if cp["seq"] != expected_seq or cp["prev_digest"] != expected_prev:
                raise AnchorHold("LOCAL_CHAIN_INVALID",
                                 "anchored chain not contiguous/linked",
                                 authority=name, seq=cp["seq"])
        return chain

    def verify_restore(self, local_snapshot, local_seq, now=None,
                       max_anchor_age=None, min_head_seq=None):
        """Compare local ledger to the common anchored head. Returns the
        head checkpoint on clean restore; raises AnchorHold otherwise."""
        chains = {name: self._authority_chain(name)
                  for name in AUTHORITIES}
        heads = {name: (chain[-1] if chain else None)
                 for name, chain in chains.items()}
        if any(h is None for h in heads.values()):
            raise AnchorHold("AUTHORITY_UNAVAILABLE",
                             "an authority has no anchored checkpoints")
        # Fork: same seq, different digest anywhere across authorities.
        seen = {}
        for name, chain in chains.items():
            for cp in chain:
                prior = seen.setdefault(cp["seq"], cp["digest"])
                if prior != cp["digest"]:
                    raise AnchorHold("ANCHOR_FORK",
                                     f"seq {cp['seq']} differs on {name}",
                                     authority=name, seq=cp["seq"])
        lengths = {len(c) for c in chains.values()}
        if len(lengths) != 1:
            raise AnchorHold("ANCHOR_PARTIAL",
                             "authorities disagree on chain length")
        head = heads["checkpoint"]
        now = self.clock() if now is None else now
        if min_head_seq is not None and head["seq"] < min_head_seq:
            raise AnchorHold("ANCHOR_STALE", "head below required seq",
                             seq=head["seq"])
        if max_anchor_age is not None and \
                now - head["created_at"] > max_anchor_age:
            raise AnchorHold("ANCHOR_STALE", "anchored head too old",
                             seq=head["seq"])
        if local_seq < head["seq"]:
            raise AnchorHold("LOCAL_BEHIND_HEAD",
                             "local ledger behind anchored head "
                             "(rollback or stale restore)",
                             seq=head["seq"])
        if local_seq > head["seq"]:
            raise AnchorHold("LOCAL_AHEAD_OF_HEAD",
                             "local records not yet anchored; signing "
                             "blocked until anchored/reconciled",
                             seq=head["seq"])
        if local_snapshot["digest"] != head["snapshot_digest"]:
            raise AnchorHold("ANCHOR_DIGEST_MISMATCH",
                             "local snapshot does not match anchored head "
                             "(tampering or divergence)", seq=head["seq"])
        return head


# -- durable anchor bookkeeping + write-before-authorize guard ----------

_ANCHOR_SCHEMA = """
CREATE TABLE IF NOT EXISTS anchor_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    seq INTEGER NOT NULL,
    checkpoint_json TEXT NOT NULL,
    pins_json TEXT,
    anchored INTEGER NOT NULL DEFAULT 0 CHECK (anchored IN (0,1))
);
"""


def _anchor_state(conn):
    conn.executescript(_ANCHOR_SCHEMA)
    row = conn.execute("SELECT seq, checkpoint_json, pins_json, anchored "
                       "FROM anchor_state WHERE id=1").fetchone()
    return row


def anchor_current_snapshot(conn, client, ledger_id, clock=time.time):
    """Checkpoint the current ledger snapshot to all 3 authorities.
    Reuses the persisted pending checkpoint on retry (same seq+digest);
    a changed snapshot after partial publication surfaces as fork/hold
    at the authorities, never a silent new digest at the same seq."""
    snapshot = canonical_snapshot(conn)
    row = _anchor_state(conn)
    if row and row[3] == 1:
        last = json.loads(row[1])
        if last["snapshot_digest"] == snapshot["digest"]:
            return last, json.loads(row[2])  # already anchored, idempotent
        checkpoint = make_checkpoint(snapshot, row[0] + 1, last["digest"],
                                     ledger_id, clock())
    elif row:  # pending (partial/failed) checkpoint: retry identical bytes
        checkpoint = json.loads(row[1])
        if checkpoint["snapshot_digest"] != snapshot["digest"]:
            raise AnchorHold(
                "ANCHOR_FORK",
                "ledger changed since pending checkpoint; reconcile "
                "before anchoring a different digest at same seq",
                seq=checkpoint["seq"])
    else:
        checkpoint = make_checkpoint(snapshot, 1, GENESIS_PREV,
                                     ledger_id, clock())
    conn.execute(
        "INSERT INTO anchor_state VALUES (1,?,?,NULL,0) "
        "ON CONFLICT(id) DO UPDATE SET seq=excluded.seq, "
        "checkpoint_json=excluded.checkpoint_json, pins_json=NULL, "
        "anchored=0",
        (checkpoint["seq"], json.dumps(checkpoint, sort_keys=True)))
    pins = client.publish(checkpoint)  # raises AnchorHold on any failure
    conn.execute("UPDATE anchor_state SET pins_json=?, anchored=1 "
                 "WHERE id=1", (json.dumps(pins, sort_keys=True),))
    return checkpoint, pins


def guarded_preflight_and_reserve(service, service_intent_id,
                                  rpc_transports, anchor_client,
                                  ledger_id="sentinel-ledger",
                                  clock=time.time):
    """Write-before-authorize: reserve via the service, anchor the
    PENDING snapshot to all 3 authorities, and only then release the
    wallet prompt. Anchoring failure withholds the prompt (attempt
    stays PENDING, held); the payment is never auto-retried. Callers
    must use this guard, not service.preflight_and_reserve directly,
    for the guarantee to hold."""
    prompt = service.preflight_and_reserve(service_intent_id,
                                           rpc_transports)
    checkpoint, pins = anchor_current_snapshot(
        service.conn, anchor_client, ledger_id, clock=clock)
    released = dict(prompt)
    released["anchor"] = {"seq": checkpoint["seq"],
                          "checkpoint_digest": checkpoint["digest"],
                          "pins": pins}
    return released
