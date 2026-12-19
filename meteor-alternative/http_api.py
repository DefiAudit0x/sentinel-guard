"""Isolated local HTTP layer over service.py (stdlib only).

Loopback-only by default. This is NOT a public API: no TLS, no user
auth model, single shared bearer token. Binding a non-loopback
interface would expose a payment-attempt control surface (reserve /
hash / reconcile / operator decision) to the network with only that
token between it and anyone who can reach the port, so make_server
refuses non-loopback binds unless the caller passes the explicit
unsafe flag. Even then, do not expose this without a TLS-terminating,
authenticated front door that does not exist yet.

Auth: bearer token read from the SENTINEL_HTTP_TOKEN environment
variable only — never hard-coded, never logged, constant-time
compared. Missing/empty token = server refuses to start (fail-closed).
All routes except GET /healthz and the data-free GET /ui page shell
require it (browser navigation cannot attach a bearer header; the
shell contains no data/secrets and every API call it makes is gated).

Never signs, broadcasts, or holds keys. Transports are injected;
production wiring (build_live_transports) builds read-only live RPC
transports and is not invoked by tests.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from service import (DuplicateIntentError, HashConflict,
                     IdempotencyConflict, InsufficientFunds,
                     KeyIneligible, NotFoundError, OperatorGateError,
                     PaymentService, PreflightError, RpcDisagreement,
                     ServiceError, StateError, ValidationError, WrongChain)

TOKEN_ENV = "SENTINEL_HTTP_TOKEN"
ANCHOR_MODE_ENV = "SENTINEL_ANCHOR_MODE"  # "b03" | "local-only"
LOCAL_ONLY_WARNING = ("LOCAL-ONLY MODE: B03 anchoring is NOT configured; "
                      "wallet prompts are released WITHOUT external "
                      "checkpoint/witness/audit anchoring")
MAX_BODY_BYTES = 16_384
RATE_LIMIT_PER_MINUTE = 120

# Stable code -> (HTTP status, generic message). Service exception
# messages are never echoed: they can contain endpoint names, account
# ids, or raw RPC detail.
_ERROR_MAP = [
    (ValidationError, 400, "invalid request"),
    (NotFoundError, 404, "not found"),
    (IdempotencyConflict, 409, "idempotency key reused with different fields"),
    (DuplicateIntentError, 409, "identical intent already exists"),
    (HashConflict, 409, "attempt already bound to a different tx hash"),
    (OperatorGateError, 409, "operator decision not permitted in current state"),
    (StateError, 409, "operation not permitted in current state"),
    (InsufficientFunds, 422, "insufficient funds"),
    (KeyIneligible, 422, "access key ineligible"),
    (WrongChain, 502, "rpc endpoint on wrong chain"),
    (RpcDisagreement, 502, "rpc endpoints disagree"),
    (PreflightError, 502, "preflight failed"),
    (ServiceError, 500, "service error"),
]

_ROUTES = [
    ("POST", re.compile(r"^/intents$"), "create_intent"),
    ("POST", re.compile(r"^/intents/([^/]+)/preflight-reserve$"), "reserve"),
    ("POST", re.compile(r"^/attempts/([^/]+)/tx-hash$"), "tx_hash"),
    ("POST", re.compile(r"^/attempts/([^/]+)/reconcile$"), "reconcile"),
    ("POST", re.compile(r"^/attempts/([^/]+)/operator-decision$"), "operator"),
    ("GET", re.compile(r"^/attempts/([^/]+)$"), "status"),
    ("GET", re.compile(r"^/healthz$"), "healthz"),
    ("GET", re.compile(r"^/ui$"), "ui"),
]


_UI_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui.html")


def _ui_page():
    """Read the single-file UI shell. It contains no data and no
    secrets; the shell is public on loopback (like /healthz) because a
    browser navigation cannot attach a bearer header. Every API route
    the page calls still requires the token. Returns (body, csp) with
    SHA-256 hashes of the exact inline style/script blocks, so the CSP
    needs no 'unsafe-inline'."""
    with open(_UI_PATH, "rb") as f:
        body = f.read()
    text = body.decode("utf-8")

    def hashes(tag):
        out = []
        for block in re.findall(r"<%s>(.*?)</%s>" % (tag, tag), text,
                                flags=re.DOTALL):
            digest = hashlib.sha256(block.encode("utf-8")).digest()
            out.append("'sha256-" + base64.b64encode(digest).decode() + "'")
        return out

    csp = ("default-src 'none'; "
           "style-src " + " ".join(hashes("style")) + "; "
           "script-src " + " ".join(hashes("script")) + "; "
           "connect-src 'self'; img-src data:; base-uri 'none'; "
           "form-action 'none'; frame-ancestors 'none'")
    return body, csp


class HttpApiError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class _RateLimiter:
    def __init__(self, per_minute=RATE_LIMIT_PER_MINUTE):
        self.per_minute = per_minute
        self._hits = {}
        self._lock = threading.Lock()

    def allow(self, key) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._hits.setdefault(key, deque())
            while q and q[0] <= now - 60.0:
                q.popleft()
            if len(q) >= self.per_minute:
                return False
            q.append(now)
            return True


def build_live_transports():
    """Production wiring: read-only live testnet RPC transports.
    Not invoked by tests; no live tx is ever sent through these."""
    from live_transport import LiveRpcTransport
    return [
        ("endpoint-1", LiveRpcTransport("https://rpc.testnet.near.org")),
        ("endpoint-2", LiveRpcTransport("https://test.rpc.fastnear.com")),
    ]


def make_server(service, transports, host="127.0.0.1", port=0,
                allow_unsafe_non_loopback=False, anchor_client=None,
                anchor_required=False, ledger_id="sentinel-ledger"):
    # Fail-closed: anchoring required but not configured = no server.
    if anchor_required and anchor_client is None:
        raise RuntimeError(
            "B03 anchoring is required but no anchor client is "
            "configured; refusing to start (fail-closed)")
    token = os.environ.get(TOKEN_ENV, "")
    if not token:
        raise RuntimeError(
            f"{TOKEN_ENV} is not set; refusing to start without auth token")
    if not _is_loopback(host) and not allow_unsafe_non_loopback:
        raise RuntimeError(
            f"refusing non-loopback bind {host!r}: this API has no TLS "
            "and no user auth model; pass allow_unsafe_non_loopback=True "
            "only behind an authenticated TLS front door")
    server = ThreadingHTTPServer((host, port), _Handler)
    server.daemon_threads = True
    server.service = service
    server.transports = transports
    server.token = token
    server.rate_limiter = _RateLimiter()
    server.anchor_client = anchor_client
    server.anchor_mode = "b03" if anchor_client is not None else "local-only"
    server.ledger_id = ledger_id
    return server


def build_anchor_client_from_env(env=None, opener=None):
    """Anchor client per SENTINEL_ANCHOR_MODE.

    "b03": all three credential paths required
    (SENTINEL_B2_CHECKPOINT_CRED / _WITNESS_CRED / _AUDIT_CRED);
    any missing/unsafe file raises (fail-closed, no silent downgrade).
    "local-only" (default): returns None; health/status carry the
    loud LOCAL-ONLY warning. Any other value refuses."""
    env = os.environ if env is None else env
    mode = (env.get(ANCHOR_MODE_ENV) or "local-only").strip().lower()
    if mode == "local-only":
        return None
    if mode != "b03":
        raise RuntimeError(
            f"{ANCHOR_MODE_ENV} must be 'b03' or 'local-only'")
    from b03_anchor import AnchorClient
    from b2_transport import build_b03_transports
    paths = {
        "checkpoint": env.get("SENTINEL_B2_CHECKPOINT_CRED"),
        "witness": env.get("SENTINEL_B2_WITNESS_CRED"),
        "audit": env.get("SENTINEL_B2_AUDIT_CRED"),
    }
    return AnchorClient(build_b03_transports(paths, opener=opener))


class _Handler(BaseHTTPRequestHandler):
    server_version = "sentinel-http"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # never log headers/tokens/paths
        pass

    # -- plumbing -------------------------------------------------------
    def _send_json(self, status, obj):
        body = json.dumps(obj, sort_keys=True).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        # No CORS headers by default: no browser cross-origin access.
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)


    def _send_html(self, status, body, csp):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", csp)
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _error(self, status, code, message, attempt_id=None):
        err = {"code": code, "message": message}
        if attempt_id:
            err["attempt_id"] = attempt_id
        self._send_json(status, {"error": err})

    def _read_body(self) -> bytes:
        if self.headers.get("Transfer-Encoding"):
            raise HttpApiError(411, "LENGTH_REQUIRED",
                               "chunked bodies not accepted")
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return b""
        try:
            length = int(raw_len)
        except ValueError:
            raise HttpApiError(400, "INVALID_REQUEST",
                               "bad Content-Length") from None
        if length < 0:
            raise HttpApiError(400, "INVALID_REQUEST", "bad Content-Length")
        if length > MAX_BODY_BYTES:
            raise HttpApiError(413, "BODY_TOO_LARGE",
                               f"body exceeds {MAX_BODY_BYTES} bytes")
        return self.rfile.read(length) if length else b""

    def _json_body(self, allowed_fields, required_fields=()):
        raw = self._read_body()
        if not raw:
            if required_fields:
                raise HttpApiError(400, "INVALID_REQUEST", "JSON body required")
            return {}
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip()
        if ctype != "application/json":
            raise HttpApiError(415, "UNSUPPORTED_MEDIA_TYPE",
                               "Content-Type must be application/json")
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise HttpApiError(400, "MALFORMED_JSON",
                               "body is not valid JSON") from None
        if not isinstance(obj, dict):
            raise HttpApiError(400, "INVALID_REQUEST",
                               "body must be a JSON object")
        unknown = set(obj) - set(allowed_fields)
        if unknown:
            raise HttpApiError(400, "UNKNOWN_FIELDS",
                               "unknown fields: " + ",".join(sorted(unknown)))
        missing = [f for f in required_fields if f not in obj]
        if missing:
            raise HttpApiError(400, "INVALID_REQUEST",
                               "missing fields: " + ",".join(missing))
        return obj

    def _authorized(self) -> bool:
        header = self.headers.get("Authorization") or ""
        if not header.startswith("Bearer "):
            return False
        return hmac.compare_digest(header[7:], self.server.token)

    # -- dispatch ---------------------------------------------------------
    def _dispatch(self):
        path = self.path.split("?", 1)[0]
        route, match, path_known = None, None, False
        for method, pattern, name in _ROUTES:
            m = pattern.match(path)
            if m:
                path_known = True
                if method == self.command:
                    route, match = name, m
                    break
        try:
            if route == "healthz":
                out = {"status": "ok",
                       "anchor_mode": self.server.anchor_mode}
                if self.server.anchor_mode == "local-only":
                    out["warning"] = LOCAL_ONLY_WARNING
                return self._send_json(200, out)
            if route == "ui":
                if not self.server.rate_limiter.allow(
                        self.client_address[0]):
                    return self._error(429, "RATE_LIMITED",
                                       "too many requests")
                body, csp = _ui_page()
                return self._send_html(200, body, csp)
            if not self.server.rate_limiter.allow(self.client_address[0]):
                return self._error(429, "RATE_LIMITED", "too many requests")
            if not self._authorized():
                return self._error(401, "UNAUTHORIZED",
                                   "bearer token required")
            if route is None:
                if path_known:
                    return self._error(405, "METHOD_NOT_ALLOWED",
                                       "method not allowed for this path")
                return self._error(404, "NOT_FOUND", "unknown path")
            handler = getattr(self, "_route_" + route)
            handler(match)
        except HttpApiError as exc:
            self._error(exc.status, exc.code, exc.message)
        except ServiceError as exc:
            for cls, status, message in _ERROR_MAP:
                if isinstance(exc, cls):
                    return self._error(status, exc.code, message,
                                       attempt_id=exc.attempt_id)
            self._error(500, "SERVICE_ERROR", "service error")
        except BrokenPipeError:
            pass
        except Exception:
            # No stack traces or internal detail in responses.
            try:
                self._error(500, "INTERNAL_ERROR", "internal error")
            except Exception:
                pass

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = \
        do_OPTIONS = _dispatch

    # -- routes -----------------------------------------------------------
    def _route_create_intent(self, match):
        body = self._json_body(
            {"account", "recipient", "amount_yocto", "purpose"},
            required_fields=("account", "recipient", "amount_yocto",
                             "purpose"))
        amount = body["amount_yocto"]
        if isinstance(amount, str):
            if not re.fullmatch(r"[0-9]+", amount):
                raise HttpApiError(400, "INVALID_REQUEST",
                                   "amount_yocto must be an integer or "
                                   "decimal string")
            amount = int(amount)
        elif isinstance(amount, bool) or not isinstance(amount, int):
            raise HttpApiError(400, "INVALID_REQUEST",
                               "amount_yocto must be an integer or "
                               "decimal string")
        idem = self.headers.get("Idempotency-Key")
        if idem is not None and (not idem.strip() or len(idem) > 128):
            raise HttpApiError(400, "INVALID_REQUEST",
                               "Idempotency-Key invalid")
        sid = self.server.service.create_intent(
            body["account"], body["recipient"], amount, body["purpose"],
            idempotency_key=idem)
        self._send_json(201, {"service_intent_id": sid})

    def _route_reserve(self, match):
        self._json_body(set())
        if self.server.anchor_client is not None:
            # Write-before-authorize: prompt released only after the
            # PENDING snapshot is anchored 3/3. AnchorHold withholds
            # the prompt (fail-closed); payment never auto-retried.
            from b03_anchor import AnchorHold, guarded_preflight_and_reserve
            try:
                prompt = guarded_preflight_and_reserve(
                    self.server.service, match.group(1),
                    self.server.transports, self.server.anchor_client,
                    ledger_id=self.server.ledger_id)
            except AnchorHold as exc:
                attempt_id = None
                try:
                    row = self.server.service._get_service_intent(
                        match.group(1))
                    attempt_id = row["attempt_id"]
                except Exception:
                    pass
                return self._error(
                    502, exc.code,
                    "B03 anchoring failed; wallet prompt withheld",
                    attempt_id=attempt_id)
        else:
            prompt = self.server.service.preflight_and_reserve(
                match.group(1), self.server.transports)
            prompt = dict(prompt)
            prompt["anchor_mode"] = "local-only"
            prompt["warning"] = LOCAL_ONLY_WARNING
        self._send_json(200, {"wallet_prompt": prompt})

    def _route_tx_hash(self, match):
        body = self._json_body({"tx_hash"}, required_fields=("tx_hash",))
        out = self.server.service.submit_tx_hash(match.group(1),
                                                 body["tx_hash"])
        self._send_json(200, out)

    def _route_reconcile(self, match):
        self._json_body(set())
        out = self.server.service.reconcile(match.group(1),
                                            self.server.transports)
        self._send_json(200, out)

    def _route_operator(self, match):
        body = self._json_body(
            {"operator", "reason", "approve_new_attempt"},
            required_fields=("operator", "reason"))
        approve = body.get("approve_new_attempt", True)
        if not isinstance(approve, bool):
            raise HttpApiError(400, "INVALID_REQUEST",
                               "approve_new_attempt must be a boolean")
        out = self.server.service.operator_decision(
            match.group(1), body["operator"], body["reason"],
            approve_new_attempt=approve)
        self._send_json(200, out)

    def _route_status(self, match):
        out = self.server.service.status(match.group(1))
        out["anchor_mode"] = self.server.anchor_mode
        if self.server.anchor_mode == "local-only":
            out["warning"] = LOCAL_ONLY_WARNING
        self._send_json(200, out)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=int(
        os.environ.get("SENTINEL_PORT", "4187")))
    parser.add_argument("--db", default=os.environ.get(
        "SENTINEL_DB_PATH", "sentinel-http.sqlite3"))
    parser.add_argument("--allow-unsafe-non-loopback", action="store_true",
                        help="UNSAFE: bind beyond loopback (no TLS, no "
                             "user auth model)")
    args = parser.parse_args(argv)
    anchor_client = build_anchor_client_from_env()
    anchor_required = (os.environ.get(ANCHOR_MODE_ENV, "")
                       .strip().lower() == "b03")
    service = PaymentService(args.db)
    server = make_server(
        service, build_live_transports(), host=args.host, port=args.port,
        allow_unsafe_non_loopback=args.allow_unsafe_non_loopback,
        anchor_client=anchor_client, anchor_required=anchor_required,
        ledger_id=os.environ.get("SENTINEL_LEDGER_ID",
                                 "sentinel-ledger"))
    print(f"listening on {args.host}:{server.server_address[1]} "
          f"anchor_mode={server.anchor_mode} "
          "(loopback default; token from environment)")
    if server.anchor_mode == "local-only":
        print("WARNING: " + LOCAL_ONLY_WARNING)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        service.close()


if __name__ == "__main__":
    main()
