"""Live read-only NEAR testnet JSON-RPC transport (stdlib only).

Compatible with rpc_reconciliation.py's injected-transport interface:
callable(request_dict) -> response_dict, raising TransportError on any
failure so the adapter fails closed to UNKNOWN.

Safety properties:
- HTTPS only; endpoint host is fixed at construction.
- Redirects are refused (never followed to another host, or at all).
- Response size cap; strict JSON parsing; top level must be an object.
- Timeouts on every request.
- Read-only queries only: this transport is for status/block/query/tx
  lookups. It never signs, never broadcasts, never retries a payment.
  A read-only query is retried at most once on transport error
  (connection failure / timeout / HTTP 5xx); HTTP 4xx, redirects,
  oversize, and malformed bodies are not retried.
"""

from __future__ import annotations

import gzip
import http.client
import json
import socket
import urllib.error
import urllib.parse
import urllib.request

MAX_RESPONSE_BYTES = 2_000_000
DEFAULT_TIMEOUT = 30.0
READ_ONLY_METHODS = frozenset({"status", "block", "query", "tx",
                               "genesis_config"})


class TransportError(Exception):
    """Any transport failure. Adapter maps this to UNKNOWN."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise TransportError(f"redirect refused: HTTP {code} to {newurl}")


def _default_open(url, data, headers, timeout):
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, data=data, headers=headers,
                                 method="POST")
    return opener.open(req, timeout=timeout)


class LiveRpcTransport:
    def __init__(self, url, timeout=DEFAULT_TIMEOUT,
                 max_bytes=MAX_RESPONSE_BYTES, open_fn=None):
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError(f"endpoint must be https URL: {url!r}")
        self.url = url
        self.host = parsed.hostname
        self.timeout = timeout
        self.max_bytes = max_bytes
        self._open = open_fn or _default_open

    def __call__(self, request):
        if not isinstance(request, dict) \
                or request.get("method") not in READ_ONLY_METHODS:
            raise TransportError(
                f"refusing non-read-only method: "
                f"{(request or {}).get('method')!r}")
        body = json.dumps(request).encode()
        headers = {"Content-Type": "application/json",
                   "Accept": "application/json"}
        last_exc = None
        for attempt in range(2):  # initial + at most one read-only retry
            try:
                return self._once(body, headers)
            except TransportError as exc:
                if not getattr(exc, "retryable", False) or attempt == 1:
                    raise
                last_exc = exc
        raise last_exc  # unreachable

    def _once(self, body, headers):
        try:
            resp = self._open(self.url, body, headers, self.timeout)
        except urllib.error.HTTPError as exc:
            err = TransportError(f"HTTP {exc.code} from {self.host}")
            err.retryable = 500 <= exc.code < 600
            raise err from exc
        except (urllib.error.URLError, socket.timeout, TimeoutError,
                ConnectionError, OSError) as exc:
            err = TransportError(
                f"transport error to {self.host}: {type(exc).__name__}")
            err.retryable = True
            raise err from exc
        try:
            return self._read_response(resp)
        except (http.client.HTTPException, ConnectionError, OSError,
                socket.timeout, TimeoutError) as exc:
            err = TransportError(
                f"transport error reading from {self.host}: "
                f"{type(exc).__name__}")
            err.retryable = True
            raise err from exc

    def _read_response(self, resp):
        with resp:
            status = getattr(resp, "status", None) or resp.getcode()
            if status is not None and 300 <= status < 400:
                raise TransportError(
                    f"redirect refused: HTTP {status} from {self.host}")
            if status is not None and status != 200:
                err = TransportError(f"HTTP {status} from {self.host}")
                err.retryable = 500 <= status < 600
                raise err
            chunks, total = [], 0
            while total <= self.max_bytes:
                chunk = resp.read(min(65536, self.max_bytes + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            raw = b"".join(chunks)
            if raw[:2] == b"\x1f\x8b":  # gzip despite no Accept-Encoding
                try:
                    raw = gzip.decompress(raw)
                except OSError as exc:
                    raise TransportError("malformed gzip response") from exc
        if len(raw) > self.max_bytes:
            raise TransportError(
                f"response exceeds {self.max_bytes} byte cap")
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TransportError("malformed JSON response") from exc
        if not isinstance(parsed, dict):
            raise TransportError("JSON-RPC response is not an object")
        return parsed
