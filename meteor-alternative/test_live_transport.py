"""Mocked tests for live_transport. No network."""
import io
import json
import socket
import unittest
import urllib.error

from live_transport import LiveRpcTransport, TransportError

URL = "https://rpc.testnet.near.org"
REQ = {"jsonrpc": "2.0", "id": "x", "method": "status", "params": None}


class FakeResp(io.BytesIO):
    def __init__(self, body, status=200):
        super().__init__(body)
        self.status = status

    def getcode(self):
        return self.status


def transport(open_fn, **kw):
    return LiveRpcTransport(URL, open_fn=open_fn, **kw)


class LiveTransportTests(unittest.TestCase):
    def test_ok_roundtrip(self):
        seen = {}

        def open_fn(url, data, headers, timeout):
            seen.update(url=url, req=json.loads(data), timeout=timeout)
            return FakeResp(b'{"jsonrpc":"2.0","id":"x","result":{"a":1}}')

        out = transport(open_fn)(REQ)
        self.assertEqual(out["result"], {"a": 1})
        self.assertEqual(seen["url"], URL)
        self.assertEqual(seen["req"]["method"], "status")

    def test_non_https_rejected(self):
        with self.assertRaises(ValueError):
            LiveRpcTransport("http://rpc.testnet.near.org")

    def test_non_read_only_method_refused_without_network(self):
        calls = []

        def open_fn(*a):
            calls.append(a)
            return FakeResp(b"{}")

        with self.assertRaises(TransportError):
            transport(open_fn)({"jsonrpc": "2.0", "id": "x",
                                "method": "broadcast_tx_commit",
                                "params": {}})
        self.assertEqual(calls, [])

    def test_timeout_retried_once_then_fails(self):
        calls = []

        def open_fn(*a):
            calls.append(a)
            raise socket.timeout("slow")

        with self.assertRaises(TransportError):
            transport(open_fn)(REQ)
        self.assertEqual(len(calls), 2)  # initial + one read-only retry

    def test_timeout_then_success(self):
        calls = []

        def open_fn(*a):
            calls.append(a)
            if len(calls) == 1:
                raise urllib.error.URLError("conn reset")
            return FakeResp(b'{"result":{}}')

        self.assertEqual(transport(open_fn)(REQ), {"result": {}})
        self.assertEqual(len(calls), 2)

    def test_oversize_refused_not_retried(self):
        calls = []

        def open_fn(*a):
            calls.append(a)
            return FakeResp(b"x" * 101)

        with self.assertRaises(TransportError):
            transport(open_fn, max_bytes=100)(REQ)
        self.assertEqual(len(calls), 1)

    def test_malformed_json_refused(self):
        with self.assertRaises(TransportError):
            transport(lambda *a: FakeResp(b"not json"))(REQ)

    def test_non_object_json_refused(self):
        with self.assertRaises(TransportError):
            transport(lambda *a: FakeResp(b"[1,2]"))(REQ)

    def test_redirect_status_refused_not_retried(self):
        calls = []

        def open_fn(*a):
            calls.append(a)
            return FakeResp(b"", status=302)

        with self.assertRaises(TransportError):
            transport(open_fn)(REQ)
        self.assertEqual(len(calls), 1)

    def test_http_4xx_not_retried_5xx_retried_once(self):
        for code, expected_calls in ((403, 1), (503, 2)):
            calls = []

            def open_fn(*a, code=code, calls=calls):
                calls.append(a)
                raise urllib.error.HTTPError(URL, code, "err", {}, None)

            with self.assertRaises(TransportError):
                transport(open_fn)(REQ)
            self.assertEqual(len(calls), expected_calls, code)


if __name__ == "__main__":
    unittest.main()
