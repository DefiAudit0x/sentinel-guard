"""Real loopback HTTP tests for http_api.py. Mocked RPC transports,
ephemeral port on 127.0.0.1 only, no signing, no live network."""
import http.client
import json
import os
import tempfile
import threading
import unittest
from unittest import mock

import http_api
from service import PaymentService
from test_service import ACCOUNT, AMOUNT, KEY, TX, MockRpc, two

TOKEN = "test-token-not-a-real-secret"


class HttpApiTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.svc = PaymentService(os.path.join(self.dir.name, "s.db"))
        self.transports = two()
        env = mock.patch.dict(os.environ, {http_api.TOKEN_ENV: TOKEN})
        env.start()
        self.addCleanup(env.stop)
        self.server = http_api.make_server(self.svc, self.transports,
                                           host="127.0.0.1", port=0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.svc.close()
        self.dir.cleanup()

    def req(self, method, path, body=None, token=TOKEN, headers=None,
            raw=None, content_type="application/json"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        hdrs = dict(headers or {})
        if token is not None:
            hdrs["Authorization"] = "Bearer " + token
        payload = raw
        if body is not None:
            payload = json.dumps(body).encode()
        if payload is not None and content_type:
            hdrs.setdefault("Content-Type", content_type)
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        try:
            parsed = json.loads(data)
        except json.JSONDecodeError:
            parsed = None
        return resp.status, parsed, data, dict(resp.getheaders())

    def create_intent(self, purpose="trial", headers=None):
        return self.req("POST", "/intents", {
            "account": ACCOUNT, "recipient": ACCOUNT,
            "amount_yocto": str(AMOUNT), "purpose": purpose},
            headers=headers)

    def reserved_attempt(self):
        status, body, _, _ = self.create_intent()
        self.assertEqual(status, 201, body)
        sid = body["service_intent_id"]
        status, body, _, _ = self.req(
            "POST", f"/intents/{sid}/preflight-reserve", {})
        self.assertEqual(status, 200, body)
        return sid, body["wallet_prompt"]["attempt_id"]

    # -- tests ------------------------------------------------------------
    def test_healthz_open_no_details(self):
        status, body, _, hdrs = self.req("GET", "/healthz", token=None)
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["anchor_mode"], "local-only")
        self.assertIn("LOCAL-ONLY", body["warning"])
        self.assertNotIn("Access-Control-Allow-Origin", hdrs)

    def test_auth_required_and_wrong_token(self):
        for token in (None, "wrong", ""):
            status, body, _, _ = self.req("GET", "/attempts/x", token=token)
            self.assertEqual(status, 401)
            self.assertEqual(body["error"]["code"], "UNAUTHORIZED")
        status, _, _, _ = self.req("POST", "/intents", {}, token=None)
        self.assertEqual(status, 401)

    def test_full_happy_loop_to_confirmed(self):
        sid, aid = self.reserved_attempt()
        status, body, _, _ = self.req("GET", f"/attempts/{aid}")
        self.assertEqual((status, body["state"]), (200, "PENDING"))
        status, body, _, _ = self.req(
            "POST", f"/attempts/{aid}/tx-hash", {"tx_hash": TX})
        self.assertEqual(status, 200, body)
        self.assertFalse(body["hash_verified"])
        # endpoints now see the final tx with nonce consumed
        self.server.transports = two(tx="found", nonce=42, finalized=1010)
        status, body, _, _ = self.req(
            "POST", f"/attempts/{aid}/reconcile", {})
        self.assertEqual((status, body["state"]), (200, "CONFIRMED"))
        status, body, _, _ = self.req("GET", f"/attempts/{aid}")
        self.assertEqual(body["state"], "CONFIRMED")
        self.assertEqual(body["tx_hash"], TX)
        self.assertEqual(body["next_actions"], [])

    def test_duplicate_and_idempotency_key(self):
        s1, b1, _, _ = self.create_intent(headers={"Idempotency-Key": "k1"})
        s2, b2, _, _ = self.create_intent(headers={"Idempotency-Key": "k1"})
        self.assertEqual((s1, s2), (201, 201))
        self.assertEqual(b1["service_intent_id"], b2["service_intent_id"])
        # same key, different fields -> conflict
        status, body, _, _ = self.create_intent(
            purpose="different", headers={"Idempotency-Key": "k1"})
        self.assertEqual(status, 409)
        self.assertEqual(body["error"]["code"], "IDEMPOTENCY_CONFLICT")
        # no key, identical fields -> duplicate
        status, body, _, _ = self.create_intent()
        self.assertEqual(status, 409)
        self.assertEqual(body["error"]["code"], "DUPLICATE_INTENT")

    def test_unknown_reconcile_stays_unknown(self):
        sid, aid = self.reserved_attempt()
        self.req("POST", f"/attempts/{aid}/tx-hash", {"tx_hash": TX})
        self.server.transports = two(finalized=1050)  # not found, pre-expiry
        for _ in range(2):
            status, body, _, _ = self.req(
                "POST", f"/attempts/{aid}/reconcile", {})
            self.assertEqual((status, body["state"]), (200, "UNKNOWN"))
        status, body, _, _ = self.req("GET", f"/attempts/{aid}")
        self.assertIn("do_not_pay_again", body["next_actions"])
        # operator decision too early -> 409, no fresh attempt opened
        status, body, _, _ = self.req(
            "POST", f"/attempts/{aid}/operator-decision",
            {"operator": "owner", "reason": "too early"})
        self.assertEqual(status, 409)
        self.assertEqual(body["error"]["code"],
                         "OPERATOR_DECISION_REQUIRED")

    def test_strict_json_guards(self):
        # malformed JSON
        status, body, _, _ = self.req("POST", "/intents", raw=b"{nope")
        self.assertEqual((status, body["error"]["code"]),
                         (400, "MALFORMED_JSON"))
        # unknown field
        status, body, _, _ = self.req("POST", "/intents", {
            "account": ACCOUNT, "recipient": ACCOUNT,
            "amount_yocto": str(AMOUNT), "purpose": "x", "evil": 1})
        self.assertEqual((status, body["error"]["code"]),
                         (400, "UNKNOWN_FIELDS"))
        # missing field
        status, body, _, _ = self.req("POST", "/intents",
                                      {"account": ACCOUNT})
        self.assertEqual(status, 400)
        # wrong content type
        status, body, _, _ = self.req(
            "POST", "/intents", raw=b"{}",
            content_type="text/plain")
        self.assertEqual((status, body["error"]["code"]),
                         (415, "UNSUPPORTED_MEDIA_TYPE"))
        # oversize body
        status, body, _, _ = self.req(
            "POST", "/intents",
            raw=b'{"purpose":"' + b"x" * 20000 + b'"}')
        self.assertEqual((status, body["error"]["code"]),
                         (413, "BODY_TOO_LARGE"))
        # float / bool amount rejected
        for bad in (1.5, True, "-5", "1e20"):
            status, _, _, _ = self.req("POST", "/intents", {
                "account": ACCOUNT, "recipient": ACCOUNT,
                "amount_yocto": bad, "purpose": "x"})
            self.assertEqual(status, 400, bad)
        # mainnet rejected by service validation
        status, body, _, _ = self.req("POST", "/intents", {
            "account": "defiaudit0x.near", "recipient": ACCOUNT,
            "amount_yocto": str(AMOUNT), "purpose": "x"})
        self.assertEqual((status, body["error"]["code"]),
                         (400, "INVALID_REQUEST"))

    def test_404_and_405(self):
        status, body, _, _ = self.req("GET", "/nope")
        self.assertEqual((status, body["error"]["code"]), (404, "NOT_FOUND"))
        status, body, _, _ = self.req("GET", "/intents")
        self.assertEqual((status, body["error"]["code"]),
                         (405, "METHOD_NOT_ALLOWED"))
        status, _, _, _ = self.req("DELETE", "/attempts/x")
        self.assertEqual(status, 405)
        status, body, _, _ = self.req("GET", "/attempts/does-not-exist")
        self.assertEqual((status, body["error"]["code"]), (404, "NOT_FOUND"))

    def test_error_hygiene_no_key_or_endpoint_leakage(self):
        sid, aid = self.reserved_attempt()
        blobs = []
        _, _, raw, _ = self.req("GET", f"/attempts/{aid}")
        blobs.append(raw)
        # hash conflict error
        self.req("POST", f"/attempts/{aid}/tx-hash", {"tx_hash": TX})
        status, body, raw, _ = self.req(
            "POST", f"/attempts/{aid}/tx-hash",
            {"tx_hash": "1111111111111111111111111111111111111111111"})
        self.assertEqual((status, body["error"]["code"]),
                         (409, "HASH_CONFLICT"))
        blobs.append(raw)
        # preflight disagreement on a fresh intent -> generic 502
        _, b, _, _ = self.create_intent(purpose="second")
        self.server.transports = [("secret-ep-name", MockRpc(nonce=41)),
                                  ("other-ep", MockRpc(nonce=43))]
        status, body, raw, _ = self.req(
            "POST", f"/intents/{b['service_intent_id']}/preflight-reserve",
            {})
        self.assertEqual((status, body["error"]["code"]),
                         (502, "RPC_DISAGREEMENT"))
        blobs.append(raw)
        for raw in blobs:
            text = raw.decode()
            self.assertNotIn(KEY, text)
            self.assertNotIn("secret-ep-name", text)
            self.assertNotIn("rpc.testnet", text)
            self.assertNotIn("Traceback", text)
            self.assertNotIn(TOKEN, text)


class ServerRefusalTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.svc = PaymentService(os.path.join(self.dir.name, "s.db"))

    def tearDown(self):
        self.svc.close()
        self.dir.cleanup()

    def test_missing_token_refuses_to_start(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(RuntimeError):
                http_api.make_server(self.svc, two(), port=0)
        with mock.patch.dict(os.environ, {http_api.TOKEN_ENV: ""}):
            with self.assertRaises(RuntimeError):
                http_api.make_server(self.svc, two(), port=0)

    def test_non_loopback_bind_refused(self):
        with mock.patch.dict(os.environ, {http_api.TOKEN_ENV: TOKEN}):
            for host in ("0.0.0.0", "192.168.1.10", "::"):
                with self.assertRaises(RuntimeError, msg=host):
                    http_api.make_server(self.svc, two(), host=host, port=0)

    def test_loopback_variants_allowed(self):
        with mock.patch.dict(os.environ, {http_api.TOKEN_ENV: TOKEN}):
            for host in ("127.0.0.1", "127.0.0.2"):
                srv = http_api.make_server(self.svc, two(), host=host, port=0)
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
