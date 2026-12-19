"""Local UI tests: page shell served on loopback, strict CSP, no
external resources, English-only, token never persisted, and the API
routes the page calls remain auth-gated. Mocked RPC, ephemeral port."""
import base64
import hashlib
import http.client
import json
import os
import re
import tempfile
import threading
import unittest
from unittest import mock

import http_api
from service import PaymentService
from test_service import two

TOKEN = "test-token-not-a-real-secret"
HERE = os.path.dirname(os.path.abspath(__file__))


def ui_text():
    with open(os.path.join(HERE, "ui.html"), encoding="utf-8") as f:
        return f.read()


class UiStaticTests(unittest.TestCase):
    def test_english_only_no_arabic_no_rtl(self):
        text = ui_text()
        self.assertIsNone(re.search(r"[\u0600-\u06FF\u0750-\u077F]", text),
                          "UI must be English only")
        self.assertNotIn('dir="rtl"', text)
        self.assertIn('<html lang="en">', text)

    def test_no_external_resources(self):
        text = ui_text()
        for needle in ("http://", "https://", "//cdn", "<link",
                       'src="', "src='", "@import", "url("):
            self.assertNotIn(needle, text, needle)

    def test_token_never_persisted(self):
        text = ui_text()
        self.assertNotIn("localStorage.setItem", text)
        self.assertNotIn("sessionStorage.setItem", text)
        self.assertNotIn("document.cookie", text)
        self.assertIn('type="password"', text)
        self.assertIn("page memory only", text)

    def test_required_warnings_and_screens(self):
        text = ui_text()
        for needle in (
            "Testnet only",
            "NO-GO / NOT SELLABLE",
            "Stage 2 is blocked",
            "UNKNOWN is never retried",
            "do not pay again",
            "Muse never signs",
            "owner signs once in his own wallet",
            "defiaudit0x.testnet",
            "Abort and do not sign",
            "Operator decision",
            "NOT_EXECUTED",
            "PENDING", "UNKNOWN", "CONFIRMED", "HELD",
            'id="create-intent"', 'id="reserve"', 'id="submit-hash"',
            'id="reconcile"', 'id="refresh-status"',
            'id="operator-decision"',
            "/intents", "/preflight-reserve", "/tx-hash",
            "/reconcile", "/operator-decision", "/attempts/",
            "Authorization",
        ):
            self.assertIn(needle, text, needle)
        # operator decision starts disabled; JS enables only on NOT_EXECUTED
        self.assertIn('id="operator-decision" type="button" disabled', text)
        self.assertIn('state !== "NOT_EXECUTED"', text)


class UiHttpTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.svc = PaymentService(os.path.join(self.dir.name, "s.db"))
        env = mock.patch.dict(os.environ, {http_api.TOKEN_ENV: TOKEN})
        env.start()
        self.addCleanup(env.stop)
        self.server = http_api.make_server(self.svc, two(),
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

    def req(self, method, path, body=None, token=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        hdrs = {}
        if token is not None:
            hdrs["Authorization"] = "Bearer " + token
        payload = None
        if body is not None:
            payload = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, data, dict(resp.getheaders())

    def test_ui_shell_served_without_token_no_secrets(self):
        status, data, hdrs = self.req("GET", "/ui")
        self.assertEqual(status, 200)
        self.assertTrue(hdrs["Content-Type"].startswith("text/html"))
        text = data.decode("utf-8")
        self.assertEqual(text, ui_text())
        self.assertNotIn(TOKEN, text)
        self.assertNotIn("Access-Control-Allow-Origin", hdrs)
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(hdrs.get("Cache-Control"), "no-store")

    def test_ui_csp_strict_with_inline_hashes(self):
        status, data, hdrs = self.req("GET", "/ui")
        self.assertEqual(status, 200)
        csp = hdrs.get("Content-Security-Policy", "")
        self.assertIn("default-src 'none'", csp)
        self.assertIn("connect-src 'self'", csp)
        self.assertIn("base-uri 'none'", csp)
        self.assertIn("form-action 'none'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertNotIn("unsafe-eval", csp)
        self.assertNotIn("*", csp)
        text = data.decode("utf-8")
        for tag in ("style", "script"):
            blocks = re.findall(r"<%s>(.*?)</%s>" % (tag, tag), text,
                                flags=re.DOTALL)
            self.assertEqual(len(blocks), 1, tag)
            digest = hashlib.sha256(blocks[0].encode("utf-8")).digest()
            expected = "'sha256-" + base64.b64encode(digest).decode() + "'"
            self.assertIn(expected, csp, tag)

    def test_api_still_auth_gated_from_ui_routes(self):
        for method, path, body in (
            ("POST", "/intents", {}),
            ("POST", "/intents/x/preflight-reserve", {}),
            ("POST", "/attempts/x/tx-hash", {"tx_hash": "x"}),
            ("POST", "/attempts/x/reconcile", {}),
            ("POST", "/attempts/x/operator-decision",
             {"operator": "o", "reason": "r"}),
            ("GET", "/attempts/x", None),
        ):
            for token in (None, "wrong"):
                status, data, _ = self.req(method, path, body, token=token)
                self.assertEqual(status, 401, (method, path, token))
                self.assertEqual(json.loads(data)["error"]["code"],
                                 "UNAUTHORIZED")

    def test_ui_method_not_allowed(self):
        status, data, _ = self.req("POST", "/ui", {}, token=TOKEN)
        self.assertEqual(status, 405)
        self.assertEqual(json.loads(data)["error"]["code"],
                         "METHOD_NOT_ALLOWED")


if __name__ == "__main__":
    unittest.main()
