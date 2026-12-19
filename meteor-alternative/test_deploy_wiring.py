"""Deploy wiring tests: mocked B2 + RPC full loop over HTTP,
fail-closed anchoring, local-only warning, package static checks.
No network, no server, no secrets."""
import http.client
import json
import os
import subprocess
import tempfile
import threading
import unittest

import http_api
from b03_anchor import AnchorClient
from b2_transport import B2TransportError, build_b03_transports
from service import PaymentService
from test_b2_transport import MockS3, cred_file
from test_service import ACCOUNT, AMOUNT, TX, two

TOKEN = "test-token-not-real"
ROOT = os.path.dirname(os.path.abspath(__file__))


class WiringTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.svc = PaymentService(os.path.join(self.dir.name, "s.db"))
        os.environ[http_api.TOKEN_ENV] = TOKEN
        self.server = None

    def tearDown(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()
        self.svc.close()
        self.dir.cleanup()
        os.environ.pop(http_api.TOKEN_ENV, None)

    def serve(self, transports, **kw):
        self.server = http_api.make_server(self.svc, transports, port=0,
                                           **kw)
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()
        return self.server.server_address[1]

    def req(self, port, method, path, body=None, token=TOKEN):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        conn.request(method, path,
                     body=json.dumps(body) if body is not None else None,
                     headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, json.loads(data) if data else {}

    def anchor_client(self, s3):
        paths = {n: cred_file(self.dir.name, name=f"{n}.json")
                 for n in ("checkpoint", "witness", "audit")}
        return AnchorClient(build_b03_transports(paths, opener=s3))

    def test_b03_full_loop_mocked_b2_and_rpc(self):
        s3 = MockS3()
        port = self.serve(two(), anchor_client=self.anchor_client(s3),
                          anchor_required=True)
        status, health = self.req(port, "GET", "/healthz", token=None)
        self.assertEqual(health, {"status": "ok", "anchor_mode": "b03"})
        status, body = self.req(port, "POST", "/intents", {
            "account": ACCOUNT, "recipient": ACCOUNT,
            "amount_yocto": str(AMOUNT), "purpose": "trial"})
        self.assertEqual(status, 201, body)
        sid = body["service_intent_id"]
        status, body = self.req(
            port, "POST", f"/intents/{sid}/preflight-reserve", {})
        self.assertEqual(status, 200, body)
        prompt = body["wallet_prompt"]
        self.assertEqual(prompt["anchor"]["seq"], 1)
        self.assertEqual(set(prompt["anchor"]["pins"]),
                         {"checkpoint", "witness", "audit"})
        aid = prompt["attempt_id"]
        # exactly one checkpoint object per bucket
        self.assertEqual(len(s3.objects), 3)
        status, body = self.req(port, "POST", f"/attempts/{aid}/tx-hash",
                                {"tx_hash": TX})
        self.assertEqual(status, 200, body)
        # swap in RPC transports that see the final tx
        self.server.transports = two(tx="found", nonce=42, finalized=1010)
        status, body = self.req(port, "POST",
                                f"/attempts/{aid}/reconcile", {})
        self.assertEqual(body["state"], "CONFIRMED", body)
        status, body = self.req(port, "GET", f"/attempts/{aid}")
        self.assertEqual(body["anchor_mode"], "b03")
        self.assertNotIn("warning", body)

    def test_anchor_failure_withholds_prompt_fail_closed(self):
        s3 = MockS3(fail_status=503)
        port = self.serve(two(), anchor_client=self.anchor_client(s3),
                          anchor_required=True)
        _, body = self.req(port, "POST", "/intents", {
            "account": ACCOUNT, "recipient": ACCOUNT,
            "amount_yocto": str(AMOUNT), "purpose": "trial"})
        sid = body["service_intent_id"]
        status, body = self.req(
            port, "POST", f"/intents/{sid}/preflight-reserve", {})
        self.assertEqual(status, 502, body)
        self.assertNotIn("wallet_prompt", body)
        self.assertIn("withheld", body["error"]["message"])
        aid = body["error"]["attempt_id"]
        self.assertTrue(aid)
        status, body = self.req(port, "GET", f"/attempts/{aid}")
        self.assertEqual(body["state"], "PENDING")  # held, not retried

    def test_local_only_loud_warning_everywhere(self):
        port = self.serve(two())
        _, health = self.req(port, "GET", "/healthz", token=None)
        self.assertEqual(health["anchor_mode"], "local-only")
        self.assertIn("LOCAL-ONLY", health["warning"])
        _, body = self.req(port, "POST", "/intents", {
            "account": ACCOUNT, "recipient": ACCOUNT,
            "amount_yocto": str(AMOUNT), "purpose": "trial"})
        sid = body["service_intent_id"]
        status, body = self.req(
            port, "POST", f"/intents/{sid}/preflight-reserve", {})
        self.assertEqual(status, 200)
        self.assertIn("LOCAL-ONLY", body["wallet_prompt"]["warning"])
        aid = body["wallet_prompt"]["attempt_id"]
        _, body = self.req(port, "GET", f"/attempts/{aid}")
        self.assertIn("LOCAL-ONLY", body["warning"])

    def test_anchor_required_without_client_refuses_start(self):
        with self.assertRaises(RuntimeError):
            http_api.make_server(self.svc, two(), port=0,
                                 anchor_required=True)

    def test_env_anchor_config_fail_closed(self):
        # b03 mode with missing credential paths: raise, no downgrade
        with self.assertRaises(B2TransportError):
            http_api.build_anchor_client_from_env(
                {"SENTINEL_ANCHOR_MODE": "b03"})
        with self.assertRaises(RuntimeError):
            http_api.build_anchor_client_from_env(
                {"SENTINEL_ANCHOR_MODE": "sometimes"})
        self.assertIsNone(http_api.build_anchor_client_from_env({}))
        self.assertIsNone(http_api.build_anchor_client_from_env(
            {"SENTINEL_ANCHOR_MODE": "local-only"}))
        # b03 with valid mocked cred files builds a client
        s3 = MockS3()
        env = {"SENTINEL_ANCHOR_MODE": "b03"}
        for n in ("CHECKPOINT", "WITNESS", "AUDIT"):
            env[f"SENTINEL_B2_{n}_CRED"] = cred_file(
                self.dir.name, name=f"{n.lower()}.json")
        client = http_api.build_anchor_client_from_env(env, opener=s3)
        self.assertIsInstance(client, AnchorClient)

    def test_deploy_package_static_checks(self):
        deploy = os.path.join(ROOT, "deploy")
        install = open(os.path.join(deploy, "install.sh")).read()
        unit = open(os.path.join(
            deploy, "sentinel-meteor-alt.service")).read()
        readme = open(os.path.join(deploy, "README-DEPLOY.md")).read()
        subprocess.run(["bash", "-n", os.path.join(deploy, "install.sh")],
                       check=True)
        for needle in ("127.0.0.1", "4187", "chmod 700", "chmod 600",
                       "secrets.token_urlsafe", "MANIFEST.sha256",
                       "port $PORT already in use",
                       "existing install differs", "--local-only",
                       "systemctl enable --now", "healthz", "401"):
            self.assertIn(needle, install)
        self.assertNotIn("0.0.0.0", install)
        self.assertNotIn("systemctl reboot", install)
        self.assertNotIn("shutdown", install)
        for needle in ("User=ubuntu", "NoNewPrivileges=true",
                       "PrivateTmp=true", "ProtectSystem=strict",
                       "ReadWritePaths=/home/ubuntu/sentinel-meteor-alt/data",
                       "--host 127.0.0.1 --port 4187",
                       "EnvironmentFile="):
            self.assertIn(needle, unit)
        for needle in ("NO-GO", "SSH tunnel", "rollback",
                       "existing Sentinel Guard proxy",
                       "never paste it"):
            self.assertIn(needle, readme)
        # manifest covers package + modules and verifies
        manifest = os.path.join(deploy, "MANIFEST.sha256")
        self.assertTrue(os.path.exists(manifest))
        out = subprocess.run(["sha256sum", "-c", "deploy/MANIFEST.sha256"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)


if __name__ == "__main__":
    unittest.main()
