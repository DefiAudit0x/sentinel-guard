"""Mocked B2 S3 tests for b2_transport.py. No network, no real keys."""
import base64
import hashlib
import json
import os
import tempfile
import unittest
import urllib.parse
from datetime import datetime, timezone

from b03_anchor import AnchorClient, anchor_current_snapshot
from b2_transport import (ALLOWED_BUCKETS, B2AuthorityTransport,
                          B2TransportError, build_b03_transports)
from service import PaymentService
from test_service import ACCOUNT, AMOUNT, two

NOW = datetime(2026, 12, 19, tzinfo=timezone.utc)
RETAIN = "2028-01-19T00:00:00.000Z"
SECRET = "test-secret-value-not-real"


def cred_file(dirpath, mode=0o600, payload=None, name="cred.json"):
    path = os.path.join(dirpath, name)
    with open(path, "w") as f:
        json.dump(payload or {"keyID": "005testkeyid",
                              "applicationKey": SECRET}, f)
    os.chmod(path, mode)
    return path


class MockS3:
    """In-memory B2 S3 model: PUT creates a version, retention via
    headers or ?retention, versions listing with delete markers."""

    def __init__(self, retention_headers=True, mode="COMPLIANCE",
                 retain=RETAIN, fail_status=None):
        self.objects = {}  # (bucket,key) -> [{vid, body, marker}]
        self.requests = []
        self.retention_headers = retention_headers
        self.mode, self.retain = mode, retain
        self.fail_status = fail_status
        self._n = 0

    def __call__(self, method, url, headers, body, timeout):
        self.requests.append((method, url, dict(headers), body))
        if self.fail_status:
            return self.fail_status, {}, b"<Error>secret-echo</Error>"
        parsed = urllib.parse.urlparse(url)
        assert parsed.hostname == "s3.us-east-005.backblazeb2.com"
        parts = [urllib.parse.unquote(p)
                 for p in parsed.path.split("/") if p]
        bucket, key = parts[0], "/".join(parts[1:])
        query = dict(urllib.parse.parse_qsl(parsed.query,
                                            keep_blank_values=True))
        ret = {}
        if self.retention_headers:
            ret = {"x-amz-object-lock-mode": self.mode,
                   "x-amz-object-lock-retain-until-date": self.retain}
        if method == "PUT":
            self._n += 1
            vid = f"vid-{self._n}"
            self.objects.setdefault((bucket, key), []).append(
                {"vid": vid, "body": bytes(body), "marker": False})
            return 200, {"x-amz-version-id": vid, **ret}, b""
        if method == "GET" and "versions" in query:
            prefix = query.get("prefix", "")
            rows = []
            for (b, k), versions in sorted(self.objects.items()):
                if b != bucket or not k.startswith(prefix):
                    continue
                for v in versions:
                    tag = "DeleteMarker" if v["marker"] else "Version"
                    rows.append(f"<{tag}><Key>{k}</Key>"
                                f"<VersionId>{v['vid']}</VersionId>"
                                f"</{tag}>")
            xml = ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                   "<ListVersionsResult "
                   "xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
                   + "".join(rows) +
                   "<IsTruncated>false</IsTruncated>"
                   "</ListVersionsResult>")
            return 200, {}, xml.encode()
        if method == "GET" and "retention" in query:
            xml = ("<ObjectRetention "
                   "xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
                   f"<Mode>{self.mode}</Mode>"
                   f"<RetainUntilDate>{self.retain}</RetainUntilDate>"
                   "</ObjectRetention>")
            return 200, {}, xml.encode()
        if method == "GET":
            for v in self.objects.get((bucket, key), []):
                if v["vid"] == query.get("versionId") and not v["marker"]:
                    return 200, ret, v["body"]
            return 404, {}, b"<Error/>"
        return 405, {}, b""


class B2TransportTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.cred = cred_file(self.dir.name)
        self.s3 = MockS3()
        self.t = B2AuthorityTransport(
            "defiaudit-sentinel-checkpoints", self.cred,
            opener=self.s3, clock=lambda: NOW)

    def tearDown(self):
        self.dir.cleanup()

    def test_put_signing_md5_and_version_pin(self):
        out = self.t.put("checkpoint/0001.json", b'{"a":1}')
        self.assertEqual(out["version_id"], "vid-1")
        self.assertEqual(out["retention_mode"], "COMPLIANCE")
        self.assertGreater(out["retain_until"], NOW.timestamp() + 300*86400)
        method, url, headers, body = self.s3.requests[-1]
        self.assertEqual(method, "PUT")
        self.assertEqual(headers["content-md5"], base64.b64encode(
            hashlib.md5(body).digest()).decode())
        auth = headers["authorization"]
        self.assertTrue(auth.startswith("AWS4-HMAC-SHA256 Credential="
                                        "005testkeyid/20261219/"
                                        "us-east-005/s3/aws4_request"))
        self.assertIn("SignedHeaders=content-length;content-md5;"
                      "content-type;host;x-amz-content-sha256;x-amz-date",
                      auth)
        self.assertIn("Signature=", auth)
        self.assertNotIn(SECRET, auth)
        self.assertNotIn(SECRET, repr(self.t))
        got = self.t.get("checkpoint/0001.json", "vid-1")
        self.assertEqual(got["body"], b'{"a":1}')
        # exact version only: wrong version fails, never latest
        with self.assertRaises(B2TransportError):
            self.t.get("checkpoint/0001.json", "vid-999")

    def test_retention_fallback_and_parse(self):
        s3 = MockS3(retention_headers=False)
        t = B2AuthorityTransport("defiaudit-sentinel-witness", self.cred,
                                 opener=s3, clock=lambda: NOW)
        out = t.put("checkpoint/0001.json", b"x")
        self.assertEqual(out["retention_mode"], "COMPLIANCE")
        self.assertTrue(any("retention=" in r[1] for r in s3.requests))

    def test_duplicate_and_marker_visible_in_inventory(self):
        self.t.put("checkpoint/0001.json", b"a")
        self.t.put("checkpoint/0001.json", b"b")  # rogue second version
        versions = self.t.list_versions("checkpoint/0001.json")
        self.assertEqual(len(versions), 2)
        self.s3.objects[("defiaudit-sentinel-checkpoints",
                         "checkpoint/0002.json")] = [
            {"vid": "m1", "body": b"", "marker": True}]
        listed = self.t.list_prefix("checkpoint/")
        self.assertTrue(any(e["is_delete_marker"] for e in listed))

    def test_bucket_allowlist_and_no_delete_api(self):
        for bucket in ("some-other-bucket", "", "defiaudit-lbs-anchors"):
            with self.assertRaises(B2TransportError) as cm:
                B2AuthorityTransport(bucket, self.cred, opener=self.s3)
            self.assertEqual(cm.exception.code, "BUCKET_NOT_ALLOWED")
        for name in ("delete", "delete_object", "delete_version",
                     "remove", "put_retention", "bypass_governance"):
            self.assertFalse(hasattr(self.t, name), name)
        self.assertEqual(len(ALLOWED_BUCKETS), 3)

    def test_credential_file_refusals(self):
        loose = cred_file(self.dir.name, mode=0o644, name="loose.json")
        with self.assertRaises(B2TransportError) as cm:
            B2AuthorityTransport("defiaudit-sentinel-audit", loose,
                                 opener=self.s3)
        self.assertEqual(cm.exception.code, "CREDENTIAL_FILE_UNSAFE")
        link = os.path.join(self.dir.name, "link.json")
        os.symlink(self.cred, link)
        with self.assertRaises(B2TransportError):
            B2AuthorityTransport("defiaudit-sentinel-audit", link,
                                 opener=self.s3)
        with self.assertRaises(B2TransportError):
            B2AuthorityTransport("defiaudit-sentinel-audit",
                                 "/nonexistent/cred.json", opener=self.s3)
        bad = cred_file(self.dir.name, payload={"nope": 1},
                        name="bad.json")
        with self.assertRaises(B2TransportError) as cm:
            B2AuthorityTransport("defiaudit-sentinel-audit", bad,
                                 opener=self.s3)
        self.assertNotIn(SECRET, str(cm.exception))
        # alternate field names accepted
        alt = cred_file(self.dir.name, name="alt.json", payload={
            "access_key_id": "id2", "secret_access_key": SECRET})
        B2AuthorityTransport("defiaudit-sentinel-audit", alt,
                             opener=self.s3)

    def test_http_error_secret_free_and_key_validation(self):
        s3 = MockS3(fail_status=403)
        t = B2AuthorityTransport("defiaudit-sentinel-audit", self.cred,
                                 opener=s3, clock=lambda: NOW)
        with self.assertRaises(B2TransportError) as cm:
            t.put("checkpoint/0001.json", b"x")
        self.assertIn("403", str(cm.exception))
        self.assertNotIn("secret-echo", str(cm.exception))
        with self.assertRaises(B2TransportError):
            self.t.put("../escape", b"x")

    def test_anchor_client_over_mock_b2_full(self):
        # All 3 authorities on one mock S3 (separate buckets), real
        # AnchorClient publish + idempotent republish, no duplicates.
        paths = {name: cred_file(self.dir.name, name=f"{name}.json")
                 for name in ("checkpoint", "witness", "audit")}
        transports = build_b03_transports(paths, opener=self.s3)
        svc = PaymentService(os.path.join(self.dir.name, "s.db"))
        try:
            sid = svc.create_intent(ACCOUNT, ACCOUNT, AMOUNT, "trial")
            svc.preflight_and_reserve(sid, two())
            client = AnchorClient(transports,
                                  clock=lambda: NOW.timestamp())
            cp, pins = anchor_current_snapshot(
                svc.conn, client, "ledger-1",
                clock=lambda: NOW.timestamp())
            self.assertEqual(set(pins), {"checkpoint", "witness", "audit"})
            puts = [r for r in self.s3.requests if r[0] == "PUT"]
            self.assertEqual(len(puts), 3)
            cp2, pins2 = anchor_current_snapshot(
                svc.conn, client, "ledger-1",
                clock=lambda: NOW.timestamp())
            self.assertEqual(cp, cp2)
            self.assertEqual(len([r for r in self.s3.requests
                                  if r[0] == "PUT"]), 3)
        finally:
            svc.close()

    def test_build_transports_requires_all_three(self):
        with self.assertRaises(B2TransportError):
            build_b03_transports({"checkpoint": self.cred},
                                 opener=self.s3)


if __name__ == "__main__":
    unittest.main()
