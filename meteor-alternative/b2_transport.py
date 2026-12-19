"""Live Backblaze B2 authority transport for b03_anchor (stdlib only).

Implements the AnchorClient transport interface against B2's
S3-compatible API with SigV4 signing:

    put(key, body) -> {"version_id", "retention_mode", "retain_until"}
    get(key, version_id) -> {"body", "retention_mode", "retain_until"}
    list_versions(key) -> [{"version_id", "is_delete_marker"}]
    list_prefix(prefix) -> [{"key", "version_id", "is_delete_marker"}]

Safety properties:
- Endpoint pinned to https://s3.us-east-005.backblazeb2.com (path
  style). No other host is ever contacted; redirects are refused.
- Bucket allowlist: only the three Sentinel B03 buckets. Any other
  bucket is refused at construction, before any credential is read.
- Credentials only from a protected file (regular file, not a
  symlink, owned by the effective user, mode 0600 or stricter, size
  capped). Values are never logged, repr'd, or put in exceptions.
- Content-MD5 is sent on every PUT: B2 Object Lock rejects PUTs
  without it (learned live 2026-12-13, HTTP 400 InvalidRequest).
- Exact-version reads only. This module never reads "latest".
- There is deliberately NO delete method of any kind. The
  least-privilege keys also lack deleteFiles/bypassGovernance, but
  the client does not even offer the operation.
- Retention is read back (PUT response headers, else
  GetObjectRetention) and returned for AnchorClient to validate
  against COMPLIANCE/365d policy. Missing retention = error,
  fail-closed.

The HTTP opener is injectable for mocked tests; the default opener
uses urllib with redirects disabled, a timeout, and a response cap.
No live call is made by importing this module.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import stat
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

ENDPOINT_HOST = "s3.us-east-005.backblazeb2.com"
REGION = "us-east-005"
SERVICE = "s3"
ALLOWED_BUCKETS = frozenset({
    "defiaudit-sentinel-checkpoints",
    "defiaudit-sentinel-witness",
    "defiaudit-sentinel-audit",
})
AUTHORITY_BUCKETS = {
    "checkpoint": "defiaudit-sentinel-checkpoints",
    "witness": "defiaudit-sentinel-witness",
    "audit": "defiaudit-sentinel-audit",
}
MAX_CRED_BYTES = 16_384
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_LIST_PAGES = 100
DEFAULT_TIMEOUT = 30
_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")
_S3_NS = "{http://s3.amazonaws.com/doc/2006-03-01/}"


class B2TransportError(Exception):
    """Typed, secret-free transport failure (fail-closed upstream)."""

    def __init__(self, code, message=""):
        super().__init__(message or code)
        self.code = code


def _load_credentials(path):
    """Load {key_id, secret} from a protected JSON file.

    Accepted shapes (server-side records vary): top-level
    keyID/keyId/key_id/access_key_id + applicationKey/secret/
    secret_access_key, optionally nested one level under a dict
    value. Anything else is refused."""
    if not path or not isinstance(path, str):
        raise B2TransportError("CREDENTIAL_PATH_MISSING",
                               "credential file path not configured")
    try:
        st = os.lstat(path)
    except OSError:
        raise B2TransportError("CREDENTIAL_FILE_UNREADABLE",
                               "credential file not accessible") from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise B2TransportError("CREDENTIAL_FILE_UNSAFE",
                               "credential path must be a regular file, "
                               "not a symlink")
    if st.st_uid != os.geteuid():
        raise B2TransportError("CREDENTIAL_FILE_UNSAFE",
                               "credential file must be owned by the "
                               "service user")
    if st.st_mode & 0o077:
        raise B2TransportError(
            "CREDENTIAL_FILE_UNSAFE",
            "credential file permissions must be 0600 or stricter")
    if st.st_size > MAX_CRED_BYTES:
        raise B2TransportError("CREDENTIAL_FILE_UNSAFE",
                               "credential file too large")
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_CRED_BYTES + 1)
        data = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise B2TransportError("CREDENTIAL_FILE_INVALID",
                               "credential file is not valid JSON") from None
    candidates = [data]
    if isinstance(data, dict):
        candidates += [v for v in data.values() if isinstance(v, dict)]
    id_keys = ("keyID", "keyId", "key_id", "access_key_id", "accessKeyId")
    secret_keys = ("applicationKey", "secret", "secret_access_key",
                   "secretAccessKey", "application_key")
    for cand in candidates:
        if not isinstance(cand, dict):
            continue
        key_id = next((cand[k] for k in id_keys
                       if isinstance(cand.get(k), str) and cand[k]), None)
        secret = next((cand[k] for k in secret_keys
                       if isinstance(cand.get(k), str) and cand[k]), None)
        if key_id and secret:
            return key_id, secret
    raise B2TransportError("CREDENTIAL_FILE_INVALID",
                           "credential file lacks key id / secret fields")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # redirects refused: endpoint is pinned


def _default_opener(method, url, headers, body, timeout):
    req = urllib.request.Request(url, data=body, headers=headers,
                                 method=method)
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as resp:
            data = resp.read(MAX_RESPONSE_BYTES + 1)
            return resp.status, {k.lower(): v for k, v in
                                 resp.headers.items()}, data
    except urllib.error.HTTPError as exc:
        data = exc.read(MAX_RESPONSE_BYTES + 1)
        return exc.code, {k.lower(): v for k, v in
                          (exc.headers or {}).items()}, data
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise B2TransportError("B2_UNREACHABLE",
                               "B2 endpoint unreachable") from None


def _parse_retain_until(value):
    """ISO-8601 retain-until -> epoch seconds, or None."""
    if not value or not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


class B2AuthorityTransport:
    """One B03 authority bucket. No delete operation exists."""

    def __init__(self, bucket, credential_path, opener=None,
                 clock=None, timeout=DEFAULT_TIMEOUT):
        if bucket not in ALLOWED_BUCKETS:
            raise B2TransportError(
                "BUCKET_NOT_ALLOWED",
                "bucket is not one of the three Sentinel B03 buckets")
        self.bucket = bucket
        self._key_id, self._secret = _load_credentials(credential_path)
        self._opener = opener or _default_opener
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self.timeout = timeout

    def __repr__(self):
        return (f"B2AuthorityTransport(bucket={self.bucket!r}, "
                "credentials=<redacted>)")

    # -- SigV4 ---------------------------------------------------------
    def _sign(self, method, path, query, headers, body):
        now = self._clock()
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")
        payload_hash = hashlib.sha256(body or b"").hexdigest()
        headers = dict(headers)
        headers["host"] = ENDPOINT_HOST
        headers["x-amz-content-sha256"] = payload_hash
        headers["x-amz-date"] = amz_date
        signed = sorted(headers)
        canonical_headers = "".join(
            f"{k}:{str(headers[k]).strip()}\n" for k in signed)
        canonical_query = "&".join(
            f"{urllib.parse.quote(k, safe='-_.~')}="
            f"{urllib.parse.quote(str(v), safe='-_.~')}"
            for k, v in sorted(query.items()))
        canonical = "\n".join([
            method, path, canonical_query, canonical_headers,
            ";".join(signed), payload_hash])
        scope = f"{date_stamp}/{REGION}/{SERVICE}/aws4_request"
        to_sign = "\n".join([
            "AWS4-HMAC-SHA256", amz_date, scope,
            hashlib.sha256(canonical.encode()).hexdigest()])

        def hmac256(key, msg):
            return hmac.new(key, msg.encode(), hashlib.sha256).digest()

        k = hmac256(("AWS4" + self._secret).encode(), date_stamp)
        k = hmac256(k, REGION)
        k = hmac256(k, SERVICE)
        k = hmac256(k, "aws4_request")
        signature = hmac.new(k, to_sign.encode(),
                             hashlib.sha256).hexdigest()
        headers["authorization"] = (
            f"AWS4-HMAC-SHA256 Credential={self._key_id}/{scope}, "
            f"SignedHeaders={';'.join(signed)}, Signature={signature}")
        return headers

    def _request(self, method, key=None, query=None, body=None,
                 extra_headers=None):
        query = dict(query or {})
        path = "/" + self.bucket
        if key is not None:
            if not _KEY_RE.match(key) or ".." in key.split("/"):
                raise B2TransportError("INVALID_KEY", "unsafe object key")
            path += "/" + "/".join(
                urllib.parse.quote(seg, safe="-_.~")
                for seg in key.split("/"))
        headers = dict(extra_headers or {})
        if body is not None:
            headers.setdefault("content-length", str(len(body)))
        signed = self._sign(method, path, query, headers, body)
        url = f"https://{ENDPOINT_HOST}{path}"
        if query:
            url += "?" + "&".join(
                f"{urllib.parse.quote(k, safe='-_.~')}="
                f"{urllib.parse.quote(str(v), safe='-_.~')}"
                for k, v in sorted(query.items()))
        status, resp_headers, resp_body = self._opener(
            method, url, signed, body, self.timeout)
        if len(resp_body or b"") > MAX_RESPONSE_BYTES:
            raise B2TransportError("B2_RESPONSE_TOO_LARGE",
                                   "B2 response exceeds cap")
        if status >= 300:
            # Body may echo request detail; never propagate it.
            raise B2TransportError(
                "B2_HTTP_ERROR",
                f"B2 {method} failed with HTTP {status}")
        return resp_headers or {}, resp_body or b""

    # -- retention -------------------------------------------------------
    def _retention(self, key, version_id, headers):
        mode = headers.get("x-amz-object-lock-mode")
        until = _parse_retain_until(
            headers.get("x-amz-object-lock-retain-until-date"))
        if mode and until:
            return mode.upper(), until
        # Fall back to GetObjectRetention for the exact version.
        _, body = self._request(
            "GET", key, query={"retention": "", "versionId": version_id})
        try:
            root = ET.fromstring(body)
        except ET.ParseError:
            raise B2TransportError("RETENTION_UNREADABLE",
                                   "retention response malformed") from None
        mode_el = root.find(f"{_S3_NS}Mode")
        until_el = root.find(f"{_S3_NS}RetainUntilDate")
        mode = mode_el.text.strip().upper() \
            if mode_el is not None and mode_el.text else None
        until = _parse_retain_until(
            until_el.text.strip()
            if until_el is not None and until_el.text else None)
        if not mode or not until:
            raise B2TransportError("RETENTION_UNREADABLE",
                                   "retention missing on exact version")
        return mode, until

    # -- AnchorClient transport interface --------------------------------
    def put(self, key, body):
        if not isinstance(body, (bytes, bytearray)) or not body:
            raise B2TransportError("INVALID_BODY", "body must be bytes")
        body = bytes(body)
        headers, _ = self._request(
            "PUT", key, body=body, extra_headers={
                "content-type": "application/json",
                # Required by B2 Object Lock (live-learned 2026-12-13).
                "content-md5": base64.b64encode(
                    hashlib.md5(body).digest()).decode(),
            })
        version_id = headers.get("x-amz-version-id")
        if not version_id:
            raise B2TransportError("VERSION_MISSING",
                                   "PUT returned no version id")
        mode, until = self._retention(key, version_id, headers)
        return {"version_id": version_id, "retention_mode": mode,
                "retain_until": until}

    def get(self, key, version_id):
        if not version_id or not isinstance(version_id, str):
            raise B2TransportError("VERSION_MISSING",
                                   "exact version id required")
        headers, body = self._request(
            "GET", key, query={"versionId": version_id})
        mode, until = self._retention(key, version_id, headers)
        return {"body": body, "retention_mode": mode,
                "retain_until": until}

    def _list_versions(self, prefix):
        entries, query = [], {"versions": "", "prefix": prefix}
        for _ in range(MAX_LIST_PAGES):
            _, body = self._request("GET", query=query)
            try:
                root = ET.fromstring(body)
            except ET.ParseError:
                raise B2TransportError(
                    "INVENTORY_MALFORMED",
                    "version listing malformed") from None
            for tag, is_marker in (("Version", False),
                                   ("DeleteMarker", True)):
                for el in root.findall(f"{_S3_NS}{tag}"):
                    k = el.find(f"{_S3_NS}Key")
                    v = el.find(f"{_S3_NS}VersionId")
                    if k is None or v is None or not k.text or not v.text:
                        raise B2TransportError(
                            "INVENTORY_MALFORMED",
                            "version entry missing key/version")
                    entries.append({
                        "key": k.text, "version_id": v.text,
                        "is_delete_marker": is_marker})
            truncated = root.find(f"{_S3_NS}IsTruncated")
            if truncated is None or (truncated.text or "").lower() != "true":
                return entries
            next_key = root.find(f"{_S3_NS}NextKeyMarker")
            next_ver = root.find(f"{_S3_NS}NextVersionIdMarker")
            if next_key is None or not next_key.text:
                raise B2TransportError("INVENTORY_MALFORMED",
                                       "truncated listing without marker")
            query = {"versions": "", "prefix": prefix,
                     "key-marker": next_key.text,
                     "version-id-marker":
                         next_ver.text if next_ver is not None
                         and next_ver.text else ""}
        raise B2TransportError("INVENTORY_TOO_LARGE",
                               "version listing exceeds page bound")

    def list_versions(self, key):
        if not _KEY_RE.match(key or ""):
            raise B2TransportError("INVALID_KEY", "unsafe object key")
        return [{"version_id": e["version_id"],
                 "is_delete_marker": e["is_delete_marker"]}
                for e in self._list_versions(key) if e["key"] == key]

    def list_prefix(self, prefix):
        if not _KEY_RE.match(prefix or ""):
            raise B2TransportError("INVALID_KEY", "unsafe prefix")
        return self._list_versions(prefix)


def build_b03_transports(credential_paths, opener=None):
    """{authority: transport} from {authority: credential_path}.

    All three authorities are required; any missing/unsafe credential
    file raises before a client exists (fail-closed)."""
    from b03_anchor import AUTHORITIES
    if set(credential_paths or {}) != set(AUTHORITIES):
        raise B2TransportError(
            "CREDENTIAL_PATH_MISSING",
            "checkpoint/witness/audit credential paths all required")
    return {
        name: B2AuthorityTransport(AUTHORITY_BUCKETS[name],
                                   credential_paths[name], opener=opener)
        for name in AUTHORITIES
    }
