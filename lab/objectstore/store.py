"""S3-compatible backup store (mf-minio-01) — lab stand-in for MinIO.

Implements the S3 REST subset used by the backup service:
  PUT  /{bucket}          create bucket
  HEAD /{bucket}          bucket exists check
  PUT  /{bucket}/{key}    store object
  GET  /{bucket}/{key}    retrieve object
  GET  /{bucket}          list objects (simple XML)

Authentication: SigV4 Authorization header is parsed for the access key and
matched against the configured identity list. Signature crypto is NOT
verified — a documented lab simplification (the store sits on an isolated
bridge network reachable only via the VPN-style backup link).

Data root: /data (named volume minio-data).
"""
from __future__ import annotations

import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse

DATA_ROOT = "/data"
IDENTITIES = {
    os.getenv("STORE_USER", "backup-service"): os.getenv("STORE_PASS", "minio_dr_secret_2026"),
}
BUCKET_RE = re.compile(r"^/?([a-z0-9][a-z0-9.\-]{2,62})(?:/(.*))?$")


def _bucket_path(bucket: str) -> str:
    return os.path.join(DATA_ROOT, bucket)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _auth_ok(self) -> bool:
        auth = self.headers.get("Authorization", "")
        m = re.match(r"AWS4-HMAC-SHA256 Credential=([^/]+)/", auth)
        return bool(m and m.group(1) in IDENTITIES)

    def _reply(self, code: int, body: bytes = b"", ctype: str = "application/xml") -> None:
        self.send_response(code)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        self._route()

    def do_GET(self):
        self._route()

    def do_PUT(self):
        self._route()

    def _route(self):
        try:
            if not self._auth_ok():
                self._reply(403, b"<Error><Code>AccessDenied</Code></Error>")
                return
            u = urlparse(self.path)
            m = BUCKET_RE.match(unquote(u.path))
            if not m:
                self._reply(400, b"<Error><Code>InvalidRequest</Code></Error>")
                return
            bucket, key = m.group(1), m.group(2)
            if key is None or key == "":
                self._bucket_op(bucket)
            else:
                self._object_op(bucket, key)
        except Exception as exc:  # never crash the store node
            self._reply(500, f"<Error><Code>InternalError</Code>{exc}</Error>".encode())

    def _bucket_op(self, bucket: str) -> None:
        bp = _bucket_path(bucket)
        if self.command == "HEAD":
            self._reply(200 if os.path.isdir(bp) else 404)
        elif self.command == "PUT":
            os.makedirs(bp, exist_ok=True)
            self._reply(200)
        else:  # GET → listing
            if not os.path.isdir(bp):
                self._reply(404, b"<Error><Code>NoSuchBucket</Code></Error>")
                return
            entries = []
            for root, _dirs, files in os.walk(bp):
                for f in files:
                    full = os.path.join(root, f)
                    rel = os.path.relpath(full, bp)
                    entries.append(
                        f"<Contents><Key>{rel}</Key>"
                        f"<Size>{os.path.getsize(full)}</Size></Contents>"
                    )
            xml = (f'<?xml version="1.0"?><ListBucketResult><Name>{bucket}</Name>'
                   + "".join(entries) + "</ListBucketResult>").encode()
            self._reply(200, xml)

    def _object_op(self, bucket: str, key: str) -> None:
        bp = _bucket_path(bucket)
        if not os.path.isdir(bp):
            self._reply(404, b"<Error><Code>NoSuchBucket</Code></Error>")
            return
        obj = os.path.join(bp, key)
        os.makedirs(os.path.dirname(obj) or bp, exist_ok=True)
        if self.command == "PUT":
            length = int(self.headers.get("content-length", 0))
            with open(obj, "wb") as fh:
                remaining = length
                while remaining > 0:
                    chunk = self.rfile.read(min(remaining, 1 << 16))
                    if not chunk:
                        break
                    fh.write(chunk)
                    remaining -= len(chunk)
            etag = f'"{time.time()}"'
            self.send_response(200)
            self.send_header("ETag", etag)
            self.send_header("content-length", "0")
            self.end_headers()
        elif self.command == "GET":
            if not os.path.isfile(obj):
                self._reply(404, b"<Error><Code>NoSuchKey</Code></Error>")
                return
            with open(obj, "rb") as fh:
                self._reply(200, fh.read(), ctype="application/octet-stream")
        else:
            self._reply(405, b"<Error><Code>MethodNotAllowed</Code></Error>")

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    os.makedirs(DATA_ROOT, exist_ok=True)
    ThreadingHTTPServer(("0.0.0.0", 9000), Handler).serve_forever()
