#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Passive, LAN-only, backup-only receiver. No PS5 client and no restore route."""
import datetime
import hashlib
import hmac
import json
import os
import re
import tempfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

MAX_BYTES = 512 * 1024 * 1024
MAX_MANIFEST = 512 * 512
MAX_FILES = 512
USERS = {}
HEX = re.compile(r'[0-9a-f]{64}\Z')
TITLE = re.compile(r'PPSA[0-9]{5}\Z')
NAME = re.compile(r'sdimg_[a-zA-Z0-9_.-]{1,249}\Z')


def digest_file(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix='.pending-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(obj, f, sort_keys=True, indent=2)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
        sync_dir(path.parent)
    finally:
        Path(temp).unlink(missing_ok=True)


class Server(HTTPServer):
    allow_reuse_address = True

    def __init__(self, addr, root, token):
        self.root = Path(root)
        self.blobs = self.root / 'blobs'
        self.blobs.mkdir(parents=True, exist_ok=True)
        self.token = token
        if not HEX.fullmatch(token):
            raise ValueError('Invalid receiver token')
        super().__init__(addr, Handler)

    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(12)
        return sock, addr


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version = 'SaveProbeNAS/0.4'

    def reply(self, status, message=''):
        body = (message + '\n').encode() if message else b''
        self.send_response(status)
        self.send_header('Content-Type', 'text/plain; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.close_connection = True
        if self.command != 'HEAD' and body:
            self.wfile.write(body)

    def authorized(self):
        expected = 'Bearer ' + self.server.token
        actual = self.headers.get('Authorization', '')
        if not hmac.compare_digest(actual.encode(), expected.encode()):
            self.reply(401, 'Unauthorized')
            return False
        return True

    def length(self, maximum):
        values = self.headers.get_all('Content-Length') or []
        if self.headers.get('Transfer-Encoding') or len(values) != 1 or not re.fullmatch(r'[0-9]{1,10}', values[0]):
            raise ValueError('Content-Length required')
        n = int(values[0])
        if n > maximum:
            raise ValueError('Request too large')
        return n

    def blob_hash(self):
        prefix = '/v1/blob/'
        if not self.path.startswith(prefix):
            return None
        value = self.path[len(prefix):]
        return value if HEX.fullmatch(value) else None

    def do_GET(self):
        if self.path == '/health':
            self.reply(200, 'SAVEPROBE RECEIVER READY')
        else:
            self.reply(404)

    def do_HEAD(self):
        if not self.authorized():
            return
        value = self.blob_hash()
        if not value:
            self.reply(404)
            return
        self.reply(200 if (self.server.blobs / value).is_file() else 404)

    def do_PUT(self):
        if not self.authorized():
            return
        value = self.blob_hash()
        if not value:
            self.reply(404)
            return
        try:
            size = self.length(MAX_BYTES)
        except ValueError as exc:
            self.reply(400, str(exc))
            return
        temp = None
        try:
            fd, temp = tempfile.mkstemp(prefix='.upload-', dir=self.server.blobs)
            remaining = size
            digest = hashlib.sha256()
            with os.fdopen(fd, 'wb') as f:
                while remaining:
                    block = self.rfile.read(min(remaining, 256 * 1024))
                    if not block:
                        raise ValueError('Incomplete upload')
                    f.write(block)
                    digest.update(block)
                    remaining -= len(block)
                if digest.hexdigest() != value:
                    raise ValueError('SHA-256 mismatch')
                f.flush()
                os.fsync(f.fileno())
            path = self.server.blobs / value
            if path.exists():
                if path.stat().st_size != size or digest_file(path) != value:
                    raise ValueError('Existing blob damaged; manual review required')
                self.reply(200, 'Already stored')
                return
            os.replace(temp, path)
            temp = None
            sync_dir(self.server.blobs)
            print('BLOB VERIFIED', value, size, flush=True)
            self.reply(201, 'Stored')
        except (ValueError, OSError) as exc:
            print('UPLOAD REJECTED', str(exc), flush=True)
            try:
                self.reply(400 if isinstance(exc, ValueError) else 503, 'Upload not committed')
            except OSError:
                pass
        finally:
            if temp:
                Path(temp).unlink(missing_ok=True)

    def do_POST(self):
        if not self.authorized():
            return
        if self.path != '/v1/snapshot':
            self.reply(404)
            return
        try:
            n = self.length(MAX_MANIFEST)
            body = self.rfile.read(n)
            if len(body) != n:
                raise ValueError('Incomplete manifest')
            obj = json.loads(body)
            if not isinstance(obj, dict) or set(obj) != {'console', 'uid', 'title', 'files'}:
                raise ValueError('Invalid manifest')
            console, uid, title, files = (obj[k] for k in ('console', 'uid', 'title', 'files'))
            if not all(isinstance(s, str) for s in (console, uid, title)) or USERS.get(console) != uid or not TITLE.fullmatch(title):
                raise ValueError('Unexpected console/user/title')
            if not isinstance(files, list) or not 1 <= len(files) <= MAX_FILES:
                raise ValueError('Invalid file count')
            total = 0
            names = set()
            verified = set()
            for f in files:
                if not isinstance(f, dict) or set(f) != {'name', 'bytes', 'sha256'}:
                    raise ValueError('Invalid entry')
                name, size, sha = (f[k] for k in ('name', 'bytes', 'sha256'))
                if not isinstance(name, str) or not NAME.fullmatch(name) or name in names or type(size) is not int or size < 0 or not isinstance(sha, str) or not HEX.fullmatch(sha):
                    raise ValueError('Invalid name, size or digest')
                names.add(name)
                total += size
                if total > MAX_BYTES:
                    raise ValueError('Snapshot too large')
                p = self.server.blobs / sha
                if not p.is_file() or p.stat().st_size != size:
                    raise ValueError('Blob missing or wrong size')
                if sha not in verified and digest_file(p) != sha:
                    raise ValueError('Blob checksum mismatch')
                verified.add(sha)
            obj['files'].sort(key=lambda f: f['name'])
            canonical = json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()
            snapshot_id = hashlib.sha256(canonical).hexdigest()
            path = self.server.root / 'snapshots' / title / console / (snapshot_id + '.json')
            if path.exists():
                existing = json.loads(path.read_text())
                if existing.get('snapshot_id') != snapshot_id or existing.get('snapshot') != obj:
                    raise ValueError('Existing manifest damaged')
                self.reply(200, snapshot_id)
                return
            record = {'schema_version': 1, 'snapshot_id': snapshot_id, 'created_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'snapshot': obj}
            atomic_json(path, record)
            print('SNAPSHOT COMMITTED', title, console, len(files), total, snapshot_id, flush=True)
            self.reply(201, snapshot_id)
        except (ValueError, TypeError, KeyError, OSError) as exc:
            print('SNAPSHOT REJECTED', str(exc), flush=True)
            try:
                self.reply(400 if not isinstance(exc, OSError) else 503, 'Snapshot not committed')
            except OSError:
                pass

    def log_message(self, fmt, *args):
        # Do not log request headers or credentials.
        pass


if __name__ == '__main__':
    root = Path('/store')
    token = (root / 'token').read_text().strip()
    print('SaveProbe 0.4 backup receiver: no import routes, no polling', flush=True)
    Server(('0.0.0.0', 8794), root, token).serve_forever()
