"""A minimal, read-only Postgres client, so checks work without psql installed.

It can do one thing: log in, run one of the fixed catalog queries inside
`BEGIN READ ONLY ... ROLLBACK`, and return the rows. Only `Runner.pg_query`
calls it, and the runner allows only the queries in `runner.PG_QUERIES`.

Supports SCRAM-SHA-256 (the modern default), md5 and, over TLS only,
cleartext passwords. TLS follows libpq's sslmode semantics:
  - disable:     no TLS
  - prefer:      encrypt when offered, without certificate verification
  - require:     require TLS, without certificate verification
  - verify-ca:   require TLS and verify the server certificate against system CAs
  - verify-full: verify-ca plus verify server hostname
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import socket
import ssl
import struct

PROTOCOL_V3 = 196608
SSL_REQUEST = 80877103


class PgError(Exception):
    pass


def describe(exc: Exception) -> str:
    """A plain sentence for a connection failure."""
    if isinstance(exc, socket.gaierror):
        return "this machine can't resolve that host name (it may be IPv6-only or private)"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "timed out"
    if isinstance(exc, ConnectionRefusedError):
        return "connection refused"
    return str(exc) or type(exc).__name__


def read_only_sql(query: str) -> str:
    """Whatever the query is, the transaction around it can't write."""
    return f"BEGIN READ ONLY; {query}; ROLLBACK"


def _tls_context(sslmode: str) -> ssl.SSLContext:
    # python.org macOS builds ship without trusted root certs; use system roots if present.
    cafile = "/etc/ssl/cert.pem" if os.path.exists("/etc/ssl/cert.pem") else None
    context = ssl.create_default_context(cafile=cafile)
    if sslmode == "verify-full":
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
    elif sslmode == "verify-ca":
        context.check_hostname = False
        context.verify_mode = ssl.CERT_REQUIRED
    else:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def scram_client_final(password: str, client_nonce: str, client_first_bare: str,
                       server_first: str) -> tuple[str, bytes]:
    """RFC 5802 / 7677. Returns (client-final message, expected server signature)."""
    try:
        attrs = dict(part.split("=", 1) for part in server_first.split(",") if "=" in part)
        nonce = attrs["r"]
        salt = base64.b64decode(attrs["s"])
        iterations = int(attrs["i"])
    except (KeyError, ValueError, binascii.Error) as exc:
        raise PgError("malformed SCRAM server challenge") from exc
    if not nonce.startswith(client_nonce):
        raise PgError("server nonce does not extend ours")
    salted = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
    stored_key = hashlib.sha256(client_key).digest()
    without_proof = f"c=biws,r={nonce}"
    auth_message = f"{client_first_bare},{server_first},{without_proof}".encode()
    signature = hmac.new(stored_key, auth_message, hashlib.sha256).digest()
    proof = bytes(a ^ b for a, b in zip(client_key, signature))
    server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()
    server_signature = hmac.new(server_key, auth_message, hashlib.sha256).digest()
    return f"{without_proof},p={base64.b64encode(proof).decode()}", server_signature


class _Conn:
    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock

    def send(self, kind: bytes, payload: bytes) -> None:
        self.sock.sendall(kind + struct.pack("!I", len(payload) + 4) + payload)

    def recv_exact(self, n: int) -> bytes:
        data = b""
        while len(data) < n:
            chunk = self.sock.recv(n - len(data))
            if not chunk:
                raise PgError("connection closed by server")
            data += chunk
        return data

    def message(self) -> tuple[bytes, bytes]:
        kind = self.recv_exact(1)
        (length,) = struct.unpack("!I", self.recv_exact(4))
        return kind, self.recv_exact(length - 4)


def _error_text(payload: bytes) -> str:
    fields = {}
    for part in payload.split(b"\0"):
        if part:
            fields[chr(part[0])] = part[1:].decode("utf-8", "replace")
    return fields.get("M", "server error")


def query(host: str, port: int, user: str, password: str, database: str, sql: str,
          sslmode: str = "prefer", options: str = "",
          timeout: float = 8.0) -> list[list[str | None]]:
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        tls = False
        if sslmode != "disable":
            sock.sendall(struct.pack("!II", 8, SSL_REQUEST))
            answer = sock.recv(1)
            if answer == b"S":
                context = _tls_context(sslmode)
                sock = context.wrap_socket(sock, server_hostname=host)
                tls = True
            elif sslmode in ("require", "verify-ca", "verify-full"):
                raise PgError("server does not offer TLS but the URL requires it")
        conn = _Conn(sock)
        params = {"user": user, "database": database, "application_name": "offleash",
                  "client_encoding": "UTF8"}
        if options:
            params["options"] = options
        body = struct.pack("!I", PROTOCOL_V3) + b"".join(
            k.encode() + b"\0" + v.encode() + b"\0" for k, v in params.items()) + b"\0"
        sock.sendall(struct.pack("!I", len(body) + 4) + body)
        _authenticate(conn, user, password, tls)
        conn.send(b"Q", read_only_sql(sql).encode() + b"\0")
        rows: list[list[str | None]] = []
        error = None
        while True:
            kind, payload = conn.message()
            if kind == b"D":
                rows.append(_row(payload))
            elif kind == b"E":
                error = _error_text(payload)
            elif kind == b"Z":
                break
        try:
            conn.send(b"X", b"")
        except OSError:
            pass
        if error:
            raise PgError(error)
        return rows
    finally:
        sock.close()


def _row(payload: bytes) -> list[str | None]:
    (count,) = struct.unpack("!H", payload[:2])
    offset, out = 2, []
    for _ in range(count):
        (length,) = struct.unpack("!i", payload[offset:offset + 4])
        offset += 4
        if length == -1:
            out.append(None)
        else:
            out.append(payload[offset:offset + length].decode("utf-8", "replace"))
            offset += length
    return out


def _authenticate(conn: _Conn, user: str, password: str, tls: bool) -> None:
    client_nonce = base64.b64encode(os.urandom(18)).decode()
    client_first_bare = f"n=,r={client_nonce}"
    expected_server_signature = b""
    while True:
        kind, payload = conn.message()
        if kind == b"E":
            raise PgError(_error_text(payload))
        if kind == b"Z":
            return
        if kind != b"R":
            continue  # ParameterStatus, BackendKeyData, notices
        (code,) = struct.unpack("!I", payload[:4])
        if code == 0:
            continue  # authenticated; keep reading until ReadyForQuery
        if code == 3:
            if not tls:
                raise PgError("server asked for a cleartext password without TLS; refused")
            conn.send(b"p", password.encode() + b"\0")
        elif code == 5:
            salt = payload[4:8]
            inner = hashlib.md5((password + user).encode()).hexdigest()
            outer = hashlib.md5(inner.encode() + salt).hexdigest()
            conn.send(b"p", b"md5" + outer.encode() + b"\0")
        elif code == 10:
            mechanisms = [m for m in payload[4:].split(b"\0") if m]
            if b"SCRAM-SHA-256" not in mechanisms:
                raise PgError("no supported login method offered")
            first = f"n,,{client_first_bare}".encode()
            conn.send(b"p", b"SCRAM-SHA-256\0" + struct.pack("!I", len(first)) + first)
        elif code == 11:
            final, expected_server_signature = scram_client_final(
                password, client_nonce, client_first_bare, payload[4:].decode("utf-8", "replace"))
            conn.send(b"p", final.encode())
        elif code == 12:
            attrs = dict(p.split("=", 1) for p in payload[4:].decode("utf-8", "replace").split(",")
                         if "=" in p)
            try:
                got_sig = base64.b64decode(attrs.get("v", ""))
            except (ValueError, binascii.Error) as exc:
                raise PgError("malformed SCRAM server final") from exc
            if not hmac.compare_digest(got_sig, expected_server_signature):
                raise PgError("server failed SCRAM verification")
        else:
            raise PgError(f"unsupported login method ({code})")
