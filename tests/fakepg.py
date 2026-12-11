"""A tiny fake Postgres server: md5 or trust login, records every query."""

from __future__ import annotations

import hashlib
import socket
import struct
import threading


def _msg(kind: bytes, payload: bytes = b"") -> bytes:
    return kind + struct.pack("!I", len(payload) + 4) + payload


def _row(values: list[str]) -> bytes:
    body = struct.pack("!H", len(values))
    for v in values:
        raw = v.encode()
        body += struct.pack("!i", len(raw)) + raw
    return _msg(b"D", body)


class FakePostgres:
    def __init__(self, answers: dict[str, list[list[str]]], password: str | None = None,
                 error: str | None = None, cleartext: bool = False) -> None:
        self.answers, self.password, self.error = answers, password, error
        self.cleartext = cleartext
        self.received_password: bytes | None = None
        self.queries: list[str] = []
        self.startup: dict[str, str] = {}
        self.login_ok: bool | None = None
        self._server = socket.socket()
        self._server.bind(("127.0.0.1", 0))
        self._server.listen(8)
        self.port = self._server.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def close(self) -> None:
        self._server.close()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self._server.accept()
            except OSError:
                return
            try:
                self._session(conn)
            except (OSError, struct.error):
                pass
            finally:
                conn.close()

    def _recv(self, conn: socket.socket, n: int) -> bytes:
        data = b""
        while len(data) < n:
            chunk = conn.recv(n - len(data))
            if not chunk:
                raise OSError("closed")
            data += chunk
        return data

    def _session(self, conn: socket.socket) -> None:
        (length,) = struct.unpack("!I", self._recv(conn, 4))
        body = self._recv(conn, length - 4)
        if struct.unpack("!I", body[:4])[0] == 80877103:  # SSLRequest
            conn.sendall(b"N")
            (length,) = struct.unpack("!I", self._recv(conn, 4))
            body = self._recv(conn, length - 4)
        parts = body[4:].split(b"\0")
        self.startup = {parts[i].decode(): parts[i + 1].decode()
                        for i in range(0, len(parts) - 1, 2) if parts[i]}
        if self.cleartext:
            conn.sendall(_msg(b"R", struct.pack("!I", 3)))
            conn.settimeout(2)
            try:
                self._recv(conn, 1)
                (length,) = struct.unpack("!I", self._recv(conn, 4))
                self.received_password = self._recv(conn, length - 4)
            except OSError:
                pass
            return
        if self.password is not None:
            salt = b"\x01\x02\x03\x04"
            conn.sendall(_msg(b"R", struct.pack("!I", 5) + salt))
            kind = self._recv(conn, 1)
            (length,) = struct.unpack("!I", self._recv(conn, 4))
            sent = self._recv(conn, length - 4).rstrip(b"\0").decode()
            inner = hashlib.md5((self.password + self.startup["user"]).encode()).hexdigest()
            expected = "md5" + hashlib.md5(inner.encode() + salt).hexdigest()
            self.login_ok = kind == b"p" and sent == expected
            if not self.login_ok:
                conn.sendall(_msg(b"E", b"SFATAL\0Mpassword authentication failed\0\0"))
                return
        conn.sendall(_msg(b"R", struct.pack("!I", 0)) + _msg(b"Z", b"I"))
        while True:
            kind = self._recv(conn, 1)
            (length,) = struct.unpack("!I", self._recv(conn, 4))
            payload = self._recv(conn, length - 4)
            if kind == b"X":
                return
            sql = payload.rstrip(b"\0").decode()
            self.queries.append(sql)
            out = b""
            if self.error:
                out += _msg(b"E", b"SERROR\0M" + self.error.encode() + b"\0\0")
            else:
                for needle, rows in self.answers.items():
                    if needle in sql:
                        out += b"".join(_row(r) for r in rows)
                        break
                out += _msg(b"C", b"SELECT\0")
            conn.sendall(out + _msg(b"Z", b"I"))
