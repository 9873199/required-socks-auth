"""In-memory fake SOCKS5 byte streams and handshake frame helpers.

The fakes let tests drive the real handshake code with scripted server
replies while recording every byte the client writes. No real proxy or
network account is involved.
"""

from __future__ import annotations

from dataclasses import dataclass

import anyio

from python_socks._abc import AsyncSocketStream, SyncSocketStream
from python_socks._errors import IncompleteReadError
from python_socks._protocols.socks5 import (
    AUTH_VERSION,
    SOCKS_VER,
)

# Wire fixtures -----------------------------------------------------------

GREETING_STRICT = bytes([SOCKS_VER, 0x01, 0x02])
GREETING_LEGACY_CREDS = bytes([SOCKS_VER, 0x02, 0x00, 0x02])
GREETING_LEGACY_NO_CREDS = bytes([SOCKS_VER, 0x01, 0x00])

METHOD_REPLY_NO_AUTH = b"\x05\x00"
METHOD_REPLY_USERNAME_PASSWORD = b"\x05\x02"
METHOD_REPLY_GSSAPI = b"\x05\x01"
METHOD_REPLY_NO_ACCEPTABLE = b"\x05\xff"
METHOD_REPLY_BAD_VERSION = b"\x04\x02"
METHOD_REPLY_UNKNOWN_METHOD = b"\x05\x03"

AUTH_REPLY_GRANTED = b"\x01\x00"
AUTH_REPLY_FAILURE = b"\x01\x01"
AUTH_REPLY_BAD_VERSION = b"\x02\x00"

CONNECT_REPLY_IPV4 = bytes(
    [
        SOCKS_VER,
        0x00,  # succeeded
        0x00,  # reserved
        0x01,  # IPv4
        127,
        0,
        0,
        1,
        0,
        80,
    ]
)


# Fake streams ------------------------------------------------------------


class ScriptedSyncStream(SyncSocketStream):
    """Stand-in for ``SyncSocketStream`` backed by a scripted reply buffer."""

    def __init__(self, reply: bytes = b"") -> None:
        self._incoming = bytearray(reply)
        self.written: list[bytes] = []
        self.close_count = 0

    def write(self, data: bytes) -> None:
        self.written.append(bytes(data))

    def read(self, max_bytes: int = 65536) -> bytes:  # type: ignore[override]
        if not self._incoming:
            return b""
        chunk = bytes(self._incoming[:max_bytes])
        del self._incoming[:max_bytes]
        return chunk

    def read_exactly(self, n: int) -> bytes:
        if len(self._incoming) < n:
            raise IncompleteReadError("Connection closed unexpectedly")
        chunk = bytes(self._incoming[:n])
        del self._incoming[:n]
        return chunk

    def close(self) -> None:
        self.close_count += 1


class ScriptedAsyncStream(AsyncSocketStream):
    """Async counterpart of :class:`ScriptedSyncStream`."""

    def __init__(self, reply: bytes = b"") -> None:
        self._incoming = bytearray(reply)
        self.written: list[bytes] = []
        self.close_count = 0

    async def write(self, data: bytes) -> None:
        self.written.append(bytes(data))

    async def read(self, max_bytes: int = 65536) -> bytes:  # type: ignore[override]
        if not self._incoming:
            return b""
        chunk = bytes(self._incoming[:max_bytes])
        del self._incoming[:max_bytes]
        return chunk

    async def read_exactly(self, n: int) -> bytes:
        if len(self._incoming) < n:
            raise IncompleteReadError("Connection closed unexpectedly")
        chunk = bytes(self._incoming[:n])
        del self._incoming[:n]
        return chunk

    async def close(self) -> None:
        self.close_count += 1


class ScriptedAnyioStream:
    """Fake ``anyio.abc.SocketStream`` with scripted inbound bytes."""

    def __init__(self, reply: bytes = b"") -> None:
        self._incoming = bytearray(reply)
        self.sent: list[bytes] = []
        self.aclose_count = 0

    async def send(self, item: bytes) -> None:
        self.sent.append(bytes(item))

    async def receive(self, max_bytes: int = 65536) -> bytes:
        if not self._incoming:
            raise anyio.EndOfStream
        chunk = bytes(self._incoming[:max_bytes])
        del self._incoming[:max_bytes]
        return chunk

    async def aclose(self) -> None:
        self.aclose_count += 1


# Handshake frame inspection ---------------------------------------------


@dataclass(frozen=True)
class HandshakeFrame:
    kind: str
    raw: bytes

    def __str__(self) -> str:
        return f"{self.kind}({self.raw.hex()})"


def _auth_frame_length(data: bytes) -> int | None:
    if len(data) < 3 or data[0] != AUTH_VERSION:
        return None
    username_len = data[1]
    password_len_offset = 2 + username_len
    if len(data) <= password_len_offset:
        return None
    password_len = data[password_len_offset]
    return 3 + username_len + password_len


def _connect_frame_length(data: bytes) -> int | None:
    if len(data) < 4 or data[0] != SOCKS_VER or data[1] != 0x01 or data[2] != 0x00:
        return None
    address_type = data[3]
    if address_type == 0x01:  # IPv4
        return 4 + 4 + 2
    if address_type == 0x04:  # IPv6
        return 4 + 16 + 2
    if address_type == 0x03:  # domain
        if len(data) < 5:
            return None
        return 4 + 1 + data[4] + 2
    return None


def classify_frame(data: bytes) -> str | None:
    """Return the handshake kind of one written protocol chunk."""
    if _auth_frame_length(data) == len(data):
        return "auth"
    if _connect_frame_length(data) == len(data):
        return "connect"
    if data and data[0] == SOCKS_VER and len(data) == 2 + data[1]:
        return "methods"
    return None


def parse_frames(writes: list[bytes]) -> list[HandshakeFrame]:
    frames: list[HandshakeFrame] = []
    for chunk in writes:
        kind = classify_frame(chunk)
        if kind is None:
            raise AssertionError(f"Unrecognised handshake bytes: {chunk.hex()}")
        frames.append(HandshakeFrame(kind=kind, raw=chunk))
    return frames


def frame_kinds(writes: list[bytes]) -> list[str]:
    return [frame.kind for frame in parse_frames(writes)]


def connect_frames(writes: list[bytes]) -> list[bytes]:
    return [frame.raw for frame in parse_frames(writes) if frame.kind == "connect"]


def auth_frame(
    username: str,
    password: str,
    *,
    encoding: str = "utf-8",
) -> bytes:
    """Build the exact RFC 1929 auth request wire bytes."""
    username_bytes = username.encode(encoding)
    password_bytes = password.encode(encoding)
    return bytes(
        [
            AUTH_VERSION,
            len(username_bytes),
            *username_bytes,
            len(password_bytes),
            *password_bytes,
        ]
    )


def describe_handshake(writes: list[bytes]) -> str:
    return " -> ".join(str(frame) for frame in parse_frames(writes))
