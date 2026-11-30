from __future__ import annotations

import asyncio
import socket

import pytest

from python_socks import ProxyConfigError, ProxyError, ProxyType
from python_socks._connectors.socks5_async import Socks5AsyncConnector
from python_socks._connectors.socks5_sync import Socks5SyncConnector
from python_socks._errors import IncompleteReadError
from python_socks._protocols import socks5
from python_socks._protocols.errors import ReplyError
from python_socks.sync import Proxy as SyncProxy

CONNECT_REPLY = (
    b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + (1080).to_bytes(2, "big")
)
CONNECT_REQUEST_PREFIX = b"\x05\x01\x00"


class FakeSyncStream:
    def __init__(self, incoming: bytes = b"") -> None:
        self.incoming = bytearray(incoming)
        self.writes: list[bytes] = []
        self.closed = False

    def write(self, data: bytes) -> None:
        self.writes.append(bytes(data))

    def read(self, max_bytes: int = 65536) -> bytes:
        data = bytes(self.incoming[:max_bytes])
        del self.incoming[:max_bytes]
        return data

    def read_exactly(self, n: int) -> bytes:
        if len(self.incoming) < n:
            raise IncompleteReadError("Connection closed unexpectedly")
        data = bytes(self.incoming[:n])
        del self.incoming[:n]
        return data

    def close(self) -> None:
        self.closed = True


class FakeAsyncStream:
    def __init__(self, incoming: bytes = b"") -> None:
        self.incoming = bytearray(incoming)
        self.writes: list[bytes] = []
        self.closed = False

    async def write(self, data: bytes) -> None:
        self.writes.append(bytes(data))

    async def read(self, max_bytes: int = 65536) -> bytes:
        data = bytes(self.incoming[:max_bytes])
        del self.incoming[:max_bytes]
        return data

    async def read_exactly(self, n: int) -> bytes:
        if len(self.incoming) < n:
            raise IncompleteReadError("Connection closed unexpectedly")
        data = bytes(self.incoming[:n])
        del self.incoming[:n]
        return data

    async def close(self) -> None:
        self.closed = True


class FakeSocket:
    def __init__(self, incoming: bytes = b"") -> None:
        self.incoming = bytearray(incoming)
        self.sent: list[bytes] = []
        self.closed = False

    def sendall(self, data: bytes) -> None:
        self.sent.append(bytes(data))

    def recv(self, max_bytes: int) -> bytes:
        data = bytes(self.incoming[:max_bytes])
        del self.incoming[:max_bytes]
        return data

    def close(self) -> None:
        self.closed = True


def sent_connect_request(writes: list[bytes]) -> bool:
    return any(data.startswith(CONNECT_REQUEST_PREFIX) for data in writes)


def make_sync_connector(
    *,
    username: str | None = "user",
    password: str | None = "password",  # noqa: S107
    require_auth: bool,
) -> Socks5SyncConnector:
    return Socks5SyncConnector(
        username=username,
        password=password,
        rdns=True,
        resolver=None,  # type: ignore[arg-type]
        require_auth=require_auth,
    )


def make_async_connector(
    *,
    username: str | None = "user",
    password: str | None = "password",  # noqa: S107
    require_auth: bool,
) -> Socks5AsyncConnector:
    return Socks5AsyncConnector(
        username=username,
        password=password,
        rdns=True,
        resolver=None,  # type: ignore[arg-type]
        require_auth=require_auth,
    )


@pytest.mark.parametrize(
    ("username", "password"),
    (
        (None, "password"),
        ("user", None),
        ("", "password"),
        ("user", ""),
        (None, None),
    ),
)
def test_required_auth_rejects_missing_credentials(
    username: str | None,
    password: str | None,
) -> None:
    stream = FakeSyncStream(b"\x05\x02")
    connector = make_sync_connector(
        username=username,
        password=password,
        require_auth=True,
    )

    with pytest.raises(ProxyConfigError):
        connector.connect(stream, "example.com", 443)

    assert stream.writes == []


def test_required_auth_offers_only_username_password() -> None:
    request = socks5.AuthMethodsRequest("user", "password", require_auth=True)
    assert request.dumps() == b"\x05\x01\x02"


def test_optional_auth_keeps_legacy_method_list() -> None:
    assert socks5.AuthMethodsRequest("user", "password").dumps() == b"\x05\x02\x00\x02"
    assert socks5.AuthMethodsRequest(None, None).dumps() == b"\x05\x01\x00"


def test_required_auth_rejects_no_auth_reply_before_connect() -> None:
    stream = FakeSyncStream(b"\x05\x00")
    connector = make_sync_connector(require_auth=True)

    with pytest.raises(ReplyError):
        connector.connect(stream, "example.com", 443)

    assert stream.writes == [b"\x05\x01\x02"]
    assert not sent_connect_request(stream.writes)
    assert not stream.closed


def test_optional_auth_rejects_unoffered_method_before_connect() -> None:
    stream = FakeSyncStream(b"\x05\x01")
    connector = make_sync_connector(require_auth=False)

    with pytest.raises(ReplyError):
        connector.connect(stream, "example.com", 443)

    assert stream.writes == [b"\x05\x02\x00\x02"]
    assert not sent_connect_request(stream.writes)
    assert not stream.closed


def test_optional_auth_allows_no_auth_reply() -> None:
    stream = FakeSyncStream(b"\x05\x00" + CONNECT_REPLY)
    connector = make_sync_connector(require_auth=False)

    connector.connect(stream, "example.com", 443)

    assert stream.writes[0] == b"\x05\x02\x00\x02"
    assert sent_connect_request(stream.writes)


def test_auth_failure_happens_before_connect() -> None:
    stream = FakeSyncStream(b"\x05\x02" + b"\x01\x01")
    connector = make_sync_connector(
        password="s3cr3t-value",  # noqa: S106
        require_auth=True,
    )

    with pytest.raises(ReplyError) as exc_info:
        connector.connect(stream, "example.com", 443)

    assert "s3cr3t-value" not in str(exc_info.value)
    assert len(stream.writes) == 2
    assert not sent_connect_request(stream.writes)
    assert not stream.closed


def test_malformed_auth_reply_happens_before_connect() -> None:
    stream = FakeSyncStream(b"\x05\x02" + b"\x02\x00")
    connector = make_sync_connector(require_auth=True)

    with pytest.raises(ReplyError):
        connector.connect(stream, "example.com", 443)

    assert len(stream.writes) == 2
    assert not sent_connect_request(stream.writes)


def test_non_ascii_credentials_are_encoded_as_utf8() -> None:
    username = "用户"
    password = "päss"  # noqa: S105
    stream = FakeSyncStream(b"\x05\x02" + b"\x01\x00" + CONNECT_REPLY)
    connector = make_sync_connector(
        username=username,
        password=password,
        require_auth=True,
    )

    connector.connect(stream, "example.com", 443)

    expected = socks5.AuthRequest(username=username, password=password).dumps()
    assert expected == b"\x01\x06\xe7\x94\xa8\xe6\x88\xb7\x05p\xc3\xa4ss"
    assert stream.writes[1] == expected
    assert sent_connect_request(stream.writes)


def test_credential_length_is_validated_in_utf8_bytes() -> None:
    password = "é" * 128
    assert len(password) == 128
    assert len(password.encode("utf-8")) == 256

    with pytest.raises(ProxyConfigError) as exc_info:
        socks5.AuthRequest("user", password)

    assert password not in str(exc_info.value)


def test_password_is_redacted_from_repr_and_errors() -> None:
    password = "super-secret-password"  # noqa: S105
    methods_request = socks5.AuthMethodsRequest(
        "user",
        password,
        require_auth=True,
    )
    auth_request = socks5.AuthRequest("user", password)

    assert password not in repr(methods_request)
    assert password not in repr(auth_request)

    with pytest.raises(ProxyConfigError) as exc_info:
        socks5.AuthRequest("user", "x" * 256)
    assert "x" * 256 not in str(exc_info.value)


def test_method_reply_validation_rejects_wrong_version() -> None:
    with pytest.raises(ReplyError):
        socks5.AuthMethodReply.loads(b"\x04\x00")


@pytest.mark.parametrize(
    "method",
    (socks5.AuthMethod.ANONYMOUS, socks5.AuthMethod.GSSAPI),
)
def test_method_reply_validation_rejects_unoffered_method(
    method: socks5.AuthMethod,
) -> None:
    request = socks5.AuthMethodsRequest("user", "password", require_auth=True)
    reply = socks5.AuthMethodReply(ver=socks5.SOCKS_VER, method=method)

    with pytest.raises(ReplyError):
        reply.validate(request)


def test_proxy_config_error_happens_before_tcp_connect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from python_socks.sync import _proxy as proxy_module

    def unexpected_connect(
        *_args: object,
        **_kwargs: object,
    ) -> None:
        raise AssertionError("TCP connection must not be opened")

    monkeypatch.setattr(proxy_module, "connect_tcp", unexpected_connect)
    proxy = SyncProxy(
        proxy_type=ProxyType.SOCKS5,
        host="127.0.0.1",
        port=1080,
        username="user",
        password=None,
        require_auth=True,
    )

    with pytest.raises(ProxyConfigError):
        proxy.connect(dest_host="example.com", dest_port=443)


def test_sync_proxy_closes_connection_when_auth_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from python_socks.sync import _proxy as proxy_module

    fake_socket = FakeSocket(b"\x05\x00")
    monkeypatch.setattr(
        proxy_module,
        "connect_tcp",
        lambda *args, **kwargs: fake_socket,  # noqa: ARG005
    )
    proxy = SyncProxy(
        proxy_type=ProxyType.SOCKS5,
        host="127.0.0.1",
        port=1080,
        username="user",
        password="password",  # noqa: S106
        require_auth=True,
    )

    with pytest.raises(ProxyError):
        proxy.connect(dest_host="example.com", dest_port=443)

    assert fake_socket.closed
    assert not sent_connect_request(fake_socket.sent)


@pytest.mark.asyncio
async def test_concurrent_connectors_use_independent_auth_policies() -> None:
    required_stream = FakeAsyncStream(b"\x05\x00")
    optional_stream = FakeAsyncStream(b"\x05\x00" + CONNECT_REPLY)
    required = make_async_connector(require_auth=True)
    optional = make_async_connector(require_auth=False)

    results = await asyncio.gather(
        required.connect(required_stream, "example.com", 443),
        optional.connect(optional_stream, "example.com", 443),
        return_exceptions=True,
    )

    assert isinstance(results[0], ReplyError)
    assert isinstance(results[1], socks5.ConnectReply)
    assert required_stream.writes == [b"\x05\x01\x02"]
    assert optional_stream.writes[0] == b"\x05\x02\x00\x02"
    assert sent_connect_request(optional_stream.writes)
    assert not sent_connect_request(required_stream.writes)


@pytest.mark.asyncio
async def test_asyncio_proxy_closes_connection_on_cancel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from python_socks.async_.asyncio import _proxy as proxy_module

    started = asyncio.Event()

    class BlockingStream:
        def __init__(self) -> None:
            self.writes: list[bytes] = []
            self.closed = False

        async def write(self, data: bytes) -> None:
            self.writes.append(bytes(data))

        async def read(self, max_bytes: int = 65536) -> bytes:  # noqa: ARG002
            return b""

        async def read_exactly(self, n: int) -> bytes:  # noqa: ARG002
            started.set()
            await asyncio.Event().wait()
            return b""

        async def close(self) -> None:
            self.closed = True

    blocking_stream = BlockingStream()

    async def fake_connect_tcp(
        *_args: object,
        **_kwargs: object,
    ) -> object:
        return object()

    monkeypatch.setattr(proxy_module, "connect_tcp", fake_connect_tcp)
    monkeypatch.setattr(
        proxy_module,
        "AsyncioSocketStream",
        lambda sock, loop: blocking_stream,  # noqa: ARG005
    )

    proxy = proxy_module.AsyncioProxy(
        proxy_type=ProxyType.SOCKS5,
        host="127.0.0.1",
        port=1080,
        username="user",
        password="password",  # noqa: S106
        require_auth=True,
    )
    task = asyncio.create_task(
        proxy.connect(dest_host="example.com", dest_port=443)
    )

    await asyncio.wait_for(started.wait(), timeout=1)
    task.cancel()

    with pytest.raises(asyncio.CancelledError):
        await task

    assert blocking_stream.closed
    assert blocking_stream.writes == [b"\x05\x01\x02"]
    assert not sent_connect_request(blocking_stream.writes)
