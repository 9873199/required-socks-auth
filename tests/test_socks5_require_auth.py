from __future__ import annotations

import asyncio
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any
from unittest.mock import AsyncMock, Mock, patch

import anyio
import pytest

from python_socks import ProxyConfigurationError, ProxyError, ProxyType
from python_socks._abc import AsyncResolver
from python_socks._connectors.factory_async import (
    create_connector as create_async_connector,
)
from python_socks._connectors.factory_sync import (
    create_connector as create_sync_connector,
)
from python_socks._connectors.socks5_async import Socks5AsyncConnector
from python_socks._connectors.socks5_sync import Socks5SyncConnector
from python_socks._errors import IncompleteReadError, ProxyException
from python_socks._protocols.errors import ReplyError
from python_socks._protocols.socks5 import (
    AuthMethodReply,
    AuthMethodsRequest,
    AuthReply,
    AuthRequest,
    ConnectRequest,
    ReplyCode,
)
from python_socks.async_.anyio import Proxy as AnyioProxyV1
from python_socks.async_.anyio.v2 import Proxy as AnyioProxyV2
from python_socks.async_.asyncio import Proxy as AsyncioProxyV1
from python_socks.async_.asyncio.v2 import Proxy as AsyncioProxyV2
from python_socks.async_.asyncio.v2._stream import (
    AsyncioSocketStream as AsyncioV2Stream,
)
from python_socks.sync import Proxy as SyncProxyV1
from python_socks.sync._resolver import SyncResolver
from python_socks.sync.v2 import Proxy as SyncProxyV2
from tests.config import (
    LOGIN,
    PROXY_HOST_IPV4,
    SOCKS5_IPV4_URL,
    SOCKS5_PROXY_PORT_NO_AUTH,
    TEST_HOST_IPV4,
    TEST_PORT_IPV4,
)
from tests.config import (
    PASSWORD as PROXY_PASSWORD,
)
from tests.fake_streams import (
    AUTH_REPLY_FAILURE,
    AUTH_REPLY_GRANTED,
    CONNECT_REPLY_IPV4,
    GREETING_LEGACY_CREDS,
    GREETING_LEGACY_NO_CREDS,
    GREETING_STRICT,
    METHOD_REPLY_BAD_VERSION,
    METHOD_REPLY_GSSAPI,
    METHOD_REPLY_NO_ACCEPTABLE,
    METHOD_REPLY_NO_AUTH,
    METHOD_REPLY_UNKNOWN_METHOD,
    METHOD_REPLY_USERNAME_PASSWORD,
    ScriptedAnyioStream,
    ScriptedAsyncStream,
    ScriptedSyncStream,
    auth_frame,
    connect_frames,
    frame_kinds,
)

USERNAME = "üser"
PASSWORD = "pässwörd"  # noqa: S105
NON_ASCII_AUTH_FRAME = auth_frame(USERNAME, PASSWORD)
PLUMBING_USERNAME = "user"
PLUMBING_PASSWORD = "pass"  # noqa: S105


@dataclass(frozen=True)
class RejectionCase:
    case_id: str
    reply: bytes
    error_type: type[Exception]
    match: str | None
    expected_kinds: tuple[str, ...]
    expected_writes: tuple[bytes, ...]
    secret: str | None = None


def _strict_rejection_cases() -> list[RejectionCase]:
    return [
        RejectionCase(
            case_id="server-selects-no-auth",
            reply=METHOD_REPLY_NO_AUTH,
            error_type=ReplyError,
            match="username/password authentication is required",
            expected_kinds=("methods",),
            expected_writes=(GREETING_STRICT,),
        ),
        RejectionCase(
            case_id="server-selects-unproposed-gssapi",
            reply=METHOD_REPLY_GSSAPI,
            error_type=ReplyError,
            match="username/password authentication is required",
            expected_kinds=("methods",),
            expected_writes=(GREETING_STRICT,),
        ),
        RejectionCase(
            case_id="server-replies-no-acceptable",
            reply=METHOD_REPLY_NO_ACCEPTABLE,
            error_type=ReplyError,
            match="No acceptable authentication methods",
            expected_kinds=("methods",),
            expected_writes=(GREETING_STRICT,),
        ),
        RejectionCase(
            case_id="wrong-protocol-version",
            reply=METHOD_REPLY_BAD_VERSION,
            error_type=ReplyError,
            match="Unexpected SOCKS version",
            expected_kinds=("methods",),
            expected_writes=(GREETING_STRICT,),
        ),
        RejectionCase(
            case_id="unknown-auth-method",
            reply=METHOD_REPLY_UNKNOWN_METHOD,
            error_type=ReplyError,
            match="Invalid authentication method",
            expected_kinds=("methods",),
            expected_writes=(GREETING_STRICT,),
        ),
        RejectionCase(
            case_id="truncated-method-reply",
            reply=b"",
            error_type=IncompleteReadError,
            match=None,
            expected_kinds=("methods",),
            expected_writes=(GREETING_STRICT,),
        ),
        RejectionCase(
            case_id="username-password-auth-failure",
            reply=METHOD_REPLY_USERNAME_PASSWORD + AUTH_REPLY_FAILURE,
            error_type=ReplyError,
            match="Username and password authentication failure",
            expected_kinds=("methods", "auth"),
            expected_writes=(GREETING_STRICT, NON_ASCII_AUTH_FRAME),
            secret=PASSWORD,
        ),
        RejectionCase(
            case_id="malformed-auth-reply-version",
            reply=METHOD_REPLY_USERNAME_PASSWORD + b"\x02\x00",
            error_type=ReplyError,
            match="Invalid authentication response",
            expected_kinds=("methods", "auth"),
            expected_writes=(GREETING_STRICT, NON_ASCII_AUTH_FRAME),
        ),
        RejectionCase(
            case_id="truncated-auth-reply",
            reply=METHOD_REPLY_USERNAME_PASSWORD + b"\x01",
            error_type=IncompleteReadError,
            match=None,
            expected_kinds=("methods", "auth"),
            expected_writes=(GREETING_STRICT, NON_ASCII_AUTH_FRAME),
        ),
    ]


STRICT_REJECTION_CASES = _strict_rejection_cases()


# Protocol-level configuration and encoding --------------------------------


def test_strict_request_offers_only_username_password() -> None:
    request = AuthMethodsRequest(USERNAME, PASSWORD, require_auth=True)
    assert bytes(request.methods) == b"\x02"
    assert request.dumps() == GREETING_STRICT


def test_default_request_keeps_legacy_offer() -> None:
    assert AuthMethodsRequest("user", "pass").dumps() == GREETING_LEGACY_CREDS
    assert AuthMethodsRequest(None, None).dumps() == GREETING_LEGACY_NO_CREDS
    assert AuthMethodsRequest("", "pass").dumps() == GREETING_LEGACY_NO_CREDS


@pytest.mark.parametrize(
    ("username", "password"),
    [
        (None, "pass"),
        ("user", None),
        ("", "pass"),
        ("user", ""),
        (None, None),
    ],
)
def test_strict_request_requires_both_credentials(
    username: str | None,
    password: str | None,
) -> None:
    with pytest.raises(ProxyConfigurationError):
        AuthMethodsRequest(username, password, require_auth=True)


def test_configuration_error_is_value_error_and_proxy_exception() -> None:
    error = ProxyConfigurationError("bad config")
    assert isinstance(error, ValueError)
    assert isinstance(error, ProxyException)
    assert str(error) == "bad config"


def test_utf8_lengths_are_validated_as_protocol_bytes() -> None:
    with pytest.raises(ProxyConfigurationError, match="256 bytes"):
        AuthRequest("é" * 128, "pass").dumps()

    with pytest.raises(ProxyConfigurationError, match="limit is 255"):
        AuthRequest("user", "x" * 256).dumps()

    frame = AuthRequest("a" * 255, "b" * 255).dumps()
    assert frame[0] == 0x01
    assert frame[1] == 255
    assert frame[2 + 255] == 255
    assert len(frame) == 3 + 255 + 255

    emoji_frame = AuthRequest("ü", "\U0001f600").dumps()
    assert emoji_frame == bytes([0x01, 0x02, 0xC3, 0xBC, 0x04, 0xF0, 0x9F, 0x98, 0x80])


def test_exception_and_repr_never_contain_credentials() -> None:
    secret = "x" * 300
    with pytest.raises(ProxyConfigurationError) as exc_info:
        AuthRequest("user", secret).dumps()

    assert secret not in str(exc_info.value)
    assert secret not in repr(exc_info.value)

    assert "s3crët" not in repr(AuthRequest("user", "s3crët"))
    assert "s3crët" not in repr(AuthMethodsRequest("user", "s3crët"))
    assert "<redacted>" in repr(AuthRequest("user", "s3crët"))
    assert "<redacted>" in repr(AuthMethodsRequest("user", "s3crët", require_auth=True))


def test_malformed_replies_raise_protocol_errors() -> None:
    with pytest.raises(ReplyError, match="Malformed authentication method reply"):
        AuthMethodReply.loads(b"\x05\x02\x00")

    with pytest.raises(ReplyError, match="Malformed auth reply"):
        AuthReply.loads(b"\x01")


# Sync connector handshake with recorded byte stream -----------------------


@pytest.mark.parametrize("case", STRICT_REJECTION_CASES, ids=lambda case: case.case_id)
def test_sync_connector_strict_rejects_before_connect(case: RejectionCase) -> None:
    stream = ScriptedSyncStream(case.reply)
    connector = Socks5SyncConnector(
        USERNAME,
        PASSWORD,
        rdns=True,
        resolver=SyncResolver(),
        require_auth=True,
    )

    with pytest.raises(case.error_type, match=case.match) as exc_info:
        connector.connect(stream, "127.0.0.1", 80)

    assert stream.written == list(case.expected_writes)
    assert frame_kinds(stream.written) == list(case.expected_kinds)
    assert connect_frames(stream.written) == []
    assert stream.close_count == 0

    if case.secret is not None:
        assert case.secret not in str(exc_info.value)
        assert case.secret not in repr(exc_info.value)


def test_sync_connector_strict_success_records_full_order() -> None:
    username = "alice"
    password = "s3cröt"  # noqa: S105
    bound_domain = b"localhost"
    reply = (
        METHOD_REPLY_USERNAME_PASSWORD
        + AUTH_REPLY_GRANTED
        + bytes([0x05, 0x00, 0x00, 0x03, len(bound_domain)])
        + bound_domain
        + (80).to_bytes(2, "big")
    )
    stream = ScriptedSyncStream(reply)
    connector = Socks5SyncConnector(
        username,
        password,
        rdns=True,
        resolver=SyncResolver(),
        require_auth=True,
    )

    reply_obj = connector.connect(stream, "example.com", 8443)

    assert frame_kinds(stream.written) == ["methods", "auth", "connect"]
    assert stream.written[0] == GREETING_STRICT
    assert stream.written[1] == auth_frame(username, password)
    assert (
        stream.written[2]
        == ConnectRequest(
            host="example.com",
            port=8443,
        ).dumps()
    )
    assert reply_obj.reply == ReplyCode.SUCCEEDED
    assert reply_obj.bound_host == "localhost"
    assert stream.close_count == 0


@pytest.mark.parametrize(
    (
        "username",
        "password",
        "reply",
        "expected_writes",
        "expected_kinds",
        "raises",
    ),
    [
        pytest.param(
            "user",
            "pass",
            METHOD_REPLY_NO_AUTH + CONNECT_REPLY_IPV4,
            [GREETING_LEGACY_CREDS, ConnectRequest(host="127.0.0.1", port=80).dumps()],
            ["methods", "connect"],
            None,
            id="creds-server-picks-no-auth-still-connects",
        ),
        pytest.param(
            None,
            None,
            METHOD_REPLY_NO_AUTH + CONNECT_REPLY_IPV4,
            [
                GREETING_LEGACY_NO_CREDS,
                ConnectRequest(host="127.0.0.1", port=80).dumps(),
            ],
            ["methods", "connect"],
            None,
            id="no-creds-legacy-offers-anonymous",
        ),
        pytest.param(
            "user",
            "pass",
            METHOD_REPLY_GSSAPI,
            [GREETING_LEGACY_CREDS],
            ["methods"],
            ReplyError,
            id="legacy-rejects-unproposed-method",
        ),
        pytest.param(
            "user",
            "pass",
            METHOD_REPLY_USERNAME_PASSWORD + AUTH_REPLY_FAILURE,
            [GREETING_LEGACY_CREDS, auth_frame("user", "pass")],
            ["methods", "auth"],
            ReplyError,
            id="legacy-auth-failure-no-connect",
        ),
    ],
)
def test_sync_connector_legacy_optional_auth_behavior(
    username: str | None,
    password: str | None,
    reply: bytes,
    expected_writes: list[bytes],
    expected_kinds: list[str],
    raises: type[Exception] | None,
) -> None:
    stream = ScriptedSyncStream(reply)
    connector = Socks5SyncConnector(
        username,
        password,
        rdns=True,
        resolver=SyncResolver(),
        require_auth=False,
    )

    if raises is not None:
        with pytest.raises(ReplyError):
            connector.connect(stream, "127.0.0.1", 80)
    else:
        connector.connect(stream, "127.0.0.1", 80)

    assert stream.written == expected_writes
    assert frame_kinds(stream.written) == expected_kinds
    if expected_kinds[-1] == "connect":
        assert connect_frames(stream.written) == [expected_writes[-1]]
    else:
        assert connect_frames(stream.written) == []
    assert stream.close_count == 0


# Async connector handshake with recorded byte stream ----------------------


@pytest.mark.parametrize("case", STRICT_REJECTION_CASES, ids=lambda case: case.case_id)
@pytest.mark.asyncio
async def test_async_connector_strict_rejects_before_connect(
    case: RejectionCase,
) -> None:
    stream = ScriptedAsyncStream(case.reply)
    connector = Socks5AsyncConnector(
        USERNAME,
        PASSWORD,
        rdns=True,
        resolver=AsyncResolver(),
        require_auth=True,
    )

    with pytest.raises(case.error_type, match=case.match) as exc_info:
        await connector.connect(stream, "127.0.0.1", 80)

    assert stream.written == list(case.expected_writes)
    assert frame_kinds(stream.written) == list(case.expected_kinds)
    assert connect_frames(stream.written) == []
    assert stream.close_count == 0

    if case.secret is not None:
        assert case.secret not in str(exc_info.value)
        assert case.secret not in repr(exc_info.value)


@pytest.mark.asyncio
async def test_async_connector_strict_success_records_full_order() -> None:
    username = "alice"
    password = "päss"  # noqa: S105
    stream = ScriptedAsyncStream(
        METHOD_REPLY_USERNAME_PASSWORD + AUTH_REPLY_GRANTED + CONNECT_REPLY_IPV4
    )
    connector = Socks5AsyncConnector(
        username,
        password,
        rdns=True,
        resolver=AsyncResolver(),
        require_auth=True,
    )

    reply_obj = await connector.connect(stream, "127.0.0.1", 80)

    assert frame_kinds(stream.written) == ["methods", "auth", "connect"]
    assert stream.written[0] == GREETING_STRICT
    assert stream.written[1] == auth_frame(username, password)
    assert stream.written[2] == ConnectRequest(host="127.0.0.1", port=80).dumps()
    assert reply_obj.reply == ReplyCode.SUCCEEDED
    assert stream.close_count == 0


@pytest.mark.asyncio
async def test_async_connector_legacy_no_auth_still_connects() -> None:
    stream = ScriptedAsyncStream(METHOD_REPLY_NO_AUTH + CONNECT_REPLY_IPV4)
    connector = Socks5AsyncConnector(
        "user",
        "pass",
        rdns=True,
        resolver=AsyncResolver(),
        require_auth=False,
    )

    await connector.connect(stream, "127.0.0.1", 80)

    assert frame_kinds(stream.written) == ["methods", "connect"]
    assert stream.written[0] == GREETING_LEGACY_CREDS
    assert stream.written[1] == ConnectRequest(host="127.0.0.1", port=80).dumps()
    assert stream.close_count == 0


# Configuration is validated before any connection ------------------------


def test_sync_proxy_missing_credentials_fail_before_tcp_connect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    proxy = SyncProxyV1(
        ProxyType.SOCKS5,
        "127.0.0.1",
        1080,
        require_auth=True,
    )
    connect_tcp = Mock()
    monkeypatch.setattr("python_socks.sync._proxy.connect_tcp", connect_tcp)

    with pytest.raises(ProxyConfigurationError):
        proxy.connect("127.0.0.1", 80)

    connect_tcp.assert_not_called()


def test_sync_v2_proxy_missing_credentials_fail_before_tcp_connect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    proxy = SyncProxyV2(
        ProxyType.SOCKS5,
        "127.0.0.1",
        1080,
        username="user",
        password=None,
        require_auth=True,
    )
    connect_tcp = Mock()
    monkeypatch.setattr("python_socks.sync.v2._proxy.connect_tcp", connect_tcp)

    with pytest.raises(ProxyConfigurationError):
        proxy.connect("127.0.0.1", 80)

    connect_tcp.assert_not_called()


@pytest.mark.asyncio
async def test_asyncio_v2_proxy_missing_credentials_fail_before_tcp_connect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    proxy = AsyncioProxyV2(
        ProxyType.SOCKS5,
        "127.0.0.1",
        1080,
        username=None,
        password=PLUMBING_PASSWORD,
        require_auth=True,
    )
    connect_tcp = AsyncMock()
    monkeypatch.setattr(
        "python_socks.async_.asyncio.v2._proxy.connect_tcp",
        connect_tcp,
    )

    with pytest.raises(ProxyConfigurationError):
        await proxy.connect("127.0.0.1", 80)

    connect_tcp.assert_not_awaited()


def test_from_url_forwards_require_auth() -> None:
    strict = SyncProxyV1.from_url(
        "socks5://user:pass@127.0.0.1:1080",
        require_auth=True,
    )
    assert strict._require_auth is True  # noqa: SLF001

    default = SyncProxyV1.from_url("socks5://user:pass@127.0.0.1:1080")
    assert default._require_auth is False  # noqa: SLF001


def test_factories_forward_require_auth_to_socks5_connectors() -> None:
    sync_connector = create_sync_connector(
        ProxyType.SOCKS5,
        "user",
        "pass",
        rdns=None,
        resolver=SyncResolver(),
        require_auth=True,
    )
    assert isinstance(sync_connector, Socks5SyncConnector)
    assert sync_connector._require_auth is True  # noqa: SLF001

    async_connector = create_async_connector(
        ProxyType.SOCKS5,
        "user",
        "pass",
        rdns=None,
        resolver=AsyncResolver(),
        require_auth=True,
    )
    assert isinstance(async_connector, Socks5AsyncConnector)
    assert async_connector._require_auth is True  # noqa: SLF001


# The flag reaches every backend's factory ---------------------------------


def _assert_sync_plumbing(module_name: str, proxy_cls: type[Any]) -> None:
    factory = Mock(return_value=Mock())
    transport = Mock()
    with (
        patch(f"{module_name}.create_connector", factory),
        patch(f"{module_name}.connect_tcp", return_value=transport),
    ):
        proxy = proxy_cls(
            ProxyType.SOCKS5,
            "127.0.0.1",
            1080,
            username=PLUMBING_USERNAME,
            password=PLUMBING_PASSWORD,
            require_auth=True,
        )
        result = proxy.connect("127.0.0.1", 80, timeout=5)

    assert factory.call_args.kwargs["require_auth"] is True
    assert factory.call_args.kwargs["username"] == PLUMBING_USERNAME
    assert factory.call_args.kwargs["password"] == PLUMBING_PASSWORD
    factory.return_value.connect.assert_called_once()
    assert result is transport


async def _assert_async_plumbing(module_name: str, proxy_cls: type[Any]) -> None:
    connector = Mock()
    connector.connect = AsyncMock()
    factory = Mock(return_value=connector)
    transport = Mock()
    with (
        patch(f"{module_name}.create_connector", factory),
        patch(f"{module_name}.connect_tcp", new=AsyncMock(return_value=transport)),
    ):
        proxy = proxy_cls(
            ProxyType.SOCKS5,
            "127.0.0.1",
            1080,
            username=PLUMBING_USERNAME,
            password=PLUMBING_PASSWORD,
            require_auth=True,
        )
        await proxy.connect("127.0.0.1", 80, timeout=5)

    assert factory.call_args.kwargs["require_auth"] is True
    assert factory.call_args.kwargs["username"] == PLUMBING_USERNAME
    assert factory.call_args.kwargs["password"] == PLUMBING_PASSWORD
    connector.connect.assert_awaited_once()


def test_plumbing_sync_v1() -> None:
    _assert_sync_plumbing("python_socks.sync._proxy", SyncProxyV1)


def test_plumbing_sync_v2() -> None:
    _assert_sync_plumbing("python_socks.sync.v2._proxy", SyncProxyV2)


@pytest.mark.asyncio
async def test_plumbing_asyncio_v1() -> None:
    await _assert_async_plumbing("python_socks.async_.asyncio._proxy", AsyncioProxyV1)


@pytest.mark.asyncio
async def test_plumbing_asyncio_v2() -> None:
    await _assert_async_plumbing("python_socks.async_.asyncio.v2._proxy", AsyncioProxyV2)


@pytest.mark.trio
async def test_plumbing_trio_v1() -> None:
    pytest.importorskip("trio")
    from python_socks.async_.trio._proxy import TrioProxy as TrioProxyV1Cls

    await _assert_async_plumbing("python_socks.async_.trio._proxy", TrioProxyV1Cls)


@pytest.mark.trio
async def test_plumbing_trio_v2() -> None:
    pytest.importorskip("trio")
    from python_socks.async_.trio.v2._proxy import TrioProxy as TrioProxyV2Cls

    await _assert_async_plumbing("python_socks.async_.trio.v2._proxy", TrioProxyV2Cls)


@pytest.mark.parametrize("backend", ["asyncio", "trio"])
def test_plumbing_anyio_v1(backend: str) -> None:
    anyio.run(
        _assert_async_plumbing,
        "python_socks.async_.anyio._proxy",
        AnyioProxyV1,
        backend=backend,
    )


@pytest.mark.parametrize("backend", ["asyncio", "trio"])
def test_plumbing_anyio_v2(backend: str) -> None:
    anyio.run(
        _assert_async_plumbing,
        "python_socks.async_.anyio.v2._proxy",
        AnyioProxyV2,
        backend=backend,
    )


# Public Proxy layer: created connections are closed on failure ------------


class FakeSocket:
    def __init__(self, reply: bytes = b"") -> None:
        self._incoming = bytearray(reply)
        self.sent: list[bytes] = []
        self.closed = False

    def sendall(self, data: bytes) -> None:
        self.sent.append(bytes(data))

    def recv(self, size: int) -> bytes:
        if not self._incoming:
            return b""
        chunk = bytes(self._incoming[:size])
        del self._incoming[:size]
        return chunk

    def close(self) -> None:
        self.closed = True


def test_sync_v1_proxy_strict_rejection_closes_created_socket() -> None:
    fake_socket = FakeSocket(METHOD_REPLY_NO_AUTH)
    proxy = SyncProxyV1(
        ProxyType.SOCKS5,
        "127.0.0.1",
        1080,
        username=USERNAME,
        password=PASSWORD,
        require_auth=True,
    )

    with (
        patch(
            "python_socks.sync._proxy.connect_tcp",
            new=lambda **_kwargs: fake_socket,
        ),
        pytest.raises(ProxyError) as exc_info,
    ):
        proxy.connect("127.0.0.1", 80)

    assert isinstance(exc_info.value.__cause__, ReplyError)
    assert fake_socket.sent == [GREETING_STRICT]
    assert connect_frames(fake_socket.sent) == []
    assert fake_socket.closed is True
    assert PASSWORD not in repr(exc_info.value)


def test_sync_v1_proxy_strict_success_keeps_socket_open() -> None:
    reply = METHOD_REPLY_USERNAME_PASSWORD + AUTH_REPLY_GRANTED + CONNECT_REPLY_IPV4
    fake_socket = FakeSocket(reply)
    proxy = SyncProxyV1(
        ProxyType.SOCKS5,
        "127.0.0.1",
        1080,
        username=USERNAME,
        password=PASSWORD,
        require_auth=True,
    )

    with patch(
        "python_socks.sync._proxy.connect_tcp",
        new=lambda **_kwargs: fake_socket,
    ):
        sock = proxy.connect("127.0.0.1", 80)

    try:
        assert sock is fake_socket
        assert fake_socket.closed is False
        assert frame_kinds(fake_socket.sent) == ["methods", "auth", "connect"]
        assert fake_socket.sent[1] == NON_ASCII_AUTH_FRAME
    finally:
        fake_socket.close()


def test_sync_v2_proxy_strict_rejection_closes_created_stream() -> None:
    stream = ScriptedSyncStream(METHOD_REPLY_NO_AUTH)
    proxy = SyncProxyV2(
        ProxyType.SOCKS5,
        "127.0.0.1",
        1080,
        username=USERNAME,
        password=PASSWORD,
        require_auth=True,
    )

    with (
        patch(
            "python_socks.sync.v2._proxy.connect_tcp",
            return_value=stream,
        ),
        pytest.raises(ProxyError) as exc_info,
    ):
        proxy.connect("127.0.0.1", 80)

    assert isinstance(exc_info.value.__cause__, ReplyError)
    assert stream.written == [GREETING_STRICT]
    assert connect_frames(stream.written) == []
    assert stream.close_count == 1


def test_sync_v2_proxy_strict_success_keeps_stream_open() -> None:
    stream = ScriptedSyncStream(
        METHOD_REPLY_USERNAME_PASSWORD + AUTH_REPLY_GRANTED + CONNECT_REPLY_IPV4
    )
    proxy = SyncProxyV2(
        ProxyType.SOCKS5,
        "127.0.0.1",
        1080,
        username=USERNAME,
        password=PASSWORD,
        require_auth=True,
    )

    with patch("python_socks.sync.v2._proxy.connect_tcp", return_value=stream):
        returned = proxy.connect("127.0.0.1", 80)

    assert returned is stream
    assert stream.close_count == 0
    assert frame_kinds(stream.written) == ["methods", "auth", "connect"]


@pytest.mark.asyncio
async def test_asyncio_v2_proxy_strict_rejection_closes_writer() -> None:
    reader = asyncio.StreamReader()
    reader.feed_data(METHOD_REPLY_NO_AUTH)
    reader.feed_eof()
    writer = Mock(spec=asyncio.StreamWriter)
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock()
    writer.transport = Mock(spec=asyncio.Transport)
    stream = AsyncioV2Stream(asyncio.get_running_loop(), reader, writer)
    proxy = AsyncioProxyV2(
        ProxyType.SOCKS5,
        "127.0.0.1",
        1080,
        username="user",
        password=PLUMBING_PASSWORD,
        require_auth=True,
    )

    with (
        patch(
            "python_socks.async_.asyncio.v2._proxy.connect_tcp",
            new=AsyncMock(return_value=stream),
        ),
        pytest.raises(ProxyError) as exc_info,
    ):
        await proxy.connect("127.0.0.1", 80)

    assert isinstance(exc_info.value.__cause__, ReplyError)
    sent = [call.args[0] for call in writer.write.call_args_list]
    assert sent == [GREETING_STRICT]
    writer.close.assert_called_once()
    writer.wait_closed.assert_awaited_once()
    writer.transport.abort.assert_called_once()


@pytest.mark.parametrize("backend", ["asyncio", "trio"])
def test_anyio_v1_proxy_strict_rejection_closes_stream(backend: str) -> None:
    async def run() -> None:
        inner = ScriptedAnyioStream(METHOD_REPLY_NO_AUTH)
        proxy = AnyioProxyV1(
            ProxyType.SOCKS5,
            "127.0.0.1",
            1080,
            username="user",
            password=PLUMBING_PASSWORD,
            require_auth=True,
        )

        with (
            patch(
                "python_socks.async_.anyio._proxy.connect_tcp",
                new=AsyncMock(return_value=inner),
            ),
            pytest.raises(ProxyError) as exc_info,
        ):
            await proxy.connect("127.0.0.1", 80)

        assert isinstance(exc_info.value.__cause__, ReplyError)
        assert inner.sent == [GREETING_STRICT]
        assert inner.aclose_count == 1

    anyio.run(run, backend=backend)


# Cancellation closes the connection created by this call ------------------


@pytest.mark.asyncio
async def test_asyncio_v2_strict_cancellation_closes_created_stream() -> None:
    reader = asyncio.StreamReader()
    writer = Mock(spec=asyncio.StreamWriter)
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock()
    writer.transport = Mock(spec=asyncio.Transport)
    stream = AsyncioV2Stream(asyncio.get_running_loop(), reader, writer)
    reading = asyncio.Event()

    async def blocked_read(_size: int) -> bytes:
        reading.set()
        await asyncio.sleep(3600)
        raise AssertionError("blocked read must not return")  # pragma: no cover

    proxy = AsyncioProxyV2(
        ProxyType.SOCKS5,
        "127.0.0.1",
        1080,
        username="user",
        password=PASSWORD,
        require_auth=True,
    )

    with (
        patch(
            "python_socks.async_.asyncio.v2._proxy.connect_tcp",
            new=AsyncMock(return_value=stream),
        ),
        patch.object(reader, "readexactly", new=blocked_read),
    ):
        task = asyncio.create_task(proxy.connect("127.0.0.1", 80))
        await asyncio.wait_for(reading.wait(), timeout=2)
        task.cancel("test cancellation")
        with pytest.raises(asyncio.CancelledError):
            await task

    sent = [call.args[0] for call in writer.write.call_args_list]
    assert sent == [GREETING_STRICT]
    writer.close.assert_called_once()
    writer.wait_closed.assert_awaited_once()
    writer.transport.abort.assert_called_once()


@pytest.mark.parametrize("backend", ["asyncio", "trio"])
def test_anyio_strict_cancellation_closes_created_stream(backend: str) -> None:
    async def run() -> None:
        reading = anyio.Event()
        cancelled: list[bool] = []
        sent: list[bytes] = []
        stream = Mock(spec=anyio.abc.SocketStream)

        async def send(item: bytes) -> None:
            sent.append(bytes(item))

        async def receive(max_bytes: int) -> bytes:
            assert max_bytes > 0
            reading.set()
            await anyio.sleep_forever()
            raise AssertionError("blocked receive must not return")  # pragma: no cover

        stream.send = AsyncMock(side_effect=send)
        stream.receive = AsyncMock(side_effect=receive)
        stream.aclose = AsyncMock()

        proxy = AnyioProxyV1(
            ProxyType.SOCKS5,
            "127.0.0.1",
            1080,
            username="user",
            password=PASSWORD,
            require_auth=True,
        )

        async def connect() -> None:
            try:
                await proxy.connect("127.0.0.1", 80)
            except anyio.get_cancelled_exc_class():
                cancelled.append(True)
                raise
            raise AssertionError("cancellation must propagate")

        with patch(
            "python_socks.async_.anyio._proxy.connect_tcp",
            new=AsyncMock(return_value=stream),
        ):
            async with anyio.create_task_group() as group:
                group.start_soon(connect)
                await reading.wait()
                group.cancel_scope.cancel()

        assert cancelled == [True]
        assert sent == [GREETING_STRICT]
        stream.aclose.assert_awaited_once()

    anyio.run(run, backend=backend)


# Concurrent connections with mixed policies against a fake byte server ---


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("peer closed before full read")
        data.extend(chunk)
    return bytes(data)


def _read_server_auth(conn: socket.socket) -> bytes:
    version = _recv_exact(conn, 1)
    username_len = _recv_exact(conn, 1)[0]
    username = _recv_exact(conn, username_len)
    password_len = _recv_exact(conn, 1)[0]
    password = _recv_exact(conn, password_len)
    return version + bytes([username_len]) + username + bytes([password_len]) + password


def _read_server_connect(conn: socket.socket) -> bytes:
    header = _recv_exact(conn, 4)
    address_type = header[3]
    if address_type == 0x01:
        address = _recv_exact(conn, 4)
    elif address_type == 0x04:
        address = _recv_exact(conn, 16)
    elif address_type == 0x03:
        domain_len = _recv_exact(conn, 1)[0]
        address = bytes([domain_len]) + _recv_exact(conn, domain_len)
    else:
        raise AssertionError(f"unexpected address type: {address_type:#x}")
    port = _recv_exact(conn, 2)
    return header + address + port


class _ThreadedFakeSocks5Server:
    def __init__(self) -> None:
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(128)
        self.port = self._listener.getsockname()[1]
        self.records: list[dict[str, Any]] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def close(self) -> None:
        self._stop.set()
        self._listener.close()
        self._thread.join(timeout=5)

    def wait_records(self, count: int, timeout: float = 10) -> None:
        deadline = time.monotonic() + timeout
        while len(self.records) < count:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"timed out waiting for {count} records, got {len(self.records)}"
                )
            time.sleep(0.01)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _address = self._listener.accept()
            except OSError:
                return
            thread = threading.Thread(target=self._handle, args=(conn,), daemon=True)
            thread.start()

    def _handle(self, conn: socket.socket) -> None:
        record: dict[str, Any] = {}
        try:
            with conn:
                greeting_header = _recv_exact(conn, 2)
                method_count = greeting_header[1]
                methods = _recv_exact(conn, method_count)
                record["greeting"] = greeting_header + methods

                if methods == bytes([0x02]):
                    conn.sendall(METHOD_REPLY_USERNAME_PASSWORD)
                    record["auth"] = _read_server_auth(conn)
                    conn.sendall(AUTH_REPLY_GRANTED)
                    record["connect"] = _read_server_connect(conn)
                    conn.sendall(CONNECT_REPLY_IPV4)
                    record["policy"] = "strict"
                else:
                    conn.sendall(METHOD_REPLY_NO_AUTH)
                    record["auth"] = None
                    record["connect"] = _read_server_connect(conn)
                    conn.sendall(CONNECT_REPLY_IPV4)
                    record["policy"] = "legacy"

                self.records.append(record)
        except (OSError, ConnectionError, AssertionError):
            return


def test_sync_concurrent_connections_use_different_policies() -> None:
    server = _ThreadedFakeSocks5Server()
    server.start()
    strict_usernames = [
        f"user-{index}-ü" if index % 3 == 0 else f"user-{index}" for index in range(12)
    ]

    def one(index: int) -> str:
        if index < 12:
            username = strict_usernames[index]
            password = f"pw-{index}-ä" if index % 2 == 0 else f"pw-{index}"
            proxy = SyncProxyV1(
                ProxyType.SOCKS5,
                "127.0.0.1",
                server.port,
                username=username,
                password=password,
                require_auth=True,
            )
            policy = "strict"
        elif index < 24:
            legacy_index = index - 12
            proxy = SyncProxyV1(
                ProxyType.SOCKS5,
                "127.0.0.1",
                server.port,
                username=f"legacy-{legacy_index}",
                password=f"legacy-pw-{legacy_index}",
                require_auth=False,
            )
            policy = "legacy-creds"
        else:
            proxy = SyncProxyV1(
                ProxyType.SOCKS5,
                "127.0.0.1",
                server.port,
            )
            policy = "legacy-no-creds"

        sock = proxy.connect("127.0.0.1", 80, timeout=10)
        sock.close()
        return policy

    try:
        with ThreadPoolExecutor(max_workers=16) as pool:
            policies = list(pool.map(one, range(28)))
        server.wait_records(28)
    finally:
        server.close()

    assert policies.count("strict") == 12
    assert policies.count("legacy-creds") == 12
    assert policies.count("legacy-no-creds") == 4

    strict_records = [r for r in server.records if r["policy"] == "strict"]
    legacy_records = [r for r in server.records if r["policy"] == "legacy"]
    assert len(strict_records) == 12
    assert len(legacy_records) == 16

    seen_usernames: set[str] = set()
    for record in strict_records:
        assert record["greeting"] == GREETING_STRICT
        auth = record["auth"]
        assert isinstance(auth, bytes)
        username_len = auth[1]
        seen_usernames.add(auth[2 : 2 + username_len].decode("utf-8"))
        assert (
            record["connect"]
            == ConnectRequest(
                host="127.0.0.1",
                port=80,
            ).dumps()
        )

    assert seen_usernames == set(strict_usernames)

    for record in legacy_records:
        assert record["auth"] is None
        assert record["greeting"] in (GREETING_LEGACY_CREDS, GREETING_LEGACY_NO_CREDS)
        assert (
            record["connect"]
            == ConnectRequest(
                host="127.0.0.1",
                port=80,
            ).dumps()
        )


async def _async_read_connect(reader: asyncio.StreamReader) -> bytes:
    header = await reader.readexactly(4)
    address_type = header[3]
    if address_type == 0x01:
        address = await reader.readexactly(4)
    elif address_type == 0x04:
        address = await reader.readexactly(16)
    elif address_type == 0x03:
        domain_len = (await reader.readexactly(1))[0]
        address = bytes([domain_len]) + await reader.readexactly(domain_len)
    else:
        raise AssertionError(f"unexpected address type: {address_type:#x}")
    port = await reader.readexactly(2)
    return header + address + port


@pytest.mark.asyncio
async def test_asyncio_concurrent_connections_use_different_policies() -> None:
    server = _AsyncFakeSocks5Server()
    await server.start()
    streams: list[Any] = []
    try:
        tasks = [
            asyncio.create_task(_connect_mixed_policy(server.port, index))
            for index in range(16)
        ]
        streams = await asyncio.gather(*tasks)
        await server.wait_records(16)
    finally:
        for stream in streams:
            await stream.close()
        await server.close()

    strict_records = [r for r in server.records if r["policy"] == "strict"]
    legacy_records = [r for r in server.records if r["policy"] == "legacy"]
    assert len(strict_records) == 8
    assert len(legacy_records) == 8

    for record in strict_records:
        assert record["greeting"] == GREETING_STRICT
        auth = record["auth"]
        assert isinstance(auth, bytes)
        username_len = auth[1]
        username = auth[2 : 2 + username_len].decode("utf-8")
        assert username.startswith("async-user-")
        assert (
            record["connect"]
            == ConnectRequest(
                host="127.0.0.1",
                port=80,
            ).dumps()
        )

    for record in legacy_records:
        assert record["greeting"] == GREETING_LEGACY_CREDS
        assert record["auth"] is None
        assert (
            record["connect"]
            == ConnectRequest(
                host="127.0.0.1",
                port=80,
            ).dumps()
        )


async def _connect_mixed_policy(port: int, index: int) -> Any:
    if index % 2 == 0:
        proxy = AsyncioProxyV2(
            ProxyType.SOCKS5,
            "127.0.0.1",
            port,
            username=f"async-user-{index}-\u00fc",
            password=f"async-pw-{index}",
            require_auth=True,
        )
    else:
        proxy = AsyncioProxyV2(
            ProxyType.SOCKS5,
            "127.0.0.1",
            port,
            username=f"async-legacy-{index}",
            password=f"async-legacy-pw-{index}",
            require_auth=False,
        )
    return await proxy.connect("127.0.0.1", 80, timeout=10)


class _AsyncFakeSocks5Server:
    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []
        self._server: asyncio.AbstractServer | None = None
        self.port = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self.handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def wait_records(self, count: int, timeout: float = 10) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while len(self.records) < count:
            if loop.time() > deadline:
                raise AssertionError(
                    f"timed out waiting for {count} records, got {len(self.records)}"
                )
            await asyncio.sleep(0.02)

    async def handle(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        record: dict[str, Any] = {}
        try:
            greeting_header = await reader.readexactly(2)
            methods = await reader.readexactly(greeting_header[1])
            record["greeting"] = greeting_header + methods

            if methods == bytes([0x02]):
                await self._handle_strict(reader, writer, record)
            else:
                await self._handle_legacy(reader, writer, record)

            self.records.append(record)
        except (asyncio.IncompleteReadError, OSError, ConnectionError):
            return
        finally:
            writer.close()

    async def _handle_strict(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        record: dict[str, Any],
    ) -> None:
        writer.write(METHOD_REPLY_USERNAME_PASSWORD)
        await writer.drain()
        auth_version = await reader.readexactly(1)
        assert auth_version == b"\x01"
        username_len_byte = await reader.readexactly(1)
        username = await reader.readexactly(username_len_byte[0])
        password_len_byte = await reader.readexactly(1)
        password = await reader.readexactly(password_len_byte[0])
        record["auth"] = (
            b"\x01" + username_len_byte + username + password_len_byte + password
        )
        writer.write(AUTH_REPLY_GRANTED)
        await writer.drain()
        record["connect"] = await _async_read_connect(reader)
        writer.write(CONNECT_REPLY_IPV4)
        await writer.drain()
        record["policy"] = "strict"

    async def _handle_legacy(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        record: dict[str, Any],
    ) -> None:
        writer.write(METHOD_REPLY_NO_AUTH)
        await writer.drain()
        record["auth"] = None
        record["connect"] = await _async_read_connect(reader)
        writer.write(CONNECT_REPLY_IPV4)
        await writer.drain()
        record["policy"] = "legacy"


# End-to-end against the repository's local tiny-proxy doubles --------------


def test_integration_strict_rejects_local_no_auth_socks5() -> None:
    # The local no-auth SOCKS5 double has no credentials configured, so a
    # strict client that offers only method 0x02 is rejected at the method
    # negotiation (the server answers 0xFF or 0x00), never sending CONNECT.
    proxy = SyncProxyV1(
        ProxyType.SOCKS5,
        PROXY_HOST_IPV4,
        SOCKS5_PROXY_PORT_NO_AUTH,
        username=LOGIN,
        password=PROXY_PASSWORD,
        require_auth=True,
    )
    with pytest.raises(ProxyError) as exc_info:
        proxy.connect(TEST_HOST_IPV4, TEST_PORT_IPV4, timeout=10)
    assert isinstance(exc_info.value.__cause__, ReplyError)


def test_integration_strict_auth_succeeds_against_local_socks5() -> None:
    proxy = SyncProxyV1.from_url(SOCKS5_IPV4_URL, require_auth=True)
    sock = proxy.connect(TEST_HOST_IPV4, TEST_PORT_IPV4, timeout=10)
    try:
        sock.sendall(
            b"GET /ip HTTP/1.1\r\nHost: 127.0.0.1:8889\r\nConnection: close\r\n\r\n"
        )
        response = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            response += chunk
        assert response.split(b"\r\n", 1)[0] == b"HTTP/1.1 200 OK"
    finally:
        sock.close()


@pytest.mark.asyncio
async def test_integration_asyncio_v2_strict_auth_succeeds() -> None:
    proxy = AsyncioProxyV2.from_url(SOCKS5_IPV4_URL, require_auth=True)
    stream = await proxy.connect(TEST_HOST_IPV4, TEST_PORT_IPV4, timeout=15)
    try:
        await stream.write(
            b"GET /ip HTTP/1.1\r\nHost: 127.0.0.1:8889\r\nConnection: close\r\n\r\n"
        )
        response = await stream.read(4096)
        assert response.startswith(b"HTTP/1.1 200")
    finally:
        await stream.close()


@pytest.mark.parametrize("backend", ["asyncio", "trio"])
def test_integration_anyio_v2_strict_auth_succeeds(backend: str) -> None:
    async def run() -> None:
        proxy = AnyioProxyV2.from_url(SOCKS5_IPV4_URL, require_auth=True)
        stream = await proxy.connect(TEST_HOST_IPV4, TEST_PORT_IPV4, timeout=15)
        try:
            await stream.write(
                b"GET /ip HTTP/1.1\r\nHost: 127.0.0.1:8889\r\nConnection: close\r\n\r\n"
            )
            response = await stream.read(4096)
            assert response.startswith(b"HTTP/1.1 200")
        finally:
            await stream.close()

    anyio.run(run, backend=backend)
