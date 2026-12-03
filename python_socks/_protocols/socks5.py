# ruff:noqa:TRY004
from __future__ import annotations

import enum
import ipaddress
import socket
from dataclasses import dataclass, field
from functools import singledispatchmethod
from typing import Union, final

from .._errors import ProxyConfigurationError
from .._helpers import is_ip_address
from .._types import ProxyType
from .errors import ReplyError

RSV = NULL = AUTH_GRANTED = 0x00
SOCKS_VER = 0x05
AUTH_VERSION = 0x01
AUTH_FIELD_MAX_LENGTH = 0xFF  # length prefix is a single octet


class AuthMethod(enum.IntEnum):
    ANONYMOUS = 0x00
    GSSAPI = 0x01
    USERNAME_PASSWORD = 0x02
    NO_ACCEPTABLE = 0xFF


class AddressType(enum.IntEnum):
    IPV4 = 0x01
    DOMAIN = 0x03
    IPV6 = 0x04

    @classmethod
    def from_ip_ver(cls, ver: int) -> AddressType:
        if ver == 4:  # noqa: PLR2004
            return cls.IPV4
        if ver == 6:  # noqa: PLR2004
            return cls.IPV6

        raise ValueError("Invalid IP version")


class Command(enum.IntEnum):
    CONNECT = 0x01
    BIND = 0x02
    UDP_ASSOCIATE = 0x03


class ReplyCode(enum.IntEnum):
    SUCCEEDED = 0x00
    GENERAL_FAILURE = 0x01
    CONNECTION_NOT_ALLOWED = 0x02
    NETWORK_UNREACHABLE = 0x03
    HOST_UNREACHABLE = 0x04
    CONNECTION_REFUSED = 0x05
    TTL_EXPIRED = 0x06
    COMMAND_NOT_SUPPORTED = 0x07
    ADDRESS_TYPE_NOT_SUPPORTED = 0x08


ReplyMessages = {
    ReplyCode.SUCCEEDED: "Request granted",
    ReplyCode.GENERAL_FAILURE: "General SOCKS server failure",
    ReplyCode.CONNECTION_NOT_ALLOWED: "Connection not allowed by ruleset",
    ReplyCode.NETWORK_UNREACHABLE: "Network unreachable",
    ReplyCode.HOST_UNREACHABLE: "Host unreachable",
    ReplyCode.CONNECTION_REFUSED: "Connection refused by destination host",
    ReplyCode.TTL_EXPIRED: "TTL expired",
    ReplyCode.COMMAND_NOT_SUPPORTED: "Command not supported or protocol error",
    ReplyCode.ADDRESS_TYPE_NOT_SUPPORTED: "Address type not supported",
}


def encode_auth_field(value: str, field_name: str) -> bytes:
    """Encode a username/password field as UTF-8 and check the wire limit.

    The SOCKS5 username/password sub-negotiation (RFC 1929) prefixes each
    field with a single length octet, so the UTF-8 encoded length must not
    exceed 255 bytes. Error messages intentionally contain only the field
    name and byte counts, never the credential value.
    """
    if not isinstance(value, str):
        raise ProxyConfigurationError(
            f"SOCKS5 {field_name} must be a string, got {type(value).__name__}"
        )

    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        raise ProxyConfigurationError(
            f"SOCKS5 {field_name} must be encodable as UTF-8"
        ) from None

    if len(encoded) > AUTH_FIELD_MAX_LENGTH:
        raise ProxyConfigurationError(
            f"SOCKS5 {field_name} encoded as UTF-8 is {len(encoded)} bytes; "
            f"the protocol limit is {AUTH_FIELD_MAX_LENGTH} bytes"
        )

    return encoded


def validate_required_credentials(
    username: str | None,
    password: str | None,
) -> None:
    """Validate credentials for a handshake that requires authentication.

    Raises ``ProxyConfigurationError`` before any network connection is made
    when either credential is missing/empty or cannot be encoded on the wire.
    """
    if not username:
        raise ProxyConfigurationError(
            "SOCKS5 authentication is required but no username is configured"
        )
    if not password:
        raise ProxyConfigurationError(
            "SOCKS5 authentication is required but no password is configured"
        )

    encode_auth_field(username, "username")
    encode_auth_field(password, "password")


def validate_auth_config(
    proxy_type: ProxyType,
    username: str | None,
    password: str | None,
    require_auth: bool,  # noqa: FBT001
) -> None:
    """Validate the explicit-auth policy for a proxy configuration.

    The strict requirement is SOCKS5-only; other proxy types ignore the flag
    because their own authentication handshake is unrelated.
    """
    if require_auth and proxy_type == ProxyType.SOCKS5:
        validate_required_credentials(username, password)


@dataclass
class AuthMethodsRequest:
    username: str | None
    password: str | None
    require_auth: bool = False
    methods: bytearray = field(init=False)

    def __post_init__(self) -> None:
        if self.require_auth:
            # Strict mode: only propose username/password, so a server that
            # picks NO_AUTH (or anything else) is rejected before CONNECT.
            validate_required_credentials(self.username, self.password)
            self.methods = bytearray([AuthMethod.USERNAME_PASSWORD])
            return

        # Legacy/default behaviour: offer NO AUTH first and additionally
        # username/password when credentials were configured.
        methods = bytearray([AuthMethod.ANONYMOUS])

        if self.username and self.password:
            methods.append(AuthMethod.USERNAME_PASSWORD)

        self.methods = methods

    def __repr__(self) -> str:
        return (
            "AuthMethodsRequest("
            f"username=<redacted>, password=<redacted>, "
            f"require_auth={self.require_auth}, methods={bytes(self.methods)!r})"
        )

    def dumps(self) -> bytes:
        return bytes([SOCKS_VER, len(self.methods)]) + self.methods


@dataclass
class AuthMethodReply:
    SIZE = 2

    ver: int
    method: AuthMethod

    def validate(self, request: AuthMethodsRequest) -> None:
        if request.require_auth and self.method != AuthMethod.USERNAME_PASSWORD:
            raise ReplyError(
                "SOCKS5 server selected "
                f"{self.method.name} (0x{self.method.value:02X}) but "
                "username/password authentication is required"
            )

        if self.method not in request.methods:  # pragma: no cover
            raise ReplyError(f"Unexpected SOCKS authentication method: {self.method}")

    @classmethod
    def loads(cls, data: bytes) -> AuthMethodReply:
        if len(data) != cls.SIZE:
            raise ReplyError("Malformed authentication method reply")

        ver = data[0]
        if ver != SOCKS_VER:  # pragma: no cover
            raise ReplyError(f"Unexpected SOCKS version number: {ver}")

        try:
            method = AuthMethod(data[1])
        except ValueError as e:
            raise ReplyError(f"Invalid authentication method: {data[1]:#02X}") from e

        if method == AuthMethod.NO_ACCEPTABLE:  # pragma: no cover
            raise ReplyError("No acceptable authentication methods were offered")

        return cls(ver=ver, method=method)


@dataclass
class AuthRequest:
    username: str
    password: str

    def dumps(self) -> bytes:
        data = bytearray()
        username = encode_auth_field(self.username, "username")
        password = encode_auth_field(self.password, "password")

        data.append(AUTH_VERSION)
        data.append(len(username))
        data += username
        data.append(len(password))
        data += password
        return bytes(data)

    def __repr__(self) -> str:
        return "AuthRequest(username=<redacted>, password=<redacted>)"


@dataclass
class AuthReply:
    SIZE = 2

    ver: int
    status: int

    @classmethod
    def loads(cls, data: bytes) -> AuthReply:
        if len(data) != cls.SIZE:
            raise ReplyError("Malformed auth reply")

        ver = data[0]
        if ver != AUTH_VERSION:  # pragma: no cover
            raise ReplyError("Invalid authentication response")

        status = data[1]
        if status != AUTH_GRANTED:  # pragma: no cover
            raise ReplyError("Username and password authentication failure")

        return cls(ver=ver, status=status)


@dataclass
class ConnectRequest:
    host: str  # hostname or IPv4 or IPv6 address
    port: int

    def dumps(self) -> bytes:
        data = bytearray([SOCKS_VER, Command.CONNECT, RSV])
        data += self._build_addr_request()
        return bytes(data)

    def _build_addr_request(self) -> bytes:
        port = self.port.to_bytes(2, "big")

        if is_ip_address(self.host):
            ip = ipaddress.ip_address(self.host)
            address_type = AddressType.from_ip_ver(ip.version)
            return bytes([address_type]) + ip.packed + port
        else:  # noqa: RET505
            address_type = AddressType.DOMAIN
            host = self.host.encode("idna")
            return bytes([address_type, len(host)]) + host + port


@dataclass
class ConnectReply:
    ver: int
    reply: ReplyCode
    rsv: int
    bound_host: str
    bound_port: int

    def validate(self) -> None:
        pass

    @classmethod
    def loads(cls, data: bytes) -> ConnectReply:  # noqa: C901
        if not data:
            raise ReplyError("Empty connect reply")

        ver = data[0]
        if ver != SOCKS_VER:  # pragma: no cover
            raise ReplyError(f"Unexpected SOCKS version number: {ver:#02X}")

        try:
            reply = ReplyCode(data[1])
        except IndexError as e:
            raise ReplyError("Malformed connect reply") from e
        except ValueError as e:
            raise ReplyError(f"Invalid reply code: {data[1]:#02X}") from e

        if reply != ReplyCode.SUCCEEDED:  # pragma: no cover
            msg = ReplyMessages.get(reply, "Unknown error")
            raise ReplyError(msg, error_code=reply)

        try:
            rsv = data[2]
        except IndexError as e:
            raise ReplyError("Malformed connect reply") from e

        if rsv != RSV:  # pragma: no cover
            raise ReplyError(f"The reserved byte must be {RSV:#02X}")

        try:
            addr_type = data[3]
            bnd_host_data = data[4:-2]
            bnd_port_data = data[-2:]
        except IndexError as e:
            raise ReplyError("Malformed connect reply") from e

        if addr_type == AddressType.IPV4:
            bnd_host = socket.inet_ntop(socket.AF_INET, bnd_host_data)
        elif addr_type == AddressType.IPV6:
            bnd_host = socket.inet_ntop(socket.AF_INET6, bnd_host_data)
        elif addr_type == AddressType.DOMAIN:  # pragma: no cover
            # host_len = bnd_host_data[0]
            bnd_host = bnd_host_data[1:].decode()
        else:  # pragma: no cover
            raise ReplyError(f"Invalid address type: {addr_type:#02X}")

        bnd_port = int.from_bytes(bnd_port_data, "big")

        return cls(
            ver=ver,
            reply=reply,
            rsv=rsv,
            bound_host=bnd_host,
            bound_port=bnd_port,
        )


@final
class StateServerWaitingForAuthMethods:
    pass


@final
@dataclass
class StateClientSentAuthMethods:
    data: AuthMethodsRequest


@final
@dataclass
class StateServerWaitingForAuth:
    data: AuthMethodReply


@final
@dataclass
class StateClientAuthenticated:
    data: AuthReply | None = None


@final
@dataclass
class StateClientSentAuthRequest:
    data: AuthRequest


@final
@dataclass
class StateClientSentConnectRequest:
    data: ConnectRequest


@final
@dataclass
class StateServerConnected:
    data: ConnectReply


Request = Union[
    AuthMethodsRequest,
    AuthRequest,
    ConnectRequest,
]

Reply = Union[
    AuthMethodReply,
    AuthReply,
    ConnectReply,
]

ConnectionState = Union[
    StateServerWaitingForAuthMethods,
    StateClientSentAuthMethods,
    StateServerWaitingForAuth,
    StateClientSentAuthRequest,
    StateClientAuthenticated,
    StateClientSentConnectRequest,
    StateServerConnected,
]


class Connection:
    def __init__(self) -> None:
        self._state: ConnectionState = StateServerWaitingForAuthMethods()

    @singledispatchmethod
    def send(self, request: Request) -> bytes:
        raise RuntimeError(f"Invalid request type: {request.__class__}")

    @send.register
    def _send_auth_methods(self, request: AuthMethodsRequest) -> bytes:
        if not isinstance(self._state, StateServerWaitingForAuthMethods):
            raise RuntimeError("Server is not currently waiting for auth methods")
        self._state = StateClientSentAuthMethods(request)
        return request.dumps()

    @send.register
    def _send_auth(self, request: AuthRequest) -> bytes:
        if not isinstance(self._state, StateServerWaitingForAuth):
            raise RuntimeError("Server is not currently waiting for authentication")
        self._state = StateClientSentAuthRequest(request)
        return request.dumps()

    @send.register
    def _send_connect(self, request: ConnectRequest) -> bytes:
        if not isinstance(self._state, StateClientAuthenticated):
            raise RuntimeError("Client is not authenticated")
        self._state = StateClientSentConnectRequest(request)
        return request.dumps()

    def receive(self, data: bytes) -> Reply:
        reply: Reply

        if isinstance(self._state, StateClientSentAuthMethods):
            reply = AuthMethodReply.loads(data)
            reply.validate(self._state.data)
            if reply.method == AuthMethod.USERNAME_PASSWORD:
                self._state = StateServerWaitingForAuth(data=reply)
            else:
                self._state = StateClientAuthenticated()
            return reply

        if isinstance(self._state, StateClientSentAuthRequest):
            reply = AuthReply.loads(data)
            self._state = StateClientAuthenticated(data=reply)
            return reply

        if isinstance(self._state, StateClientSentConnectRequest):
            reply = ConnectReply.loads(data)
            self._state = StateServerConnected(data=reply)
            return reply

        raise RuntimeError(f"Invalid connection state: {self._state}")

    @property
    def state(self) -> ConnectionState:
        return self._state
