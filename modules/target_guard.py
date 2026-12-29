cat > modules/target_guard.py <<'EOF'
"""SSRF-hardened, IP-pinned, redirect-revalidating HTTP client for BugHunter."""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urljoin, urlsplit, urlunsplit

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
ScopeChecker = Callable[[str], None]
DnsResolver = Callable[[str, int], list[str]]

_ALLOWED_SCHEMES = frozenset({"http", "https"})
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_DEFAULT_USER_AGENT = "BugHunter/1.0 (+authorized-security-assessment)"

_BLOCKED_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
        "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
        "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "fc00::/7",
        "fe80::/10", "ff00::/8", "fd00:ec2::254/128",
    )
)
_METADATA_IPS = frozenset({
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("fd00:ec2::254"),
})


class TargetGuardError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class BlockedTargetError(TargetGuardError):
    """Raised when a URL, IP, redirect, or scope rule is violated."""


class ResponseTooLargeError(TargetGuardError):
    """Raised when a target response exceeds max_response_bytes."""


@dataclass(frozen=True)
class ParsedTarget:
    url: str
    scheme: str
    hostname: str
    port: int
    path_and_query: str
    host_header: str


@dataclass(frozen=True)
class SafeResponse:
    url: str
    status_code: int
    headers: dict[str, str]
    body: bytes
    pinned_ip: str
    redirect_chain: tuple[str, ...] = field(default_factory=tuple)
    set_cookies: tuple[str, ...] = field(default_factory=tuple)

    def get_header(self, name: str, default: str = "") -> str:
        target = name.lower()
        for key, value in self.headers.items():
            if key.lower() == target:
                return value
        return default


def normalize_hostname(raw_host: str) -> str:
    host = raw_host.strip().rstrip(".").lower()
    if not host:
        raise BlockedTargetError("INVALID_URL", "URL is missing a hostname.")
    if any(ch in host for ch in (" ", "\t", "\r", "\n", "\x00")):
        raise BlockedTargetError("INVALID_URL", "Hostname contains invalid characters.")
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    try:
        return host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise BlockedTargetError("INVALID_URL", f"Invalid hostname encoding: {host!r}.") from exc


def parse_and_validate_url(url: str) -> ParsedTarget:
    raw = (url or "").strip()
    if not raw:
        raise BlockedTargetError("INVALID_URL", "Target URL cannot be empty.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise BlockedTargetError("INVALID_URL", "Target URL contains control characters.")
    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise BlockedTargetError("BLOCKED_SCHEME", f"Only http and https URLs are allowed (got {scheme or 'empty'}).")
    if parts.username is not None or parts.password is not None:
        raise BlockedTargetError("EMBEDDED_CREDENTIALS", "URLs with embedded credentials are rejected.")
    if not parts.hostname:
        raise BlockedTargetError("INVALID_URL", "Target URL is missing a hostname.")
    try:
        port = parts.port
    except ValueError as exc:
        raise BlockedTargetError("INVALID_URL", "Target URL contains an invalid port.") from exc
    default_port = 443 if scheme == "https" else 80
    effective_port = port if port is not None else default_port
    if not (1 <= effective_port <= 65535):
        raise BlockedTargetError("INVALID_URL", "Target port must be between 1 and 65535.")
    hostname = normalize_hostname(parts.hostname)
    formatted_host = f"[{hostname}]" if ":" in hostname else hostname
    host_header = formatted_host if effective_port == default_port else f"{formatted_host}:{effective_port}"
    path = parts.path if parts.path else "/"
    path_and_query = f"{path}?{parts.query}" if parts.query else path
    canonical_url = urlunsplit((scheme, host_header, path, parts.query, ""))
    return ParsedTarget(canonical_url, scheme, hostname, effective_port, path_and_query, host_header)


def _unwrap_ip(raw_ip: str) -> IPAddress:
    try:
        addr = ipaddress.ip_address(raw_ip.strip())
    except ValueError as exc:
        raise BlockedTargetError("INVALID_IP", f"Invalid resolved IP: {raw_ip!r}.") from exc
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def is_metadata_ip(raw_ip: str) -> bool:
    return _unwrap_ip(raw_ip) in _METADATA_IPS


def is_blocked_ip(raw_ip: str) -> bool:
    addr = _unwrap_ip(raw_ip)
    if (
        addr in _METADATA_IPS or addr.is_private or addr.is_loopback
        or addr.is_link_local or addr.is_multicast or addr.is_reserved or addr.is_unspecified
    ):
        return True
    return any(addr in network for network in _BLOCKED_NETWORKS)


def default_dns_resolver(hostname: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise BlockedTargetError("DNS_FAILED", f"Could not resolve hostname {hostname!r}.") from exc
    ips: list[str] = []
    for info in infos:
        if info[4]:
            ip_str = str(info[4][0]).split("%", 1)[0]
            if ip_str not in ips:
                ips.append(ip_str)
    if not ips:
        raise BlockedTargetError("DNS_FAILED", f"Hostname {hostname!r} returned no IP addresses.")
    return ips


class PerTargetRateLimiter:
    def __init__(
        self,
        default_rps: float = 1.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if default_rps <= 0:
            raise ValueError("default_rps must be > 0.")
        self._default_rps = float(default_rps)
        self._clock = clock
        self._sleep = sleep
        self._lock = threading.Lock()
        self._next_allowed: dict[str, float] = {}

    def wait(self, host: str, max_rps: float | None = None) -> float:
        effective_rps = self._default_rps
        if max_rps is not None and max_rps > 0:
            effective_rps = min(effective_rps, float(max_rps))
        interval = 1.0 / effective_rps
        with self._lock:
            now = self._clock()
            allowed_at = self._next_allowed.get(host, now)
            delay = max(0.0, allowed_at - now)
            self._next_allowed[host] = max(now, allowed_at) + interval
        if delay > 0:
            self._sleep(delay)
        return delay


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, pinned_ip: str, port: int, timeout: float) -> None:
        super().__init__(host=pinned_ip, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        family = socket.AF_INET6 if ":" in self._pinned_ip else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect((self._pinned_ip, self.port))
        except Exception:
            sock.close()
            raise
        self.sock = sock


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, pinned_ip: str, sni_hostname: str, port: int, timeout: float, context: ssl.SSLContext) -> None:
        super().__init__(host=sni_hostname, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip
        self._sni_hostname = sni_hostname

    def connect(self) -> None:
        family = socket.AF_INET6 if ":" in self._pinned_ip else socket.AF_INET
        raw_sock = socket.socket(family, socket.SOCK_STREAM)
        raw_sock.settimeout(self.timeout)
        try:
            raw_sock.connect((self._pinned_ip, self.port))
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._sni_hostname)
        except Exception:
            raw_sock.close()
            raise


class TargetGuard:
    def __init__(
        self,
        *,
        app_env: str = "production",
        lab_targets: tuple[str, ...] = (),
        timeout_seconds: float = 10.0,
        max_response_bytes: int = 2_097_152,
        max_redirects: int = 5,
        default_rate_limit_rps: float = 1.0,
        resolver: DnsResolver = default_dns_resolver,
        rate_limiter: PerTargetRateLimiter | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        env = app_env.strip().lower()
        if env == "production" and lab_targets:
            raise ValueError("LAB_TARGETS cannot be enabled when app_env='production'.")
        self._app_env = env
        self._timeout = float(timeout_seconds)
        self._max_bytes = int(max_response_bytes)
        self._max_redirects = int(max_redirects)
        self._resolver = resolver
        self._rate_limiter = rate_limiter or PerTargetRateLimiter(default_rps=default_rate_limit_rps)
        self._ssl_context = ssl_context or ssl.create_default_context()
        self._lab_allowlist = frozenset(
            (p.scheme, p.hostname, p.port)
            for p in (parse_and_validate_url(entry) for entry in lab_targets)
        )

    def _is_lab_allowed(self, target: ParsedTarget) -> bool:
        if self._app_env == "production":
            return False
        return (target.scheme, target.hostname, target.port) in self._lab_allowlist

    def resolve_and_validate(self, target: ParsedTarget) -> str:
        lab_allowed = self._is_lab_allowed(target)
        resolved_ips = self._resolver(target.hostname, target.port)
        if not resolved_ips:
            raise BlockedTargetError("DNS_FAILED", f"No IP resolved for {target.hostname!r}.")
        for ip_str in resolved_ips:
            if is_metadata_ip(ip_str):
                raise BlockedTargetError("BLOCKED_METADATA_IP", "Requests to cloud metadata addresses are always blocked.")
            if not lab_allowed and is_blocked_ip(ip_str):
                raise BlockedTargetError("BLOCKED_PRIVATE_IP", f"Resolved address {ip_str} is non-public or reserved and is blocked.")
        return str(_unwrap_ip(resolved_ips[0]))

    def _open_connection(self, target: ParsedTarget, pinned_ip: str) -> http.client.HTTPConnection:
        if target.scheme == "https":
            return _PinnedHTTPSConnection(pinned_ip, target.hostname, target.port, self._timeout, self._ssl_context)
        return _PinnedHTTPConnection(pinned_ip, target.port, self._timeout)

    def request(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        scope_checker: ScopeChecker | None = None,
        max_rps: float | None = None,
        follow_redirects: bool = True,
    ) -> SafeResponse:
        current_url, current_method = url, method.upper()
        redirect_chain: list[str] = []
        for hop in range(self._max_redirects + 1):
            target = parse_and_validate_url(current_url)
            if scope_checker is not None:
                scope_checker(target.url)
            pinned_ip = self.resolve_and_validate(target)
            self._rate_limiter.wait(target.hostname, max_rps=max_rps)
            req_headers = {
                "Host": target.host_header,
                "User-Agent": _DEFAULT_USER_AGENT,
                "Accept-Encoding": "identity",
                "Connection": "close",
            }
            if headers:
                for key, value in headers.items():
                    if key.lower() not in {"host", "accept-encoding", "connection"}:
                        req_headers[key] = value
            conn = self._open_connection(target, pinned_ip)
            try:
                conn.putrequest(current_method, target.path_and_query, skip_host=True, skip_accept_encoding=True)
                for key, value in req_headers.items():
                    conn.putheader(key, value)
                conn.endheaders()
                resp = conn.getresponse()
                status_code = resp.status
                raw_pairs = resp.getheaders()
                resp_headers = {k: v for k, v in raw_pairs}
                set_cookies = tuple(v for k, v in raw_pairs if k.lower() == "set-cookie")
                if follow_redirects and status_code in _REDIRECT_STATUSES:
                    location = resp.getheader("Location")
                    if not location:
                        raise BlockedTargetError("INVALID_REDIRECT", "Redirect response missing Location header.")
                    if hop >= self._max_redirects:
                        raise BlockedTargetError("TOO_MANY_REDIRECTS", f"Exceeded maximum redirect limit ({self._max_redirects}).")
                    redirect_chain.append(target.url)
                    current_url = urljoin(target.url, location)
                    if status_code == 303 or (status_code in (301, 302) and current_method not in {"GET", "HEAD"}):
                        current_method = "GET"
                    continue
                body = resp.read(self._max_bytes + 1)
                if len(body) > self._max_bytes:
                    raise ResponseTooLargeError("RESPONSE_TOO_LARGE", f"Response exceeded {self._max_bytes} byte limit.")
                return SafeResponse(target.url, status_code, resp_headers, body, pinned_ip, tuple(redirect_chain), set_cookies)
            except TargetGuardError:
                raise
            except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
                raise TargetGuardError("NETWORK_ERROR", f"Request failed: {exc}") from exc
            finally:
                conn.close()
        raise BlockedTargetError("TOO_MANY_REDIRECTS", "Exceeded maximum redirect limit.")
EOF
