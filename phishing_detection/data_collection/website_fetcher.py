"""Safe website fetcher used during dataset collection.

What it does:
  * downloads ONE HTML document per URL with a plain HTTP GET; it never runs
    JavaScript, never loads sub-resources, never submits forms;
  * enforces timeouts, a response-size limit and a redirect limit;
  * protects against SSRF: every hop (initial URL and each redirect) is
    resolved with DNS and rejected if ANY address is loopback, private,
    link-local, multicast, reserved, CGNAT, unspecified or otherwise not
    globally routable. The TCP connection is then pinned to the vetted IP, so
    a second DNS answer (DNS rebinding) cannot redirect us to an internal host;
  * strips cookie values before anything is stored (attributes only).

Run it inside the isolated collection container (see README); parsing the
downloaded bytes with lxml is the only processing done on untrusted content.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import re
import socket
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

import certifi
import urllib3

from phishing_detection import config

log = logging.getLogger(__name__)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa",
                         ".corp", ".intranet", ".localdomain")
HTML_CONTENT_TYPES = ("text/html", "application/xhtml+xml")


class FetchError(Exception):
    """Fetching failed; ``reason`` is a short machine-readable code."""

    def __init__(self, reason: str, message: str = ""):
        super().__init__(message or reason)
        self.reason = reason


class UnsafeURLError(FetchError):
    """The URL (or a redirect target) points somewhere we must not connect to."""


@dataclass
class FetchResult:
    requested_url: str
    final_url: str = ""
    status: int | None = None
    ok: bool = False
    html: str | None = None
    content_type: str = ""
    request_headers: dict = field(default_factory=dict)
    response_headers: list = field(default_factory=list)   # [(name, value)] sanitised
    redirect_chain: list = field(default_factory=list)     # [(status, url)]
    resolved_ip: str = ""
    truncated: bool = False
    n_bytes: int = 0
    tls_verified: bool | None = None
    error: str = ""
    fetched_at: str = ""
    elapsed_ms: float = 0.0

    def to_record(self) -> dict:
        return asdict(self)


# --------------------------------------------------------------------------- #
# URL / IP validation
# --------------------------------------------------------------------------- #
def is_public_ip(ip_str: str) -> bool:
    """True only for globally routable unicast addresses."""
    try:
        ip = ipaddress.ip_address(ip_str.split("%")[0])
    except ValueError:
        return False
    if ip.version == 6:
        # ::ffff:127.0.0.1, 6to4 and Teredo can smuggle IPv4 targets.
        if ip.ipv4_mapped:
            return is_public_ip(str(ip.ipv4_mapped))
        if ip.sixtofour:
            return is_public_ip(str(ip.sixtofour))
        if ip.teredo:
            return is_public_ip(str(ip.teredo[1]))
    if (ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_multicast
            or ip.is_reserved or ip.is_unspecified):
        return False
    if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):  # CGNAT
        return False
    return ip.is_global


def validate_url(url: str) -> tuple[str, str, int]:
    """Syntactic checks. Returns (scheme, hostname, port) or raises UnsafeURLError."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise UnsafeURLError("bad_url", str(exc)) from exc
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise UnsafeURLError("bad_scheme", f"scheme {scheme!r} not allowed")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise UnsafeURLError("no_host")
    port = port or (443 if scheme == "https" else 80)
    if port not in config.FETCH_ALLOWED_PORTS:
        raise UnsafeURLError("bad_port", f"port {port} not allowed")
    if host == "localhost" or host.endswith(BLOCKED_HOST_SUFFIXES):
        raise UnsafeURLError("internal_name", host)
    try:
        literal = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        literal = None
    if literal is None and "." not in host:
        # Single-label names resolve through search domains -> intranet.
        raise UnsafeURLError("single_label_host", host)
    if literal is not None and not is_public_ip(str(literal)):
        raise UnsafeURLError("private_ip", host)
    return scheme, host, port


def resolve_public(host: str, port: int) -> str:
    """Resolve ``host``; reject if ANY answer is non-public. Returns one vetted IP."""
    try:
        infos = socket.getaddrinfo(host.strip("[]"), port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise FetchError("dns_error", str(exc)) from exc
    addresses = sorted({info[4][0] for info in infos})
    if not addresses:
        raise FetchError("dns_error", "no addresses")
    bad = [a for a in addresses if not is_public_ip(a)]
    if bad:
        raise UnsafeURLError("private_ip_after_dns", f"{host} -> {bad}")
    # Prefer IPv4 (more widely reachable from containers).
    v4 = [a for a in addresses if ":" not in a]
    return (v4 or addresses)[0]


# --------------------------------------------------------------------------- #
# Header helpers
# --------------------------------------------------------------------------- #
def sanitize_set_cookie(value: str) -> str:
    """'sid=abc; Path=/; Secure' -> 'sid=<redacted>; Path=/; Secure'."""
    parts = [p.strip() for p in value.split(";")]
    if not parts or "=" not in parts[0]:
        return "<redacted>"
    name = parts[0].split("=", 1)[0]
    attrs = []
    for p in parts[1:]:
        key = p.split("=", 1)[0].strip().lower()
        if key in ("secure", "httponly", "samesite", "path", "domain", "max-age", "expires"):
            attrs.append(p if key in ("samesite", "path", "domain") else p.split("=", 1)[0])
    return "; ".join([f"{name}=<redacted>"] + attrs)


SENSITIVE_RESPONSE_HEADERS = {"authorization", "proxy-authorization", "cookie"}


def sanitize_response_headers(items) -> list[tuple[str, str]]:
    out = []
    for name, value in items:
        lname = name.lower()
        if lname in SENSITIVE_RESPONSE_HEADERS:
            continue
        if lname == "set-cookie":
            value = sanitize_set_cookie(value)
        out.append((name, value))
    return out


_META_CHARSET = re.compile(rb"<meta[^>]+charset=[\"']?([a-zA-Z0-9_\-]+)", re.IGNORECASE)


def decode_body(body: bytes, content_type: str) -> str:
    charset = None
    m = re.search(r"charset=([\w\-]+)", content_type or "", re.IGNORECASE)
    if m:
        charset = m.group(1)
    else:
        m2 = _META_CHARSET.search(body[:4096])
        if m2:
            charset = m2.group(1).decode("ascii", "ignore")
    for enc in (charset, "utf-8"):
        if not enc:
            continue
        try:
            return body.decode(enc, errors="replace")
        except LookupError:
            continue
    return body.decode("utf-8", errors="replace")


def looks_like_html(body: bytes) -> bool:
    head = body[:1024].lstrip().lower()
    return head.startswith((b"<!doctype html", b"<html", b"<head", b"<body", b"<!--", b"<meta", b"<script", b"<div", b"<title"))


# --------------------------------------------------------------------------- #
# Fetcher
# --------------------------------------------------------------------------- #
class SafeFetcher:
    """Downloads HTML documents with SSRF protection.

    ``proxy_url`` (or env PHISHDET_FETCH_PROXY) routes requests through an
    egress proxy (e.g. a VPN/Tor container). In that mode the proxy performs
    the final DNS lookup, so rebinding protection relies on the proxy; the
    pre-flight DNS check still runs.
    """

    def __init__(self, timeout: float = config.FETCH_TIMEOUT, max_bytes: int = config.FETCH_MAX_BYTES,
                 max_redirects: int = config.FETCH_MAX_REDIRECTS, verify_tls: bool = config.FETCH_VERIFY_TLS,
                 user_agent: str = config.FETCH_USER_AGENT, proxy_url: str | None = None,
                 resolver=resolve_public):
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.max_redirects = max_redirects
        self.verify_tls = verify_tls
        self.user_agent = user_agent
        self.proxy_url = proxy_url if proxy_url is not None else os.getenv("PHISHDET_FETCH_PROXY", "")
        self.resolver = resolver
        ca = os.getenv("PHISHDET_CA_BUNDLE") or os.getenv("REQUESTS_CA_BUNDLE") or certifi.where()
        self._ca_certs = ca
        self._proxy_mgr = None
        if self.proxy_url:
            self._proxy_mgr = urllib3.ProxyManager(
                self.proxy_url, cert_reqs="CERT_REQUIRED" if verify_tls else "CERT_NONE",
                ca_certs=ca, retries=False)

    def request_headers(self) -> dict:
        # No Cookie, no Authorization: we never send credentials anywhere.
        return {
            "User-Agent": self.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.7,es;q=0.3",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "close",
        }

    # -- one hop ------------------------------------------------------------ #
    def _open(self, url: str, headers: dict, deadline: float):
        scheme, host, port = validate_url(url)
        ip = self.resolver(host, port)
        parts = urlsplit(url)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        host_header = host if port in (80, 443) else f"{host}:{port}"
        timeout = urllib3.Timeout(connect=self.timeout, read=self.timeout)
        if self._proxy_mgr is not None:
            clean_url = f"{scheme}://{host_header}{path}"   # drops user:pass@
            resp = self._proxy_mgr.urlopen("GET", clean_url, headers=headers, redirect=False,
                                           preload_content=False, decode_content=True,
                                           retries=False, timeout=timeout)
            return resp, ip
        if scheme == "https":
            pool = urllib3.HTTPSConnectionPool(
                ip, port, server_hostname=host,
                assert_hostname=host if self.verify_tls else False,
                cert_reqs="CERT_REQUIRED" if self.verify_tls else "CERT_NONE",
                ca_certs=self._ca_certs, retries=False, timeout=timeout, maxsize=1)
        else:
            pool = urllib3.HTTPConnectionPool(ip, port, retries=False, timeout=timeout, maxsize=1)
        resp = pool.urlopen("GET", path, headers={**headers, "Host": host_header}, redirect=False,
                            preload_content=False, decode_content=True, retries=False,
                            assert_same_host=False)
        return resp, ip

    def _read_limited(self, resp, deadline: float) -> tuple[bytes, bool]:
        chunks, total, truncated = [], 0, False
        for chunk in resp.stream(64 * 1024, decode_content=True):
            chunks.append(chunk)
            total += len(chunk)
            if total > self.max_bytes:
                truncated = True
                break
            if time.monotonic() > deadline:
                raise FetchError("timeout", "overall deadline exceeded")
        resp.release_conn()
        body = b"".join(chunks)
        return body[: self.max_bytes], truncated

    # -- public API --------------------------------------------------------- #
    def fetch(self, url: str) -> FetchResult:
        started = time.monotonic()
        deadline = started + self.timeout * (self.max_redirects + 2)
        result = FetchResult(requested_url=url,
                             fetched_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                             request_headers=self.request_headers(),
                             tls_verified=self.verify_tls if url.lower().startswith("https") else None)
        current = url
        try:
            for hop in range(self.max_redirects + 1):
                resp, ip = self._open(current, result.request_headers, deadline)
                result.resolved_ip = ip
                status = resp.status
                if status in (301, 302, 303, 307, 308):
                    location = resp.headers.get("Location", "")
                    resp.drain_conn()
                    resp.release_conn()
                    if not location:
                        raise FetchError("redirect_without_location")
                    result.redirect_chain.append((status, current))
                    current = urljoin(current, location)
                    continue
                result.final_url = current
                result.status = status
                result.response_headers = sanitize_response_headers(resp.headers.items())
                result.content_type = resp.headers.get("Content-Type", "")
                body, truncated = self._read_limited(resp, deadline)
                result.truncated = truncated
                result.n_bytes = len(body)
                ctype = result.content_type.lower()
                is_html = any(t in ctype for t in HTML_CONTENT_TYPES) or (
                    (not ctype or "text/plain" in ctype) and looks_like_html(body))
                if is_html:
                    result.html = decode_body(body, result.content_type)
                if not 200 <= status < 300:
                    result.error = f"http_{status}"
                elif not is_html:
                    result.error = "non_html"
                result.ok = not result.error
                break
            else:
                raise FetchError("too_many_redirects")
        except FetchError as exc:
            result.error = exc.reason
            result.ok = False
        except (urllib3.exceptions.HTTPError, OSError) as exc:
            result.error = type(exc).__name__
            result.ok = False
            log.debug("fetch %s failed: %s", url, exc)
        result.elapsed_ms = round((time.monotonic() - started) * 1000, 1)
        if not result.final_url:
            result.final_url = current
        return result
