"""Shared helpers: URL normalisation, registered-domain lookup, entropy."""
from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from functools import lru_cache
from urllib.parse import urljoin, urlsplit, urlunsplit

import tldextract

from phishing_detection import config

_extractor: tldextract.TLDExtract | None = None


def get_extractor() -> tldextract.TLDExtract:
    """tldextract instance backed by the Public Suffix List.

    Private PSL entries are included, so free-hosting subdomains such as
    ``victim.github.io`` or ``x.firebaseapp.com`` count as separate sites
    (very common for phishing; otherwise thousands of unrelated pages would
    share one "domain").
    Uses the PSL snapshot bundled with tldextract unless PHISHDET_PSL_UPDATE=1,
    in which case the live list is downloaded once and cached.
    """
    global _extractor
    if _extractor is None:
        if config.PSL_UPDATE:
            config.PSL_CACHE_DIR.mkdir(parents=True, exist_ok=True)
            _extractor = tldextract.TLDExtract(cache_dir=str(config.PSL_CACHE_DIR),
                                               include_psl_private_domains=True)
        else:
            _extractor = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None,
                                               include_psl_private_domains=True)
    return _extractor


def ensure_scheme(url: str) -> str:
    url = (url or "").strip()
    if url and not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", url):
        url = "http://" + url
    return url


def hostname_of(url: str) -> str:
    try:
        return (urlsplit(ensure_scheme(url)).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def is_ip_address(host: str) -> bool:
    host = (host or "").strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


@lru_cache(maxsize=65536)
def registered_domain(host_or_url: str) -> str:
    """eTLD+1 ("registered domain"), e.g. login.microsoftonline.co.uk -> microsoftonline.co.uk.

    IP literals are returned unchanged. Hosts without a public suffix
    (``localhost``, ``intranet``) are returned as-is.
    """
    host = hostname_of(host_or_url) if ("/" in host_or_url) else host_or_url
    host = (host or "").lower().rstrip(".")
    if not host:
        return ""
    if is_ip_address(host):
        return host.strip("[]")
    ext = get_extractor()(host)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return host


def subdomain_of(host: str) -> str:
    if not host or is_ip_address(host):
        return ""
    return get_extractor()(host).subdomain


def suffix_of(host: str) -> str:
    if not host or is_ip_address(host):
        return ""
    return get_extractor()(host).suffix


def normalize_url(raw: str, base_url: str) -> str | None:
    """Resolve ``raw`` against ``base_url``; drop fragments. None for non-http(s)."""
    if raw is None:
        return None
    raw = raw.strip()
    if not raw or raw.startswith("#"):
        return None
    lowered = raw.lower()
    if lowered.startswith(("javascript:", "mailto:", "data:", "tel:", "about:", "blob:")):
        return None
    try:
        absolute = urljoin(base_url, raw)
        parts = urlsplit(absolute)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    netloc = parts.netloc.lower()
    return urlunsplit((parts.scheme, netloc, parts.path or "/", parts.query, ""))


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum(c / total * math.log2(c / total) for c in counts.values())


_WS = re.compile(r"\s+")


def collapse_ws(text: str) -> str:
    return _WS.sub(" ", text or "").strip()


def phrase_regex(phrases: list[str]) -> re.Pattern:
    """Case-insensitive whole-word/phrase matcher (avoids naive substring hits)."""
    escaped = sorted((re.escape(p) for p in phrases), key=len, reverse=True)
    return re.compile(r"(?<![\w])(?:" + "|".join(escaped) + r")(?![\w])", re.IGNORECASE)


class HeaderView:
    """Case-insensitive, multi-value view over headers.

    Accepts a dict, a list of (name, value) tuples, or mitmproxy's Headers
    (anything with ``.fields`` or ``.items(multi=True)``).
    """

    def __init__(self, headers=None):
        self._items: list[tuple[str, str]] = []
        if headers is None:
            return
        if hasattr(headers, "fields"):  # mitmproxy.http.Headers
            for k, v in headers.fields:
                self._add(k, v)
        elif isinstance(headers, dict):
            for k, v in headers.items():
                if isinstance(v, (list, tuple)):
                    for item in v:
                        self._add(k, item)
                else:
                    self._add(k, v)
        else:
            for k, v in headers:
                self._add(k, v)

    def _add(self, k, v):
        if isinstance(k, bytes):
            k = k.decode("latin-1")
        if isinstance(v, bytes):
            v = v.decode("latin-1")
        self._items.append((str(k).lower(), str(v)))

    def get(self, name: str, default: str | None = None) -> str | None:
        name = name.lower()
        for k, v in self._items:
            if k == name:
                return v
        return default

    def get_all(self, name: str) -> list[str]:
        name = name.lower()
        return [v for k, v in self._items if k == name]

    def __contains__(self, name: str) -> bool:
        return self.get(name) is not None

    def names(self) -> set[str]:
        return {k for k, _ in self._items}
