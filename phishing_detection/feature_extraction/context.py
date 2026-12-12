"""Parsed page shared by all analyzers (parse the HTML only once)."""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import cached_property
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from phishing_detection import config
from phishing_detection.feature_extraction.utils import (
    HeaderView, collapse_ws, ensure_scheme, hostname_of, registered_domain)

INVISIBLE_TAGS = ("script", "style", "noscript", "template", "svg", "head")


@dataclass
class PageContext:
    url: str
    html: str
    request_headers: HeaderView
    response_headers: HeaderView
    soup: BeautifulSoup = field(repr=False, default=None)

    @classmethod
    def build(cls, url: str, html: str | bytes | None, request_headers=None, response_headers=None) -> "PageContext":
        if isinstance(html, bytes):
            html = html.decode("utf-8", errors="replace")
        html = (html or "")[: config.MAX_HTML_CHARS]
        try:
            soup = BeautifulSoup(html, "lxml")
        except Exception:  # pragma: no cover - lxml missing
            soup = BeautifulSoup(html, "html.parser")
        return cls(url=ensure_scheme(url), html=html, request_headers=HeaderView(request_headers),
                   response_headers=HeaderView(response_headers), soup=soup)

    @cached_property
    def host(self) -> str:
        return hostname_of(self.url)

    @cached_property
    def domain(self) -> str:
        return registered_domain(self.host) if self.host else ""

    @cached_property
    def scheme(self) -> str:
        return urlsplit(self.url).scheme.lower()

    @cached_property
    def base_url(self) -> str:
        """Document base URL, honouring <base href> (phishing kits use it to load
        resources from the brand's real site)."""
        tag = self.soup.find("base", href=True)
        if tag:
            try:
                return urljoin(self.url, tag["href"])
            except ValueError:
                pass
        return self.url

    @cached_property
    def title(self) -> str:
        t = self.soup.title
        return collapse_ws(t.get_text(" ")) if t else ""

    @cached_property
    def visible_text(self) -> str:
        # Work on a copy-free traversal: collect strings not inside invisible tags.
        parts = []
        body = self.soup.body or self.soup
        for s in body.find_all(string=True):
            parent = s.parent
            if parent is None or parent.name in INVISIBLE_TAGS:
                continue
            if any(p.name in INVISIBLE_TAGS for p in s.parents if p is not None):
                continue
            parts.append(str(s))
        return collapse_ws(" ".join(parts))[: config.MAX_VISIBLE_TEXT_CHARS]

    def is_external(self, url_or_host: str) -> bool:
        dom = registered_domain(url_or_host)
        return bool(dom) and dom != self.domain
