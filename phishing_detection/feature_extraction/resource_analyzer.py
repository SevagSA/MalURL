"""E. External resource analysis.

Collects URLs from scripts, iframes, images, stylesheets/icons, forms and
links; normalises them (absolute, no fragment, lower-case host), extracts
hostname + registered domain, marks external ones and deduplicates domains.

Reputation is pluggable (ReputationProvider). The default provider is an
offline set of known-bad registered domains (e.g. a URLhaus/PhishTank dump
loaded once), so there is no API call per resource. Later it can wrap
URLhaus, PhishTank or the group's URL model. Note: the
``res_known_malicious_*`` features are excluded from training by default
(config.EXCLUDED_FROM_MODEL_PREFIXES) because the same feeds provide our
labels and would leak them.
"""
from __future__ import annotations

from pathlib import Path
from typing import Iterable, Protocol

from phishing_detection.feature_extraction.context import PageContext
from phishing_detection.feature_extraction.utils import hostname_of, is_ip_address, normalize_url, registered_domain


class ReputationProvider(Protocol):
    def is_malicious(self, registered_domain: str, url: str) -> bool: ...


class NoReputation:
    def is_malicious(self, registered_domain: str, url: str) -> bool:
        return False


class LocalBlocklistReputation:
    """Known-bad registered domains from a text file (one per line) or iterable."""

    def __init__(self, domains: Iterable[str] = (), path: Path | None = None):
        items = set(d.strip().lower() for d in domains if d.strip())
        if path and Path(path).exists():
            items |= {line.strip().lower() for line in Path(path).read_text().splitlines()
                      if line.strip() and not line.startswith("#")}
        self.domains = {registered_domain(d) for d in items}

    def is_malicious(self, registered_domain: str, url: str) -> bool:
        return registered_domain in self.domains


_reputation: ReputationProvider = NoReputation()


def set_reputation_provider(provider: ReputationProvider) -> None:
    global _reputation
    _reputation = provider


RESOURCE_SELECTORS = {
    "script": [("script", "src")],
    "iframe": [("iframe", "src"), ("frame", "src")],
    "image": [("img", "src")],
    "stylesheet": [("link", "href")],
    "form": [("form", "action")],
    "link": [("a", "href")],
}


def collect_resources(ctx: PageContext) -> list[dict]:
    out = []
    for kind, pairs in RESOURCE_SELECTORS.items():
        for tag, attr in pairs:
            for el in ctx.soup.find_all(tag):
                if kind == "stylesheet":
                    rel = " ".join(el.get("rel") or []).lower()
                    if not any(r in rel for r in ("stylesheet", "icon", "preload", "manifest")):
                        continue
                raw = el.get(attr)
                if not raw:
                    continue
                url = normalize_url(str(raw), ctx.base_url)
                if not url:
                    continue
                host = hostname_of(url)
                dom = registered_domain(host)
                out.append({"kind": kind, "url": url, "host": host, "domain": dom,
                            "external": bool(dom) and dom != ctx.domain})
    return out


def analyze_resources(ctx: PageContext, reputation: ReputationProvider | None = None) -> tuple[dict, dict]:
    rep = reputation or _reputation
    res = collect_resources(ctx)
    ext = [r for r in res if r["external"]]
    ext_domains = sorted({r["domain"] for r in ext})
    all_domains = {r["domain"] for r in res}
    non_link = [r for r in res if r["kind"] != "link"]
    ext_non_link = [r for r in non_link if r["external"]]
    bad_domains = sorted({r["domain"] for r in ext if rep.is_malicious(r["domain"], r["url"])})
    mixed = sum(1 for r in non_link if ctx.scheme == "https" and r["url"].startswith("http://"))

    # Domain the page "borrows" most resources from (kits copy the brand's assets).
    counts: dict[str, int] = {}
    for r in ext_non_link:
        counts[r["domain"]] = counts.get(r["domain"], 0) + 1
    top_share = (max(counts.values()) / len(non_link)) if counts and non_link else 0.0

    def n_ext(kind):
        return sum(1 for r in ext if r["kind"] == kind)

    feats = {
        "res_n_urls": len(res),
        "res_n_unique_domains": len(all_domains),
        "res_n_external_domains": len(ext_domains),
        "res_n_external_scripts": n_ext("script"),
        "res_n_external_iframes": n_ext("iframe"),
        "res_n_external_images": n_ext("image"),
        "res_n_external_stylesheets": n_ext("stylesheet"),
        "res_n_external_form_destinations": n_ext("form"),
        "res_n_external_links": n_ext("link"),
        "res_ratio_external": len(ext) / len(res) if res else 0.0,
        "res_ratio_external_non_link": len(ext_non_link) / len(non_link) if non_link else 0.0,
        "res_top_external_domain_share": top_share,
        "res_n_ip_hosts": sum(1 for r in res if is_ip_address(r["host"])),
        "res_n_mixed_content": mixed,
        "res_known_malicious_domains": len(bad_domains),
    }
    details = {"external_domains": ext_domains[:100], "known_malicious_domains": bad_domains}
    return feats, details
