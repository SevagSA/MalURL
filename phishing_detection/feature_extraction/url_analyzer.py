"""G. URL lexical features.

Kept modular: the group already has a URL model (ml/predict.py). Its score
can be passed in as ``url_model_probability`` and is stored as
``url_model_score``; that column is excluded from training by default so this
classifier stays an independent HTML/JS signal, and the two scores are fused
later in the decision layer.
"""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlsplit

from phishing_detection import config
from phishing_detection.feature_extraction.utils import (
    is_ip_address, registered_domain, shannon_entropy, subdomain_of, suffix_of)

SPECIAL_RE = re.compile(r"[^a-zA-Z0-9]")
TOKEN_RE = re.compile(r"[a-z0-9]+")


def analyze_url(url: str, url_model_probability: float | None = None) -> tuple[dict, dict]:
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        parts, host, port = urlsplit(""), "", None
    path, query = parts.path or "", parts.query or ""
    sub = subdomain_of(host)
    suffix = suffix_of(host)
    tokens = set(TOKEN_RE.findall(url.lower()))
    feats = {
        "url_length": len(url),
        "url_host_length": len(host),
        "url_path_length": len(path),
        "url_query_length": len(query),
        "url_n_subdomains": len([s for s in sub.split(".") if s]) if sub else 0,
        "url_n_dots": url.count("."),
        "url_n_host_dots": host.count("."),
        "url_n_hyphens": url.count("-"),
        "url_n_host_hyphens": host.count("-"),
        "url_n_digits": sum(ch.isdigit() for ch in url),
        "url_n_host_digits": sum(ch.isdigit() for ch in host),
        "url_n_special": len(SPECIAL_RE.findall(url)),
        "url_n_path_segments": len([p for p in path.split("/") if p]),
        "url_n_query_params": len(parse_qsl(query, keep_blank_values=True)),
        "url_has_ip": int(is_ip_address(host)),
        "url_has_at": int("@" in parts.netloc) if parts.netloc else 0,
        "url_has_port": int(port is not None),
        "url_has_double_slash_path": int("//" in path),
        "url_is_https": int(parts.scheme == "https"),
        "url_has_punycode": int("xn--" in host),
        "url_entropy": shannon_entropy(url),
        "url_host_entropy": shannon_entropy(host),
        "url_suspicious_tld": int(suffix.split(".")[-1] in config.SUSPICIOUS_TLDS if suffix else 0),
        "url_is_shortener": int(registered_domain(host) in config.URL_SHORTENERS) if host else 0,
        "url_n_suspicious_tokens": sum(1 for t in config.SUSPICIOUS_URL_TOKENS if t.replace("-", "") in tokens or t in tokens),
        "url_path_has_php": int(path.lower().endswith(".php") or ".php" in path.lower()),
        "url_path_has_html": int(path.lower().endswith((".html", ".htm"))),
        "url_has_email_in_query": int(bool(re.search(r"[\w.+-]+(?:@|%40)[\w-]+\.[\w.]+", query))),
        "url_model_score": float("nan") if url_model_probability is None else float(url_model_probability),
    }
    return feats, {"host": host, "registered_domain": registered_domain(host) if host else ""}
