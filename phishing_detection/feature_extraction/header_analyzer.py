"""F. HTTP header analysis.

Only the PRESENCE / shape of headers is used. Values of Cookie and
Set-Cookie are never kept (only counts and Secure/HttpOnly flags).

Request-header features (prefix ``req_``) are computed for indicators and
future rules but EXCLUDED from model training by default: during training
the request headers are the ones our crawler sent (no Referer, no Cookie...),
so they would carry no signal there and shift in production.
Unusual headers are behavioural hints, not proof of phishing.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin

from phishing_detection.feature_extraction.context import PageContext
from phishing_detection.feature_extraction.utils import hostname_of, is_ip_address, registered_domain

SERVER_FAMILIES = ["nginx", "apache", "cloudflare", "litespeed", "iis", "gws", "envoy", "openresty"]
SECURITY_HEADERS = ["content-security-policy", "x-frame-options", "strict-transport-security",
                    "x-content-type-options", "referrer-policy", "permissions-policy"]


def analyze_headers(ctx: PageContext) -> tuple[dict, dict]:
    req, resp = ctx.request_headers, ctx.response_headers
    feats: dict = {}

    # ---- request ---------------------------------------------------------- #
    host_hdr = (req.get("host") or "").split(":")[0].lower()
    referer = req.get("referer") or ""
    origin = req.get("origin") or ""
    feats.update({
        "req_has_headers": int(bool(req.names())),
        "req_host_mismatch": int(bool(host_hdr) and host_hdr != ctx.host),
        "req_has_referer": int(bool(referer)),
        "req_referer_external": int(bool(referer) and ctx.is_external(referer)),
        "req_has_origin": int(bool(origin)),
        "req_origin_mismatch": int(bool(origin) and origin != "null" and ctx.is_external(origin)),
        "req_has_cookie": int("cookie" in req),
        "req_has_accept_language": int("accept-language" in req),
        "req_has_user_agent": int("user-agent" in req),
    })

    # ---- response --------------------------------------------------------- #
    has_resp = bool(resp.names())
    ctype = (resp.get("content-type") or "").lower()
    body_html = bool(re.match(r"\s*(<!doctype html|<html|<head|<body)", ctx.html[:500], re.I))
    declared_len = resp.get("content-length")
    len_mismatch = 0
    if declared_len and declared_len.isdigit() and ctx.html:
        actual = len(ctx.html.encode("utf-8", errors="ignore"))
        enc = (resp.get("content-encoding") or "").lower()
        if not enc and abs(int(declared_len) - actual) > max(512, 0.2 * actual):
            len_mismatch = 1
    location = resp.get("location") or ""
    loc_url = urljoin(ctx.url, location) if location else ""
    loc_host = hostname_of(loc_url) if loc_url else ""
    server = (resp.get("server") or "").lower()
    powered = (resp.get("x-powered-by") or "").lower()
    cookies = resp.get_all("set-cookie")
    secure = sum(1 for c in cookies if "secure" in c.lower())
    httponly = sum(1 for c in cookies if "httponly" in c.lower())
    csp = resp.get("content-security-policy") or ""

    feats.update({
        "hdr_has_response_headers": int(has_resp),
        "hdr_n_response_headers": len(resp.names()),
        "hdr_content_type_missing": int(has_resp and not ctype),
        "hdr_content_type_html": int("html" in ctype),
        "hdr_content_type_unexpected": int(bool(ctype) and "html" not in ctype and body_html),
        "hdr_content_length_mismatch": len_mismatch,
        "hdr_has_location": int(bool(location)),
        "hdr_location_external": int(bool(loc_host) and registered_domain(loc_host) != ctx.domain),
        "hdr_location_ip": int(bool(loc_host) and is_ip_address(loc_host)),
        "hdr_has_server": int(bool(server)),
        "hdr_server_has_version": int(bool(re.search(r"/\d", server))),
        "hdr_has_x_powered_by": int(bool(powered)),
        "hdr_x_powered_by_php": int("php" in powered),
        "hdr_n_set_cookie": len(cookies),
        "hdr_set_cookie_secure_ratio": secure / len(cookies) if cookies else 0.0,
        "hdr_set_cookie_httponly_ratio": httponly / len(cookies) if cookies else 0.0,
        "hdr_has_csp": int(bool(csp)),
        "hdr_csp_length": len(csp),
        "hdr_has_xfo": int("x-frame-options" in resp),
        "hdr_has_hsts": int("strict-transport-security" in resp),
        "hdr_n_security_headers": sum(1 for h in SECURITY_HEADERS if h in resp),
        "hdr_has_cache_control": int("cache-control" in resp),
    })
    family = next((f for f in SERVER_FAMILIES if f in server), "other" if server else "none")
    for f in SERVER_FAMILIES + ["other", "none"]:
        feats[f"hdr_server_{f}"] = int(family == f)

    details = {"server": server[:80], "content_type": ctype[:80], "location": loc_url[:300]}
    return feats, details
