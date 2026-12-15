"""MalURL Guard mitmproxy addon.  Owners: Ipek (proxy, canary), demo integration.

Two checks per page, both answered by the backend (/analyze):

  1. request()  - before contacting the server, POST {"url"} to the backend.
                  URL band "phishing" -> block page (HTTP 403), the server is never contacted.
  2. response() - for HTML documents only, POST {"url", "html", headers} to the backend,
                  which runs the URL model AND the HTML/JS model and fuses the scores.
                  Fused band "phishing" -> the page is replaced by the block page.

Credential canary (Ipek): when a password is submitted from a page (Referer) whose band
is not "safe", it is replaced by a unique CANARY_... value before it leaves the gateway.
A page the proxy has not scored yet (e.g. restored from the browser cache) is scored
from its URL on the spot.

Settings (environment variables):
  BACKEND_URL     default http://backend:8000/analyze
  URL_BLOCK_BAND  band that blocks at the URL stage: phishing (default), unsure, or off
  HTML_CHECK      1 = run the HTML stage (default 1)
  CANARY          1 = swap passwords on "unsure" hosts (default 1)
  FAIL_OPEN       1 = allow traffic if the backend is down (default 1)
  SINKHOLE        1 = never contact real servers; allowed requests get a stub page
  VERDICT_LOG     default /captures/verdicts.jsonl (one JSON line per decision)

Responses carry X-MalURL-Verdict / X-MalURL-Band / X-MalURL-Prob / X-MalURL-Stage headers.
After editing: docker compose restart proxy
"""
from __future__ import annotations

import asyncio
import html as html_lib
import json
import logging
import os
import secrets
import time
import urllib.request
from urllib.parse import parse_qs, urlencode

from mitmproxy import http

BACKEND_URL = os.environ.get("BACKEND_URL", "http://backend:8000/analyze")
URL_BLOCK_BANDS = {"phishing": {"phishing"}, "unsure": {"phishing", "unsure"}, "off": set()}[
    os.environ.get("URL_BLOCK_BAND", "phishing")]
HTML_CHECK = os.environ.get("HTML_CHECK", "1") == "1"
CANARY = os.environ.get("CANARY", "1") == "1"
FAIL_OPEN = os.environ.get("FAIL_OPEN", "1") == "1"
SINKHOLE = os.environ.get("SINKHOLE", "0") == "1"
LOG_FILE = os.environ.get("VERDICT_LOG", "/captures/verdicts.jsonl")
CACHE_TTL = 3600           # seconds
log = logging.getLogger("malurl")
MAX_HTML_BYTES = 2_000_000  # bigger pages skip the HTML stage

# Requests that are never documents: skip the backend for them to keep pages fast.
STATIC_EXT = (".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
              ".woff", ".woff2", ".ttf", ".otf", ".eot", ".map", ".mp4", ".webm", ".mp3")

PASSWORD_FIELDS = {"password", "passwd", "pwd", "pass", "passcode"}

BLOCK_PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>Blocked by MalURL Guard</title></head>
<body style="font-family:sans-serif;max-width:44em;margin:4em auto;line-height:1.5">
<h1>&#128721; Blocked by MalURL Guard</h1>
<p>This page was classified as <b>phishing</b> at the <b>{stage}</b> check.</p>
<p><code>{url}</code></p>
<table style="border-collapse:collapse">
<tr><td>URL model score</td><td><b>{url_prob}</b></td></tr>
<tr><td>HTML/JS model score</td><td><b>{html_prob}</b></td></tr>
<tr><td>Combined score</td><td><b>{prob}</b></td></tr>
</table>
{indicators}
<p style="color:#666">If you think this is a mistake, contact your network administrator.</p>
</body></html>"""

_url_cache: dict[str, tuple[float, dict]] = {}
_page_band: dict[str, str] = {}   # band of each page URL (HTML stage, or URL stage if blocked)
_host_band: dict[str, str] = {}   # last band seen per host (fallback)


def _strip(url: str) -> str:
    return url.split("#", 1)[0]


async def _form_page_band(flow: http.HTTPFlow) -> tuple[str, str]:
    """Band of the page the login form was on (Referer), else of the URL the form posts to.

    A page the proxy has not scored (served from the browser cache as 304, a tab restored
    after a proxy restart, or a cross-site form whose Referer is only the origin) is scored
    from its URL on the spot. The band of the receiving host is never used: it may be
    "safe" while the form page is not.
    """
    page = _strip(flow.request.headers.get("referer", "")) or _strip(flow.request.pretty_url)
    if page in _page_band:
        return _page_band[page], page
    try:
        res = await asyncio.to_thread(_post, {"url": page}, 3)
        band = res.get("band", "unsure")
    except Exception:
        band = "unsure"   # backend down: protect the password
    _page_band[page] = band
    return band, page


# --------------------------------------------------------------------------- helpers
def _post(payload: dict, timeout: float) -> dict:
    req = urllib.request.Request(BACKEND_URL, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.load(resp)


def _log(entry: dict) -> None:
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
    except OSError:
        pass


def _fmt(p) -> str:
    return "-" if p is None else f"{float(p):.2f}"


def _block_page(url: str, stage: str, result: dict) -> str:
    html_res = result.get("html") or {}
    items = "".join(f"<li>{html_lib.escape(t)}</li>" for t in html_res.get("indicators", [])[:5])
    llm = result.get("llm") or {}
    if result.get("source") == "llm":
        items += "".join(f"<li>LLM: {html_lib.escape(r)}</li>" for r in llm.get("reasons", [])[:3])
    return BLOCK_PAGE.format(
        stage=stage, url=html_lib.escape(url),
        url_prob=_fmt(result.get("url_probability", result.get("probability"))),
        html_prob=_fmt(html_res.get("phishing_probability")),
        prob=_fmt(result.get("probability")),
        indicators=f"<p>Why:</p><ul>{items}</ul>" if items else "",
    )


def _is_document_request(flow: http.HTTPFlow) -> bool:
    dest = flow.request.headers.get("sec-fetch-dest", "")
    if dest:
        return dest in ("document", "iframe", "frame")
    return not flow.request.path.split("?")[0].lower().endswith(STATIC_EXT)


def _headers(result: dict, stage: str, ms: float) -> dict:
    return {"X-MalURL-Verdict": "block" if result.get("band") in ("phishing",) else "allow",
            "X-MalURL-Band": str(result.get("band", "unknown")),
            "X-MalURL-Prob": _fmt(result.get("probability")),
            "X-MalURL-Stage": stage, "X-MalURL-Ms": f"{ms:.1f}"}


def _swap_password(flow: http.HTTPFlow) -> bool:
    """Replace any password field in a form/JSON body by a unique canary. True if swapped."""
    req = flow.request
    ctype = req.headers.get("content-type", "").lower()
    try:
        if "application/x-www-form-urlencoded" in ctype:
            body = parse_qs(req.get_text(strict=False), keep_blank_values=True)
            fields = [k for k in body if k.lower() in PASSWORD_FIELDS]
            for k in fields:
                body[k] = ["CANARY_" + secrets.token_urlsafe(12)]
            if fields:
                req.text = urlencode(body, doseq=True)
            return bool(fields)
        if "application/json" in ctype:
            body = req.json()
            if isinstance(body, dict):
                fields = [k for k in body if str(k).lower() in PASSWORD_FIELDS]
                for k in fields:
                    body[k] = "CANARY_" + secrets.token_urlsafe(12)
                if fields:
                    req.text = json.dumps(body)
                return bool(fields)
    except Exception as exc:
        log.warning(f"[MalURL] could not parse credential body: {exc}")
    return False


# --------------------------------------------------------------------------- addon
class MalURLGuard:
    async def request(self, flow: http.HTTPFlow) -> None:
        url = flow.request.pretty_url
        host = flow.request.pretty_host.lower()

        # Credential canary: password sent from a page that is not "safe".
        if CANARY and flow.request.method.upper() in ("POST", "PUT", "PATCH"):
            form_band, page = await _form_page_band(flow)
            if form_band != "safe" and _swap_password(flow):
                log.warning(f"[MalURL] password replaced by canary ({form_band} page {page})")
                _log({"ts": time.time(), "url": url, "page": page, "stage": "canary",
                      "band": form_band, "verdict": "canary"})

        if not _is_document_request(flow):
            flow.metadata["malurl_skip"] = True
            return

        start = time.perf_counter()
        cached = _url_cache.get(url)
        if cached and time.time() - cached[0] < CACHE_TTL:
            result, source = cached[1], "cache"
        else:
            try:
                result = await asyncio.to_thread(_post, {"url": url}, 3)
                _url_cache[url] = (time.time(), result)
                source = "backend"
            except Exception as exc:
                result = {"band": "safe" if FAIL_OPEN else "phishing", "probability": None,
                          "error": str(exc)}
                source = "error"
        ms = (time.perf_counter() - start) * 1000

        band = result.get("band", "safe")
        _host_band.setdefault(host, band)
        blocked = band in URL_BLOCK_BANDS
        flow.metadata["malurl"] = {"result": result, "ms": ms}
        _log({"ts": time.time(), "client": flow.client_conn.peername[0], "url": url, "stage": "url",
              "verdict": "block" if blocked else "allow", "band": band,
              "url_prob": result.get("probability"), "ms": round(ms, 1), "source": source})

        if blocked:
            _host_band[host] = _page_band[_strip(url)] = "phishing"
            flow.response = http.Response.make(403, _block_page(url, "URL", result),
                                               {**_headers(result, "url", ms), "Content-Type": "text/html; charset=utf-8"})
        elif SINKHOLE:
            flow.response = http.Response.make(
                200, "<h1>MalURL Guard sinkhole: allowed, but not fetched</h1>",
                {**_headers(result, "url", ms), "Content-Type": "text/html"})

    async def response(self, flow: http.HTTPFlow) -> None:
        info = flow.metadata.get("malurl")
        if not info or flow.response is None or "X-MalURL-Stage" in flow.response.headers:
            return  # skipped request, or our own block/sinkhole page
        result, ms = info["result"], info["ms"]
        stage = "url"

        ctype = flow.response.headers.get("content-type", "").lower()
        body = flow.response.raw_content or b""
        if HTML_CHECK and flow.request.method == "GET" and "text/html" in ctype \
                and flow.response.status_code == 200 \
                and 0 < len(body) <= MAX_HTML_BYTES:
            url = flow.request.pretty_url
            host = flow.request.pretty_host.lower()
            start = time.perf_counter()
            payload = {"url": url, "html": flow.response.get_text(strict=False) or "",
                       "request_headers": dict(flow.request.headers),
                       "response_headers": dict(flow.response.headers)}
            try:
                result = await asyncio.to_thread(_post, payload, 8)
                stage = "html"
            except Exception as exc:
                log.warning(f"[MalURL] HTML check failed for {url}: {exc}")
            ms = (time.perf_counter() - start) * 1000
            band = result.get("band", "safe")
            _host_band[host] = _page_band[_strip(url)] = band
            html_res = result.get("html") or {}
            _log({"ts": time.time(), "client": flow.client_conn.peername[0], "url": url, "stage": stage,
                  "verdict": "block" if band == "phishing" else "allow", "band": band,
                  "url_prob": result.get("url_probability"),
                  "html_prob": html_res.get("phishing_probability"),
                  "prob": result.get("probability"), "indicators": html_res.get("indicators"),
                  "llm": (result.get("llm") or {}).get("verdict"), "ms": round(ms, 1)})
            if band == "phishing":
                flow.response = http.Response.make(
                    403, _block_page(url, "HTML/JS", result),
                    {**_headers(result, "html", ms), "Content-Type": "text/html; charset=utf-8"})
                return

        for k, v in _headers(result, stage, ms).items():
            flow.response.headers[k] = v


addons = [MalURLGuard()]
