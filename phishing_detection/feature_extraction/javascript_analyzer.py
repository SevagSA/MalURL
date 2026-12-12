"""D. Static JavaScript analysis (the JavaScript is NEVER executed).

Sources analysed: inline <script> blocks, inline event handlers (onclick,
onsubmit, ...), and javascript: URLs. External script files are not
downloaded (that would mean extra requests per page; inside the proxy each
external script is its own flow). Their URLs are counted and classified.

Patterns are found with the Esprima tokenizer, so `eval(` inside a string
or comment does not count. Tokenising is budgeted
(config.JS_TOKENIZE_BUDGET bytes per page) to stay fast enough for the
proxy; beyond the budget, or when Esprima cannot tokenise the code (modern
syntax, broken kits), a regex fallback on comment-stripped code is used.

None of these patterns is malicious by itself: they are behavioural
indicators that the model weighs together with everything else.
"""
from __future__ import annotations

import re
from collections import Counter

import esprima

from phishing_detection import config
from phishing_detection.feature_extraction.context import PageContext
from phishing_detection.feature_extraction.utils import (
    hostname_of, is_ip_address, normalize_url, registered_domain, shannon_entropy)

JS_TYPES = {"", "text/javascript", "application/javascript", "module", "text/ecmascript",
            "application/x-javascript", "text/jscript"}
BASE64_RE = re.compile(r"^[A-Za-z0-9+/]{40,}={0,2}$")
HEX_ESC_RE = re.compile(r"\\x[0-9a-fA-F]{2}")
UNI_ESC_RE = re.compile(r"\\u[0-9a-fA-F]{4}")
PCT_ESC_RE = re.compile(r"%[0-9a-fA-F]{2}")
STR_RE = re.compile(r"(['\"])((?:(?!\1)[^\\\n]|\\.){20,}?)\1")
COMMENT_RE = re.compile(r"/\*.*?\*/|(?<![:\\])//[^\n]*", re.DOTALL)

# Regex fallback patterns: name -> regex (applied to comment-stripped code).
REGEX_PATTERNS = {
    "eval": re.compile(r"\beval\s*\("),
    "atob": re.compile(r"\batob\s*\("),
    "unescape": re.compile(r"\b(?:unescape|decodeURIComponent|decodeURI)\s*\("),
    "fromcharcode": re.compile(r"fromCharCode\s*\("),
    "function_ctor": re.compile(r"\bnew\s+Function\s*\(|\bFunction\s*\(\s*['\"]"),
    "document_write": re.compile(r"document\s*\.\s*write(?:ln)?\s*\("),
    "dynamic_script": re.compile(r"createElement\s*\(\s*['\"]script['\"]|\$\.getScript\s*\(|\bimport\s*\("),
    "dynamic_form": re.compile(r"createElement\s*\(\s*['\"](?:form|input)['\"]|innerHTML\s*[+]?=\s*[^;]*<form", re.I),
    "password_access": re.compile(r"type\s*=\s*['\"]?password|['\"#.\[]pass(?:word|wd)?\b|\bpwd\b", re.I),
    "value_read": re.compile(r"\.value\b|\bFormData\s*\(|\.serialize(?:Array)?\s*\("),
    "fetch": re.compile(r"\bfetch\s*\("),
    "xhr": re.compile(r"\bXMLHttpRequest\b|\$\.(?:ajax|post|get)\s*\(|\baxios\b|sendBeacon\s*\("),
    "websocket": re.compile(r"\bWebSocket\s*\("),
    "redirect": re.compile(r"(?:window\.|document\.|top\.|self\.)?location(?:\.href)?\s*=(?!=)|location\.(?:replace|assign)\s*\("),
    "window_open": re.compile(r"window\.open\s*\("),
    "anti_debug": re.compile(r"\bdebugger\b|contextmenu|keyCode\s*==+\s*123|F12", re.I),
    "set_timeout_string": re.compile(r"setTimeout\s*\(\s*['\"]|setInterval\s*\(\s*['\"]"),
}
PATTERN_NAMES = list(REGEX_PATTERNS)
EVENT_ATTRS = ("onclick", "onload", "onsubmit", "onmouseover", "onerror", "onfocus", "onchange",
               "onkeydown", "onkeyup", "onkeypress", "oninput", "onblur", "onunload", "onbeforeunload")


def _tokens(code: str):
    return esprima.tokenize(code, {"tolerant": True})


def count_patterns_tokens(tokens) -> Counter:
    """Count indicator patterns from Esprima tokens (strings/comments excluded)."""
    c: Counter = Counter()
    vals = [(t.type, t.value) for t in tokens]
    n = len(vals)
    for i, (typ, val) in enumerate(vals):
        nxt = vals[i + 1][1] if i + 1 < n else ""
        nxt2 = vals[i + 2] if i + 2 < n else ("", "")
        prev = vals[i - 1][1] if i else ""
        prev2 = vals[i - 2][1] if i > 1 else ""
        if typ == "Identifier":
            if val == "eval" and nxt == "(":
                c["eval"] += 1
            elif val == "atob" and nxt == "(":
                c["atob"] += 1
            elif val in ("unescape", "decodeURIComponent", "decodeURI") and nxt == "(":
                c["unescape"] += 1
            elif val == "fromCharCode":
                c["fromcharcode"] += 1
            elif val == "Function" and nxt == "(" and (prev == "new" or nxt2[0] == "String"):
                c["function_ctor"] += 1
            elif val in ("write", "writeln") and prev == "." and prev2 == "document":
                c["document_write"] += 1
            elif val == "createElement" and nxt == "(" and nxt2[0] == "String":
                tag = nxt2[1].strip("'\"`").lower()
                if tag == "script":
                    c["dynamic_script"] += 1
                elif tag in ("form", "input"):
                    c["dynamic_form"] += 1
            elif val == "getScript":
                c["dynamic_script"] += 1
            elif val == "value" and prev == ".":
                c["value_read"] += 1
            elif val in ("FormData", "serialize", "serializeArray"):
                c["value_read"] += 1
            elif val == "fetch" and nxt == "(":
                c["fetch"] += 1
            elif val in ("XMLHttpRequest", "ajax", "axios", "sendBeacon") or (val in ("post", "get") and prev == "." and prev2 in ("$", "jQuery")):
                c["xhr"] += 1
            elif val == "WebSocket":
                c["websocket"] += 1
            elif val == "location":
                if nxt == "=" or (nxt == "." and nxt2[1] == "href" and i + 3 < n and vals[i + 3][1] == "="):
                    c["redirect"] += 1
                elif nxt == "." and nxt2[1] in ("replace", "assign"):
                    c["redirect"] += 1
            elif val == "open" and prev == "." and prev2 == "window":
                c["window_open"] += 1
            elif val in ("setTimeout", "setInterval") and nxt == "(" and nxt2[0] == "String":
                c["set_timeout_string"] += 1
            elif val.lower() in ("password", "passwd", "pwd", "pass"):
                c["password_access"] += 1
        elif typ == "Keyword" and val == "debugger":
            c["anti_debug"] += 1
        elif typ == "Keyword" and val == "import" and nxt == "(":
            c["dynamic_script"] += 1
        elif typ in ("String", "Template"):
            low = val.lower()
            if "password" in low or "passwd" in low:
                c["password_access"] += 1
            if "contextmenu" in low:
                c["anti_debug"] += 1
            if "<form" in low:
                c["dynamic_form"] += 1
    return c


def count_patterns_regex(code: str) -> Counter:
    stripped = COMMENT_RE.sub(" ", code)
    return Counter({name: len(rx.findall(stripped)) for name, rx in REGEX_PATTERNS.items()})


def string_literals(tokens) -> list[str]:
    return [t.value[1:-1] for t in tokens if t.type == "String" and len(t.value) >= 2]


def analyze_javascript(ctx: PageContext) -> tuple[dict, dict]:
    soup = ctx.soup
    inline, external = [], []
    for s in soup.find_all("script"):
        stype = (s.get("type") or "").strip().lower()
        if stype not in JS_TYPES:
            continue  # JSON-LD, templates ...
        if s.get("src"):
            u = normalize_url(s["src"], ctx.base_url)
            if u:
                external.append(u)
        else:
            code = s.string or s.get_text() or ""
            if code.strip():
                inline.append(code)
    handlers = []
    for el in soup.find_all(True):          # one pass over all tags
        for attr, val in el.attrs.items():
            if attr in EVENT_ATTRS:
                handlers.append(str(val))
    js_urls = [a["href"][11:] for a in soup.find_all("a", href=True)
               if a["href"].strip().lower().startswith("javascript:") and len(a["href"]) > 20]
    all_code = inline + handlers + js_urls
    joined = "\n".join(all_code)

    counts: Counter = Counter()
    literals: list[str] = []
    budget = config.JS_TOKENIZE_BUDGET
    parse_errors = 0
    tokenized_bytes = 0
    for code in all_code:
        if tokenized_bytes + len(code) <= budget:
            try:
                toks = _tokens(code)
                counts += count_patterns_tokens(toks)
                literals += string_literals(toks)
                tokenized_bytes += len(code)
                continue
            except Exception:
                parse_errors += 1
        counts += count_patterns_regex(code)
        literals += [m[1] for m in STR_RE.findall(code[:200_000])]

    sizes = [len(c) for c in inline]
    longest_line = max((len(line) for line in joined.splitlines()), default=0)
    entropies = [shannon_entropy(c) for c in inline if len(c) >= 50]
    n_b64 = sum(1 for s in literals if BASE64_RE.match(s))
    n_long_str = sum(1 for s in literals if len(s) > 200)

    ext_domains = {registered_domain(u) for u in external}
    ext_foreign = [u for u in external if ctx.is_external(u)]
    cdn = config.KNOWN_SCRIPT_CDNS
    suspicious_ext = [u for u in ext_foreign
                      if registered_domain(u) not in cdn
                      and (ctx.scheme == "https" and u.startswith("http://")
                           or any(p in u.lower() for p in config.EXFIL_ENDPOINT_PATTERNS)
                           or is_ip_address(hostname_of(u)))]
    exfil_hits = sum(joined.lower().count(p) for p in config.EXFIL_ENDPOINT_PATTERNS)

    feats = {
        "js_n_scripts": len(inline) + len(external),
        "js_n_inline_scripts": len(inline),
        "js_n_external_scripts": len(external),
        "js_n_external_foreign": len(ext_foreign),
        "js_n_external_unknown_domain": sum(1 for u in ext_foreign if registered_domain(u) not in cdn),
        "js_n_external_suspicious": len(suspicious_ext),
        "js_n_external_script_domains": len(ext_domains),
        "js_n_event_handlers": len(handlers),
        "js_n_javascript_urls": len(js_urls),
        "js_total_inline_length": sum(sizes),
        "js_max_inline_length": max(sizes, default=0),
        "js_mean_inline_length": (sum(sizes) / len(sizes)) if sizes else 0.0,
        "js_entropy": shannon_entropy(joined) if joined else 0.0,
        "js_max_script_entropy": max(entropies, default=0.0),
        "js_longest_line": longest_line,
        "js_n_hex_escapes": len(HEX_ESC_RE.findall(joined)),
        "js_n_unicode_escapes": len(UNI_ESC_RE.findall(joined)),
        "js_n_percent_escapes": len(PCT_ESC_RE.findall(joined)),
        "js_n_base64_strings": n_b64,
        "js_n_long_strings": n_long_str,
        "js_n_parse_errors": parse_errors,
        "js_n_exfil_endpoints": exfil_hits,
    }
    for name in PATTERN_NAMES:
        feats[f"js_count_{name}"] = counts.get(name, 0)
    feats["js_obfuscation_score"] = (
        int(counts.get("eval", 0) > 0) + int(counts.get("atob", 0) + counts.get("unescape", 0) > 0)
        + int(counts.get("fromcharcode", 0) > 0) + int(n_b64 > 0) + int(longest_line > 5000)
        + int(len(HEX_ESC_RE.findall(joined)) > 50) + int(counts.get("function_ctor", 0) > 0))
    details = {"external_scripts": external[:50], "suspicious_external_scripts": suspicious_ext[:20],
               "js_patterns": {k: v for k, v in counts.items() if v}}
    return feats, details
