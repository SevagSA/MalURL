"""B. Form analysis: per-form facts plus aggregates.

Where does each form send the data?
  same_page        empty action / "#" / same URL
  same_host        same hostname
  same_domain      same registered domain (login.example.com -> example.com)
  related          other registered domain with the same brand label
                   (example.com -> example.co.uk) or a known IdP / form service
  unrelated        any other registered domain  <- the dangerous case
  scheme:<x>       mailto:, javascript:, data: ...

"unusual" destination = mailto/data/javascript (non-void) action, an IP
literal, a non-standard port, an https->http downgrade, or a known
exfiltration endpoint (Telegram bot API, Discord webhook, form relays).
External destinations alone are NOT treated as malicious.
"""
from __future__ import annotations

from urllib.parse import urljoin, urlsplit

from phishing_detection import config
from phishing_detection.feature_extraction.context import PageContext
from phishing_detection.feature_extraction.html_analyzer import input_kind
from phishing_detection.feature_extraction.utils import get_extractor, is_ip_address, registered_domain


def _brand_label(domain: str) -> str:
    if not domain or is_ip_address(domain):
        return domain
    return get_extractor()(domain).domain


def classify_destination(ctx: PageContext, action: str) -> dict:
    raw = (action or "").strip()
    low = raw.lower()
    info = {"action_raw": raw[:300], "action_url": "", "destination": "", "action_domain": "",
            "external": False, "unrelated": False, "unusual": False, "reasons": []}
    if not raw or raw == "#" or low.startswith("javascript:void"):
        info["destination"] = "same_page"
        info["action_url"] = ctx.url
        return info
    if low.startswith(("mailto:", "data:", "javascript:")):
        scheme = low.split(":", 1)[0]
        info.update(destination=f"scheme:{scheme}", unusual=True, external=scheme == "mailto")
        info["reasons"].append(f"{scheme} action")
        return info
    try:
        url = urljoin(ctx.base_url, raw)
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        info.update(destination="invalid", unusual=True)
        info["reasons"].append("invalid action URL")
        return info
    host = (parts.hostname or "").lower()
    dom = registered_domain(host)
    info["action_url"] = url[:500]
    info["action_domain"] = dom
    if host == ctx.host:
        info["destination"] = "same_host"
    elif dom == ctx.domain:
        info["destination"] = "same_domain"
    else:
        info["external"] = True
        if _brand_label(dom) == _brand_label(ctx.domain) or dom in config.KNOWN_FORM_SERVICES:
            info["destination"] = "related"
        else:
            info["destination"] = "unrelated"
            info["unrelated"] = True
    if is_ip_address(host):
        info["unusual"] = True
        info["reasons"].append("IP address destination")
    if port and port not in (80, 443):
        info["unusual"] = True
        info["reasons"].append(f"non-standard port {port}")
    if ctx.scheme == "https" and parts.scheme == "http":
        info["unusual"] = True
        info["reasons"].append("https page posts over http")
    if any(p in url.lower() for p in config.EXFIL_ENDPOINT_PATTERNS):
        info["unusual"] = True
        info["reasons"].append("known exfiltration endpoint")
    return info


def analyze_forms(ctx: PageContext) -> tuple[dict, dict]:
    forms = ctx.soup.find_all("form")
    per_form = []
    for form in forms:
        inputs = form.find_all(["input", "textarea", "select"])
        kinds = [input_kind(i) for i in form.find_all("input")]
        method = (form.get("method") or "get").strip().lower()
        dest = classify_destination(ctx, form.get("action", ""))
        has_pwd = "password" in kinds or "password_like" in kinds
        has_email = "email" in kinds
        per_form.append({
            **dest,
            "method": method,
            "n_inputs": len([k for k in kinds if k != "hidden"]) + len(form.find_all(["textarea", "select"])),
            "n_hidden": kinds.count("hidden"),
            "has_password": has_pwd,
            "has_email": has_email,
            "credential": has_pwd or (has_email and len(inputs) <= 4 and method == "post"),
        })

    # Password inputs outside any <form> are submitted by JavaScript.
    pwd_outside = sum(1 for i in ctx.soup.find_all("input")
                      if input_kind(i) == "password" and i.find_parent("form") is None)

    cred = [f for f in per_form if f["credential"]]
    pwd = [f for f in per_form if f["has_password"]]
    feats = {
        "form_n_forms": len(per_form),
        "form_n_credential_forms": len(cred),
        "form_n_password_forms": len(pwd),
        "form_n_external": sum(f["external"] for f in per_form),
        "form_n_unrelated": sum(f["unrelated"] for f in per_form),
        "form_n_same_domain": sum(f["destination"] in ("same_host", "same_domain", "same_page") for f in per_form),
        "form_n_empty_action": sum(f["destination"] == "same_page" for f in per_form),
        "form_n_unusual": sum(f["unusual"] for f in per_form),
        "form_n_mailto": sum(f["destination"] == "scheme:mailto" for f in per_form),
        "form_n_password_post": sum(f["method"] == "post" for f in pwd),
        "form_n_password_get": sum(f["method"] == "get" for f in pwd),
        "form_n_credential_external": sum(f["external"] for f in cred),
        "form_n_credential_unrelated": sum(f["unrelated"] for f in cred),
        "form_n_credential_unusual": sum(f["unusual"] for f in cred),
        "form_n_password_outside_form": pwd_outside,
        "form_max_inputs": max((f["n_inputs"] for f in per_form), default=0),
        "form_max_hidden_inputs": max((f["n_hidden"] for f in per_form), default=0),
        "form_credential_to_unrelated": int(any(f["unrelated"] for f in cred)),
        "form_credential_to_exfil": int(any("known exfiltration endpoint" in f["reasons"] for f in cred)),
    }
    return feats, {"forms": per_form}
