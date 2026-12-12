"""Decide whether a fetched observation is usable as a labelled sample.

The same rules apply to both classes, plus class-specific ones:
  * dead / unusable pages: fetch error, non-2xx, no HTML, almost empty;
  * pages that no longer show the original content: parked domains, hosting
    "account suspended", default server pages, bot walls / CAPTCHAs, browser
    or registrar phishing-warning interstitials. A dead phishing URL that now
    shows a parking page is NOT a phishing sample;
  * benign: the registered domain must not appear in the phishing feeds and
    the page must not redirect to an unrelated registered domain;
  * phishing: if the URL redirects to a well-known legitimate domain (common
    after a takedown) the sample is dropped.
"""
from __future__ import annotations

import re

from phishing_detection import config
from phishing_detection.feature_extraction.utils import collapse_ws, get_extractor, registered_domain

MIN_HTML_CHARS = 200
MIN_TEXT_CHARS = 20

SIGNATURES = {
    "parked": ["domain is for sale", "buy this domain", "this domain may be for sale", "domain for sale",
               "sedoparking", "parkingcrew", "bodis.com", "hugedomains", "dan.com/buy-domain",
               "this domain has expired", "domain has been registered", "is parked free", "parked domain"],
    "suspended": ["account has been suspended", "account suspended", "website is suspended",
                  "this site has been suspended", "cgi-sys/suspendedpage", "site has been disabled",
                  "this website has been taken down", "website takedown notice", "has been removed due to", "site not found · github pages"],
    "default_page": ["welcome to nginx!", "apache2 ubuntu default page", "apache2 debian default page",
                     "it works!", "iis windows server", "default web site page", "index of /",
                     "future home of something quite cool", "your new web server is ready to use",
                     "scanned page | no data", "web hosting by"],
    "bot_wall": ["just a moment...", "attention required! | cloudflare", "checking your browser",
                 "enable javascript and cookies to continue", "verify you are human", "ddos protection by"],
    "warning_page": ["suspected phishing", "deceptive site ahead", "phishing site warning",
                     "this website has been reported", "reported as unsafe", "phishing warning"],
}
TITLE_ERRORS = re.compile(r"^(404|403|500|502|503)\b|not found|forbidden|bad gateway|service unavailable", re.I)

LEGIT_DOMAINS = {d for b in config.BRANDS.values() for d in b["domains"]}


def page_signature(html: str, title: str = "") -> str | None:
    low = collapse_ws(html[:200_000]).lower()
    for reason, needles in SIGNATURES.items():
        if any(n in low for n in needles):
            return reason
    if title and TITLE_ERRORS.search(title.strip()):
        return "error_page"
    return None


def _brand_label(domain: str) -> str:
    return get_extractor()(domain).domain if domain else ""


def validate_observation(obs: dict, phishing_domains: set[str] | None = None,
                         legit_domains: set[str] | None = None) -> tuple[bool, str]:
    """Return (is_valid, reason). ``reason`` is 'ok' when valid."""
    fetch = obs.get("fetch") or {}
    if not fetch.get("ok"):
        return False, f"fetch:{fetch.get('error') or 'failed'}"
    html = fetch.get("html") or ""
    if len(html) < MIN_HTML_CHARS:
        return False, "too_small"
    m = re.search(r"<title[^>]*>(.*?)</title>", html[:20000], re.I | re.S)
    title = collapse_ws(m.group(1)) if m else ""
    sig = page_signature(html, title)
    if sig:
        return False, sig
    text = collapse_ws(re.sub(r"<script.*?</script>|<style.*?</style>|<[^>]+>", " ", html[:300_000], flags=re.S | re.I))
    if len(text) < MIN_TEXT_CHARS and "<form" not in html.lower() and "<script" not in html.lower():
        return False, "no_content"

    label = int(obs.get("label"))
    req_dom = registered_domain(obs.get("url", ""))
    fin_dom = registered_domain(fetch.get("final_url") or obs.get("url", ""))
    legit = (legit_domains or set()) | LEGIT_DOMAINS
    if label == 0:
        if phishing_domains and (req_dom in phishing_domains or fin_dom in phishing_domains):
            return False, "benign_domain_in_phishing_feed"
        if fin_dom != req_dom and _brand_label(fin_dom) != _brand_label(req_dom):
            return False, "benign_cross_domain_redirect"
    else:
        if fin_dom != req_dom and fin_dom in legit:
            return False, "phish_redirects_to_legit_site"
    return True, "ok"


def check_dataset(df) -> dict:
    """Sanity checks on the built table. Returns {"errors": [...], "warnings": [...], "stats": {...}}."""
    import numpy as np

    errors, warnings = [], []
    feats = [c for c in df.columns if not c.startswith("meta_") and c != "label"]
    if "label" not in df.columns:
        errors.append("missing label column")
    elif not set(df["label"].unique()) <= {0, 1}:
        errors.append(f"labels must be 0/1, found {sorted(df['label'].unique())}")
    non_numeric = [c for c in feats if not np.issubdtype(df[c].dtype, np.number)]
    if non_numeric:
        errors.append(f"non-numeric feature columns: {non_numeric[:10]}")
    sensitive = [c for c in df.columns if any(s in c.lower() for s in ("cookie_value", "password_value", "authorization"))]
    if sensitive:
        errors.append(f"sensitive columns present: {sensitive}")
    numeric = [c for c in feats if c not in non_numeric]
    constant = [c for c in numeric if df[c].nunique(dropna=True) <= 1]
    if constant:
        warnings.append(f"{len(constant)} constant features (no signal in this data): {constant[:15]}")
    nan_cols = {c: int(df[c].isna().sum()) for c in numeric if df[c].isna().any()}
    counts = df["label"].value_counts().to_dict() if "label" in df.columns else {}
    if counts and min(counts.values()) / max(counts.values()) < 0.3:
        warnings.append(f"strong class imbalance: {counts}")
    if "meta_domain" in df.columns:
        per_dom = df.groupby("meta_domain")["label"].nunique()
        mixed = per_dom[per_dom > 1].index.tolist()
        if mixed:
            warnings.append(f"{len(mixed)} domains have both labels (e.g. hosting platforms): {mixed[:10]}")
    return {"errors": errors, "warnings": warnings,
            "stats": {"rows": len(df), "features": len(feats), "label_counts": {str(k): int(v) for k, v in counts.items()},
                      "nan_columns": nan_cols, "constant_features": len(constant)}}
