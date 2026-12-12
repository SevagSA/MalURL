"""C. Brand impersonation.

For every brand in config.BRANDS we look for whole-word mentions in:
  title (weight 3), form labels / placeholders / buttons (3), image alt (2),
  image/logo file names (1), visible text (1 per hit, max 3).
A brand is "detected" when its score >= DETECT_SCORE. The page's registered
domain (tldextract + Public Suffix List) is compared with the brand's
legitimate domains; a detected brand on a foreign domain is a mismatch.

Limitation: logos drawn as images without alt text or file name hints are
not detected (no OCR / visual similarity in this static version).
"""
from __future__ import annotations

import re
from functools import lru_cache

from phishing_detection import config
from phishing_detection.feature_extraction.context import PageContext
from phishing_detection.feature_extraction.utils import get_extractor, phrase_regex

DETECT_SCORE = 3
# Brand label on these suffixes counts as legitimate (amazon.co.jp, paypal.de ...).
LEGIT_SUFFIXES = {"com", "net", "org", "co.uk", "de", "es", "fr", "it", "nl", "jp", "co.jp", "ca",
                  "com.au", "com.br", "com.mx", "mx", "in", "co.in", "ie", "be", "ch", "at", "pt", "pl", "se"}
TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")


@lru_cache(maxsize=None)
def _brand_regex(brand: str) -> re.Pattern:
    return phrase_regex(config.BRANDS[brand]["keywords"])


@lru_cache(maxsize=None)
def _brand_labels(brand: str) -> frozenset:
    return frozenset(get_extractor()(d).domain for d in config.BRANDS[brand]["domains"])


@lru_cache(maxsize=None)
def _brand_tokens(brand: str) -> frozenset:
    """Single-word keywords usable for URL token matching."""
    toks = {k.replace(" ", "") for k in config.BRANDS[brand]["keywords"] if len(k) >= 4}
    return frozenset(toks | {brand.replace("_", "")})


def domain_belongs_to_brand(domain: str, brand: str) -> bool:
    if not domain:
        return False
    if domain in config.BRANDS[brand]["domains"]:
        return True
    ext = get_extractor()(domain)
    return ext.domain in _brand_labels(brand) and ext.suffix in LEGIT_SUFFIXES


def _form_context_text(ctx: PageContext) -> str:
    soup = ctx.soup
    parts = [lab.get_text(" ", strip=True) for lab in soup.find_all("label")]
    for el in soup.find_all(["input", "button", "textarea"]):
        for attr in ("placeholder", "aria-label", "title"):
            if el.get(attr):
                parts.append(str(el[attr]))
        if el.name == "button":
            parts.append(el.get_text(" ", strip=True))
        elif (el.get("type") or "").lower() in ("submit", "button") and el.get("value"):
            parts.append(str(el["value"]))
    for form in soup.find_all("form"):
        parts.append(form.get_text(" ", strip=True)[:2000])
    return " ".join(parts)


def _url_tokens(ctx: PageContext) -> set[str]:
    sub = get_extractor()(ctx.host).subdomain if ctx.host else ""
    reg_label = get_extractor()(ctx.host).domain if ctx.host else ""
    path = ctx.url.split(ctx.host, 1)[-1] if ctx.host else ""
    tokens = set(TOKEN_SPLIT.split(sub.lower())) | set(TOKEN_SPLIT.split(path.lower()))
    # combosquatting: "paypal-secure-login" -> {"paypal", "secure", "login"}
    tokens |= set(TOKEN_SPLIT.split(reg_label.lower()))
    return {t for t in tokens if t}


def analyze_brands(ctx: PageContext) -> tuple[dict, dict]:
    title = ctx.title
    text = ctx.visible_text
    form_text = _form_context_text(ctx)
    alts = " ".join(str(img.get("alt", "")) for img in ctx.soup.find_all("img"))
    srcs = " ".join(str(img.get("src", "")).rsplit("/", 1)[-1] for img in ctx.soup.find_all("img"))
    srcs = TOKEN_SPLIT.sub(" ", srcs.lower())
    url_tokens = _url_tokens(ctx)

    detected, scores, in_title, in_form, in_url = [], {}, [], [], []
    for brand in config.BRANDS:
        rx = _brand_regex(brand)
        s_title = 3 if rx.search(title) else 0
        s_form = 3 if rx.search(form_text) else 0
        s_alt = 2 if rx.search(alts) else 0
        s_src = 1 if rx.search(srcs) else 0
        s_text = min(3, len(rx.findall(text)))
        score = s_title + s_form + s_alt + s_src + s_text
        url_hit = bool(url_tokens & _brand_tokens(brand))
        if url_hit:
            in_url.append(brand)
        if score:
            scores[brand] = score
        if score >= DETECT_SCORE:
            detected.append(brand)
            if s_title:
                in_title.append(brand)
            if s_form:
                in_form.append(brand)

    mismatched = [b for b in detected if not domain_belongs_to_brand(ctx.domain, b)]
    url_mismatch = [b for b in in_url if not domain_belongs_to_brand(ctx.domain, b)]
    top = max(detected, key=lambda b: scores[b]) if detected else ""

    feats = {
        "brand_n_detected": len(detected),
        "brand_detected": int(bool(detected)),
        "brand_multiple": int(len(detected) > 1),
        "brand_top_score": scores.get(top, 0),
        "brand_domain_match": int(bool(detected) and not mismatched),
        "brand_domain_mismatch": int(bool(mismatched)),
        "brand_in_title_mismatch": int(any(b in mismatched for b in in_title)),
        "brand_in_form_mismatch": int(any(b in mismatched for b in in_form)),
        "brand_in_url_not_domain": int(bool(url_mismatch)),
    }
    # One-hot of the detected brand (fixed columns -> categorical handled).
    for brand in config.BRANDS:
        feats[f"brand_is_{brand}"] = int(brand == top)
    details = {"detected_brand": top, "brands_detected": detected, "brand_scores": scores,
               "brands_mismatched": mismatched, "brands_in_url": url_mismatch}
    return feats, details
