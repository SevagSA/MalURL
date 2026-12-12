"""A. HTML structure features."""
from __future__ import annotations

import re

from phishing_detection import config
from phishing_detection.feature_extraction.context import PageContext
from phishing_detection.feature_extraction.utils import normalize_url, phrase_regex

LOGIN_RE = phrase_regex(config.LOGIN_KEYWORDS)
EMAIL_HINT_RE = re.compile(r"e-?mail|correo|user(name)?|login|usuario|identifiant", re.IGNORECASE)
PASSWORD_HINT_RE = re.compile(r"pass(word|wd|code)?|pwd|contrase|senha|passwort|mot.de.passe", re.IGNORECASE)
META_REFRESH_URL_RE = re.compile(r"url\s*=\s*['\"]?([^'\";]+)", re.IGNORECASE)


def input_kind(inp) -> str:
    """'password' | 'email' | 'hidden' | 'other' for an <input> element."""
    itype = (inp.get("type") or "text").strip().lower()
    if itype == "password":
        return "password"
    if itype == "hidden":
        return "hidden"
    if itype == "email":
        return "email"
    if itype in ("text", "tel", ""):
        hint = " ".join(str(inp.get(a, "")) for a in ("name", "id", "placeholder", "autocomplete", "aria-label"))
        if EMAIL_HINT_RE.search(hint):
            return "email"
        if PASSWORD_HINT_RE.search(hint):
            # e.g. <input type=text name=pass> (kits that toggle visibility)
            return "password_like"
    return "other"


def _is_hidden_iframe(tag) -> bool:
    style = (tag.get("style") or "").replace(" ", "").lower()
    w, h = str(tag.get("width", "")).strip(), str(tag.get("height", "")).strip()
    return ("display:none" in style or "visibility:hidden" in style or w in ("0", "1", "0px", "1px")
            or h in ("0", "1", "0px", "1px") or tag.has_attr("hidden"))


def analyze_html(ctx: PageContext) -> tuple[dict, dict]:
    soup = ctx.soup
    inputs = soup.find_all("input")
    kinds = [input_kind(i) for i in inputs]
    iframes = soup.find_all(["iframe", "frame"])
    scripts = soup.find_all("script")
    links = soup.find_all("a")
    images = soup.find_all("img")

    n_null_links = 0
    n_ext_links = 0
    for a in links:
        href = (a.get("href") or "").strip()
        if not href or href == "#" or href.lower().startswith("javascript:"):
            n_null_links += 1
            continue
        absu = normalize_url(href, ctx.base_url)
        if absu and ctx.is_external(absu):
            n_ext_links += 1
    n_ext_images = sum(1 for img in images
                       if (u := normalize_url(img.get("src", ""), ctx.base_url)) and ctx.is_external(u))
    n_ext_scripts = sum(1 for s in scripts
                        if s.get("src") and (u := normalize_url(s["src"], ctx.base_url)) and ctx.is_external(u))

    meta_refresh = soup.find("meta", attrs={"http-equiv": re.compile("^refresh$", re.I)})
    refresh_external = 0
    if meta_refresh is not None:
        m = META_REFRESH_URL_RE.search(meta_refresh.get("content", ""))
        if m and (u := normalize_url(m.group(1), ctx.base_url)) and ctx.is_external(u):
            refresh_external = 1

    title = ctx.title
    text = ctx.visible_text
    login_hits_text = len(LOGIN_RE.findall(text))
    login_hits_title = len(LOGIN_RE.findall(title))
    n_password = kinds.count("password")
    n_links = len(links)

    feats = {
        "html_length": len(ctx.html),
        "html_n_forms": len(soup.find_all("form")),
        "html_n_inputs": len(inputs),
        "html_n_password_inputs": n_password,
        "html_n_password_like_inputs": kinds.count("password_like"),
        "html_n_email_inputs": kinds.count("email"),
        "html_n_hidden_inputs": kinds.count("hidden"),
        "html_n_buttons": len(soup.find_all("button")) + sum(
            1 for i in inputs if (i.get("type") or "").lower() in ("submit", "button", "image")),
        "html_n_iframes": len(iframes),
        "html_n_hidden_iframes": sum(1 for f in iframes if _is_hidden_iframe(f)),
        "html_n_scripts": len(scripts),
        "html_n_external_scripts": n_ext_scripts,
        "html_n_links": n_links,
        "html_n_external_links": n_ext_links,
        "html_n_null_links": n_null_links,
        "html_ratio_null_links": n_null_links / n_links if n_links else 0.0,
        "html_ratio_external_links": n_ext_links / n_links if n_links else 0.0,
        "html_n_images": len(images),
        "html_n_external_images": n_ext_images,
        "html_has_title": int(bool(title)),
        "html_title_length": len(title),
        "html_text_length": len(text),
        "html_n_words": len(text.split()),
        "html_login_keywords_text": login_hits_text,
        "html_login_keywords_title": login_hits_title,
        "html_has_login_language": int(login_hits_text + login_hits_title > 0),
        "html_has_meta_refresh": int(meta_refresh is not None),
        "html_meta_refresh_external": refresh_external,
        "html_has_base_tag": int(soup.find("base", href=True) is not None),
        "html_n_meta_tags": len(soup.find_all("meta")),
        "html_has_favicon": int(soup.find("link", rel=lambda r: r and "icon" in " ".join(r).lower()) is not None),
        "html_has_noindex": int(any("noindex" in (m.get("content") or "").lower()
                                    for m in soup.find_all("meta", attrs={"name": re.compile("robots", re.I)}))),
        "html_has_copyright": int(bool(re.search(r"©|&copy;|copyright", text, re.I))),
    }
    details = {"title": title, "visible_text": text}
    return feats, details
