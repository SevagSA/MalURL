"""Single entry point for feature extraction.

The SAME function is used to build the training dataset and inside the
proxy at inference time, so the features are always computed identically.

    from phishing_detection.feature_extraction.feature_extractor import extract_features
    result = extract_features(url, html, request_headers, response_headers)
    result.features   # flat {name: number}  -> one DataFrame row
    result.details    # human-readable context: title, text, forms, brands ...
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from phishing_detection.feature_extraction.brand_analyzer import analyze_brands
from phishing_detection.feature_extraction.context import PageContext
from phishing_detection.feature_extraction.form_analyzer import analyze_forms
from phishing_detection.feature_extraction.header_analyzer import analyze_headers
from phishing_detection.feature_extraction.html_analyzer import analyze_html
from phishing_detection.feature_extraction.javascript_analyzer import analyze_javascript
from phishing_detection.feature_extraction.resource_analyzer import ReputationProvider, analyze_resources
from phishing_detection.feature_extraction.url_analyzer import analyze_url

FEATURE_VERSION = "1.0"


@dataclass
class ExtractionResult:
    url: str
    features: dict
    details: dict = field(default_factory=dict)
    elapsed_ms: float = 0.0

    def to_dict(self) -> dict:
        return {"url": self.url, "features": self.features, "details": self.details,
                "elapsed_ms": self.elapsed_ms, "feature_version": FEATURE_VERSION}


def combination_features(f: dict) -> dict:
    """Combinations that together point at credential harvesting."""
    has_pwd = f["html_n_password_inputs"] + f["html_n_password_like_inputs"] > 0
    return {
        "combo_pwd_and_unrelated_action": int(has_pwd and f["form_n_credential_unrelated"] > 0),
        "combo_pwd_and_brand_mismatch": int(has_pwd and f["brand_domain_mismatch"] == 1),
        "combo_pwd_and_few_links": int(has_pwd and f["html_n_links"] <= 5),
        "combo_pwd_on_http": int(has_pwd and f["url_is_https"] == 0),
        "combo_pwd_and_exfil": int(has_pwd and (f["js_n_exfil_endpoints"] > 0 or f["form_credential_to_exfil"])),
        "combo_login_text_no_form": int(f["html_has_login_language"] and f["html_n_forms"] == 0
                                         and (f["js_count_dynamic_form"] > 0 or f["js_count_document_write"] > 0)),
        "combo_brand_mismatch_external_assets": int(f["brand_domain_mismatch"] == 1
                                                     and f["res_top_external_domain_share"] > 0.3),
        "combo_pwd_and_value_exfil_js": int(has_pwd and f["js_count_value_read"] > 0
                                             and (f["js_count_fetch"] + f["js_count_xhr"]) > 0),
    }


def extract_features(url: str, html: str | bytes | None, request_headers=None, response_headers=None,
                     url_model_probability: float | None = None,
                     reputation: ReputationProvider | None = None) -> ExtractionResult:
    t0 = time.perf_counter()
    ctx = PageContext.build(url, html, request_headers, response_headers)
    features: dict = {}
    details: dict = {"registered_domain": ctx.domain, "host": ctx.host}
    for analyzer in (analyze_html, analyze_forms, analyze_brands, analyze_javascript, analyze_headers):
        f, d = analyzer(ctx)
        features.update(f)
        details.update(d)
    f, d = analyze_resources(ctx, reputation)
    features.update(f)
    details.update(d)
    f, d = analyze_url(ctx.url, url_model_probability)
    features.update(f)
    features.update(combination_features(features))
    details["visible_text"] = details.get("visible_text", "")[:2000]
    return ExtractionResult(url=ctx.url, features=features, details=details,
                            elapsed_ms=round((time.perf_counter() - t0) * 1000, 2))


def feature_names() -> list[str]:
    """Stable, ordered list of all feature names produced by extract_features."""
    return list(extract_features("https://example.com/", "<html></html>").features)
