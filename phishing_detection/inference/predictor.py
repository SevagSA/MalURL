"""Inference: analyze_website(url, html, request_headers, response_headers).

Runs the exact training feature extractor, aligns the features to the
model's saved column order, scores with XGBoost, applies the decision
engine and explains the score with per-request TreeSHAP contributions.

    from phishing_detection.inference.predictor import analyze_website
    analyze_website("https://example-login.com", html, req_headers, resp_headers)
    -> {"url": ..., "phishing_probability": 0.96, "verdict": "PHISHING",
        "decision": "BLOCK", "band": "phishing", "indicators": [...], ...}

The model is loaded once per process (thread-safe) and reused. Typical cost
is a few tens of milliseconds per page, dominated by HTML parsing.
"""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import numpy as np
import xgboost as xgb

from phishing_detection import config
from phishing_detection.feature_extraction.feature_extractor import FEATURE_VERSION, extract_features
from phishing_detection.inference.decision_engine import DecisionEngine


def _brand(details: dict) -> str:
    b = details.get("detected_brand") or (details.get("brands_mismatched") or [""])[0]
    return b.replace("_", " ").title() if b else "A known"


# feature -> function(value, details) returning a sentence (or None to skip).
INDICATOR_TEXT = {
    "html_n_password_inputs": lambda v, d: "Password field detected" if v > 0 else None,
    "html_n_password_like_inputs": lambda v, d: "Text field used as password field" if v > 0 else None,
    "form_n_credential_unrelated": lambda v, d: "Credentials submitted to unrelated domain" if v > 0 else None,
    "form_credential_to_unrelated": lambda v, d: "Credentials submitted to unrelated domain" if v > 0 else None,
    "combo_pwd_and_unrelated_action": lambda v, d: "Credentials submitted to unrelated domain" if v > 0 else None,
    "form_credential_to_exfil": lambda v, d: "Credentials sent to a known exfiltration service" if v > 0 else None,
    "combo_pwd_and_exfil": lambda v, d: "Password page references exfiltration endpoint (e.g. Telegram bot API)" if v > 0 else None,
    "js_n_exfil_endpoints": lambda v, d: "JavaScript references exfiltration endpoint (Telegram/Discord/form relay)" if v > 0 else None,
    "brand_domain_mismatch": lambda v, d: f"{_brand(d)} brand impersonation detected" if v > 0 else None,
    "combo_pwd_and_brand_mismatch": lambda v, d: f"{_brand(d)} brand login page on a foreign domain" if v > 0 else None,
    "brand_in_title_mismatch": lambda v, d: f"{_brand(d)} brand in page title on a foreign domain" if v > 0 else None,
    "brand_in_form_mismatch": lambda v, d: f"{_brand(d)} brand in login form on a foreign domain" if v > 0 else None,
    "brand_in_url_not_domain": lambda v, d: "Brand name in URL but not in registered domain" if v > 0 else None,
    "brand_multiple": lambda v, d: "Several brands on the same page" if v > 0 else None,
    "js_n_external_suspicious": lambda v, d: "Suspicious external JavaScript" if v > 0 else None,
    "js_obfuscation_score": lambda v, d: "Obfuscated JavaScript (eval/atob/encoded strings)" if v >= 2 else None,
    "js_count_eval": lambda v, d: "JavaScript uses eval()" if v > 0 else None,
    "js_count_atob": lambda v, d: "JavaScript decodes base64 (atob)" if v > 0 else None,
    "js_count_document_write": lambda v, d: "Page content written dynamically (document.write)" if v > 0 else None,
    "js_count_dynamic_form": lambda v, d: "Form created dynamically by JavaScript" if v > 0 else None,
    "js_count_password_access": lambda v, d: "JavaScript accesses password field" if v > 0 else None,
    "combo_pwd_and_value_exfil_js": lambda v, d: "JavaScript reads form values and sends network requests" if v > 0 else None,
    "js_count_redirect": lambda v, d: "JavaScript-based redirect" if v > 0 else None,
    "js_count_anti_debug": lambda v, d: "Anti-analysis JavaScript (right-click/devtools blocking)" if v > 0 else None,
    "combo_pwd_and_few_links": lambda v, d: "Login form on a page with almost no links" if v > 0 else None,
    "combo_pwd_on_http": lambda v, d: "Password requested over plain HTTP" if v > 0 else None,
    "combo_login_text_no_form": lambda v, d: "Login text without a static form (form built by script)" if v > 0 else None,
    "combo_brand_mismatch_external_assets": lambda v, d: "Brand assets loaded from another site" if v > 0 else None,
    "html_n_hidden_iframes": lambda v, d: "Hidden iframe" if v > 0 else None,
    "html_meta_refresh_external": lambda v, d: "Meta refresh to external site" if v > 0 else None,
    "html_ratio_null_links": lambda v, d: "Most links are empty or '#'" if v > 0.5 else None,
    "form_n_unusual": lambda v, d: "Form posts to unusual destination (mailto/IP/HTTP downgrade)" if v > 0 else None,
    "url_has_ip": lambda v, d: "IP address instead of domain name" if v > 0 else None,
    "url_suspicious_tld": lambda v, d: "Top-level domain often abused for phishing" if v > 0 else None,
    "url_has_punycode": lambda v, d: "Punycode (look-alike characters) in hostname" if v > 0 else None,
    "url_n_suspicious_tokens": lambda v, d: "Phishing-related words in URL" if v >= 2 else None,
    "hdr_x_powered_by_php": lambda v, d: "Served by PHP (typical of phishing kits)" if v > 0 else None,
    "res_n_mixed_content": lambda v, d: "HTTPS page loads resources over HTTP" if v > 0 else None,
}


class PhishingPredictor:
    def __init__(self, model_dir: Path | str | None = None):
        self.model_dir = Path(model_dir or config.MODELS_DIR / config.MODEL_NAME)
        self._lock = threading.Lock()
        self._booster: xgb.Booster | None = None
        self.metadata: dict = {}
        self.engine: DecisionEngine | None = None

    def load(self) -> "PhishingPredictor":
        with self._lock:
            if self._booster is None:
                model_path = self.model_dir / "model.json"
                if not model_path.exists():
                    raise FileNotFoundError(f"No model at {model_path}. Train one: python -m phishing_detection.main train")
                self.metadata = json.loads((self.model_dir / "metadata.json").read_text())
                if self.metadata.get("feature_version") != FEATURE_VERSION:
                    raise RuntimeError(f"Model was trained with feature version {self.metadata.get('feature_version')}, "
                                       f"extractor is {FEATURE_VERSION}. Rebuild the dataset and retrain.")
                booster = xgb.Booster()
                booster.load_model(model_path)
                self._booster = booster
                self.engine = DecisionEngine.from_metadata(self.metadata)
        return self

    @property
    def feature_names(self) -> list[str]:
        return self.metadata["feature_names"]

    def vectorize(self, features: dict) -> np.ndarray:
        return np.array([[features.get(n, np.nan) for n in self.feature_names]], dtype=np.float32)

    def indicators(self, features: dict, contribs: np.ndarray, details: dict, top_k: int) -> tuple[list, list]:
        order = np.argsort(-contribs)
        texts, top = [], []
        for i in order:
            c = float(contribs[i])
            if c <= 0:
                break
            name = self.feature_names[i]
            value = features.get(name)
            if len(top) < top_k:
                top.append({"feature": name, "value": None if value is None or value != value else float(value),
                            "contribution": round(c, 4)})
            fn = INDICATOR_TEXT.get(name)
            text = fn(value or 0, details) if fn else None
            if text and text not in texts:
                texts.append(text)
            if len(texts) >= top_k and len(top) >= top_k:
                break
        if not texts:
            # No human-readable rule for the strongest features: show them raw.
            texts = [f"{t['feature']} = {t['value']:g}" for t in top[:3] if t["value"] is not None]
        return texts, top

    def analyze(self, url: str, html, request_headers=None, response_headers=None, *,
                url_model_probability: float | None = None, top_k: int = 5) -> dict:
        self.load()
        t0 = time.perf_counter()
        res = extract_features(url, html, request_headers, response_headers,
                               url_model_probability=url_model_probability)
        x = self.vectorize(res.features)
        dm = xgb.DMatrix(x, feature_names=self.feature_names, missing=np.nan)
        prob = float(self._booster.predict(dm)[0])
        contribs = self._booster.predict(dm, pred_contribs=True)[0][:-1]
        decision = self.engine.decide(prob)
        texts, top = self.indicators(res.features, contribs, res.details, top_k)
        return {
            "url": res.url,
            "phishing_probability": round(prob, 4),
            "verdict": decision["verdict"],
            "decision": decision["decision"],
            "band": decision["band"],
            "indicators": texts,
            "top_contributions": top,
            "detected_brand": res.details.get("detected_brand") or None,
            "thresholds": decision["thresholds"],
            "model": {"name": self.metadata.get("model_name"), "trained_at": self.metadata.get("trained_at"),
                      "feature_version": FEATURE_VERSION},
            "no_html": not bool(html),
            "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
        }


_default: PhishingPredictor | None = None
_default_lock = threading.Lock()


def get_predictor(model_dir: Path | str | None = None) -> PhishingPredictor:
    global _default
    if model_dir is not None:
        return PhishingPredictor(model_dir).load()
    with _default_lock:
        if _default is None:
            _default = PhishingPredictor().load()
    return _default


def analyze_website(url, html, request_headers=None, response_headers=None, **kwargs) -> dict:
    return get_predictor().analyze(url, html, request_headers, response_headers, **kwargs)
