"""Backend API.  Owners: Sevag (API), Sergei (model in ml/), Marcus (LLM second opinion).

The proxy POSTs to /analyze:
    {"url": "...", "html": "<optional page HTML>", "strictness": "medium", "wait_llm": false,
     "request_headers": {...}, "response_headers": {...}}        (headers optional)

Two models score the page:
  * URL model (Sergei, ml/predict.py): always, from the URL alone.
  * HTML/JS model (Carlos, phishing_detection/): only when "html" is sent, i.e. when the
    proxy has the page body (response stage). Disabled with HTML_MODEL=0.

Fusion (see combine_scores):
    probability = HTML_WEIGHT * html_score + (1 - HTML_WEIGHT) * url_score   (default weight 0.6)
    band        = phishing if probability >= BAND_HIGH or the HTML score alone >= HTML_OVERRIDE
                  (default 0.9), else safe / unsure from BAND_LOW / BAND_HIGH (0.3 / 0.7).
Without HTML the band comes from the URL score alone.

Allow-list: hosts in ALLOWLIST_FILE (default backend/allowlist.txt, one registered domain per
line, subdomains included) are answered "safe" without running the models, as a company
gateway would do for its own and well-known services.

The response keeps the original URL-model fields and adds:
    url_probability   URL model score
    html              HTML model result (probability, band, indicators...) or null
    probability       fused score (= url_probability when there is no HTML)
    band              safe | unsure | phishing   (fused, possibly changed by the LLM)
    source            models | llm               (who decided the band)
    llm               the cached LLM verdict for this host, or null

After editing: docker compose restart backend
"""
import logging
import os
from urllib.parse import urlparse

from fastapi import BackgroundTasks, FastAPI

from ml import llm_review
from ml.predict import predict_url

app = FastAPI(title="MalURL Guard backend")


@app.on_event("startup")
def warm_up() -> None:
    """Load both models now, so the first page does not hit the proxy's timeout."""
    try:
        predict_url("https://example.com/")
    except Exception as exc:
        log.warning("URL model not loaded at startup: %s", exc)
    html_predictor()

# Score bands. Starting guess, tune on validation data.
BAND_LOW = float(os.getenv("BAND_LOW", "0.3"))
BAND_HIGH = float(os.getenv("BAND_HIGH", "0.7"))
HTML_WEIGHT = float(os.getenv("HTML_WEIGHT", "0.6"))
HTML_MODEL = os.getenv("HTML_MODEL", "1") == "1"
MAX_HTML_CHARS = int(os.getenv("MAX_HTML_CHARS", "2000000"))
HTML_OVERRIDE = float(os.getenv("HTML_OVERRIDE", "0.9"))
ALLOWLIST_FILE = os.getenv("ALLOWLIST_FILE", os.path.join(os.path.dirname(__file__), "allowlist.txt"))


def load_allowlist(path: str) -> set[str]:
    try:
        with open(path, encoding="utf-8") as f:
            return {l.split("#")[0].strip().lower().lstrip(".") for l in f if l.split("#")[0].strip()}
    except OSError:
        return set()


ALLOWLIST = load_allowlist(ALLOWLIST_FILE)


def allowlisted(host: str) -> bool:
    parts = host.split(".")
    return any(".".join(parts[i:]) in ALLOWLIST for i in range(len(parts)))

log = logging.getLogger("uvicorn.error")
_html_predictor = None
_html_error = None


def html_predictor():
    """Load Carlos's HTML/JS XGBoost model once. Returns None if it is off or missing."""
    global _html_predictor, _html_error
    if not HTML_MODEL or _html_error:
        return None
    if _html_predictor is None:
        try:
            from phishing_detection.inference.predictor import get_predictor
            _html_predictor = get_predictor()
        except Exception as exc:  # missing package/model: keep working with the URL model only
            _html_error = f"{type(exc).__name__}: {exc}"
            log.warning("HTML model disabled: %s", _html_error)
            return None
    return _html_predictor


def combine_scores(url_score: float, html: dict | None) -> tuple[float, str]:
    """Fuse the URL score and the HTML model result into (probability, band)."""
    if not html:
        return url_score, score_band(url_score)
    prob = HTML_WEIGHT * html["phishing_probability"] + (1 - HTML_WEIGHT) * url_score
    band = score_band(prob)
    if html["phishing_probability"] >= HTML_OVERRIDE:
        band = "phishing"
    return round(prob, 4), band


def score_band(score: float) -> str:
    if score >= BAND_HIGH:
        return "phishing"
    if score >= BAND_LOW:
        return "unsure"
    return "safe"


@app.get("/health")
def health() -> dict:
    pred = html_predictor()
    return {"status": "ok", "llm_enabled": llm_review.llm_enabled(), "llm_model": llm_review.MODEL,
            "html_model": bool(pred), "html_model_error": _html_error,
            "html_thresholds": pred.engine.decide(0.0)["thresholds"] if pred else None,
            "bands": {"low": BAND_LOW, "high": BAND_HIGH, "html_weight": HTML_WEIGHT,
                      "html_override": HTML_OVERRIDE},
            "allowlist_size": len(ALLOWLIST)}


@app.post("/analyze")
def analyze(request: dict, background: BackgroundTasks) -> dict:
    url = request.get("url", "")
    host = (urlparse(url if "://" in url else f"http://{url}").hostname or "").lower()
    if host and allowlisted(host):
        return {"prediction": "benign", "probability": 0.0, "url_probability": None, "html": None,
                "band": "safe", "source": "allowlist", "llm": None}
    result = predict_url(url=url, strictness=request.get("strictness"))
    url_score = result["probability"]

    html_result = None
    page = request.get("html")
    pred = html_predictor() if page else None
    if pred:
        try:
            html_result = pred.analyze(url, page[:MAX_HTML_CHARS], request.get("request_headers"),
                                       request.get("response_headers"), url_model_probability=url_score)
        except Exception as exc:
            log.warning("HTML model failed on %s: %s", url, exc)
    fused, band = combine_scores(url_score, html_result)
    result = {**result, "url_probability": url_score, "probability": fused, "html": html_result}

    verdict = None
    if band == "unsure" and host and llm_review.llm_enabled():
        verdict = llm_review.cache.get(host)
        if verdict is None and llm_review.cache.claim(host):
            args = (host, url, page, fused)
            if request.get("wait_llm"):
                # For tests, evaluation and the demo: wait for the answer (adds 1-3 s).
                verdict = llm_review.run_review(*args)
            else:
                # Normal gateway use: answer now, ask the LLM in the background.
                background.add_task(llm_review.run_review, *args)

    band, source = llm_review.adjust_band(band, verdict)
    return {**result, "band": band, "source": source, "llm": verdict}
