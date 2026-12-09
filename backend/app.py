"""Backend API.  Owners: Sevag (API), Sergei (model in ml/), Marcus (LLM second opinion).

The proxy POSTs to /analyze:
    {"url": "...", "html": "<optional page HTML>", "strictness": "medium", "wait_llm": false}

The response keeps the original model fields and adds:
    band    safe | unsure | phishing   (from the score, possibly changed by the LLM)
    source  models | llm               (who decided the band)
    llm     the cached LLM verdict for this host, or null

After editing: docker compose restart backend
"""
import os
from urllib.parse import urlparse

from fastapi import BackgroundTasks, FastAPI

from ml import llm_review
from ml.predict import predict_url

app = FastAPI(title="MalURL Guard backend")

# Score bands. Starting guess, tune on validation data.
BAND_LOW = float(os.getenv("BAND_LOW", "0.3"))
BAND_HIGH = float(os.getenv("BAND_HIGH", "0.7"))


def score_band(score: float) -> str:
    if score >= BAND_HIGH:
        return "phishing"
    if score >= BAND_LOW:
        return "unsure"
    return "safe"


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "llm_enabled": llm_review.llm_enabled(), "llm_model": llm_review.MODEL}


@app.post("/analyze")
def analyze(request: dict, background: BackgroundTasks) -> dict:
    url = request.get("url", "")
    result = predict_url(url=url, strictness=request.get("strictness"))
    band = score_band(result["probability"])
    host = (urlparse(url if "://" in url else f"http://{url}").hostname or "").lower()

    verdict = None
    if band == "unsure" and host and llm_review.llm_enabled():
        verdict = llm_review.cache.get(host)
        if verdict is None and llm_review.cache.claim(host):
            args = (host, url, request.get("html"), result["probability"])
            if request.get("wait_llm"):
                # For tests, evaluation and the demo: wait for the answer (adds 1-3 s).
                verdict = llm_review.run_review(*args)
            else:
                # Normal gateway use: answer now, ask the LLM in the background.
                background.add_task(llm_review.run_review, *args)

    band, source = llm_review.adjust_band(band, verdict)
    return {**result, "band": band, "source": source, "llm": verdict}
