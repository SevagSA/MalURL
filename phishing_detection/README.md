# HTML/JS phishing detector (XGBoost)

Owner: Carlos (task 2 in the group notes: "Train the model through AI", items a–d).

Given **a URL, the HTTP request headers, the response headers and the HTML body** of a page seen by the
TLS-intercepting proxy, this package extracts structured phishing indicators (forms, brand impersonation,
JavaScript behaviour, external resources, headers, URL) and scores them with an **XGBoost** model
trained on PhishTank (phishing) and Tranco (benign) pages.

It is independent from the URL model in `ml/` (Sergei) and is designed to be combined with it later
(see [Integration with the proxy/backend](#integration-with-the-proxybackend)).

```
phishing_detection/
├── config.py                  all settings (env overrides PHISHDET_*), brand list, thresholds
├── main.py                    CLI: collect → fetch → build → train → analyze, plus an offline demo
├── data_collection/
│   ├── phishtank_collector.py PhishTank online-valid DB + checkurl API, OpenPhish fallback
│   ├── benign_collector.py    Tranco list, rank-stratified sampling, internal/login page expansion
│   ├── website_fetcher.py     safe fetcher: no JS, timeouts, size cap, SSRF protection, IP pinning
│   └── page_collector.py      fetch all URLs in parallel → data/raw/pages.jsonl.gz
├── feature_extraction/
│   ├── context.py             parse HTML once (BeautifulSoup + lxml), shared by analyzers
│   ├── html_analyzer.py       A. HTML structure
│   ├── form_analyzer.py       B. forms and where they submit
│   ├── brand_analyzer.py      C. brand impersonation (tldextract + Public Suffix List)
│   ├── javascript_analyzer.py D. static JS analysis (Esprima tokenizer + regex fallback)
│   ├── resource_analyzer.py   E. external resources + pluggable reputation
│   ├── header_analyzer.py     F. HTTP headers
│   ├── url_analyzer.py        G. URL lexical features (+ slot for the URL model score)
│   └── feature_extractor.py   extract_features(): the ONE function used for training and inference
├── dataset/                   dataset_builder.py, dataset_validation.py
├── training/                  train.py, evaluate.py, explainability.py
├── inference/                 predictor.py (analyze_website), decision_engine.py
├── tests/                     pytest suite + fixtures + synthetic page generator
├── data/  models/             generated locally (git-ignored)
├── Dockerfile                 isolated collection/training container
└── requirements.txt
```

## Quick start

```bash
# from the repository root
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r phishing_detection/requirements.txt

pytest phishing_detection/tests -q                      # 64 tests, ~5 s, no network
python -m phishing_detection.main demo                  # offline end-to-end run on synthetic pages
```

`demo` builds a dataset from generated pages, trains, writes a report and scores two pages. Its metrics
mean nothing (synthetic data); it only proves the pipeline runs on your machine.

Real run (needs internet; do it inside the container described in Phase 1):

```bash
export PHISHTANK_APP_KEY=...            # optional, see "Credentials"
python -m phishing_detection.main collect-phishing --limit 1500
python -m phishing_detection.main collect-benign   --domains 700
python -m phishing_detection.main fetch            --expand 3      # do it right away: phish die fast
python -m phishing_detection.main build-dataset
python -m phishing_detection.main train
python -m phishing_detection.main analyze --url https://example.com/login --fetch
```

## Credentials and configuration

| Variable | Needed? | What for |
|---|---|---|
| `PHISHTANK_APP_KEY` | Optional | PhishTank application key. Without it the database download works but is heavily rate limited. PhishTank has closed new registrations for long periods; if you cannot get a key, `--source auto` falls back to the OpenPhish community feed (no key). |
| `PHISHTANK_USER_AGENT` | Recommended | PhishTank asks for a descriptive UA, e.g. `phishtank/<your-username>`. |
| `PHISHDET_FETCH_PROXY` | Optional | Send all page downloads through an egress proxy/VPN container (`http://host:port`). |
| `PHISHDET_ALLOW_BELOW`, `PHISHDET_BLOCK_AT` | Optional | Override the decision thresholds chosen in training. |
| `PHISHDET_PSL_UPDATE=1` | Optional | Download the current Public Suffix List instead of the snapshot bundled with tldextract. |
| `PHISHDET_DATA_DIR`, `PHISHDET_MODELS_DIR` | Optional | Where data and models are written. |

Everything else (timeouts, size limits, brand dictionary, CDN/IdP allow-lists, search budget, target
precision/recall) is in `config.py`. No secret is ever written to disk or to the dataset.

---

## Phase 1 — Data collection and safe fetching

**What it does**

* `phishtank_collector.py` downloads PhishTank's *online-valid* database: only URLs **verified** as
  phishing and **online** at the last check. It stores `url, label=1, source, collected_at, phish_id,
  phish_detail_url, submission_time, verified, verification_time, online, target`. `check_url()` wraps the
  per-URL checkurl API. Newest entries come first (more likely to still be alive). OpenPhish is the
  fallback (`verified=unknown`).
* `benign_collector.py` downloads the latest **Tranco** list (records the list id for provenance) and
  samples domains **across rank buckets** (top 1k, 1k–10k, 10k–100k, 100k–1M), skipping any registered
  domain present in the phishing feed. Popular ≠ benign: these are only *candidates* until they pass
  validation (Phase 3).
* `page_collector.py` fetches every URL once and, for each benign homepage, adds up to N **same-site
  internal pages, preferring login/account pages**. Without this the model would learn "deep URL with a
  password field ⇒ phishing", because PhishTank URLs are login pages and Tranco gives homepages.
* `website_fetcher.py` (`SafeFetcher`):
  * plain GET of one document, **never executes JavaScript**, never loads sub-resources or submits forms;
  * per-hop timeout, overall deadline, **2 MiB size cap** (also applied after gzip decoding), max 5 redirects,
    only HTML content types kept;
  * **SSRF protection** on the initial URL **and every redirect**: only http/https on ports
    80/443/8080/8443; rejects `localhost`, `.local/.internal/.lan…`, single-label names; resolves DNS and
    rejects the host if **any** address is loopback, private, link-local (incl. 169.254.169.254), CGNAT,
    multicast, reserved, unspecified, or an IPv4 target hidden in IPv6 (`::ffff:`, 6to4, Teredo);
  * the TCP connection is **pinned to the vetted IP** (SNI/Host keep the name), so a second DNS answer
    (DNS rebinding) cannot reach an internal host;
  * never sends cookies or credentials; `Set-Cookie` values are redacted before storage (only the
    attributes Secure/HttpOnly/… are kept).

**Isolation.** Run collection in the provided container: non-root, read-only filesystem, all capabilities
dropped, only `data/` and `models/` mounted. Optionally route egress through a VPN with `PHISHDET_FETCH_PROXY`
(in that mode the proxy does the final DNS lookup, so rebinding protection relies on it; the pre-flight
DNS check still runs).

```bash
docker build -t phishdet -f phishing_detection/Dockerfile .
docker run --rm -e PHISHTANK_APP_KEY \
  -v "$PWD/phishing_detection/data:/app/phishing_detection/data" \
  -v "$PWD/phishing_detection/models:/app/phishing_detection/models" \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  phishdet collect-phishing --limit 1500        # then collect-benign, fetch, build-dataset, train
```

**Tests:** `tests/test_fetcher.py` (IP classification, URL rules, DNS answers with a private IP,
redirect to the metadata IP blocked, size cap, cookie redaction, non-HTML) and `tests/test_collectors.py`
(PhishTank filtering, OpenPhish parsing, Tranco sampling, login-page preference).

## Phase 2 — Feature extraction

`extract_features(url, html, request_headers, response_headers)` returns an `ExtractionResult` with
`features` (flat dict of ~215 numbers, fixed order → one DataFrame row) and `details` (title, visible text,
per-form analysis, detected brands, external domains… for explanations). Headers may be a dict, a list of
`(name, value)` pairs or mitmproxy's `Headers`.

| Group | Examples |
|---|---|
| A. HTML | forms, inputs, password / email / hidden inputs, iframes (+hidden), scripts (+external), links (+external, +null `#`), images (+external), title length, visible text length, login vocabulary (EN/ES/CA/FR/DE/PT/IT), meta refresh to external site, `<base>` tag |
| B. Forms | per form: action URL, method, inputs, password/email, destination class (`same_page / same_host / same_domain / related / unrelated / mailto…`), unusual destination (mailto/data/javascript, IP literal, non-standard port, https→http downgrade, Telegram/Discord/form-relay endpoints). Aggregates: credential forms, external, **unrelated**, password POST/GET, password inputs outside forms (JS-submitted) |
| C. Brand | 20 brands (Microsoft, Google, PayPal, Amazon, Apple, Facebook, LinkedIn, Netflix, DHL, DocuSign, Adobe, BofA, Chase, Wells Fargo, HSBC, Barclays, Santander, BBVA, CaixaBank, Sabadell, ING). Whole-word matching in title, form labels/placeholders/buttons, image alt, logo file names, visible text, with weights. Registered-domain comparison via tldextract/PSL. Features: detected, count, multiple brands, domain match/mismatch, brand in title/form on a foreign domain, brand token in URL but not in the registered domain (combosquatting), one-hot of the top brand |
| D. JavaScript | inline scripts, event handlers and `javascript:` URLs; sizes, entropy, longest line, hex/unicode/percent escapes, base64-like and very long strings; counts of `eval`, `atob`, `unescape/decodeURIComponent`, `fromCharCode`, `Function()`, `document.write`, dynamic script loading, dynamic form creation, password field access, form value collection, `fetch`, XHR/`$.ajax`/`sendBeacon`, WebSocket, JS redirects, `window.open`, anti-debugging; external scripts from unknown / suspicious origins; references to exfiltration endpoints |
| E. Resources | URLs from scripts, iframes, images, stylesheets/icons, forms, links → normalised, host, registered domain, external flag, dedup. Counts per kind, external ratios, share of the most-borrowed external domain (kits load the brand's own assets), IP hosts, mixed content, known-malicious domains (pluggable provider) |
| F. Headers | content-type missing/unexpected, content-length mismatch, external/IP `Location`, server family (one-hot), version disclosure, `X-Powered-By: PHP`, number of cookies and Secure/HttpOnly ratios, CSP/XFO/HSTS and other security headers; request side: Host mismatch, external Referer/Origin, cookie present |
| G. URL | length, host length, subdomains, dots, hyphens, digits, special characters, IP host, `@`, port, punycode, query params, entropy, abused TLD, shortener, phishing words, `.php` path, e-mail in query; `url_model_score` slot for Sergei's model |
| Combos | password + unrelated action, password + brand mismatch, password + few links, password over HTTP, password + exfiltration endpoint, login text without static form, brand mismatch + borrowed assets, JS reading values + network calls |

Design rules followed: `eval/atob/fetch/XHR` are counted as **behavioural indicators only**; an external
form destination is **not** automatically bad (same-brand domains and known IdPs/form services count as
`related`); unusual headers are hints, not proof.

**Limitations of static analysis (and what is done instead)**

* JavaScript is never run, so code that is decrypted/assembled at runtime is not seen. The fallback is to
  measure the *signs* of that (eval/atob/Function, escapes, entropy, base64 blobs, long lines, forms built
  by script, login words with no static form).
* External `.js` files are not downloaded (one request per script would be slow and in the proxy each
  script is its own flow); their URLs/origins are analysed.
* Logos drawn as images without alt text or a telling file name are not recognised (no OCR / visual
  similarity).
* Esprima 4 does not understand some modern syntax; failures fall back to regexes on comment-stripped code
  (`js_n_parse_errors` counts them). Tokenising is capped at 100 KB per page for speed.
* The redirect chain is stored in the dataset metadata but is not a model feature, because
  `analyze_website()` in the proxy only sees one response at a time.

**Tests:** `tests/test_features.py` (Microsoft kit fixture vs benign login fixture, PSL handling incl.
private suffixes such as `user.github.io`, related/IdP forms not "unrelated", unusual destinations, no
naive brand substring matches, tokenizer ignores strings/comments, headers in several formats, garbage input).

## Phase 3 — Dataset construction and validation

`build-dataset` reads `pages.jsonl.gz`, validates each observation, extracts features with the same
function used in production, and writes `data/processed/dataset.parquet` (+ `feature_columns.json`,
`build_report.json` with kept/dropped counts per reason).

* Dropped for both classes: fetch errors, non-2xx, non-HTML, tiny pages, **parked domains, hosting
  "account suspended", default server pages, bot walls/CAPTCHAs, phishing-warning interstitials,
  error pages**. A dead phish showing a parking page is not a phishing sample.
* Benign only: domain present in the phishing feed, or redirect to an unrelated registered domain.
* Phishing only: redirect to a known legitimate brand domain (typical after takedown).
* Exact duplicate HTML (same kit on many URLs) is kept once per label; duplicate final URLs removed.
* Majority class is down-sampled to at most 1.5× the minority (`--max-ratio`).
* Metadata in `meta_*` columns (URL, final URL, registered domain, source, timestamps, PhishTank id/target,
  Tranco rank, HTML hash, title, detected brand). Raw HTML/text are **not** in the table.
* Missing values stay NaN (XGBoost handles them); categoricals are already one-hot.
* `check_dataset()` verifies labels, numeric dtypes, sensitive columns, constant features, imbalance and
  domains that carry both labels (shared hosting).

**Tests:** `tests/test_dataset.py`.

## Phase 4 — Training and evaluation

`train` (see `training/train.py` docstring):

1. **Domain-grouped, stratified** split with `StratifiedGroupKFold`: test 20 %, validation 20 % of the
   rest, train. An assertion guarantees no registered domain is in two splits.
2. `scale_pos_weight = n_benign / n_phishing` on train.
3. Random search (20 configs by default) scored by **PR-AUC with grouped 5-fold CV on train only**.
4. Final fit on train with early stopping on validation.
5. Thresholds chosen on **validation**: BLOCK = lowest score with precision ≥ 0.95, ALLOW = highest score
   that still flags ≥ 95 % of phishing (guard rails: BLOCK ≥ 0.5, SUSPICIOUS band ≥ 0.05).
6. Test scored once: accuracy, precision, recall, F1, ROC-AUC, PR-AUC, Brier, confusion matrix, FPR at 0.5
   and at both thresholds, share of each class in ALLOW/SUSPICIOUS/BLOCK, **calibration table**.
7. Feature importance (gain) + **mean |SHAP|** (XGBoost TreeSHAP); optional SHAP plot if `shap` and
   `matplotlib` are installed.

Artifacts in `models/html_xgb/`: `model.json` (native XGBoost format, no pickle → no scikit-learn
version clash like the `joblib` issue in the README), `metadata.json` (feature order, thresholds, params,
dataset hash, library versions), `metrics.json`, `report.md`, `feature_importance.csv`, `test_predictions.csv`.

**Feature groups excluded from training** (still computed, used for indicators/rules):
`req_*` (in training the request headers are our crawler's, so they carry no signal and would shift in
production), `res_known_malicious_*` (the same feeds give our labels → leakage), `url_model_*`
(fused later, keeps this model independent). Change `EXCLUDED_FROM_MODEL_PREFIXES` in `config.py`.

**Tests:** `tests/test_training_inference.py` trains a small model on synthetic pages and checks the
grouped split, the artifacts and the threshold selection.

## Phase 5 — Inference and decision engine

```python
from phishing_detection.inference.predictor import analyze_website

result = analyze_website(url, html, request_headers, response_headers)
# {
#   "url": "http://secure-office365-verify.example.top/owa/login.php",
#   "phishing_probability": 0.96,
#   "verdict": "PHISHING",            # BENIGN | SUSPICIOUS | PHISHING
#   "decision": "BLOCK",              # ALLOW  | SUSPICIOUS | BLOCK
#   "band": "phishing",               # safe   | unsure     | phishing  (backend vocabulary)
#   "indicators": ["Password field detected", "Credentials submitted to unrelated domain",
#                  "Microsoft brand impersonation detected", "Suspicious external JavaScript"],
#   "top_contributions": [{"feature": ..., "value": ..., "contribution": ...}],
#   "detected_brand": "microsoft", "thresholds": {...}, "model": {...}, "latency_ms": 18.6
# }
```

* Same `extract_features()` as training; features re-ordered to the saved `feature_names`; a model trained
  with another `FEATURE_VERSION` is refused.
* The model is loaded once per process (thread-safe). Measured: ~20 ms for a real 30 KB login page,
  ~300 ms for a pathological 400 KB page full of inline JS.
* Indicators come from the **positive SHAP contributions of this request**, translated to sentences.
* `decision_engine.py` is separate from the classifier: thresholds from `metadata.json`, overridable with
  `PHISHDET_ALLOW_BELOW` / `PHISHDET_BLOCK_AT`. Scores are not assumed to be calibrated probabilities:
  the training set is balanced and real traffic is not — check the calibration table in `report.md`.

## Pre-trained model (use it without retraining)

`models/html_xgb/` holds the model trained on 2026-12-12 with real data (PhishTank 4,000 URLs → 835 live
pages; Tranco 700 domains + internal/login pages; final dataset 1,300 pages from 724 domains):

| File | What it is |
|---|---|
| `model.json` | XGBoost booster (native format, loads with any xgboost ≥ 2) |
| `metadata.json` | feature order, decision thresholds, training params, library versions — **required** by the predictor |
| `metrics.json`, `report.md` | validation/test metrics, calibration, top features |
| `feature_importance.csv` | gain and mean \|SHAP\| per feature |

Test set (260 pages, domains unseen in training): ROC-AUC 0.975, PR-AUC 0.967; at the BLOCK threshold
(0.722) precision 0.930, recall 0.894, FPR 0.045. Thresholds: ALLOW < 0.094 ≤ SUSPICIOUS < 0.722 ≤ BLOCK.
These numbers are probably somewhat optimistic: several top features (few links, long host/path) partly
separate "homepage of a big site" from "standalone page on an odd host". The dataset, raw pages and the
per-URL test predictions are deliberately **not** in git (they contain live phishing URLs).

Loading it needs nothing else: `analyze_website()` loads `phishing_detection/models/html_xgb/` by default.

```python
from phishing_detection.inference.predictor import analyze_website, PhishingPredictor
analyze_website(url, html, request_headers, response_headers)          # default model
PhishingPredictor("path/to/other_model_dir").analyze(url, html)         # another model
```

or from the CLI: `python -m phishing_detection.main analyze --url URL --html-file page.html`.
Retraining (`main.py train`) overwrites this folder; use `--out` to write elsewhere.

## Integration with the proxy/backend

The backend's `/analyze` already accepts an optional `html` field and returns `band` with the same
0.3/0.7 bands used here. When the group decides to combine the models, a minimal hook is:

```python
# backend/app.py (not changed in this PR)
from phishing_detection.inference.predictor import analyze_website
html_result = analyze_website(url, request.get("html"), request.get("request_headers"),
                              request.get("response_headers"),
                              url_model_probability=result["probability"])
```

and in the mitmproxy addon, call it from `response()` for `text/html` responses (the flow has
`flow.request.pretty_url`, `flow.request.headers`, `flow.response.headers`, `flow.response.get_text()`).
How to fuse the URL score, this score, the LLM second opinion (Marcus) and the canary test (Ipek &
Sergei) is still open; `url_model_score` is already a slot in the feature vector if the group prefers
to learn the fusion.

## Known gaps / next steps

* First real run done (see "Pre-trained model"); more phishing samples and more legitimate login pages
  would make the benign class more realistic. Collection must run on a machine with normal internet access.
* No visual (screenshot/logo) similarity, no runtime JS behaviour (by design: no JS execution).
* `res_known_malicious_*` uses an offline blocklist interface; URLhaus/PhishTank/URL-model adapters still
  have to be written against `ReputationProvider`.
