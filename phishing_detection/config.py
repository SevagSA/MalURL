"""Central configuration for the HTML/JS phishing detector.

Everything that a person may want to change lives here. Most values can be
overridden with environment variables (prefix ``PHISHDET_``), so the same code
runs on a laptop, in the isolated collection container and inside the proxy.

Credentials are NEVER hard-coded. The only secret used by the pipeline is the
optional PhishTank application key, read from ``PHISHTANK_APP_KEY``.
"""
from __future__ import annotations

import os
from pathlib import Path


def _env_float(name: str, default: float) -> float:
    value = os.getenv(name)
    return float(value) if value not in (None, "") else default


def _env_int(name: str, default: int) -> int:
    value = os.getenv(name)
    return int(value) if value not in (None, "") else default


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value in (None, ""):
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


# --------------------------------------------------------------------------- #
# Paths
# --------------------------------------------------------------------------- #
PACKAGE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("PHISHDET_DATA_DIR", PACKAGE_DIR / "data"))
RAW_DIR = DATA_DIR / "raw"                 # URL lists + fetched pages
PROCESSED_DIR = DATA_DIR / "processed"     # feature datasets
MODELS_DIR = Path(os.getenv("PHISHDET_MODELS_DIR", PACKAGE_DIR / "models"))
MODEL_NAME = os.getenv("PHISHDET_MODEL_NAME", "html_xgb")

PHISHING_URLS_CSV = RAW_DIR / "phishing_urls.csv"
BENIGN_URLS_CSV = RAW_DIR / "benign_urls.csv"
PAGES_JSONL = RAW_DIR / "pages.jsonl.gz"   # one fetched page per line
DATASET_PARQUET = PROCESSED_DIR / "dataset.parquet"

# --------------------------------------------------------------------------- #
# Data collection
# --------------------------------------------------------------------------- #
# PhishTank. Registration of new keys has been closed for long periods; the
# collector also works without a key (rate limited) and there is an OpenPhish
# fallback (community feed, no key).
PHISHTANK_APP_KEY = os.getenv("PHISHTANK_APP_KEY", "")
# PhishTank asks API users to send a descriptive User-Agent ("phishtank/<user>").
PHISHTANK_USER_AGENT = os.getenv("PHISHTANK_USER_AGENT", "phishtank/tma-malurl-student-project")
PHISHTANK_DUMP_URL = "https://data.phishtank.com/data/{key_part}online-valid.json"
PHISHTANK_CHECKURL_ENDPOINT = "https://checkurl.phishtank.com/checkurl/"
OPENPHISH_FEED_URL = os.getenv("OPENPHISH_FEED_URL", "https://openphish.com/feed.txt")

# Tranco (research top-sites list, hardened against manipulation).
TRANCO_LATEST_ZIP = "https://tranco-list.eu/top-1m.csv.zip"
TRANCO_LATEST_ID_API = "https://tranco-list.eu/api/lists/date/latest"

# Safe fetcher limits.
FETCH_TIMEOUT = _env_float("PHISHDET_FETCH_TIMEOUT", 10.0)          # seconds per hop
FETCH_MAX_BYTES = _env_int("PHISHDET_FETCH_MAX_BYTES", 2 * 1024 * 1024)
FETCH_MAX_REDIRECTS = _env_int("PHISHDET_FETCH_MAX_REDIRECTS", 5)
FETCH_ALLOWED_PORTS = {80, 443, 8080, 8443}
FETCH_VERIFY_TLS = _env_bool("PHISHDET_FETCH_VERIFY_TLS", False)    # phishing sites often have bad certs
FETCH_WORKERS = _env_int("PHISHDET_FETCH_WORKERS", 8)
FETCH_USER_AGENT = os.getenv(
    "PHISHDET_FETCH_USER_AGENT",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
)

# --------------------------------------------------------------------------- #
# Feature extraction
# --------------------------------------------------------------------------- #
# Public Suffix List. tldextract ships a snapshot of the PSL with every
# release. By default we use that snapshot (no network on the proxy hot path).
# Set PHISHDET_PSL_UPDATE=1 to download the current list into the cache dir.
PSL_UPDATE = _env_bool("PHISHDET_PSL_UPDATE", False)
PSL_CACHE_DIR = Path(os.getenv("PHISHDET_PSL_CACHE", DATA_DIR / ".tldextract"))

MAX_HTML_CHARS = _env_int("PHISHDET_MAX_HTML_CHARS", 1_500_000)  # truncate huge pages
MAX_VISIBLE_TEXT_CHARS = 20_000
# Bytes of inline JS tokenised with Esprima per page; the rest uses the regex
# fallback (keeps inference fast enough for the proxy).
JS_TOKENIZE_BUDGET = _env_int("PHISHDET_JS_TOKENIZE_BUDGET", 100_000)

LOGIN_KEYWORDS = [
    # English
    "sign in", "signin", "log in", "login", "log on", "password", "passcode",
    "verify your account", "verify your identity", "confirm your identity",
    "account suspended", "account locked", "unusual activity", "update your payment",
    "security check", "re-enter", "username", "email address",
    # Spanish / Catalan
    "iniciar sesión", "iniciar sesion", "contraseña", "verifique su cuenta",
    "verificar su cuenta", "cuenta suspendida", "inicia sessió", "contrasenya",
    # French / German / Portuguese / Italian
    "connexion", "mot de passe", "anmelden", "passwort", "senha", "entrar",
    "accedi",
]

# Words that, in a URL, often accompany phishing (behavioural hints only).
SUSPICIOUS_URL_TOKENS = [
    "login", "signin", "sign-in", "logon", "verify", "verification", "secure",
    "account", "update", "confirm", "banking", "webscr", "password", "wallet",
    "unlock", "suspend", "billing", "invoice", "support", "auth", "session",
]

# TLDs frequently abused for phishing (indicator only, not a verdict).
SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq", "click", "country",
    "work", "rest", "support", "fit", "cfd", "sbs", "icu", "buzz", "monster",
    "live", "shop", "online", "site", "store", "cyou", "quest", "lat",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "rb.gy", "shorturl.at", "tiny.cc",
}

# Well-known CDNs / libraries: external scripts from these are normal.
KNOWN_SCRIPT_CDNS = {
    "googleapis.com", "gstatic.com", "jquery.com", "jsdelivr.net", "cloudflare.com",
    "cdnjs.com", "unpkg.com", "bootstrapcdn.com", "googletagmanager.com",
    "google-analytics.com", "fontawesome.com", "akamaihd.net", "cloudfront.net",
    "jsdelivr.com", "recaptcha.net", "hcaptcha.com", "doubleclick.net",
    "facebook.net", "twitter.com", "hotjar.com", "segment.com", "stripe.com",
}

# Identity providers and form services. A form posting to one of these is
# external but not "unrelated" (do not treat every external action as bad).
KNOWN_FORM_SERVICES = {
    "google.com", "microsoftonline.com", "live.com", "okta.com", "auth0.com",
    "onelogin.com", "salesforce.com", "force.com", "hsforms.com", "hubspot.com",
    "list-manage.com", "mailchimp.com", "paypal.com", "stripe.com", "shopify.com",
    "typeform.com", "jotform.com", "zendesk.com", "apple.com", "facebook.com",
    "amazon.com", "amazoncognito.com", "pingidentity.com", "duosecurity.com",
}

# Destinations that are typical of phishing-kit exfiltration.
EXFIL_ENDPOINT_PATTERNS = [
    "api.telegram.org", "discord.com/api/webhooks", "discordapp.com/api/webhooks",
    "formspree.io", "formsubmit.co", "getform.io", "submit-form.com",
    "script.google.com/macros", "ngrok", "workers.dev", "000webhostapp.com",
    "pipedream.net", "webhook.site",
]

# Brand dictionary. "keywords" are matched as whole words/phrases (never as raw
# substrings). "domains" are the registered domains the brand legitimately
# uses; a page that talks like the brand on another domain is a mismatch.
BRANDS: dict[str, dict[str, list[str]]] = {
    "microsoft": {
        "keywords": ["microsoft", "office 365", "office365", "microsoft 365", "outlook",
                     "onedrive", "sharepoint", "hotmail", "azure"],
        "domains": ["microsoft.com", "microsoftonline.com", "live.com", "office.com",
                    "office365.com", "outlook.com", "hotmail.com", "sharepoint.com",
                    "onedrive.com", "msn.com", "bing.com", "azure.com", "windows.net",
                    "microsoft365.com", "skype.com", "xbox.com", "msauth.net", "msftauth.net"],
    },
    "google": {
        "keywords": ["google", "gmail", "google drive", "google docs"],
        "domains": ["google.com", "gmail.com", "youtube.com", "googleusercontent.com",
                    "gstatic.com", "googleapis.com", "withgoogle.com", "google.es"],
    },
    "paypal": {
        "keywords": ["paypal"],
        "domains": ["paypal.com", "paypal.me", "paypalobjects.com", "paypal-community.com"],
    },
    "amazon": {
        "keywords": ["amazon", "aws", "prime video"],
        "domains": ["amazon.com", "amazon.es", "amazon.co.uk", "amazon.de", "amazon.fr",
                    "amazon.it", "amazonaws.com", "aws.amazon.com", "media-amazon.com",
                    "primevideo.com", "amazon.jobs"],
    },
    "apple": {
        "keywords": ["apple id", "icloud", "itunes", "app store", "apple pay", "apple"],
        "domains": ["apple.com", "icloud.com", "apple.co", "mzstatic.com"],
    },
    "facebook": {
        "keywords": ["facebook", "meta business", "instagram", "whatsapp"],
        "domains": ["facebook.com", "fb.com", "fbcdn.net", "meta.com", "instagram.com",
                    "whatsapp.com", "messenger.com"],
    },
    "linkedin": {
        "keywords": ["linkedin"],
        "domains": ["linkedin.com", "licdn.com", "lnkd.in"],
    },
    "netflix": {
        "keywords": ["netflix"],
        "domains": ["netflix.com", "nflxext.com", "nflximg.net"],
    },
    "dhl": {
        "keywords": ["dhl"],
        "domains": ["dhl.com", "dhl.de", "dhl.es"],
    },
    "docusign": {
        "keywords": ["docusign"],
        "domains": ["docusign.com", "docusign.net"],
    },
    "adobe": {
        "keywords": ["adobe", "adobe sign", "acrobat"],
        "domains": ["adobe.com", "adobelogin.com", "acrobat.com", "typekit.net"],
    },
    # Major banks (international + Spain, where the course runs).
    "bank_of_america": {"keywords": ["bank of america"], "domains": ["bankofamerica.com", "bofa.com"]},
    "chase": {"keywords": ["chase bank", "jpmorgan chase", "chase online"], "domains": ["chase.com", "jpmorganchase.com"]},
    "wells_fargo": {"keywords": ["wells fargo"], "domains": ["wellsfargo.com", "wf.com"]},
    "hsbc": {"keywords": ["hsbc"], "domains": ["hsbc.com", "hsbc.co.uk", "hsbc.es"]},
    "barclays": {"keywords": ["barclays"], "domains": ["barclays.co.uk", "barclays.com"]},
    "santander": {"keywords": ["santander"], "domains": ["santander.com", "bancosantander.es", "santander.co.uk", "santanderbank.com"]},
    "bbva": {"keywords": ["bbva"], "domains": ["bbva.es", "bbva.com", "bbva.mx"]},
    "caixabank": {"keywords": ["caixabank", "la caixa", "caixa"], "domains": ["caixabank.es", "caixabank.com", "lacaixa.es"]},
    "sabadell": {"keywords": ["banco sabadell", "bancsabadell"], "domains": ["bancsabadell.com", "sabadell.com"]},
    "ing": {"keywords": ["ing direct", "ing bank"], "domains": ["ing.es", "ing.com", "ing.nl", "ing.de"]},
}

# --------------------------------------------------------------------------- #
# Model / training
# --------------------------------------------------------------------------- #
# Features computed but kept OUT of the model by default (still used for
# indicators). Reasons are in README "Feature groups excluded from training".
EXCLUDED_FROM_MODEL_PREFIXES = (
    "req_",                 # request headers come from our crawler during training
    "res_known_malicious",  # reputation lookups would leak the training labels
    "url_model_",           # the separate URL model is fused later, not inside
)

RANDOM_STATE = _env_int("PHISHDET_RANDOM_STATE", 42)
TEST_FRACTION = 0.2
VAL_FRACTION = 0.2          # of the non-test part
CV_FOLDS = 5
N_SEARCH_ITER = _env_int("PHISHDET_N_SEARCH_ITER", 20)

# Threshold selection on the validation split.
TARGET_BLOCK_PRECISION = _env_float("PHISHDET_TARGET_BLOCK_PRECISION", 0.95)
TARGET_ALLOW_RECALL = _env_float("PHISHDET_TARGET_ALLOW_RECALL", 0.95)

# --------------------------------------------------------------------------- #
# Decision engine defaults (overridden by thresholds chosen during training,
# then by environment variables). Same 0.3 / 0.7 band as backend/app.py.
# --------------------------------------------------------------------------- #
DEFAULT_ALLOW_BELOW = _env_float("PHISHDET_ALLOW_BELOW", 0.3)
DEFAULT_BLOCK_AT = _env_float("PHISHDET_BLOCK_AT", 0.7)
