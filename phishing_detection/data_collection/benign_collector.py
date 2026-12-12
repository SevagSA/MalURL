"""Collect benign candidate URLs (label = 0) from the Tranco top-sites list.

Popular != benign, so this module only produces CANDIDATES. They become
benign samples only after:
  * their registered domain is not present in the phishing feeds we collected;
  * the page is fetched successfully and passes dataset_validation (not
    parked, not an error / suspended page, enough content, no cross-domain
    redirect to an unrelated site).

Two biases are handled here on purpose:
  1. Rank bias: we sample domains across rank buckets (top 1k, 1k-10k,
     10k-100k, 100k-1M) instead of only the giants.
  2. "Homepage vs login page" bias: phishing URLs are deep links to login
     forms while Tranco gives bare domains. If we only fetched homepages the
     model would learn "has a path / has a password field => phishing". So
     after fetching a homepage we also queue a few same-site internal pages,
     preferring login / account pages (see select_internal_links).
"""
from __future__ import annotations

import csv
import io
import logging
import random
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import requests
from bs4 import BeautifulSoup

from phishing_detection import config
from phishing_detection.feature_extraction.utils import normalize_url, registered_domain

log = logging.getLogger(__name__)

FIELDS = ["url", "label", "source", "collected_at", "domain", "tranco_rank", "tranco_list_id",
          "page_type", "parent_url"]
RANK_BUCKETS = [(1, 1_000), (1_001, 10_000), (10_001, 100_000), (100_001, 1_000_000)]
LOGIN_HINTS = ("login", "log-in", "signin", "sign-in", "sign_in", "account", "auth", "sso",
               "logon", "my-account", "myaccount", "iniciar", "acceso", "entrar", "register")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def download_tranco(top_n: int = 1_000_000, timeout: float = 120) -> tuple[list[tuple[int, str]], str]:
    """Return ([(rank, domain)], list_id) for the latest Tranco list."""
    list_id = ""
    try:
        meta = requests.get(config.TRANCO_LATEST_ID_API, timeout=30).json()
        list_id = meta.get("list_id", "")
    except Exception as exc:  # provenance only; not fatal
        log.warning("Could not read Tranco list id: %s", exc)
    resp = requests.get(config.TRANCO_LATEST_ZIP, timeout=timeout)
    resp.raise_for_status()
    with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
        name = zf.namelist()[0]
        text = zf.read(name).decode("utf-8")
    return parse_tranco_csv(text, top_n), list_id


def parse_tranco_csv(text: str, top_n: int | None = None) -> list[tuple[int, str]]:
    ranked = []
    for row in csv.reader(io.StringIO(text)):
        if len(row) < 2:
            continue
        try:
            rank = int(row[0])
        except ValueError:
            continue
        ranked.append((rank, row[1].strip().lower()))
        if top_n and len(ranked) >= top_n:
            break
    return ranked


def sample_domains(ranked: list[tuple[int, str]], n: int, exclude_domains: set[str] | None = None,
                   seed: int = config.RANDOM_STATE) -> list[tuple[int, str]]:
    """Stratified sample across rank buckets, skipping excluded registered domains."""
    exclude = {d.lower() for d in (exclude_domains or set())}
    rng = random.Random(seed)
    buckets = [[(r, d) for r, d in ranked if lo <= r <= hi] for lo, hi in RANK_BUCKETS]
    buckets = [b for b in buckets if b]
    per_bucket = max(1, n // max(1, len(buckets)))
    picked: list[tuple[int, str]] = []
    for bucket in buckets:
        rng.shuffle(bucket)
        taken = 0
        for rank, domain in bucket:
            if registered_domain(domain) in exclude:
                continue
            picked.append((rank, domain))
            taken += 1
            if taken >= per_bucket:
                break
    return sorted(picked)[:n]


def seed_rows(sampled: list[tuple[int, str]], list_id: str = "") -> list[dict]:
    ts = _now()
    return [{"url": f"https://{domain}/", "label": 0, "source": "tranco", "collected_at": ts,
             "domain": registered_domain(domain), "tranco_rank": rank, "tranco_list_id": list_id,
             "page_type": "homepage", "parent_url": ""} for rank, domain in sampled]


def select_internal_links(html: str, base_url: str, max_links: int = 3,
                          seed: int = config.RANDOM_STATE) -> list[tuple[str, str]]:
    """Pick up to ``max_links`` same-registered-domain links from a benign page.

    Login/account-looking links come first (page_type "login"), then random
    other internal links ("internal"). Returns [(url, page_type)].
    """
    soup = BeautifulSoup(html or "", "lxml")
    base_dom = registered_domain(base_url)
    login, other, seen = [], [], {base_url.rstrip("/")}
    for a in soup.find_all("a", href=True):
        url = normalize_url(a["href"], base_url)
        if not url or registered_domain(url) != base_dom:
            continue
        key = url.rstrip("/")
        if key in seen:
            continue
        seen.add(key)
        text = (a.get_text(" ", strip=True) + " " + url).lower()
        (login if any(h in text for h in LOGIN_HINTS) else other).append(url)
    rng = random.Random(f"{seed}:{base_url}")
    rng.shuffle(other)
    out = [(u, "login") for u in login[: max(1, max_links // 2 + 1)]]
    out += [(u, "internal") for u in other[: max_links - len(out)]]
    return out[:max_links]


def save_rows(rows: list[dict], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    return path


def collect_benign(n_domains: int = 1000, exclude_domains: set[str] | None = None,
                   out_path: Path = config.BENIGN_URLS_CSV, top_n: int = 1_000_000) -> list[dict]:
    ranked, list_id = download_tranco(top_n=top_n)
    sampled = sample_domains(ranked, n_domains, exclude_domains)
    rows = seed_rows(sampled, list_id)
    save_rows(rows, out_path)
    log.info("Saved %d benign candidate URLs (Tranco list %s) to %s", len(rows), list_id or "?", out_path)
    return rows
