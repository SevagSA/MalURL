"""Collect known phishing URLs (label = 1).

Primary source: PhishTank (https://phishtank.org/api_info.php)
  * Bulk "online-valid" database: only entries that are VERIFIED as phishing
    and were ONLINE at the last check. With an application key the URL is
    https://data.phishtank.com/data/<APP_KEY>/online-valid.json; without a key
    it still works but is heavily rate limited (a few downloads per day).
  * check_url(): the per-URL "checkurl" API, useful to re-verify a single URL.
  Set the key with:  export PHISHTANK_APP_KEY=...   (never commit it)

Fallback source: OpenPhish community feed (plain list of URLs, no key, no
verification metadata). Use it when PhishTank is unavailable; such rows are
marked source=openphish and verified="unknown".

Output CSV columns:
  url, label, source, collected_at, phish_id, phish_detail_url,
  submission_time, verified, verification_time, online, target
"""
from __future__ import annotations

import csv
import logging
from datetime import datetime, timezone
from pathlib import Path

import requests

from phishing_detection import config

log = logging.getLogger(__name__)

FIELDS = ["url", "label", "source", "collected_at", "phish_id", "phish_detail_url",
          "submission_time", "verified", "verification_time", "online", "target"]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _session(user_agent: str) -> requests.Session:
    s = requests.Session()
    s.headers.update({"User-Agent": user_agent})
    return s


def parse_phishtank_records(records: list[dict], collected_at: str | None = None,
                            only_verified: bool = True, only_online: bool = True) -> list[dict]:
    """Convert PhishTank JSON entries to our row format."""
    collected_at = collected_at or _now()
    rows = []
    for r in records:
        verified = str(r.get("verified", "")).lower()
        online = str(r.get("online", "")).lower()
        if only_verified and verified != "yes":
            continue
        if only_online and online not in ("yes", ""):
            continue
        url = (r.get("url") or "").strip()
        if not url:
            continue
        rows.append({
            "url": url,
            "label": 1,
            "source": "phishtank",
            "collected_at": collected_at,
            "phish_id": r.get("phish_id", ""),
            "phish_detail_url": r.get("phish_detail_url", ""),
            "submission_time": r.get("submission_time", ""),
            "verified": verified,
            "verification_time": r.get("verification_time", ""),
            "online": online,
            "target": r.get("target", ""),
        })
    return rows


def fetch_phishtank(app_key: str | None = None, limit: int | None = None,
                    user_agent: str = config.PHISHTANK_USER_AGENT, timeout: float = 120) -> list[dict]:
    """Download the verified+online PhishTank database."""
    app_key = config.PHISHTANK_APP_KEY if app_key is None else app_key
    key_part = f"{app_key}/" if app_key else ""
    url = config.PHISHTANK_DUMP_URL.format(key_part=key_part)
    log.info("Downloading PhishTank online-valid database (%s key)", "with" if app_key else "without")
    resp = _session(user_agent).get(url, timeout=timeout)
    if resp.status_code == 429:
        raise RuntimeError("PhishTank rate limit hit (HTTP 429). Use PHISHTANK_APP_KEY or wait.")
    resp.raise_for_status()
    rows = parse_phishtank_records(resp.json())
    # Newest first: fresh phish are more likely to still be online.
    rows.sort(key=lambda r: r.get("verification_time") or r.get("submission_time") or "", reverse=True)
    return rows[:limit] if limit else rows


def check_url(url: str, app_key: str | None = None, user_agent: str = config.PHISHTANK_USER_AGENT,
              timeout: float = 20) -> dict:
    """Ask PhishTank about one URL. Returns {in_database, verified, valid, phish_id, ...}."""
    app_key = config.PHISHTANK_APP_KEY if app_key is None else app_key
    data = {"url": url, "format": "json"}
    if app_key:
        data["app_key"] = app_key
    resp = _session(user_agent).post(config.PHISHTANK_CHECKURL_ENDPOINT, data=data, timeout=timeout)
    resp.raise_for_status()
    return resp.json().get("results", {})


def parse_openphish_feed(text: str, collected_at: str | None = None) -> list[dict]:
    collected_at = collected_at or _now()
    rows = []
    for line in text.splitlines():
        url = line.strip()
        if not url or url.startswith("#"):
            continue
        rows.append({"url": url, "label": 1, "source": "openphish", "collected_at": collected_at,
                     "phish_id": "", "phish_detail_url": "", "submission_time": "",
                     "verified": "unknown", "verification_time": "", "online": "", "target": ""})
    return rows


def fetch_openphish(limit: int | None = None, timeout: float = 60) -> list[dict]:
    resp = requests.get(config.OPENPHISH_FEED_URL, timeout=timeout,
                        headers={"User-Agent": "tma-malurl-student-project"})
    resp.raise_for_status()
    rows = parse_openphish_feed(resp.text)
    return rows[:limit] if limit else rows


def dedupe(rows: list[dict]) -> list[dict]:
    seen, out = set(), []
    for r in rows:
        key = r["url"].strip()
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out


def save_rows(rows: list[dict], path: Path, fields: list[str] = FIELDS) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    return path


def load_rows(path: Path) -> list[dict]:
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def collect_phishing(limit: int | None = 2000, source: str = "auto",
                     out_path: Path = config.PHISHING_URLS_CSV) -> list[dict]:
    """source: 'phishtank', 'openphish' or 'auto' (PhishTank, fall back to OpenPhish)."""
    rows: list[dict] = []
    if source in ("phishtank", "auto"):
        try:
            rows = fetch_phishtank(limit=limit)
        except Exception as exc:  # network / rate limit / bad key
            if source == "phishtank":
                raise
            log.warning("PhishTank unavailable (%s); falling back to OpenPhish", exc)
    if not rows and source in ("openphish", "auto"):
        rows = fetch_openphish(limit=limit)
    rows = dedupe(rows)
    save_rows(rows, out_path)
    log.info("Saved %d phishing URLs to %s", len(rows), out_path)
    return rows
