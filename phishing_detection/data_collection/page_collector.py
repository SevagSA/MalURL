"""Fetch every collected URL once (safely) and store the raw observation.

Each line of ``pages.jsonl.gz`` is one observation:
  {url, label, source, collected_at, <provenance columns>, fetch: FetchResult}

Phishing pages die fast, so run this right after collecting the URLs.
Benign homepages are expanded with a few same-site internal / login pages
(see benign_collector.select_internal_links) to avoid a homepage bias.
"""
from __future__ import annotations

import gzip
import json
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from phishing_detection import config
from phishing_detection.data_collection.benign_collector import select_internal_links
from phishing_detection.data_collection.website_fetcher import SafeFetcher

log = logging.getLogger(__name__)


def _observation(row: dict, fetcher: SafeFetcher) -> dict:
    res = fetcher.fetch(row["url"])
    return {**row, "fetch": res.to_record()}


def fetch_rows(rows: list[dict], fetcher: SafeFetcher | None = None,
               workers: int = config.FETCH_WORKERS) -> list[dict]:
    fetcher = fetcher or SafeFetcher()
    out = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(_observation, r, fetcher) for r in rows]
        for i, fut in enumerate(as_completed(futures), 1):
            out.append(fut.result())
            if i % 50 == 0:
                log.info("fetched %d/%d", i, len(rows))
    return out


def expand_benign(observations: list[dict], max_links: int = 3) -> list[dict]:
    """New benign rows for internal/login pages of successfully fetched homepages."""
    extra = []
    for obs in observations:
        f = obs.get("fetch", {})
        if obs.get("label") in (0, "0") and obs.get("page_type") == "homepage" and f.get("ok") and f.get("html"):
            for url, page_type in select_internal_links(f["html"], f.get("final_url") or obs["url"], max_links):
                extra.append({**{k: v for k, v in obs.items() if k != "fetch"},
                              "url": url, "page_type": page_type, "parent_url": obs["url"]})
    return extra


def write_jsonl(observations: list[dict], path: Path, append: bool = False) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "at" if append else "wt", encoding="utf-8") as f:
        for obs in observations:
            f.write(json.dumps(obs, ensure_ascii=False) + "\n")
    return path


def read_jsonl(path: Path):
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def collect_pages(phishing_rows: list[dict], benign_rows: list[dict], out_path: Path = config.PAGES_JSONL,
                  expand_benign_links: int = 3, fetcher: SafeFetcher | None = None) -> dict:
    fetcher = fetcher or SafeFetcher()
    obs = fetch_rows(list(phishing_rows) + list(benign_rows), fetcher)
    if expand_benign_links:
        extra = expand_benign(obs, expand_benign_links)
        log.info("Fetching %d extra benign internal/login pages", len(extra))
        obs += fetch_rows(extra, fetcher)
    write_jsonl(obs, out_path)
    ok = sum(1 for o in obs if o["fetch"]["ok"])
    by_err: dict[str, int] = {}
    for o in obs:
        if not o["fetch"]["ok"]:
            by_err[o["fetch"]["error"] or "unknown"] = by_err.get(o["fetch"]["error"] or "unknown", 0) + 1
    summary = {"observations": len(obs), "ok": ok, "errors": by_err, "path": str(out_path)}
    log.info("Page collection summary: %s", summary)
    return summary
