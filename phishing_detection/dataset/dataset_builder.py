"""Turn fetched observations into the training table (one row per page).

Output (data/processed/):
  dataset.parquet        meta_* columns + feature columns + label
  feature_columns.json   ordered list of ALL extracted feature names
  build_report.json      how many observations were kept / dropped and why

Metadata (URL, domain, source, timestamps, provenance) is kept in columns
prefixed ``meta_`` and is never fed to the model. Raw HTML and page text are
not stored in the table.

Missing values: features are numeric; values that cannot be computed are
NaN (only ``url_model_score`` today) and XGBoost handles NaN natively.
Categoricals (detected brand, server family) are already one-hot encoded by
the extractors, so the matrix is purely numeric.
"""
from __future__ import annotations

import hashlib
import json
import logging
import multiprocessing
import os
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Iterable

import numpy as np
import pandas as pd

from phishing_detection import config
from phishing_detection.data_collection.page_collector import read_jsonl
from phishing_detection.dataset.dataset_validation import validate_observation
from phishing_detection.feature_extraction.feature_extractor import FEATURE_VERSION, extract_features
from phishing_detection.feature_extraction.utils import registered_domain

log = logging.getLogger(__name__)

META_FIELDS = ["url", "source", "collected_at", "page_type", "tranco_rank", "phish_id", "target", "verified"]


def observation_to_row(obs: dict) -> dict:
    fetch = obs["fetch"]
    final_url = fetch.get("final_url") or obs["url"]
    html = fetch.get("html") or ""
    res = extract_features(final_url, html, fetch.get("request_headers"), fetch.get("response_headers"))
    row = {f"meta_{k}": obs.get(k, "") for k in META_FIELDS}
    row.update({
        "meta_final_url": final_url,
        "meta_domain": registered_domain(final_url),
        "meta_fetched_at": fetch.get("fetched_at", ""),
        "meta_html_sha256": hashlib.sha256(html.encode("utf-8", "ignore")).hexdigest(),
        "meta_title": res.details.get("title", "")[:200],
        "meta_detected_brand": res.details.get("detected_brand", ""),
        "meta_n_redirects": len(fetch.get("redirect_chain") or []),
        "meta_feature_version": FEATURE_VERSION,
    })
    row.update(res.features)
    row["label"] = int(obs["label"])
    return row


def _safe_row(obs: dict) -> dict | None:
    try:
        return observation_to_row(obs)
    except Exception:
        return None


def build_dataset(observations: Iterable[dict], dedupe_content: bool = True,
                  max_class_ratio: float | None = 1.5, seed: int = config.RANDOM_STATE,
                  workers: int | None = None) -> tuple[pd.DataFrame, dict]:
    observations = list(observations)
    phishing_domains = {registered_domain(o.get("url", "")) for o in observations if int(o.get("label", 0)) == 1}
    # Tranco domains count as legitimate destinations: a phishing URL that now
    # redirects to one of them (takedown / cloaking) is not a phishing sample.
    legit_domains = {registered_domain(o.get("url", "")) for o in observations
                     if int(o.get("label", 0)) == 0 and o.get("source") == "tranco"}
    reasons: Counter = Counter()
    valid = []
    for obs in observations:
        ok, reason = validate_observation(obs, phishing_domains, legit_domains)
        reasons[f"{'phish' if int(obs['label']) == 1 else 'benign'}:{reason}"] += 1
        if ok:
            valid.append(obs)
    workers = workers or os.cpu_count() or 1
    if workers > 1 and len(valid) >= 50:
        ctx = multiprocessing.get_context("spawn")   # fork + threads (xgboost) can deadlock
        with ProcessPoolExecutor(max_workers=workers, mp_context=ctx) as pool:
            results = list(pool.map(_safe_row, valid, chunksize=8))
    else:
        results = [_safe_row(o) for o in valid]
    rows = []
    for obs, row in zip(valid, results):
        if row is None:  # never let one broken page stop the build
            reasons["extract_error"] += 1
            log.warning("feature extraction failed for %s", obs.get("url"))
        else:
            rows.append(row)
    df = pd.DataFrame(rows)
    report: dict = {"observations": len(observations), "validation": dict(reasons)}
    if df.empty:
        report["rows"] = 0
        return df, report

    before = len(df)
    df = df.drop_duplicates(subset=["meta_final_url"])
    if dedupe_content:
        # Same phishing kit deployed on many URLs -> identical HTML. Keep one
        # copy per label so near-copies do not inflate the test score.
        df = df.drop_duplicates(subset=["meta_html_sha256", "label"])
    report["duplicates_removed"] = before - len(df)

    if max_class_ratio:
        counts = df["label"].value_counts()
        if len(counts) == 2:
            minority = counts.min()
            cap = int(minority * max_class_ratio)
            major_label = counts.idxmax()
            if counts.max() > cap:
                major = df[df["label"] == major_label].sample(n=cap, random_state=seed)
                df = pd.concat([df[df["label"] != major_label], major])
                report["downsampled_majority_to"] = cap
    df = df.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    report["rows"] = len(df)
    report["label_counts"] = {str(k): int(v) for k, v in df["label"].value_counts().items()}
    report["unique_domains"] = int(df["meta_domain"].nunique())
    return df, report


def feature_columns(df: pd.DataFrame) -> list[str]:
    return [c for c in df.columns if not c.startswith("meta_") and c != "label"]


def model_feature_columns(columns: list[str]) -> list[str]:
    return [c for c in columns if not c.startswith(config.EXCLUDED_FROM_MODEL_PREFIXES)]


def save_dataset(df: pd.DataFrame, report: dict, path: Path = config.DATASET_PARQUET) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    feats = feature_columns(df)
    df[feats] = df[feats].astype(np.float32)
    # Provenance columns mix numbers and blanks (e.g. PhishTank ids vs Tranco
    # rows): store them as text so Parquet gets one type per column.
    meta = [c for c in df.columns if c.startswith("meta_") and df[c].dtype == object]
    df[meta] = df[meta].fillna("").astype(str)
    if path.suffix == ".csv":
        df.to_csv(path, index=False)
    else:
        df.to_parquet(path, index=False)
    (path.parent / "feature_columns.json").write_text(json.dumps(feats, indent=1))
    (path.parent / "build_report.json").write_text(json.dumps(report, indent=2))
    log.info("Saved dataset %s (%d rows, %d features)", path, len(df), len(feats))
    return path


def load_dataset(path: Path = config.DATASET_PARQUET) -> pd.DataFrame:
    return pd.read_csv(path) if Path(path).suffix == ".csv" else pd.read_parquet(path)


def build_from_pages(pages_path: Path = config.PAGES_JSONL, out_path: Path = config.DATASET_PARQUET,
                     **kwargs) -> tuple[pd.DataFrame, dict]:
    df, report = build_dataset(read_jsonl(pages_path), **kwargs)
    if not df.empty:
        save_dataset(df, report, out_path)
    return df, report
