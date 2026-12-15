"""Command-line entry point.  Run from the repository root:

  python -m phishing_detection.main collect-phishing --limit 1500 [--source auto|phishtank|openphish]
  python -m phishing_detection.main collect-benign   --domains 1000
  python -m phishing_detection.main fetch            [--expand 3]
  python -m phishing_detection.main build-dataset
  python -m phishing_detection.main train            [--n-iter 20]
  python -m phishing_detection.main analyze --url URL [--html-file page.html | --fetch]
  python -m phishing_detection.main demo             # offline smoke run on synthetic pages

Environment: PHISHTANK_APP_KEY (optional), PHISHDET_* (see config.py).
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
import tempfile
from pathlib import Path

from phishing_detection import config


def cmd_collect_phishing(a):
    from phishing_detection.data_collection.phishtank_collector import collect_phishing
    rows = collect_phishing(limit=a.limit, source=a.source)
    print(f"{len(rows)} phishing URLs -> {config.PHISHING_URLS_CSV}")


def cmd_collect_benign(a):
    from phishing_detection.data_collection.benign_collector import collect_benign
    from phishing_detection.data_collection.phishtank_collector import load_rows
    from phishing_detection.feature_extraction.utils import registered_domain
    exclude = set()
    if config.PHISHING_URLS_CSV.exists():
        exclude = {registered_domain(r["url"]) for r in load_rows(config.PHISHING_URLS_CSV)}
    rows = collect_benign(n_domains=a.domains, exclude_domains=exclude)
    print(f"{len(rows)} benign candidate URLs -> {config.BENIGN_URLS_CSV}")


def cmd_fetch(a):
    from phishing_detection.data_collection.page_collector import collect_pages
    from phishing_detection.data_collection.phishtank_collector import load_rows
    phish = load_rows(config.PHISHING_URLS_CSV)
    benign = load_rows(config.BENIGN_URLS_CSV)
    for r in phish + benign:
        r["label"] = int(r["label"])
    print(json.dumps(collect_pages(phish, benign, expand_benign_links=a.expand), indent=2))


def cmd_build(a):
    from phishing_detection.dataset.dataset_builder import build_from_pages
    from phishing_detection.dataset.dataset_validation import check_dataset
    df, report = build_from_pages(Path(a.pages), Path(a.out), max_class_ratio=a.max_ratio)
    print(json.dumps(report, indent=2))
    if not df.empty:
        print(json.dumps(check_dataset(df), indent=2, default=str))


def cmd_train(a):
    from phishing_detection.training.train import train
    out = train(Path(a.dataset), Path(a.out) if a.out else None, n_iter=a.n_iter)
    print((Path(out["out_dir"]) / "report.md").read_text())


def cmd_analyze(a):
    from phishing_detection.inference.predictor import PhishingPredictor
    req, resp, url = None, None, a.url
    if a.fetch:
        from phishing_detection.data_collection.website_fetcher import SafeFetcher
        r = SafeFetcher().fetch(a.url)
        if not r.html:
            sys.exit(f"fetch failed: {r.error}")
        html, req, resp, url = r.html, r.request_headers, r.response_headers, r.final_url
    elif a.html_file:
        html = Path(a.html_file).read_text(encoding="utf-8", errors="replace")
    else:
        sys.exit("give --html-file or --fetch")
    print(json.dumps(PhishingPredictor(a.model_dir).analyze(url, html, req, resp), indent=2))


def cmd_demo(a):
    """Synthetic end-to-end run: dataset -> train -> analyze. No network needed."""
    from phishing_detection.dataset.dataset_builder import build_dataset, save_dataset
    from phishing_detection.inference.predictor import PhishingPredictor
    from phishing_detection.tests.synthetic import make_observations, phishing_page, benign_page
    from phishing_detection.training.train import train
    import random

    work = Path(a.out or tempfile.mkdtemp(prefix="phishdet_demo_"))
    df, report = build_dataset(make_observations(a.n), max_class_ratio=None)
    ds = save_dataset(df, report, work / "dataset.parquet")
    out = train(ds, work / "model", n_iter=3, folds=3)
    print((Path(out["out_dir"]) / "report.md").read_text())
    pred = PhishingPredictor(work / "model")
    rng = random.Random(999)
    for obs in (phishing_page(rng, 9001), benign_page(rng, 9002)):
        f = obs["fetch"]
        print(json.dumps(pred.analyze(f["final_url"], f["html"], f["request_headers"], f["response_headers"]), indent=2))
    print(f"\nDemo artifacts in {work}  (synthetic data: metrics are NOT meaningful)")


def main(argv=None):
    p = argparse.ArgumentParser(prog="phishing_detection")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("collect-phishing"); s.add_argument("--limit", type=int, default=2000)
    s.add_argument("--source", choices=["auto", "phishtank", "openphish"], default="auto"); s.set_defaults(fn=cmd_collect_phishing)
    s = sub.add_parser("collect-benign"); s.add_argument("--domains", type=int, default=1000); s.set_defaults(fn=cmd_collect_benign)
    s = sub.add_parser("fetch"); s.add_argument("--expand", type=int, default=3,
                                               help="internal/login pages to add per benign homepage"); s.set_defaults(fn=cmd_fetch)
    s = sub.add_parser("build-dataset"); s.add_argument("--pages", default=str(config.PAGES_JSONL))
    s.add_argument("--out", default=str(config.DATASET_PARQUET)); s.add_argument("--max-ratio", type=float, default=1.5)
    s.set_defaults(fn=cmd_build)
    s = sub.add_parser("train"); s.add_argument("--dataset", default=str(config.DATASET_PARQUET))
    s.add_argument("--out", default=None); s.add_argument("--n-iter", type=int, default=config.N_SEARCH_ITER); s.set_defaults(fn=cmd_train)
    s = sub.add_parser("analyze"); s.add_argument("--url", required=True); s.add_argument("--html-file")
    s.add_argument("--fetch", action="store_true"); s.add_argument("--model-dir", default=None); s.set_defaults(fn=cmd_analyze)
    s = sub.add_parser("demo"); s.add_argument("--n", type=int, default=200); s.add_argument("--out", default=None); s.set_defaults(fn=cmd_demo)

    a = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    a.fn(a)


if __name__ == "__main__":
    main()
