import json

import numpy as np
import pytest

from phishing_detection.dataset.dataset_builder import build_dataset, save_dataset
from phishing_detection.inference.decision_engine import DecisionEngine
from phishing_detection.inference.predictor import PhishingPredictor
from phishing_detection.tests.synthetic import make_observations
from phishing_detection.training import evaluate
from phishing_detection.training.train import split_dataset, train


@pytest.fixture(scope="module")
def trained(tmp_path_factory):
    work = tmp_path_factory.mktemp("model")
    df, report = build_dataset(make_observations(120, seed=5), max_class_ratio=None)
    ds = save_dataset(df, report, work / "ds.parquet")
    out = train(ds, work / "m", n_iter=2, folds=3)
    return df, work / "m", out


def test_domain_grouped_split(trained):
    df, _, _ = trained
    idx = split_dataset(df)
    doms = {k: set(df["meta_domain"].iloc[v]) for k, v in idx.items()}
    assert not doms["train"] & doms["test"] and not doms["val"] & doms["test"] and not doms["train"] & doms["val"]
    assert sum(len(v) for v in idx.values()) == len(df)


def test_artifacts_and_metrics(trained):
    _, mdir, out = trained
    for name in ("model.json", "metadata.json", "metrics.json", "report.md", "feature_importance.csv", "test_predictions.csv"):
        assert (mdir / name).exists(), name
    meta = json.loads((mdir / "metadata.json").read_text())
    th = meta["thresholds"]
    assert 0 < th["allow_below"] < th["block_at"] < 1
    assert not any(f.startswith("req_") for f in meta["feature_names"])
    t = out["metrics"]["test"]
    for k in ("roc_auc", "pr_auc", "at_0.5", "decisions", "calibration"):
        assert k in t
    assert {"accuracy", "precision", "recall", "f1", "false_positive_rate", "confusion_matrix"} <= set(t["at_0.5"])


def test_analyze_website(trained):
    _, mdir, _ = trained
    from pathlib import Path
    fx = Path(__file__).parent / "fixtures"
    p = PhishingPredictor(mdir)
    r = p.analyze("http://secure-office365-verify.example-host.top/owa/login.php",
                  (fx / "phish_microsoft.html").read_text(), {"User-Agent": "x"},
                  [("Content-Type", "text/html"), ("X-Powered-By", "PHP/7.4")])
    assert set(r) >= {"url", "phishing_probability", "verdict", "decision", "band", "indicators"}
    assert 0.0 <= r["phishing_probability"] <= 1.0
    assert r["verdict"] in ("PHISHING", "SUSPICIOUS", "BENIGN")
    assert r["band"] in ("phishing", "unsure", "safe")
    assert isinstance(r["indicators"], list)
    # identical input -> identical output (same extractor as training)
    r2 = p.analyze(r["url"], (fx / "phish_microsoft.html").read_text(), {"User-Agent": "x"},
                   [("Content-Type", "text/html"), ("X-Powered-By", "PHP/7.4")])
    assert r2["phishing_probability"] == r["phishing_probability"]
    assert p.analyze("https://x.com/", None)["no_html"] is True


def test_missing_model_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        PhishingPredictor(tmp_path).analyze("https://x.com", "<p>x</p>")


def test_decision_engine(monkeypatch):
    e = DecisionEngine(0.3, 0.7)
    assert e.decide(0.1)["decision"] == "ALLOW" and e.decide(0.1)["band"] == "safe"
    assert e.decide(0.5)["decision"] == "SUSPICIOUS" and e.decide(0.5)["band"] == "unsure"
    assert e.decide(0.7)["decision"] == "BLOCK" and e.decide(0.95)["verdict"] == "PHISHING"
    with pytest.raises(ValueError):
        DecisionEngine(0.8, 0.5)
    meta = {"thresholds": {"allow_below": 0.2, "block_at": 0.9}}
    assert DecisionEngine.from_metadata(meta) == DecisionEngine(0.2, 0.9)
    monkeypatch.setenv("PHISHDET_BLOCK_AT", "0.8")
    assert DecisionEngine.from_metadata(meta).block_at == 0.8


def test_threshold_selection():
    y = np.array([0] * 50 + [1] * 50)
    p = np.concatenate([np.linspace(0, 0.6, 50), np.linspace(0.4, 1, 50)])
    block = evaluate.choose_block_threshold(y, p, 0.95)
    allow = evaluate.choose_allow_threshold(y, p, 0.95)
    assert evaluate.metrics_at(y, p, block)["precision"] >= 0.95
    assert evaluate.metrics_at(y, p, allow)["recall"] >= 0.95
    assert allow < block
