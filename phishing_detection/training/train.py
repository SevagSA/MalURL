"""Train the XGBoost HTML/JS phishing classifier.

Procedure (no information from the test set is used before the final score):
  1. Domain-grouped, stratified split: TEST (20 %), then VALIDATION (20 % of
     the rest) and TRAIN. Groups = registered domain, so pages of one domain
     never appear on both sides (no domain leakage).
  2. Class imbalance: scale_pos_weight = n_benign / n_phishing on TRAIN.
  3. Hyper-parameters: random search scored by PR-AUC with
     StratifiedGroupKFold cross-validation on TRAIN only.
  4. Final model: fit on TRAIN with early stopping on VALIDATION.
  5. Thresholds for the decision engine are chosen on VALIDATION
     (BLOCK = lowest score reaching the target precision, ALLOW = highest
     score still flagging the target share of phishing). Calibration is
     reported, not assumed.
  6. TEST is scored once; metrics, importance, SHAP and predictions saved.

Artifacts in models/<name>/:
  model.json (native XGBoost format, version-stable, no pickle),
  metadata.json (feature list + thresholds + versions), metrics.json,
  report.md, feature_importance.csv, test_predictions.csv
"""
from __future__ import annotations

import hashlib
import json
import logging
import platform
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn
import xgboost as xgb
from sklearn.metrics import average_precision_score
from sklearn.model_selection import ParameterSampler, StratifiedGroupKFold

from phishing_detection import config
from phishing_detection.dataset.dataset_builder import feature_columns, load_dataset, model_feature_columns
from phishing_detection.feature_extraction.feature_extractor import FEATURE_VERSION
from phishing_detection.training import evaluate, explainability

log = logging.getLogger(__name__)

PARAM_SPACE = {
    "max_depth": [3, 4, 5, 6, 8],
    "learning_rate": [0.03, 0.05, 0.1, 0.2],
    "min_child_weight": [1, 2, 5, 10],
    "subsample": [0.7, 0.85, 1.0],
    "colsample_bytree": [0.5, 0.7, 0.9, 1.0],
    "gamma": [0, 0.5, 1.0, 2.0],
    "reg_lambda": [0.5, 1.0, 2.0, 5.0],
    "reg_alpha": [0, 0.1, 1.0],
}
BASE_PARAMS = {"objective": "binary:logistic", "tree_method": "hist", "eval_metric": "logloss",
               "n_jobs": -1}


def grouped_split(y: np.ndarray, groups: np.ndarray, fraction: float, seed: int) -> tuple[np.ndarray, np.ndarray]:
    """Return (rest_idx, held_idx) with ~fraction of samples held out, grouped + stratified."""
    n_splits = max(2, int(round(1 / fraction)))
    n_groups = len(np.unique(groups))
    n_splits = min(n_splits, n_groups)
    sgkf = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=seed)
    rest, held = next(sgkf.split(np.zeros(len(y)), y, groups))
    return rest, held


def split_dataset(df: pd.DataFrame, seed: int = config.RANDOM_STATE) -> dict[str, np.ndarray]:
    y = df["label"].to_numpy()
    groups = df["meta_domain"].fillna("").to_numpy()
    rest, test = grouped_split(y, groups, config.TEST_FRACTION, seed)
    tr, va = grouped_split(y[rest], groups[rest], config.VAL_FRACTION, seed + 1)
    idx = {"train": rest[tr], "val": rest[va], "test": test}
    # Hard guarantee: no domain shared between splits.
    sets = {k: set(groups[v]) for k, v in idx.items()}
    assert not (sets["train"] & sets["test"]) and not (sets["val"] & sets["test"]) and not (sets["train"] & sets["val"])
    return idx


def cv_score(params: dict, X: pd.DataFrame, y: np.ndarray, groups: np.ndarray, spw: float,
             folds: int, seed: int) -> float:
    folds = min(folds, len(np.unique(groups)))
    sgkf = StratifiedGroupKFold(n_splits=folds, shuffle=True, random_state=seed)
    scores = []
    for tr, va in sgkf.split(X, y, groups):
        if len(set(y[va])) < 2:
            continue
        model = xgb.XGBClassifier(**BASE_PARAMS, **params, n_estimators=300, scale_pos_weight=spw,
                                  random_state=seed)
        model.fit(X.iloc[tr], y[tr], verbose=False)
        scores.append(average_precision_score(y[va], model.predict_proba(X.iloc[va])[:, 1]))
    return float(np.mean(scores)) if scores else float("nan")


def search_params(X, y, groups, spw, n_iter: int, folds: int, seed: int) -> tuple[dict, list]:
    results = []
    for params in ParameterSampler(PARAM_SPACE, n_iter=n_iter, random_state=seed):
        score = cv_score(params, X, y, groups, spw, folds, seed)
        results.append({"params": params, "cv_pr_auc": score})
        log.info("CV PR-AUC %.4f  %s", score, params)
    valid = [r for r in results if not np.isnan(r["cv_pr_auc"])]
    best = max(valid, key=lambda r: r["cv_pr_auc"]) if valid else {"params": {"max_depth": 5, "learning_rate": 0.1}}
    return best["params"], results


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def train(dataset_path: Path = config.DATASET_PARQUET, out_dir: Path | None = None,
          n_iter: int = config.N_SEARCH_ITER, folds: int = config.CV_FOLDS,
          seed: int = config.RANDOM_STATE) -> dict:
    out_dir = Path(out_dir or config.MODELS_DIR / config.MODEL_NAME)
    out_dir.mkdir(parents=True, exist_ok=True)
    df = load_dataset(dataset_path)
    all_feats = feature_columns(df)
    feats = model_feature_columns(all_feats)
    X = df[feats].astype(np.float32)
    y = df["label"].astype(int).to_numpy()
    groups = df["meta_domain"].fillna("").to_numpy()

    idx = split_dataset(df, seed)
    Xtr, ytr, gtr = X.iloc[idx["train"]], y[idx["train"]], groups[idx["train"]]
    Xva, yva = X.iloc[idx["val"]], y[idx["val"]]
    Xte, yte = X.iloc[idx["test"]], y[idx["test"]]
    spw = float((ytr == 0).sum() / max(1, (ytr == 1).sum()))
    log.info("Split sizes train=%d val=%d test=%d  scale_pos_weight=%.2f", len(ytr), len(yva), len(yte), spw)

    best_params, search = search_params(Xtr, ytr, gtr, spw, n_iter, folds, seed)
    model = xgb.XGBClassifier(**BASE_PARAMS, **best_params, n_estimators=2000, scale_pos_weight=spw,
                              early_stopping_rounds=50, random_state=seed)
    model.fit(Xtr, ytr, eval_set=[(Xva, yva)], verbose=False)
    booster = model.get_booster()
    best_it = int(getattr(model, "best_iteration", model.n_estimators - 1) or 0)

    p_val = model.predict_proba(Xva)[:, 1]
    block_at = evaluate.choose_block_threshold(yva, p_val, config.TARGET_BLOCK_PRECISION, config.DEFAULT_BLOCK_AT)
    allow_below = evaluate.choose_allow_threshold(yva, p_val, config.TARGET_ALLOW_RECALL, config.DEFAULT_ALLOW_BELOW)
    # Guard rails: never BLOCK below 0.5, keep a SUSPICIOUS band >= 0.05 wide
    # (with perfectly separated validation data both rules would collapse).
    block_at = float(np.clip(block_at, 0.5, 0.99))
    allow_below = float(np.clip(allow_below, 0.01, block_at - 0.05))

    p_test = model.predict_proba(Xte)[:, 1]
    metrics = {
        "validation": evaluate.full_report(yva, p_val, allow_below, block_at),
        "test": evaluate.full_report(yte, p_test, allow_below, block_at),
        "split_sizes": {k: int(len(v)) for k, v in idx.items()},
        "split_label_counts": {k: {str(c): int((y[v] == c).sum()) for c in (0, 1)} for k, v in idx.items()},
        "cv_search": search,
    }

    imp = explainability.importance_table(booster, Xte if len(Xte) else Xva)
    imp.to_csv(out_dir / "feature_importance.csv", index=False)
    explainability.save_shap_plot(booster, Xte if len(Xte) else Xva, out_dir / "shap_summary.png")

    booster.save_model(out_dir / "model.json")
    metadata = {
        "model_name": config.MODEL_NAME,
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "feature_version": FEATURE_VERSION,
        "feature_names": feats,
        "excluded_features": [c for c in all_feats if c not in feats],
        "thresholds": {"allow_below": allow_below, "block_at": block_at,
                       "chosen_on": "validation",
                       "target_block_precision": config.TARGET_BLOCK_PRECISION,
                       "target_allow_recall": config.TARGET_ALLOW_RECALL},
        "params": {**BASE_PARAMS, **best_params, "scale_pos_weight": spw, "best_iteration": best_it},
        "dataset": {"path": str(dataset_path), "sha256": _sha256_file(Path(dataset_path)), "rows": len(df),
                    "label_counts": {str(k): int(v) for k, v in df["label"].value_counts().items()}},
        "versions": {"xgboost": xgb.__version__, "sklearn": sklearn.__version__, "python": platform.python_version()},
    }
    (out_dir / "metadata.json").write_text(json.dumps(metadata, indent=2))
    (out_dir / "metrics.json").write_text(json.dumps(metrics, indent=2, default=float))

    preds = df.iloc[idx["test"]][["meta_url", "meta_final_url", "meta_domain", "meta_source", "label"]].copy()
    preds["phishing_probability"] = p_test
    preds.to_csv(out_dir / "test_predictions.csv", index=False)
    (out_dir / "report.md").write_text(render_report(metadata, metrics, imp))
    log.info("Model saved to %s", out_dir)
    return {"out_dir": str(out_dir), "metadata": metadata, "metrics": metrics}


def render_report(meta: dict, metrics: dict, imp: pd.DataFrame) -> str:
    t = metrics["test"]
    th = meta["thresholds"]

    def row(name, m):
        cm = m["confusion_matrix"]
        return (f"| {name} | {m['threshold']:.3f} | {m['accuracy']:.3f} | {m['precision']:.3f} | {m['recall']:.3f} "
                f"| {m['f1']:.3f} | {m['false_positive_rate']:.3f} | {cm['tn']}/{cm['fp']}/{cm['fn']}/{cm['tp']} |")

    lines = [
        f"# HTML/JS phishing model report ({meta['trained_at']})", "",
        f"Dataset rows: {meta['dataset']['rows']}  labels: {meta['dataset']['label_counts']}  ",
        f"Splits (domain-grouped): {metrics['split_sizes']}  ",
        f"Features used: {len(meta['feature_names'])} (excluded: {len(meta['excluded_features'])})", "",
        "## Test set", "",
        f"ROC-AUC **{t['roc_auc']:.3f}** · PR-AUC **{t['pr_auc']:.3f}** · Brier {t['brier']:.3f}", "",
        "| Operating point | Threshold | Accuracy | Precision | Recall | F1 | FPR | TN/FP/FN/TP |",
        "|---|---|---|---|---|---|---|---|",
        row("0.5", t["at_0.5"]), row("BLOCK", t["at_block_threshold"]), row("ALLOW/flag", t["at_allow_threshold"]), "",
        f"Decision thresholds chosen on validation: ALLOW < {th['allow_below']:.3f} ≤ SUSPICIOUS < {th['block_at']:.3f} ≤ BLOCK", "",
        "| Class | ALLOW | SUSPICIOUS | BLOCK |", "|---|---|---|---|",
    ]
    for cls, d in t["decisions"].items():
        lines.append(f"| {cls} (n={d['n']}) | {d['ALLOW']:.1%} | {d['SUSPICIOUS']:.1%} | {d['BLOCK']:.1%} |")
    lines += ["", "## Calibration (test, quantile bins)", "", "| mean predicted | observed phishing rate |", "|---|---|"]
    lines += [f"| {c['mean_predicted']:.3f} | {c['fraction_phishing']:.3f} |" for c in t["calibration"]]
    lines += ["", "## Top features (mean |SHAP| on test)", "", "| feature | mean abs SHAP | gain share |", "|---|---|---|"]
    lines += [f"| {r.feature} | {r.mean_abs_shap:.4f} | {r.gain_share:.3f} |" for r in imp.head(25).itertuples()]
    return "\n".join(lines) + "\n"
