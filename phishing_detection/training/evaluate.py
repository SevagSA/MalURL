"""Metrics, calibration and threshold selection."""
from __future__ import annotations

import numpy as np
from sklearn.calibration import calibration_curve
from sklearn.metrics import (accuracy_score, average_precision_score, brier_score_loss, confusion_matrix,
                             f1_score, precision_recall_curve, precision_score, recall_score, roc_auc_score)


def metrics_at(y_true, proba, threshold: float = 0.5) -> dict:
    y_true = np.asarray(y_true).astype(int)
    pred = (np.asarray(proba) >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, pred, labels=[0, 1]).ravel()
    return {
        "threshold": float(threshold),
        "accuracy": float(accuracy_score(y_true, pred)),
        "precision": float(precision_score(y_true, pred, zero_division=0)),
        "recall": float(recall_score(y_true, pred, zero_division=0)),
        "f1": float(f1_score(y_true, pred, zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def ranking_metrics(y_true, proba) -> dict:
    y_true = np.asarray(y_true).astype(int)
    if len(set(y_true)) < 2:
        return {"roc_auc": float("nan"), "pr_auc": float("nan"), "brier": float("nan")}
    return {"roc_auc": float(roc_auc_score(y_true, proba)),
            "pr_auc": float(average_precision_score(y_true, proba)),
            "brier": float(brier_score_loss(y_true, proba))}


def calibration_table(y_true, proba, n_bins: int = 10) -> list[dict]:
    frac_pos, mean_pred = calibration_curve(y_true, proba, n_bins=n_bins, strategy="quantile")
    return [{"mean_predicted": float(m), "fraction_phishing": float(f)} for m, f in zip(mean_pred, frac_pos)]


def choose_block_threshold(y_true, proba, target_precision: float, default: float = 0.7) -> float:
    """Lowest threshold whose precision on validation reaches the target."""
    prec, rec, thr = precision_recall_curve(y_true, proba)
    ok = [t for p, t in zip(prec[:-1], thr) if p >= target_precision]
    return float(min(ok)) if ok else default


def choose_allow_threshold(y_true, proba, target_recall: float, default: float = 0.3) -> float:
    """Highest threshold that still flags (SUSPICIOUS or BLOCK) target_recall of phishing."""
    prec, rec, thr = precision_recall_curve(y_true, proba)
    ok = [t for r, t in zip(rec[:-1], thr) if r >= target_recall]
    return float(max(ok)) if ok else default


def decision_breakdown(y_true, proba, allow_below: float, block_at: float) -> dict:
    y_true = np.asarray(y_true).astype(int)
    proba = np.asarray(proba)
    out = {}
    for label, name in ((0, "benign"), (1, "phishing")):
        p = proba[y_true == label]
        n = len(p) or 1
        out[name] = {"ALLOW": float((p < allow_below).sum() / n),
                     "SUSPICIOUS": float(((p >= allow_below) & (p < block_at)).sum() / n),
                     "BLOCK": float((p >= block_at).sum() / n), "n": int(len(p))}
    return out


def full_report(y_true, proba, allow_below: float, block_at: float) -> dict:
    return {
        **ranking_metrics(y_true, proba),
        "at_0.5": metrics_at(y_true, proba, 0.5),
        "at_block_threshold": metrics_at(y_true, proba, block_at),
        "at_allow_threshold": metrics_at(y_true, proba, allow_below),
        "decisions": decision_breakdown(y_true, proba, allow_below, block_at),
        "calibration": calibration_table(y_true, proba) if len(set(np.asarray(y_true))) > 1 else [],
    }
