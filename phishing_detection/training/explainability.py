"""Feature importance and SHAP explanations.

SHAP values come from XGBoost's built-in TreeSHAP (``pred_contribs=True``):
exact for tree ensembles and fast enough to run per request in the proxy,
without depending on the ``shap`` package. If ``shap`` and ``matplotlib`` are
installed, a summary plot is also written.
"""
from __future__ import annotations

import logging
from pathlib import Path

import numpy as np
import pandas as pd
import xgboost as xgb

log = logging.getLogger(__name__)


def shap_values(booster: xgb.Booster, X: pd.DataFrame) -> np.ndarray:
    """(n_samples, n_features) SHAP contributions in log-odds; bias column dropped."""
    dm = xgb.DMatrix(X, feature_names=list(X.columns), missing=np.nan)
    contrib = booster.predict(dm, pred_contribs=True)
    return contrib[:, :-1]


def importance_table(booster: xgb.Booster, X: pd.DataFrame) -> pd.DataFrame:
    gain = booster.get_score(importance_type="total_gain")
    total = sum(gain.values()) or 1.0
    sv = shap_values(booster, X) if len(X) else np.zeros((0, X.shape[1]))
    df = pd.DataFrame({
        "feature": X.columns,
        "gain_share": [gain.get(c, 0.0) / total for c in X.columns],
        "mean_abs_shap": np.abs(sv).mean(axis=0) if len(sv) else 0.0,
    })
    return df.sort_values("mean_abs_shap", ascending=False).reset_index(drop=True)


def save_shap_plot(booster: xgb.Booster, X: pd.DataFrame, path: Path, max_display: int = 25) -> bool:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        import shap
    except ImportError:
        log.info("shap/matplotlib not installed; skipping SHAP plot")
        return False
    sv = shap_values(booster, X)
    shap.summary_plot(sv, X, max_display=max_display, show=False)
    plt.tight_layout()
    plt.savefig(path, dpi=130)
    plt.close()
    return True
