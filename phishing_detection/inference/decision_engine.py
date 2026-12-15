"""Decision layer: phishing probability -> ALLOW / SUSPICIOUS / BLOCK.

Kept separate from the classifier on purpose: thresholds are a policy
decision, they come from the validation split (metadata.json) and can be
overridden per deployment with PHISHDET_ALLOW_BELOW / PHISHDET_BLOCK_AT.

The model score is NOT assumed to be a calibrated real-world probability
(the training set is roughly balanced, real traffic is not). See the
calibration table in models/<name>/report.md before changing thresholds.

``band`` maps the decision to the vocabulary the group's backend/proxy
already uses (safe / unsure / phishing), so the proxy can consume it as is.
"""
from __future__ import annotations

import os
from dataclasses import dataclass

from phishing_detection import config

ALLOW, SUSPICIOUS, BLOCK = "ALLOW", "SUSPICIOUS", "BLOCK"
BAND = {ALLOW: "safe", SUSPICIOUS: "unsure", BLOCK: "phishing"}
VERDICT = {ALLOW: "BENIGN", SUSPICIOUS: "SUSPICIOUS", BLOCK: "PHISHING"}


@dataclass(frozen=True)
class DecisionEngine:
    allow_below: float = config.DEFAULT_ALLOW_BELOW
    block_at: float = config.DEFAULT_BLOCK_AT

    def __post_init__(self):
        if not 0.0 <= self.allow_below <= self.block_at <= 1.0:
            raise ValueError(f"need 0 <= allow_below ({self.allow_below}) <= block_at ({self.block_at}) <= 1")

    @classmethod
    def from_metadata(cls, metadata: dict | None = None) -> "DecisionEngine":
        """Precedence: environment variable > thresholds chosen in training > defaults."""
        th = (metadata or {}).get("thresholds", {})
        allow = th.get("allow_below", config.DEFAULT_ALLOW_BELOW)
        block = th.get("block_at", config.DEFAULT_BLOCK_AT)
        if os.getenv("PHISHDET_ALLOW_BELOW"):
            allow = float(os.environ["PHISHDET_ALLOW_BELOW"])
        if os.getenv("PHISHDET_BLOCK_AT"):
            block = float(os.environ["PHISHDET_BLOCK_AT"])
        return cls(allow_below=min(allow, block), block_at=block)

    def decide(self, probability: float) -> dict:
        if probability >= self.block_at:
            decision = BLOCK
        elif probability >= self.allow_below:
            decision = SUSPICIOUS
        else:
            decision = ALLOW
        return {"decision": decision, "verdict": VERDICT[decision], "band": BAND[decision],
                "thresholds": {"allow_below": self.allow_below, "block_at": self.block_at}}
