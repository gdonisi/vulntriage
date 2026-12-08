"""Risk Prioritizer.

Pure-logic module (no LLM). Combines CVSS, exploitability, and asset
criticality into a composite risk score and ranks findings.

    Risk Score = (CVSS × 0.5) + (Exploitability × 0.3) + (Asset × 0.2)

CVSS is normalized to 0-1 by dividing by 10. Missing CVSS defaults to 5.0.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from .models import PrioritizedFinding, ScoredFinding

DEFAULT_CVSS = 5.0


def load_asset_registry(path: str | Path | None) -> dict[str, float]:
    """Load hostname -> criticality (0.0-1.0) from a YAML file.

    Returns an empty registry if no path is given.
    """
    if path is None:
        return {}
    p = Path(path)
    if not p.exists():
        return {}
    data = yaml.safe_load(p.read_text())
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValueError(f"{p}: expected a mapping of hostnames to criticality values")
    return {str(host): _asset_value(value, str(host)) for host, value in data.items()}


def _asset_value(value: object, host: str) -> float:
    if isinstance(value, (str, int, float)) and not isinstance(value, bool):
        try:
            criticality = float(value)
        except (OverflowError, ValueError):
            pass
        else:
            if 0 <= criticality <= 1:
                return criticality
    raise ValueError(f"Asset criticality for {host!r} must be a finite number between 0 and 1")


def prioritize(
    findings: list[ScoredFinding],
    assets: dict[str, float] | None = None,
) -> list[PrioritizedFinding]:
    """Assign composite risk scores and rank findings highest-first."""
    assets = assets or {}
    prioritized: list[PrioritizedFinding] = []
    for f in findings:
        cvss = f.cvss if f.cvss is not None else DEFAULT_CVSS
        cvss_norm = cvss / 10.0
        exp = f.exploitability.numeric()
        asset = _asset_value(assets.get(f.host, 0.5), f.host)
        risk = (cvss_norm * 0.5) + (exp * 0.3) + (asset * 0.2)
        prioritized.append(
            PrioritizedFinding(
                **f.model_dump(),
                asset_criticality=asset,
                risk_score=round(risk, 3),
            )
        )
    prioritized.sort(key=lambda p: p.risk_score, reverse=True)
    for rank, p in enumerate(prioritized, 1):
        p.rank = rank
    return prioritized
