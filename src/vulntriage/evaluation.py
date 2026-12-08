"""Evaluation harness for the LLM-driven triage pipeline.

Runs the pipeline under a grid of experimental conditions (models x prompt
strategies x RAG on/off) and computes the metrics that answer the thesis
question:

  - accuracy  : precision / recall / F1 of LLM exploitability labels vs the
                CVSS exploit-maturity ground truth
  - ranking   : Spearman rank correlation of the pipeline's risk-score
                ordering vs the ground-truth ordering, compared against a
                CVSS-only baseline
  - throughput: pipeline wall-clock latency vs an estimated manual triage time

Each matched pair shares enrichment, scoring, and prioritization. The
experiment exports per-cell aggregates, per-run metrics, and candidates
for human review of paired remediation output.
"""

from __future__ import annotations

import csv
import json
import statistics
import time
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from random import SystemRandom
from typing import Any
from uuid import uuid4

# PEP 810 (Python 3.15): treat imports of scipy as lazy so the import cost is
# only paid when Spearman's rho is actually computed (the --evaluate path), not
# on every CLI start. On Python < 3.15 this is inert and imports remain eager.
__lazy_modules__ = ["scipy", "scipy.stats"]

from scipy.stats import spearmanr

from .artifacts import atomic_text, create_run_dir, write_json
from .enricher import enrich_all
from .llm import LLMClient, make_client
from .models import (
    PrioritizedFinding,
    RawFinding,
    RemediatedFinding,
    ScoredFinding,
)
from .parser import parse
from .prioritizer import DEFAULT_CVSS, load_asset_registry, prioritize
from .remediator import load_kb, remediate_all
from .scorer import score_all

# CVSS temporal exploit-maturity (E) -> three-tier label, per the design spec.
_MATURITY_MAP: dict[str, str | None] = {
    "H": "High",
    "F": "High",
    "P": "Medium",
    "U": "Low",
    "X": None,
}

_LABEL_NUMERIC = {"High": 1.0, "Medium": 0.5, "Low": 0.1}

# Modelled manual triage time per finding (seconds). 5 minutes is a commonly
# cited order-of-magnitude estimate for a human analyst reviewing a raw
# scanner finding; override via the function argument.
DEFAULT_SECONDS_PER_FINDING = 300.0


# --------------------------------------------------------------------------- #
# Ground truth
# --------------------------------------------------------------------------- #


def load_ground_truth(path: str | Path) -> dict[str, dict]:
    """Load synthetic findings and index their ground-truth labels by finding id."""
    data = json.loads(Path(path).read_text())
    if not isinstance(data, list) or not data:
        raise ValueError("Evaluation dataset must be a nonempty JSON array")
    ground_truth = {}
    for item in data:
        finding_id = item.get("id") if isinstance(item, dict) else None
        if not isinstance(finding_id, str) or not finding_id or finding_id in ground_truth:
            raise ValueError("Evaluation findings must have nonempty, unique string IDs")
        labels = item.get("ground_truth", {})
        if not isinstance(labels, dict):
            raise ValueError(f"ground_truth for {finding_id!r} must be an object")
        maturity = labels.get("exploit_maturity")
        label = labels.get("label")
        if maturity is not None and (
            not isinstance(maturity, str) or maturity.upper() not in _MATURITY_MAP
        ):
            raise ValueError(f"Invalid exploit_maturity for {finding_id!r}")
        if label is not None and (not isinstance(label, str) or label not in _LABEL_NUMERIC):
            raise ValueError(f"Invalid ranking label for {finding_id!r}")
        ground_truth[finding_id] = labels
    return ground_truth


def maturity_to_label(maturity: str | None) -> str | None:
    """Map a CVSS exploit-maturity value to a High/Medium/Low label.

    Returns ``None`` for ``"X"`` / unknown values (excluded from accuracy).
    """
    if not maturity:
        return None
    return _MATURITY_MAP.get(maturity.upper(), None)


def gt_value(label: str, cvss: float | None) -> float:
    """Ground-truth priority value used for ranking comparison.

    Higher = higher priority. The class dominates (multiplied by 100 so the
    gap between classes always exceeds the 0-10 CVSS range); CVSS breaks ties
    within a class.
    """
    return _LABEL_NUMERIC.get(label, 0.0) * 100.0 + (cvss or 0.0)


# --------------------------------------------------------------------------- #
# Metrics
# --------------------------------------------------------------------------- #


def precision_recall_f1(predicted: list[str], actual: list[str]) -> dict[str, float | None]:
    """Macro-average over classes with ground-truth support.

    Lists must be aligned and of equal length. Only findings with a non-None
    actual label should be passed in (callers filter X out beforehand).
    """
    pairs = list(zip(predicted, actual, strict=True))
    classes = [label for label in _LABEL_NUMERIC if label in actual]
    precisions: list[float] = []
    recalls: list[float] = []
    f1s: list[float] = []
    for cls in classes:
        tp = sum(1 for p, a in pairs if p == cls and a == cls)
        fp = sum(1 for p, a in pairs if p == cls and a != cls)
        fn = sum(1 for p, a in pairs if p != cls and a == cls)
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        precisions.append(prec)
        recalls.append(rec)
        f1s.append(f1)
    return {
        "precision": round(statistics.mean(precisions), 4) if precisions else None,
        "recall": round(statistics.mean(recalls), 4) if recalls else None,
        "f1": round(statistics.mean(f1s), 4) if f1s else None,
    }


def spearman_rank(predicted_values: list[float], actual_values: list[float]) -> float:
    """Spearman rank correlation between predicted and ground-truth orderings.

    Returns 0.0 when there are fewer than two samples (Spearman undefined).
    """
    if len(predicted_values) < 2:
        return 0.0
    rho, _ = spearmanr(predicted_values, actual_values)
    if rho is None or (isinstance(rho, float) and rho != rho):  # NaN guard
        return 0.0
    return float(rho)


def cvss_only_rank_values(findings: Sequence[RawFinding]) -> list[float]:
    """CVSS-only baseline priority values (higher = higher priority).

    Findings with no CVSS are assigned 0 (sorted last).
    """
    return [f.cvss if f.cvss is not None else 0.0 for f in findings]


def _cvss_label(cvss: float | None) -> str:
    score = cvss if cvss is not None else DEFAULT_CVSS
    if score >= 7:
        return "High"
    if score >= 4:
        return "Medium"
    return "Low"


def estimate_manual_seconds(
    findings: list[Any], seconds_per_finding: float = DEFAULT_SECONDS_PER_FINDING
) -> float:
    """Modelled manual triage time for a list of findings."""
    return len(findings) * seconds_per_finding


# --------------------------------------------------------------------------- #
# Single run capture
# --------------------------------------------------------------------------- #


@dataclass
class RunResult:
    """Outputs and timings from a single pipeline run."""

    scored: list[ScoredFinding]
    prioritized: list[PrioritizedFinding]
    remediated: list[RemediatedFinding] | None
    latencies: dict[str, float] = field(default_factory=dict)
    total_tokens: int = 0
    wall_clock: float = 0.0
    condition: dict = field(default_factory=dict)
    input_tokens: int | None = None
    output_tokens: int | None = None


def run_once(
    input_path: str | Path,
    client: LLMClient,
    *,
    few_shot: bool = True,
    use_rag: bool = True,
    kb_path: str | Path | None = None,
    asset_registry: str | Path | None = None,
    remediate: bool = True,
) -> RunResult:
    """Run the full pipeline once and capture per-module latencies and tokens."""
    findings = parse(input_path)
    assets = load_asset_registry(asset_registry)
    latencies: dict[str, float] = {}

    wall_start = time.perf_counter()

    t = time.perf_counter()
    enriched = enrich_all(findings, client)
    latencies["enrich"] = time.perf_counter() - t

    t = time.perf_counter()
    scored = score_all(enriched, client, few_shot=few_shot)
    latencies["score"] = time.perf_counter() - t

    t = time.perf_counter()
    prioritized = prioritize(scored, assets)
    latencies["prioritize"] = time.perf_counter() - t

    remediated: list[RemediatedFinding] | None = None
    if remediate:
        t = time.perf_counter()
        remediated = remediate_all(prioritized, client, kb_path=kb_path, use_rag=use_rag)
        latencies["remediate"] = time.perf_counter() - t

    wall = time.perf_counter() - wall_start
    latencies["total"] = wall

    return RunResult(
        scored=scored,
        prioritized=prioritized,
        remediated=remediated,
        latencies=latencies,
        total_tokens=getattr(client, "total_tokens", 0),
        wall_clock=wall,
        condition={"few_shot": few_shot, "use_rag": use_rag},
        input_tokens=getattr(client, "input_tokens", None),
        output_tokens=getattr(client, "output_tokens", None),
    )


def compute_metrics(result: RunResult, ground_truth: dict[str, dict]) -> dict:
    """Compute the full metric set for a single run against ground truth."""
    prioritized = result.prioritized

    # Accuracy: only findings with a real maturity (not X).
    labeled = _labeled_findings(prioritized, ground_truth)
    pred_labels = [f.exploitability.value for f, _ in labeled]
    actual_labels = [label for _, label in labeled]
    prf = precision_recall_f1(pred_labels, actual_labels)

    # Ranking: correlate predicted risk scores with ground-truth priority values.
    pred_risk = [f.risk_score for f in prioritized]
    cvss_vals = cvss_only_rank_values(prioritized)
    gt_vals = [
        gt_value(ground_truth.get(f.id, {}).get("label") or "Low", f.cvss) for f in prioritized
    ]
    rho_pipeline = spearman_rank(pred_risk, gt_vals)
    rho_cvss = spearman_rank(cvss_vals, gt_vals)

    manual_seconds = estimate_manual_seconds(prioritized)

    return {
        "n_findings": len(prioritized),
        "n_accuracy": len(actual_labels),
        **prf,
        "n_scoring_fallback": sum(f.scoring_fallback for f in prioritized),
        "n_accuracy_fallback": sum(f.scoring_fallback for f, _ in labeled),
        "n_grounded": sum(bool(f.rag_hits) for f in result.remediated or []),
        "n_with_steps": sum(bool(f.remediation_steps) for f in result.remediated or []),
        "spearman_pipeline": round(rho_pipeline, 4),
        "spearman_cvss_baseline": round(rho_cvss, 4),
        "pipeline_seconds": round(result.wall_clock, 3),
        "remediation_seconds": round(result.latencies.get("remediate", 0.0), 3),
        "manual_seconds": manual_seconds,
        "throughput_ratio": round(manual_seconds / result.wall_clock, 2)
        if result.wall_clock
        else 0.0,
        "total_tokens": result.total_tokens,
        "input_tokens": result.input_tokens,
        "output_tokens": result.output_tokens,
        "latencies": {k: round(v, 3) for k, v in result.latencies.items()},
    }


def _labeled_findings[F: RawFinding](
    findings: Sequence[F], ground_truth: dict[str, dict]
) -> list[tuple[F, str]]:
    labeled = []
    for finding in findings:
        label = maturity_to_label(ground_truth.get(finding.id, {}).get("exploit_maturity"))
        if label is not None:
            labeled.append((finding, label))
    return labeled


# --------------------------------------------------------------------------- #
# Experiment runner
# --------------------------------------------------------------------------- #


@dataclass
class ModelSpec:
    provider: str
    model: str
    base_url: str | None = None
    api_key: str | None = field(default=None, repr=False)
    local: bool = False
    reasoning_effort: str | None = None


@dataclass
class ExperimentConfig:
    input_path: str
    asset_registry: str | None = None
    kb_path: str | None = "data/cve_kb.json"
    models: list[ModelSpec] = field(default_factory=list)
    prompt_strategies: list[str] = field(default_factory=lambda: ["few-shot", "zero-shot"])
    rag_conditions: list[bool] = field(default_factory=lambda: [True, False])
    repeats: int = 3
    # ``None`` (default) => a timestamped ``output/eval/<ts>/`` dir is used per
    # run so previous results are never overwritten.
    output_dir: str | None = None


def _agg(values: list[float | None]) -> dict[str, float | None]:
    """Mean / std for a list of metric values."""
    known = [value for value in values if value is not None]
    if not known or len(known) != len(values):
        return {"mean": None, "std": None}
    return {
        "mean": round(statistics.mean(known), 4),
        "std": round(statistics.stdev(known), 4) if len(known) > 1 else 0.0,
    }


def validate_config(config: ExperimentConfig) -> None:
    if not isinstance(config.input_path, str) or not config.input_path.strip():
        raise ValueError("Evaluation requires an input dataset path")
    if type(config.repeats) is not int or config.repeats < 1:
        raise ValueError("Evaluation repeats must be a positive integer")
    if not isinstance(config.models, list) or not config.models:
        raise ValueError("Evaluation requires at least one model")
    identities = set()
    for model in config.models:
        if not isinstance(model, ModelSpec):
            raise ValueError("Each evaluation model must be a model specification")
        if any(
            not isinstance(value, str) or not value.strip() or "|" in value
            for value in (model.provider, model.model)
        ):
            raise ValueError("Model providers and names must be nonempty and omit '|'")
        identity = f"{model.provider}/{model.model}"
        if identity in identities:
            raise ValueError(f"Duplicate evaluation model: {identity}")
        identities.add(identity)
        if type(model.local) is not bool:
            raise ValueError("The local flag of an evaluation model must be a boolean")
        if any(
            value is not None and not isinstance(value, str)
            for value in (model.base_url, model.api_key, model.reasoning_effort)
        ):
            raise ValueError("Model base URL, API key and reasoning effort must be strings or null")
        if model.provider == "custom" and (
            not model.base_url or not model.base_url.strip()
        ):
            raise ValueError("A custom evaluation model requires a base URL")
    strategies = config.prompt_strategies
    if (
        not isinstance(strategies, list)
        or not strategies
        or any(s not in ("few-shot", "zero-shot") for s in strategies)
        or len(set(strategies)) != len(strategies)
    ):
        raise ValueError("Prompt strategies must be distinct few-shot or zero-shot values")
    conditions = config.rag_conditions
    if (
        not isinstance(conditions, list)
        or not conditions
        or any(type(condition) is not bool for condition in conditions)
        or len(set(conditions)) != len(conditions)
    ):
        raise ValueError("Evaluation RAG conditions must be distinct boolean values")
    for path in (config.asset_registry, config.kb_path, config.output_dir):
        if path is not None and (not isinstance(path, str) or not path.strip()):
            raise ValueError("Evaluation paths must be nonempty strings or null")


def _client_for(spec: ModelSpec) -> LLMClient:
    return make_client(
        spec.provider,
        spec.model,
        base_url=spec.base_url,
        api_key=spec.api_key,
        local=spec.local,
        reasoning_effort=spec.reasoning_effort,
    )


def _run_remediation(
    base: RunResult, client: LLMClient, config: ExperimentConfig, use_rag: bool
) -> RunResult:
    start = time.perf_counter()
    remediated = remediate_all(base.prioritized, client, kb_path=config.kb_path, use_rag=use_rag)
    elapsed = time.perf_counter() - start
    total = base.wall_clock + elapsed
    input_tokens = getattr(client, "input_tokens", None)
    output_tokens = getattr(client, "output_tokens", None)
    return replace(
        base,
        remediated=remediated,
        wall_clock=total,
        latencies={**base.latencies, "remediate": elapsed, "total": total},
        total_tokens=base.total_tokens + getattr(client, "total_tokens", 0),
        input_tokens=(
            base.input_tokens + input_tokens
            if base.input_tokens is not None and input_tokens is not None
            else None
        ),
        output_tokens=(
            base.output_tokens + output_tokens
            if base.output_tokens is not None and output_tokens is not None
            else None
        ),
        condition={**base.condition, "use_rag": use_rag},
    )


def _add_review_pairs(
    pair: dict[bool, list[RemediatedFinding]],
    review: list[dict],
    index: dict[str, dict],
    model: str,
    strategy: str,
    repetition: int,
) -> None:
    for off, on in zip(pair[False], pair[True], strict=True):
        pair_id = f"pair-{len(review) // 2 + 1:06d}"
        for rag, finding in ((False, off), (True, on)):
            candidate_id = uuid4().hex
            review.append({
                "id": candidate_id,
                "finding": {
                    "id": finding.id,
                    "host": finding.host,
                    "service": finding.service,
                    "description": finding.description,
                    "cve": finding.cve,
                    "cvss": finding.cvss,
                },
                "steps": finding.remediation_steps,
                "rationale": finding.remediation_rationale,
                "correctness": None,
                "applicability": None,
                "actionability": None,
                "critical_error": None,
                "notes": "",
            })
            index[candidate_id] = {
                "pair_id": pair_id,
                "model": model,
                "strategy": strategy,
                "run": repetition,
                "rag": rag,
                "grounded": bool(finding.rag_hits),
            }


def run_experiment(config: ExperimentConfig) -> dict:
    """Evaluate matched RAG conditions and export metrics and review candidates."""
    validate_config(config)
    ground_truth = load_ground_truth(config.input_path)
    baseline_findings = parse(config.input_path)
    load_asset_registry(config.asset_registry)
    if True in config.rag_conditions and (not config.kb_path or not load_kb(config.kb_path)):
        raise ValueError("RAG-on evaluation requires a nonempty knowledge base")
    if config.output_dir:
        out_dir = Path(config.output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
    else:
        timestamp = datetime.now(tz=UTC).strftime("%Y%m%d-%H%M%S")
        out_dir = create_run_dir(Path("output/eval"), timestamp)

    metric_keys = [
        "precision",
        "recall",
        "f1",
        "spearman_pipeline",
        "spearman_cvss_baseline",
        "pipeline_seconds",
        "remediation_seconds",
        "manual_seconds",
        "throughput_ratio",
        "total_tokens",
        "input_tokens",
        "output_tokens",
        "n_scoring_fallback",
        "n_accuracy_fallback",
        "n_grounded",
        "n_with_steps",
    ]

    cells: dict[str, dict] = {}
    csv_rows: list[dict] = []
    review: list[dict] = []
    review_index: dict[str, dict] = {}

    for model_spec in config.models:
        model_name = f"{model_spec.provider}/{model_spec.model}"
        for strategy in config.prompt_strategies:
            runs_by_condition: dict[bool, list[dict]] = {rag: [] for rag in config.rag_conditions}
            for rep in range(1, config.repeats + 1):
                print(f"\n[eval] {model_name} | {strategy} | repetition {rep}/{config.repeats}")
                base = run_once(
                    config.input_path,
                    _client_for(model_spec),
                    few_shot=strategy == "few-shot",
                    asset_registry=config.asset_registry,
                    remediate=False,
                )
                pair = {}
                # Alternate condition order to reduce warm-up and order effects.
                conditions = config.rag_conditions if rep % 2 else config.rag_conditions[::-1]
                for use_rag in conditions:
                    print(f"[eval]   remediation | RAG {'on' if use_rag else 'off'}")
                    result = _run_remediation(base, _client_for(model_spec), config, use_rag)
                    metrics = compute_metrics(result, ground_truth)
                    metrics["model"] = model_name
                    metrics["prompt_strategy"] = strategy
                    metrics["rag"] = use_rag
                    metrics["run"] = rep
                    runs_by_condition[use_rag].append(metrics)
                    pair[use_rag] = result.remediated or []
                if True in pair and False in pair:
                    _add_review_pairs(pair, review, review_index, model_name, strategy, rep)

            for use_rag, rows in runs_by_condition.items():
                cell_name = f"{model_name}|{strategy}|rag={'on' if use_rag else 'off'}"
                cells[cell_name] = {
                    **{key: _agg([row[key] for row in rows]) for key in metric_keys},
                    "model": model_name,
                    "prompt_strategy": strategy,
                    "rag": use_rag,
                }
                csv_rows.extend(rows)

    # Baselines (computed once; they don't depend on the LLM).
    baseline_gt_vals = [
        gt_value(ground_truth.get(f.id, {}).get("label") or "Low", f.cvss)
        for f in baseline_findings
    ]
    baseline_cvss_vals = cvss_only_rank_values(baseline_findings)
    labeled = _labeled_findings(baseline_findings, ground_truth)
    actual = [label for _, label in labeled]
    baselines = {
        "cvss_only_spearman": round(spearman_rank(baseline_cvss_vals, baseline_gt_vals), 4),
        "manual_triage_seconds": estimate_manual_seconds(baseline_findings),
        "cvss_only_classification": precision_recall_f1(
            [_cvss_label(f.cvss) for f, _ in labeled], actual
        ),
        "classification_support": {label: actual.count(label) for label in _LABEL_NUMERIC},
    }

    output = {
        "format_version": 2,
        "cells": cells,
        "baselines": baselines,
        "config": _config_to_dict(config),
        "remediation_review_index": review_index,
    }

    fieldnames = [
        "model",
        "prompt_strategy",
        "rag",
        "run",
        "n_findings",
        "n_accuracy",
        *metric_keys,
    ]
    with atomic_text(out_dir / "results.csv") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(csv_rows)
    SystemRandom().shuffle(review)
    write_json(out_dir / "remediation_review.json", {"candidates": review})
    write_json(out_dir / "metrics.json", output)

    print(f"\n[eval] wrote {out_dir / 'metrics.json'} and {out_dir / 'results.csv'}")
    return output


def _config_to_dict(config: ExperimentConfig) -> dict:
    return {
        "input_path": config.input_path,
        "asset_registry": config.asset_registry,
        "kb_path": config.kb_path,
        "models": [
            {
                "provider": m.provider,
                "model": m.model,
                "local": m.local,
                "reasoning_effort": m.reasoning_effort,
            }
            for m in config.models
        ],
        "prompt_strategies": config.prompt_strategies,
        "rag_conditions": config.rag_conditions,
        "repeats": config.repeats,
        "output_dir": config.output_dir,
    }


def load_config(path: str | Path) -> ExperimentConfig:
    """Load an experiment config from a JSON file.

    Expected schema (all keys optional except models / input_path)::

        {
          "input_path": "data/synthetic_findings.json",
          "asset_registry": "data/assets.yaml",
          "kb_path": "data/cve_kb.json",
          "models": [{"provider": "lmstudio", "model": "qwen3.5-4b"}],
          "prompt_strategies": ["few-shot", "zero-shot"],
          "rag_conditions": [true, false],
          "repeats": 3,
          "output_dir": "output/eval"  // optional; null/omitted => output/eval/<timestamp>/
        }
    """
    data = json.loads(Path(path).read_text())
    if not isinstance(data, dict) or not isinstance(data.get("models"), list):
        raise ValueError("Evaluation config must be an object with a models array")
    try:
        config = ExperimentConfig(**{**data, "models": [ModelSpec(**m) for m in data["models"]]})
    except TypeError as error:
        raise ValueError(f"Invalid evaluation config: {error}") from error
    validate_config(config)
    return config
